#include "http_client.h"
#include "crypto_cng.h"
#include "obfstr.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

namespace lauth::http {

namespace {

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool is_loopback_host(const wchar_t* host) {
    if (!host) return false;
    return _wcsicmp(host, L"127.0.0.1") == 0 ||
           _wcsicmp(host, L"localhost") == 0 ||
           _wcsicmp(host, L"::1") == 0;
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool parse_pin_bytes(const std::string& pin_str, uint8_t out_32[32]) {
    // Accept 64-char hex SHA-256
    if (pin_str.size() == 64) {
        auto hex_val = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (int i = 0; i < 32; ++i) {
            int hi = hex_val(pin_str[2 * i]);
            int lo = hex_val(pin_str[2 * i + 1]);
            if (hi < 0 || lo < 0) return false;
            out_32[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return true;
    }

    // Or base64 / base64url encoded 32-byte SHA-256 (standard SPKI pin format)
    std::vector<uint8_t> decoded;
    if (crypto::from_base64url(pin_str, decoded) && decoded.size() == 32) {
        std::memcpy(out_32, decoded.data(), 32);
        return true;
    }
    return false;
}

/**
 * Verifies server certificate SubjectPublicKeyInfo (SPKI) SHA-256 against pinned digest.
 * Defeats local MITM proxy root CAs (Fiddler/mitmproxy/Charles).
 */
bool verify_server_spki_pin(HINTERNET hRequest, const std::string& expected_pin) {
    uint8_t expected_hash[32] = {0};
    if (!parse_pin_bytes(expected_pin, expected_hash)) {
        return false;
    }

    PCCERT_CONTEXT pCert = nullptr;
    DWORD cbCert = sizeof(pCert);
    if (!WinHttpQueryOption(hRequest, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &pCert, &cbCert) || !pCert) {
        return false;
    }

    bool matched = false;
    if (pCert->pCertInfo) {
        DWORD der_len = 0;
        if (CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                &pCert->pCertInfo->SubjectPublicKeyInfo,
                0, nullptr, nullptr, &der_len) && der_len > 0) {
            std::vector<uint8_t> spki_der(der_len);
            if (CryptEncodeObjectEx(
                    X509_ASN_ENCODING,
                    X509_PUBLIC_KEY_INFO,
                    &pCert->pCertInfo->SubjectPublicKeyInfo,
                    0, nullptr, spki_der.data(), &der_len)) {
                uint8_t actual_hash[32] = {0};
                if (crypto::sha256(spki_der.data(), der_len, actual_hash)) {
                    matched = crypto::constant_time_eq(actual_hash, expected_hash, 32);
                }
            }
        }
    }

    CertFreeCertificateContext(pCert);
    crypto::secure_zero(expected_hash, sizeof(expected_hash));
    return matched;
}

} // namespace

HttpResponse post_json(
    const std::string& base_url,
    const std::string& path,
    const std::string& json_body,
    const std::string& tls_spki_sha256_pin
) {
    HttpResponse resp;

    std::string full_url = base_url;
    while (!full_url.empty() && full_url.back() == '/') full_url.pop_back();
    if (!path.empty() && path.front() != '/') full_url.push_back('/');
    full_url += path;

    std::wstring wurl = utf8_to_wide(full_url);

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host_buf[256] = {0};
    wchar_t path_buf[1024] = {0};
    uc.lpszHostName = host_buf;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path_buf;
    uc.dwUrlPathLength = 1024;

    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        return resp;
    }

    bool is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    bool is_loopback = is_loopback_host(uc.lpszHostName);

    // H4/H5: Refuse plain HTTP when a TLS pin is set, and ALWAYS refuse non-loopback plain HTTP
    if (!is_https) {
        if (!tls_spki_sha256_pin.empty()) {
            resp.tls_pin_mismatch = true;
            return resp;
        }
        if (!is_loopback) {
            resp.insecure_url = true;
            return resp;
        }
    }

    DWORD access_type = is_loopback
                            ? WINHTTP_ACCESS_TYPE_NO_PROXY
                            : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;

    std::wstring ua = utf8_to_wide(LAUTH_STR("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"));
    HINTERNET hSession = WinHttpOpen(
        ua.c_str(),
        access_type,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) return resp;

    // Require TLS 1.2+ only when using HTTPS
    DWORD tls_flags = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls_flags, sizeof(tls_flags));
    WinHttpSetTimeouts(hSession, 8000, 8000, 15000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return resp;
    }

    DWORD req_flags = is_https ? WINHTTP_FLAG_SECURE : 0;

    // H4: Fail-closed pre-send TLS SPKI pin verification!
    // Before transmitting ANY sensitive payload (license_key, HWID, ephemeral key), perform a
    // zero-secret HEAD /health probe on hConnect to obtain and verify the server certificate SPKI.
    if (is_https && !tls_spki_sha256_pin.empty()) {
        std::wstring health_path = utf8_to_wide(LAUTH_STR("/health"));
        HINTERNET hProbe = WinHttpOpenRequest(
            hConnect,
            L"HEAD",
            health_path.c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            WINHTTP_FLAG_SECURE
        );
        if (!hProbe) {
            resp.tls_pin_mismatch = true;
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return resp;
        }
        DWORD no_redir = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hProbe, WINHTTP_OPTION_REDIRECT_POLICY, &no_redir, sizeof(no_redir));

        bool pre_pin_ok = false;
        if (WinHttpSendRequest(hProbe, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hProbe, nullptr)) {
            pre_pin_ok = verify_server_spki_pin(hProbe, tls_spki_sha256_pin);
        }
        WinHttpCloseHandle(hProbe);

        if (!pre_pin_ok) {
            resp.tls_pin_mismatch = true;
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return resp;
        }
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        L"POST",
        uc.lpszUrlPath,
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        req_flags
    );
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    // Disable automatic redirects so MITM/server cannot silently redirect auth traffic
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    std::wstring headers = utf8_to_wide(LAUTH_STR("Content-Type: application/json\r\nAccept: application/json\r\n"));
    BOOL sent = WinHttpSendRequest(
        hRequest,
        headers.c_str(),
        static_cast<DWORD>(-1L),
        const_cast<char*>(json_body.data()),
        static_cast<DWORD>(json_body.size()),
        static_cast<DWORD>(json_body.size()),
        0
    );

    if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
        // Verify TLS SPKI pin BEFORE reading a single byte of response payload!
        if (is_https && !tls_spki_sha256_pin.empty()) {
            if (!verify_server_spki_pin(hRequest, tls_spki_sha256_pin)) {
                resp.tls_pin_mismatch = true;
                WinHttpCloseHandle(hRequest);
                WinHttpCloseHandle(hConnect);
                WinHttpCloseHandle(hSession);
                return resp;
            }
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (WinHttpQueryHeaders(
                hRequest,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status_code,
                &status_size,
                WINHTTP_NO_HEADER_INDEX)) {
            resp.status_code = static_cast<int>(status_code);
            resp.transport_ok = true;
        }

        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            if (resp.body.size() + avail > 2 * 1024 * 1024) break;
            std::vector<char> chunk(avail);
            DWORD read = 0;
            if (!WinHttpReadData(hRequest, chunk.data(), avail, &read) || read == 0) break;
            resp.body.append(chunk.data(), read);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
}

} // namespace lauth::http
