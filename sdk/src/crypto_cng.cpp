#include "crypto_cng.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace lauth::crypto {

void secure_zero(void* ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}

bool random_bytes(uint8_t* out, size_t len) {
    if (!out || len == 0) return false;
    NTSTATUS status = BCryptGenRandom(
        nullptr,
        out,
        static_cast<ULONG>(len),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    return status == 0;
}

static bool hash_algorithm(LPCWSTR alg_id, const uint8_t* data, size_t len, uint8_t* out, size_t out_len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, 0) != 0) {
        return false;
    }

    DWORD obj_len = 0, cb_data = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0) == 0) {
        std::vector<uint8_t> hash_obj(obj_len);
        if (BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0) == 0) {
            if (len == 0 || BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) {
                if (BCryptFinishHash(hash, out, static_cast<ULONG>(out_len), 0) == 0) {
                    ok = true;
                }
            }
            BCryptDestroyHash(hash);
        }
        secure_zero(hash_obj.data(), hash_obj.size());
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    return hash_algorithm(BCRYPT_SHA256_ALGORITHM, data, len, out, 32);
}

bool sha512(const uint8_t* data, size_t len, uint8_t out[64]) {
    return hash_algorithm(BCRYPT_SHA512_ALGORITHM, data, len, out, 64);
}

bool hmac_sha256(
    const uint8_t* key, size_t key_len,
    const uint8_t* data, size_t data_len,
    uint8_t out[32]
) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }

    DWORD obj_len = 0, cb_data = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0) == 0) {
        std::vector<uint8_t> hash_obj(obj_len);
        if (BCryptCreateHash(
                alg, &hash, hash_obj.data(), obj_len,
                const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0) == 0) {
            if (data_len == 0 || BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(data_len), 0) == 0) {
                if (BCryptFinishHash(hash, out, 32, 0) == 0) {
                    ok = true;
                }
            }
            BCryptDestroyHash(hash);
        }
        secure_zero(hash_obj.data(), hash_obj.size());
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool hkdf_sha256(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len
) {
    if (!ikm || !out || out_len == 0 || out_len > 255 * 32) return false;

    uint8_t zero_salt[32] = {0};
    const uint8_t* actual_salt = (salt && salt_len > 0) ? salt : zero_salt;
    size_t actual_salt_len = (salt && salt_len > 0) ? salt_len : sizeof(zero_salt);

    // HKDF-Extract
    uint8_t prk[32] = {0};
    if (!hmac_sha256(actual_salt, actual_salt_len, ikm, ikm_len, prk)) {
        return false;
    }

    // HKDF-Expand
    uint8_t prev[32] = {0};
    size_t prev_len = 0;
    size_t offset = 0;
    uint8_t counter = 1;

    while (offset < out_len) {
        std::vector<uint8_t> msg;
        msg.reserve(prev_len + info_len + 1);
        if (prev_len > 0) msg.insert(msg.end(), prev, prev + prev_len);
        if (info && info_len > 0) msg.insert(msg.end(), info, info + info_len);
        msg.push_back(counter++);

        if (!hmac_sha256(prk, sizeof(prk), msg.data(), msg.size(), prev)) {
            secure_zero(prk, sizeof(prk));
            secure_zero(prev, sizeof(prev));
            return false;
        }
        prev_len = 32;
        size_t take = (std::min)(static_cast<size_t>(32), out_len - offset);
        std::memcpy(out + offset, prev, take);
        offset += take;
    }

    secure_zero(prk, sizeof(prk));
    secure_zero(prev, sizeof(prev));
    return true;
}

bool aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    std::vector<uint8_t>& out_ciphertext,
    uint8_t out_tag[16]
) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hkey = nullptr;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }

    if (BCryptSetProperty(
            alg, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<LPWSTR>(BCRYPT_CHAIN_MODE_GCM)),
            sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0) {
        DWORD obj_len = 0, cb_data = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0) == 0) {
            std::vector<uint8_t> key_obj(obj_len);
            if (BCryptGenerateSymmetricKey(alg, &hkey, key_obj.data(), obj_len, const_cast<PUCHAR>(key), 32, 0) == 0) {
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
                BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
                auth_info.pbNonce = const_cast<PUCHAR>(iv);
                auth_info.cbNonce = 12;
                auth_info.pbAuthData = (aad && aad_len > 0) ? const_cast<PUCHAR>(aad) : nullptr;
                auth_info.cbAuthData = static_cast<ULONG>(aad_len);
                auth_info.pbTag = out_tag;
                auth_info.cbTag = 16;

                out_ciphertext.resize(pt_len);
                ULONG cb_result = 0;
                NTSTATUS st = BCryptEncrypt(
                    hkey,
                    const_cast<PUCHAR>(plaintext), static_cast<ULONG>(pt_len),
                    &auth_info,
                    nullptr, 0,
                    out_ciphertext.empty() ? nullptr : out_ciphertext.data(),
                    static_cast<ULONG>(out_ciphertext.size()),
                    &cb_result, 0
                );
                if (st == 0) {
                    out_ciphertext.resize(cb_result);
                    ok = true;
                }
                BCryptDestroyKey(hkey);
            }
            secure_zero(key_obj.data(), key_obj.size());
        }
    }

    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t tag[16],
    std::vector<uint8_t>& out_plaintext
) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hkey = nullptr;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }

    if (BCryptSetProperty(
            alg, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<LPWSTR>(BCRYPT_CHAIN_MODE_GCM)),
            sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0) {
        DWORD obj_len = 0, cb_data = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0) == 0) {
            std::vector<uint8_t> key_obj(obj_len);
            if (BCryptGenerateSymmetricKey(alg, &hkey, key_obj.data(), obj_len, const_cast<PUCHAR>(key), 32, 0) == 0) {
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
                BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
                auth_info.pbNonce = const_cast<PUCHAR>(iv);
                auth_info.cbNonce = 12;
                auth_info.pbAuthData = (aad && aad_len > 0) ? const_cast<PUCHAR>(aad) : nullptr;
                auth_info.cbAuthData = static_cast<ULONG>(aad_len);
                auth_info.pbTag = const_cast<PUCHAR>(tag);
                auth_info.cbTag = 16;

                out_plaintext.resize(ct_len);
                ULONG cb_result = 0;
                NTSTATUS st = BCryptDecrypt(
                    hkey,
                    const_cast<PUCHAR>(ciphertext), static_cast<ULONG>(ct_len),
                    &auth_info,
                    nullptr, 0,
                    out_plaintext.empty() ? nullptr : out_plaintext.data(),
                    static_cast<ULONG>(out_plaintext.size()),
                    &cb_result, 0
                );
                if (st == 0) {
                    out_plaintext.resize(cb_result);
                    ok = true;
                } else {
                    secure_zero(out_plaintext.data(), out_plaintext.size());
                    out_plaintext.clear();
                }
                BCryptDestroyKey(hkey);
            }
            secure_zero(key_obj.data(), key_obj.size());
        }
    }

    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::string to_hex(const uint8_t* data, size_t len) {
    static const char HEX[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(HEX[(data[i] >> 4) & 0x0F]);
        s.push_back(HEX[data[i] & 0x0F]);
    }
    return s;
}

std::string to_base64url(const uint8_t* data, size_t len) {
    static const char TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(TABLE[(v >> 18) & 0x3F]);
        out.push_back(TABLE[(v >> 12) & 0x3F]);
        out.push_back(TABLE[(v >> 6) & 0x3F]);
        out.push_back(TABLE[v & 0x3F]);
        i += 3;
    }
    if (i < len) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(TABLE[(v >> 18) & 0x3F]);
        out.push_back(TABLE[(v >> 12) & 0x3F]);
        if (i + 1 < len) {
            out.push_back(TABLE[(v >> 6) & 0x3F]);
        }
    }
    return out;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

bool from_base64url(const std::string& input, std::vector<uint8_t>& out) {
    out.clear();
    std::string clean;
    clean.reserve(input.size());
    for (char c : input) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        if (b64_val(static_cast<unsigned char>(c)) < 0) return false;
        clean.push_back(c);
    }
    if (clean.size() % 4 == 1) return false;

    out.reserve((clean.size() * 3) / 4);
    uint32_t val = 0;
    int bits = -8;
    for (char c : clean) {
        val = (val << 6) | static_cast<uint32_t>(b64_val(static_cast<unsigned char>(c)));
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return true;
}

bool constant_time_eq(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

} // namespace lauth::crypto
