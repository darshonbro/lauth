#include "storage.h"
#include "crypto_cng.h"
#include "hwid.h"
#include "json_min.h"
#include "obfstr.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dpapi.h>
#include <shlobj.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "shell32.lib")

namespace lauth::storage {

namespace {

static const uint8_t MAGIC_DPAPI[4] = {'D', 'P', '0', '1'};
#ifdef LAUTH_ALLOW_TEST_FALLBACK
static const uint8_t MAGIC_HWGCM[4] = {'H', 'W', '0', '1'};
#endif

std::string project_hash_short(const std::string& project_id) {
    std::string s = LAUTH_STR("LAUTH-STORE-V1:") + project_id;
    uint8_t digest[32] = {0};
    crypto::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), digest);
    return crypto::to_hex(digest, 12);
}

// M3: Mix machine-bound HWID hash into DPAPI entropy (strict DPAPI only; no downgrade in release)
void compute_dpapi_entropy(const std::string& project_id, uint8_t out[32]) {
    auto h = collect_hwid(project_id);
    std::string s = LAUTH_STR("LAUTH-DPAPI-ENTROPY-V2:") + project_id + ":" + h.machine_id;
    crypto::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), out);
    crypto::secure_zero(s.data(), s.size());
}

#ifdef LAUTH_ALLOW_TEST_FALLBACK
void derive_hw_fallback_key(const std::string& project_id, uint8_t out_key[32]) {
    auto h = collect_hwid(project_id);
    std::string salt = LAUTH_STR("LAUTH-VAULT-HW-V1:") + project_id;
    std::string info = LAUTH_STR("LAUTH-VAULT-KEY");
    crypto::hkdf_sha256(
        reinterpret_cast<const uint8_t*>(h.machine_id.data()), h.machine_id.size(),
        reinterpret_cast<const uint8_t*>(salt.data()), salt.size(),
        reinterpret_cast<const uint8_t*>(info.data()), info.size(),
        out_key, 32
    );
}
#endif

std::vector<std::filesystem::path> candidate_vault_dirs(const std::string& project_id) {
    std::vector<std::filesystem::path> dirs;
    std::string sub = project_hash_short(project_id);

    // Optional explicit directory override (portable EXEs / tests)
    std::string env_name = LAUTH_STR("LAUTH_VAULT_DIR");
    char env_buf[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableA(env_name.c_str(), env_buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        dirs.push_back(std::filesystem::path(env_buf) / sub);
    }

    // Standard per-user Windows AppData\Local\LAuth\<proj_hash>
    std::string folder_name = LAUTH_STR("LAuth");
    wchar_t* appdata = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &appdata)) && appdata) {
        dirs.push_back(std::filesystem::path(appdata) / folder_name / sub);
        CoTaskMemFree(appdata);
    }

#ifdef LAUTH_ALLOW_TEST_FALLBACK
    std::error_code ec;
    auto tmp = std::filesystem::temp_directory_path(ec);
    if (!ec && !tmp.empty()) {
        dirs.push_back(tmp / folder_name / sub);
    }
#endif
    return dirs;
}

bool seal_local_blob(const std::string& project_id, const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
    uint8_t entropy_bytes[32];
    compute_dpapi_entropy(project_id, entropy_bytes);

    DATA_BLOB in_blob{static_cast<DWORD>(len), const_cast<BYTE*>(data)};
    DATA_BLOB entropy_blob{sizeof(entropy_bytes), entropy_bytes};
    DATA_BLOB out_blob{0, nullptr};

    BOOL ok = CryptProtectData(&in_blob, L"LV", &entropy_blob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
    crypto::secure_zero(entropy_bytes, sizeof(entropy_bytes));

    if (ok && out_blob.pbData && out_blob.cbData > 0) {
        out.resize(4 + out_blob.cbData);
        std::memcpy(out.data(), MAGIC_DPAPI, 4);
        std::memcpy(out.data() + 4, out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
        return true;
    }

#ifdef LAUTH_ALLOW_TEST_FALLBACK
    // Compile-time opt-in ONLY for headless CI/sandbox runners without a DPAPI profile.
    // Never compiled into production Release binaries -> prevents DPAPI downgrade attacks!
    uint8_t key[32] = {0};
    uint8_t iv[12] = {0};
    uint8_t tag[16] = {0};
    derive_hw_fallback_key(project_id, key);
    if (!crypto::random_bytes(iv, sizeof(iv))) {
        crypto::secure_zero(key, sizeof(key));
        return false;
    }
    std::string aad = LAUTH_STR("LAUTH-HWVAULT:") + project_id;
    std::vector<uint8_t> ct;
    bool enc_ok = crypto::aes256_gcm_encrypt(
        key, iv,
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
        data, len, ct, tag
    );
    crypto::secure_zero(key, sizeof(key));
    if (!enc_ok) return false;

    out.clear();
    out.reserve(4 + 12 + 16 + ct.size());
    out.insert(out.end(), MAGIC_HWGCM, MAGIC_HWGCM + 4);
    out.insert(out.end(), iv, iv + 12);
    out.insert(out.end(), tag, tag + 16);
    out.insert(out.end(), ct.begin(), ct.end());
    return true;
#else
    return false;
#endif
}

bool unseal_local_blob(const std::string& project_id, const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
    if (len < 4) return false;

    if (std::memcmp(data, MAGIC_DPAPI, 4) == 0) {
        uint8_t entropy_bytes[32];
        compute_dpapi_entropy(project_id, entropy_bytes);

        DATA_BLOB in_blob{static_cast<DWORD>(len - 4), const_cast<BYTE*>(data + 4)};
        DATA_BLOB entropy_blob{sizeof(entropy_bytes), entropy_bytes};
        DATA_BLOB out_blob{0, nullptr};

        BOOL ok = CryptUnprotectData(&in_blob, nullptr, &entropy_blob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
        crypto::secure_zero(entropy_bytes, sizeof(entropy_bytes));
        if (!ok) return false;

        out.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
        crypto::secure_zero(out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
        return true;
    }

#ifdef LAUTH_ALLOW_TEST_FALLBACK
    if (std::memcmp(data, MAGIC_HWGCM, 4) == 0 && len >= 32) {
        uint8_t key[32] = {0};
        derive_hw_fallback_key(project_id, key);
        const uint8_t* iv = data + 4;
        const uint8_t* tag = data + 16;
        const uint8_t* ct = data + 32;
        size_t ct_len = len - 32;
        std::string aad = LAUTH_STR("LAUTH-HWVAULT:") + project_id;
        bool ok = crypto::aes256_gcm_decrypt(
            key, iv,
            reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
            ct, ct_len, tag, out
        );
        crypto::secure_zero(key, sizeof(key));
        return ok;
    }
#endif

    return false;
}

std::string reg_subkey(const std::string& project_id) {
    return LAUTH_STR("Software\\LAuth\\") + project_hash_short(project_id);
}

bool write_file_atomic(const std::filesystem::path& path, const std::vector<uint8_t>& blob) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;

    auto tmp_path = path;
    tmp_path += ".tmp";
    {
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs.write(reinterpret_cast<const char*>(blob.data()), static_cast<std::streamsize>(blob.size()));
        if (!ofs.good()) return false;
    }

    std::filesystem::rename(tmp_path, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        std::filesystem::rename(tmp_path, path, ec);
    }
    return !ec;
}

} // namespace

bool save_vault(const std::string& project_id, const std::string& plaintext_json) {
    std::vector<uint8_t> protected_blob;
    if (!seal_local_blob(
            project_id,
            reinterpret_cast<const uint8_t*>(plaintext_json.data()),
            plaintext_json.size(),
            protected_blob)) {
        return false;
    }

    std::string fname = LAUTH_STR("vault.dat");
    for (const auto& dir : candidate_vault_dirs(project_id)) {
        if (write_file_atomic(dir / fname, protected_blob)) {
            return true;
        }
    }
    return false;
}

bool load_vault(const std::string& project_id, std::string& out_plaintext_json) {
    out_plaintext_json.clear();
    std::string fname = LAUTH_STR("vault.dat");
    for (const auto& dir : candidate_vault_dirs(project_id)) {
        auto path = dir / fname;
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) continue;

        std::vector<uint8_t> blob((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        if (blob.empty()) continue;

        std::vector<uint8_t> pt;
        if (unseal_local_blob(project_id, blob.data(), blob.size(), pt)) {
            out_plaintext_json.assign(reinterpret_cast<const char*>(pt.data()), pt.size());
            crypto::secure_zero(pt.data(), pt.size());
            return true;
        }
    }
    return false;
}

bool save_vault_record(const std::string& project_id, const VaultRecord& record, bool persist_asset_key) {
    // F7: Enforce at the storage boundary that asset_key stays "" when NO_DISK_ASSET_KEY is active
    const std::string& persisted_ak = persist_asset_key ? record.asset_key : std::string();
    const std::string& feature_cfg = record.feature_config.empty() ? std::string("{}") : record.feature_config;

    std::string vault_json = std::string("{") +
        json::escape_string(LAUTH_STR("payload")) + ":" + json::escape_string(record.payload) + "," +
        json::escape_string(LAUTH_STR("signature")) + ":" + json::escape_string(record.signature) + "," +
        json::escape_string(LAUTH_STR("asset_key")) + ":" + json::escape_string(persisted_ak) + "," +
        json::escape_string(LAUTH_STR("feature_config")) + ":" + feature_cfg + "," +
        json::escape_string(LAUTH_STR("last_seen_time")) + ":" + std::to_string(record.last_seen_time) + "}";

    bool ok = save_vault(project_id, vault_json);
    crypto::secure_zero(vault_json.data(), vault_json.size());
    return ok;
}

bool load_vault_record(const std::string& project_id, VaultRecord& out_record) {
    out_record = VaultRecord{};
    std::string vault_str;
    if (!load_vault(project_id, vault_str)) {
        return false;
    }

    json::Value vault_json;
    bool parsed_ok = json::parse(vault_str, vault_json) && vault_json.is_object();
    crypto::secure_zero(vault_str.data(), vault_str.size());
    if (!parsed_ok) {
        return false;
    }

    out_record.payload = vault_json.get_string(LAUTH_STR("payload"));
    out_record.signature = vault_json.get_string(LAUTH_STR("signature"));
    out_record.asset_key = vault_json.get_string(LAUTH_STR("asset_key"));
    out_record.last_seen_time = vault_json.get_int(LAUTH_STR("last_seen_time"), 0);
    if (const auto* fc = vault_json.get(LAUTH_STR("feature_config")); fc != nullptr) {
        out_record.feature_config = json::stringify(*fc);
    } else {
        out_record.feature_config = "{}";
    }
    return true;
}

bool clear_vault(const std::string& project_id) {
    std::error_code ec;
    std::string vname = LAUTH_STR("vault.dat");
    std::string wname = LAUTH_STR("wm.dat");
    for (const auto& dir : candidate_vault_dirs(project_id)) {
        std::filesystem::remove(dir / vname, ec);
        std::filesystem::remove(dir / wname, ec);
    }
    RegDeleteKeyA(HKEY_CURRENT_USER, reg_subkey(project_id).c_str());
    return true;
}

int64_t load_time_watermark(const std::string& project_id) {
    int64_t best = 0;

    HKEY hKey = nullptr;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, reg_subkey(project_id).c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD type = 0, cb = 0;
        if (RegQueryValueExA(hKey, "wm", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && type == REG_BINARY && cb > 0 && cb < 4096) {
            std::vector<uint8_t> enc(cb);
            if (RegQueryValueExA(hKey, "wm", nullptr, &type, enc.data(), &cb) == ERROR_SUCCESS) {
                std::vector<uint8_t> pt;
                if (unseal_local_blob(project_id, enc.data(), enc.size(), pt) && pt.size() == sizeof(int64_t)) {
                    int64_t v = 0;
                    std::memcpy(&v, pt.data(), sizeof(int64_t));
                    if (v > best) best = v;
                    crypto::secure_zero(pt.data(), pt.size());
                }
            }
        }
        RegCloseKey(hKey);
    }

    std::string wname = LAUTH_STR("wm.dat");
    for (const auto& dir : candidate_vault_dirs(project_id)) {
        std::ifstream ifs(dir / wname, std::ios::binary);
        if (!ifs) continue;
        std::vector<uint8_t> enc((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        std::vector<uint8_t> pt;
        if (unseal_local_blob(project_id, enc.data(), enc.size(), pt) && pt.size() == sizeof(int64_t)) {
            int64_t v = 0;
            std::memcpy(&v, pt.data(), sizeof(int64_t));
            if (v > best) best = v;
            crypto::secure_zero(pt.data(), pt.size());
        }
    }

    return best;
}

bool update_time_watermark(const std::string& project_id, int64_t timestamp_sec) {
    int64_t prev = load_time_watermark(project_id);
    if (timestamp_sec <= prev) return true;

    std::vector<uint8_t> enc;
    if (!seal_local_blob(project_id, reinterpret_cast<const uint8_t*>(&timestamp_sec), sizeof(int64_t), enc)) {
        return false;
    }

    bool any_ok = false;

    HKEY hKey = nullptr;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, reg_subkey(project_id).c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        if (RegSetValueExA(hKey, "wm", 0, REG_BINARY, enc.data(), static_cast<DWORD>(enc.size())) == ERROR_SUCCESS) {
            any_ok = true;
        }
        RegCloseKey(hKey);
    }

    std::string wname = LAUTH_STR("wm.dat");
    for (const auto& dir : candidate_vault_dirs(project_id)) {
        if (write_file_atomic(dir / wname, enc)) {
            any_ok = true;
            break;
        }
    }
    return any_ok;
}

} // namespace lauth::storage
