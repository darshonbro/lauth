// Hardened End-to-End Demo EXE showcasing L_AUTH Native C++ SDK v2:
//   1. Authenticated 2-step Challenge-Response + X25519 KEX transcript Ed25519 signature (kex_sig)
//   2. Optional TLS SPKI SHA-256 Pinning + Dual Key-Ring for zero-downtime key rotation
//   3. Strict Windows DPAPI offline vault + Anti-Rollback monotonic watermark
//   4. Build-time stamped PE .text disk seal + runtime .text integrity + optional anti-debug
//   5. RAM-only build-time AES-256-GCM gated asset decryption + Tier-3 server compute

#include "../include/lauth.h"
#include "../src/crypto_cng.h"
#include "../src/storage.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>

static void print_usage() {
    std::printf(
        "L_AUTH Hardened Demo EXE\n"
        "Usage:\n"
        "  demo_app.exe --server <url> --project <id> --pubkey <b64url> --key <LICENSE-KEY>\n"
        "               [--secondary-pubkey <b64url>] [--tls-pin <sha256_hex_or_b64>]\n"
        "               [--asset <file.lauth>] [--clear-cache] [--compute]\n"
        "               [--no-disk-key] [--allow-disk-key] [--anti-debug] [--simulate-future-watermark]\n"
        "               [--help]\n"
        "Note: Passing flags=0 in lauth_config_t defaults to LAUTH_FLAG_DEFAULT\n"
        "      (offline cache, strict anti-rollback, PE seal, no-disk-asset-key, anti-debug).\n"
    );
}

int main(int argc, char** argv) {
    std::string server_url = "http://127.0.0.1:8787";
    std::string project_id;
    std::string pubkey_b64;
    std::string pubkey2_b64;
    std::string tls_pin;
    std::string license_key;
    std::string asset_path;
    bool clear_cache = false;
    bool run_compute = false;
    bool no_disk_key = false;
    bool allow_disk_key = false;
    bool anti_debug = false;
    bool sim_future_wm = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else if (a == "--server" && i + 1 < argc) server_url = argv[++i];
        else if (a == "--project" && i + 1 < argc) project_id = argv[++i];
        else if (a == "--pubkey" && i + 1 < argc) pubkey_b64 = argv[++i];
        else if (a == "--secondary-pubkey" && i + 1 < argc) pubkey2_b64 = argv[++i];
        else if (a == "--tls-pin" && i + 1 < argc) tls_pin = argv[++i];
        else if (a == "--key" && i + 1 < argc) license_key = argv[++i];
        else if (a == "--asset" && i + 1 < argc) asset_path = argv[++i];
        else if (a == "--clear-cache") clear_cache = true;
        else if (a == "--compute") run_compute = true;
        else if (a == "--no-disk-key") no_disk_key = true;
        else if (a == "--allow-disk-key") allow_disk_key = true;
        else if (a == "--anti-debug") anti_debug = true;
        else if (a == "--simulate-future-watermark") sim_future_wm = true;
    }

    if (project_id.empty() || pubkey_b64.empty() || license_key.empty()) {
        print_usage();
        return 1;
    }

    if (clear_cache) {
        lauth_clear_cache(project_id.c_str());
        std::printf("[INFO] Cleared local DPAPI cache for project '%s'\n", project_id.c_str());
    }

    if (sim_future_wm) {
        // Simulates a user rolling their system clock backwards by 1 day after a prior launch
        int64_t future = static_cast<int64_t>(std::time(nullptr)) + 86400;
        lauth::storage::update_time_watermark(project_id, future);
        std::printf("[INFO] Simulated clock rollback watermark (+86400s ahead of OS clock)\n");
    }

    std::vector<uint8_t> pub_raw, pub2_raw;
    if (!lauth::crypto::from_base64url(pubkey_b64, pub_raw) || pub_raw.size() != 32) {
        std::fprintf(stderr, "[ERROR] Invalid 32-byte Ed25519 public key\n");
        return 1;
    }
    if (!pubkey2_b64.empty()) {
        if (!lauth::crypto::from_base64url(pubkey2_b64, pub2_raw) || pub2_raw.size() != 32) {
            std::fprintf(stderr, "[ERROR] Invalid 32-byte secondary Ed25519 public key\n");
            return 1;
        }
    }

    uint32_t flags = LAUTH_FLAG_DEFAULT;
    if (allow_disk_key) flags &= ~static_cast<uint32_t>(LAUTH_FLAG_NO_DISK_ASSET_KEY);
    if (no_disk_key) flags |= LAUTH_FLAG_NO_DISK_ASSET_KEY;
    if (anti_debug) flags |= LAUTH_FLAG_ENABLE_ANTI_DEBUG;

    lauth_config_t cfg = {};
    cfg.api_base_url = server_url.c_str();
    cfg.project_id = project_id.c_str();
    cfg.public_key_32 = pub_raw.data();
    cfg.secondary_public_key_32 = pub2_raw.empty() ? nullptr : pub2_raw.data();
    cfg.tls_spki_sha256_pin = tls_pin.empty() ? nullptr : tls_pin.c_str();
    cfg.client_version = "2.0.0";
    cfg.flags = flags;

    lauth_client_t* client = lauth_create(&cfg);
    lauth::crypto::secure_zero(pub_raw.data(), pub_raw.size());
    if (!pub2_raw.empty()) lauth::crypto::secure_zero(pub2_raw.data(), pub2_raw.size());
    if (!client) {
        std::fprintf(stderr, "[ERROR] lauth_create failed\n");
        return 1;
    }

    int intact = lauth_check_runtime_integrity(client);
    std::printf("[INFO] PE .text integrity (mem + disk seal): %s\n", intact ? "INTACT" : "MODIFIED");

    lauth_session_info_t info = {};
    lauth_status_t st = lauth_verify(client, license_key.c_str(), &info);

    if (st != LAUTH_OK) {
        std::fprintf(stderr, "[DENIED] status=%s (%d) reason=%s\n",
                     lauth_status_string(st), static_cast<int>(st), info.last_error);
        lauth_destroy(client);
        return 2;
    }

    std::printf("[AUTHORIZED] mode=%s machine_id=%.16s... entitlements=[%s] exp=%lld\n",
                info.from_offline_cache ? "OFFLINE_DPAPI_CACHE" : "ONLINE_X25519_AUTH_KEX",
                info.machine_id,
                info.entitlements,
                static_cast<long long>(info.expires_at));
    std::printf("[CONFIG] feature_config=%s\n", info.feature_config);

    if (!asset_path.empty()) {
        std::ifstream ifs(asset_path, std::ios::binary);
        if (!ifs) {
            std::fprintf(stderr, "[ERROR] Could not open encrypted asset: %s\n", asset_path.c_str());
            lauth_destroy(client);
            return 3;
        }
        std::vector<uint8_t> blob((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        uint8_t* pt = nullptr;
        size_t pt_len = 0;
        lauth_status_t dst = lauth_decrypt_asset(client, blob.data(), blob.size(), &pt, &pt_len);
        if (dst != LAUTH_OK) {
            std::fprintf(stderr, "[ASSET DENIED] status=%s\n", lauth_status_string(dst));
            lauth_destroy(client);
            return 4;
        }
        std::printf("[UNLOCKED ASSET] (%zu bytes in RAM): %.*s\n",
                    pt_len, static_cast<int>(pt_len), reinterpret_cast<const char*>(pt));
        lauth_secure_free(pt, pt_len);
    }

    if (run_compute) {
        char out_buf[2048] = {0};
        lauth_status_t cst = lauth_server_compute(
            client,
            "derive-export-token",
            "{\"target\":\"production-render-4k\"}",
            out_buf,
            sizeof(out_buf)
        );
        if (cst != LAUTH_OK) {
            std::fprintf(stderr, "[ERROR] Server compute failed: %s\n", lauth_status_string(cst));
            lauth_destroy(client);
            return 5;
        }
        std::printf("[SERVER COMPUTE] %s\n", out_buf);
    }

    lauth_destroy(client);
    return 0;
}
