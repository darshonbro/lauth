#include "../include/lauth.h"

#include "crypto_cng.h"
#include "crypto_curve25519.h"
#include "http_client.h"
#include "hwid.h"
#include "integrity.h"
#include "json_min.h"
#include "obfstr.h"
#include "storage.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <vector>

struct lauth_client {
    std::string api_base_url;
    std::string project_id;
    std::string tls_spki_pin;
    std::string client_version;
    uint32_t flags = LAUTH_FLAG_DEFAULT;

    // Primary & optional secondary Ed25519 public keys stored XOR-masked in RAM
    uint8_t pk_mask[32] = {0};
    uint8_t pk_obf[32] = {0};

    bool has_secondary_pk = false;
    uint8_t pk2_mask[32] = {0};
    uint8_t pk2_obf[32] = {0};

    // Server-delivered asset decryption key stored XOR-masked in RAM (guarded by state_mu)
    mutable std::mutex state_mu;
    bool has_asset_key = false;
    uint8_t ak_mask[32] = {0};
    uint8_t ak_obf[32] = {0};

    lauth::integrity::CodeBaseline baseline;
    lauth::HwidInfo hwid;

    std::atomic<bool> tamper_detected{false};
    HANDLE stop_event = nullptr;
    HANDLE monitor_thread = nullptr;

    std::atomic<bool> verified{false};
    bool from_offline_cache = false;
    bool should_refresh = false;
    int64_t issued_at = 0;
    int64_t refresh_after = 0;
    int64_t expires_at = 0;

    std::string token_payload_b64;
    std::string token_signature_b64;
    std::string token_kid;
    std::string entitlements_csv;
    std::string feature_config_json;
    std::string last_error;
};

namespace {

static const uint8_t ASSET_MAGIC[8] = {0x4c, 0x41, 0x55, 0x54, 0x48, 0x31, 0x00, 0x00}; // "LAUTH1\0\0"

void set_error(lauth_client* c, const char* code_id, const std::string& detail) {
    std::lock_guard<std::mutex> lk(c->state_mu);
#ifdef LAUTH_STRIP_ERROR_STRINGS
    (void)detail;
    c->last_error = code_id;
#else
    (void)code_id;
    c->last_error = detail;
#endif
}

void set_reason_error(lauth_client* c, const std::string& reason) {
    std::lock_guard<std::mutex> lk(c->state_mu);
    c->last_error = reason;
}

void copy_str(char* dst, size_t cap, const std::string& src) {
    if (!dst || cap == 0) return;
    size_t n = (std::min)(src.size(), cap - 1);
    if (n > 0) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

void store_masked_key(const uint8_t raw[32], uint8_t mask[32], uint8_t obf[32]) {
    lauth::crypto::random_bytes(mask, 32);
    for (int i = 0; i < 32; ++i) {
        obf[i] = static_cast<uint8_t>(raw[i] ^ mask[i]);
    }
}

void unmask_key(const uint8_t mask[32], const uint8_t obf[32], uint8_t out_raw[32]) {
    for (int i = 0; i < 32; ++i) {
        out_raw[i] = static_cast<uint8_t>(obf[i] ^ mask[i]);
    }
}

bool verify_sig_with_keyring(const lauth_client* c, const uint8_t sig[64], const std::string& msg) {
    uint8_t pub[32] = {0};
    unmask_key(c->pk_mask, c->pk_obf, pub);
    bool ok = lauth::crypto::ed25519_verify(
        sig,
        reinterpret_cast<const uint8_t*>(msg.data()),
        msg.size(),
        pub
    );
    lauth::crypto::secure_zero(pub, sizeof(pub));
    if (ok) return true;

    if (c->has_secondary_pk) {
        unmask_key(c->pk2_mask, c->pk2_obf, pub);
        ok = lauth::crypto::ed25519_verify(
            sig,
            reinterpret_cast<const uint8_t*>(msg.data()),
            msg.size(),
            pub
        );
        lauth::crypto::secure_zero(pub, sizeof(pub));
    }
    return ok;
}

bool run_security_checks(lauth_client* c) {
    if (!c) return false;
    if (c->tamper_detected.load(std::memory_order_relaxed)) {
        return false;
    }

    if (c->flags & LAUTH_FLAG_ENABLE_INTEGRITY_CHECK) {
        if (!lauth::integrity::verify_code_integrity(c->baseline)) {
            c->tamper_detected.store(true, std::memory_order_release);
            return false;
        }
    }

    if (c->flags & LAUTH_FLAG_REQUIRE_AUTHENTICODE) {
        if (!lauth::integrity::verify_authenticode_signature()) {
            c->tamper_detected.store(true, std::memory_order_release);
            return false;
        }
    }

    if (c->flags & LAUTH_FLAG_ENABLE_ANTI_DEBUG) {
        if (lauth::integrity::detect_debugger_or_stepping()) {
            c->tamper_detected.store(true, std::memory_order_release);
            return false;
        }
    }

    return true;
}

DWORD WINAPI integrity_monitor_proc(LPVOID param) {
    auto* c = static_cast<lauth_client*>(param);
    while (c && c->stop_event) {
        // Randomized 5-12 second wait interval
        uint8_t r = 0;
        lauth::crypto::random_bytes(&r, 1);
        DWORD wait_ms = 5000u + (static_cast<DWORD>(r) % 7000u);
        if (WaitForSingleObject(c->stop_event, wait_ms) == WAIT_OBJECT_0) {
            break;
        }
        if (!run_security_checks(c)) {
            // F8: Synchronize key wipe / tamper state with state_mu (never held across Win32/HTTP calls)
            if (c->flags & LAUTH_FLAG_SILENT_DEGRADE) {
                uint8_t noise[32] = {0};
                lauth::crypto::random_bytes(noise, sizeof(noise));
                std::lock_guard<std::mutex> lk(c->state_mu);
                std::memcpy(c->ak_obf, noise, 32);
                lauth::crypto::secure_zero(noise, sizeof(noise));
            } else {
                std::lock_guard<std::mutex> lk(c->state_mu);
                lauth::crypto::secure_zero(c->ak_obf, sizeof(c->ak_obf));
                lauth::crypto::secure_zero(c->ak_mask, sizeof(c->ak_mask));
                c->has_asset_key = false;
                c->verified.store(false, std::memory_order_release);
            }
            break;
        }
    }
    return 0;
}

void fill_session_info(const lauth_client* c, lauth_session_info_t* out) {
    if (!c || !out) return;
    std::memset(out, 0, sizeof(*out));
    std::lock_guard<std::mutex> lk(c->state_mu);
    out->verified = c->verified.load(std::memory_order_acquire) ? 1 : 0;
    out->from_offline_cache = c->from_offline_cache ? 1 : 0;
    out->should_refresh = c->should_refresh ? 1 : 0;
    out->issued_at = c->issued_at;
    out->refresh_after = c->refresh_after;
    out->expires_at = c->expires_at;
    copy_str(out->machine_id, sizeof(out->machine_id), c->hwid.machine_id);
    copy_str(out->entitlements, sizeof(out->entitlements), c->entitlements_csv);
    copy_str(out->feature_config, sizeof(out->feature_config), c->feature_config_json);
    copy_str(out->last_error, sizeof(out->last_error), c->last_error);
}

struct ParsedClaims {
    std::string kid;
    std::string project_id;
    std::string machine_id;
    std::string nonce;
    std::string entitlements_csv;
    int64_t iat = 0;
    int64_t nbf = 0;
    int64_t refresh_after = 0;
    int64_t exp = 0;
};

lauth_status_t verify_token_cryptographically(
    lauth_client* c,
    const std::string& payload_b64,
    const std::string& sig_b64,
    const std::string& expected_nonce,
    int64_t reference_now,
    ParsedClaims& out_claims
) {
    std::vector<uint8_t> sig_bytes;
    if (!lauth::crypto::from_base64url(sig_b64, sig_bytes) || sig_bytes.size() != 64) {
        set_error(c, "E_SIG_FMT", LAUTH_STR("Malformed signature"));
        return LAUTH_ERR_SIGNATURE;
    }

    std::string signing_input = LAUTH_STR("LAUTH-TOKEN-V1:") + payload_b64;
    if (!verify_sig_with_keyring(c, sig_bytes.data(), signing_input)) {
        set_error(c, "E_SIG_VERIFY", LAUTH_STR("Token signature invalid"));
        return LAUTH_ERR_SIGNATURE;
    }

    std::vector<uint8_t> payload_bytes;
    if (!lauth::crypto::from_base64url(payload_b64, payload_bytes)) {
        set_error(c, "E_PAY_B64", LAUTH_STR("Malformed token payload"));
        return LAUTH_ERR_SIGNATURE;
    }
    std::string payload_str(reinterpret_cast<const char*>(payload_bytes.data()), payload_bytes.size());

    lauth::json::Value root;
    if (!lauth::json::parse(payload_str, root) || !root.is_object()) {
        set_error(c, "E_PAY_JSON", LAUTH_STR("Malformed token JSON"));
        return LAUTH_ERR_SIGNATURE;
    }

    out_claims.kid = root.get_string(LAUTH_STR("kid"));
    out_claims.project_id = root.get_string(LAUTH_STR("project_id"));
    out_claims.machine_id = root.get_string(LAUTH_STR("machine_id"));
    out_claims.nonce = root.get_string(LAUTH_STR("nonce"));
    out_claims.iat = root.get_int(LAUTH_STR("iat"));
    out_claims.nbf = root.get_int(LAUTH_STR("nbf"));
    out_claims.refresh_after = root.get_int(LAUTH_STR("refresh_after"));
    out_claims.exp = root.get_int(LAUTH_STR("exp"));

    if (out_claims.kid.empty() || out_claims.project_id != c->project_id) {
        set_error(c, "E_PROJ", LAUTH_STR("Project or kid mismatch"));
        return LAUTH_ERR_SIGNATURE;
    }

    if (!expected_nonce.empty() && out_claims.nonce != expected_nonce) {
        set_error(c, "E_NONCE", LAUTH_STR("Nonce mismatch"));
        return LAUTH_ERR_SIGNATURE;
    }

    // H1: Token omits raw hwid_components to prevent HWID replay; compare locally collected machine_id.
    // If local hardware drifted (3/4), offline cache falls back to online /api/verify against D1 baselines.
    if (out_claims.machine_id.empty() || out_claims.machine_id != c->hwid.machine_id) {
        set_error(c, "E_HWID", LAUTH_STR("Hardware mismatch"));
        return LAUTH_ERR_HWID_MISMATCH;
    }

    if (reference_now + 300 < out_claims.nbf) {
        set_error(c, "E_CLOCK", LAUTH_STR("Clock skew detected"));
        return LAUTH_ERR_CLOCK_ROLLBACK;
    }

    if (reference_now >= out_claims.exp) {
        set_error(c, "E_EXP", LAUTH_STR("Token expired"));
        return LAUTH_ERR_EXPIRED;
    }

    if (const auto* ents = root.get(LAUTH_STR("entitlements")); ents && ents->is_array()) {
        out_claims.entitlements_csv.clear();
        for (size_t i = 0; i < ents->arr_val.size(); ++i) {
            if (ents->arr_val[i].is_string()) {
                if (!out_claims.entitlements_csv.empty()) out_claims.entitlements_csv.push_back(',');
                out_claims.entitlements_csv += ents->arr_val[i].str_val;
            }
        }
    }

    return LAUTH_OK;
}

void activate_session(
    lauth_client* c,
    const ParsedClaims& claims,
    const std::string& payload_b64,
    const std::string& sig_b64,
    const uint8_t* asset_key_raw,
    const std::string& feature_config_json,
    bool from_offline,
    bool should_refresh
) {
    // Prepare masked key outside state_mu so CNG RNG is never invoked under lock
    uint8_t new_mask[32] = {0};
    uint8_t new_obf[32] = {0};
    if (asset_key_raw) {
        store_masked_key(asset_key_raw, new_mask, new_obf);
    }

    {
        std::lock_guard<std::mutex> lk(c->state_mu);
        c->from_offline_cache = from_offline;
        c->should_refresh = should_refresh;
        c->issued_at = claims.iat;
        c->refresh_after = claims.refresh_after;
        c->expires_at = claims.exp;
        c->token_payload_b64 = payload_b64;
        c->token_signature_b64 = sig_b64;
        c->token_kid = claims.kid;
        c->entitlements_csv = claims.entitlements_csv;
        c->feature_config_json = feature_config_json;
        c->last_error.clear();

        if (asset_key_raw) {
            std::memcpy(c->ak_mask, new_mask, 32);
            std::memcpy(c->ak_obf, new_obf, 32);
            c->has_asset_key = true;
        } else {
            lauth::crypto::secure_zero(c->ak_mask, sizeof(c->ak_mask));
            lauth::crypto::secure_zero(c->ak_obf, sizeof(c->ak_obf));
            c->has_asset_key = false;
        }
        c->verified.store(true, std::memory_order_release);
    }

    lauth::crypto::secure_zero(new_mask, sizeof(new_mask));
    lauth::crypto::secure_zero(new_obf, sizeof(new_obf));
}

std::string build_hwid_json(const lauth::HwidInfo& h) {
    return std::string("{") +
           lauth::json::escape_string(LAUTH_STR("machine_id")) + ":" + lauth::json::escape_string(h.machine_id) + "," +
           lauth::json::escape_string(LAUTH_STR("smbios")) + ":" + lauth::json::escape_string(h.smbios) + "," +
           lauth::json::escape_string(LAUTH_STR("machine_guid")) + ":" + lauth::json::escape_string(h.machine_guid) + "," +
           lauth::json::escape_string(LAUTH_STR("disk")) + ":" + lauth::json::escape_string(h.disk) + "," +
           lauth::json::escape_string(LAUTH_STR("cpu")) + ":" + lauth::json::escape_string(h.cpu) + "}";
}

lauth_status_t perform_online_verify(lauth_client* c, const std::string& license_key) {
    // Step 1: Request 1-time cryptographic challenge nonce
    std::string chal_req = std::string("{") +
        lauth::json::escape_string(LAUTH_STR("project_id")) + ":" + lauth::json::escape_string(c->project_id) + "," +
        lauth::json::escape_string(LAUTH_STR("license_key")) + ":" + lauth::json::escape_string(license_key) + "}";

    auto chal_resp = lauth::http::post_json(c->api_base_url, LAUTH_STR("/api/challenge"), chal_req, c->tls_spki_pin);
    if (chal_resp.insecure_url) {
        set_error(c, "E_INSEC_URL", LAUTH_STR("HTTPS required"));
        return LAUTH_ERR_INSECURE_URL;
    }
    if (chal_resp.tls_pin_mismatch) {
        set_error(c, "E_TLS_PIN", LAUTH_STR("TLS pin mismatch"));
        return LAUTH_ERR_TLS_PIN;
    }
    if (!chal_resp.transport_ok) {
        set_error(c, "E_NET_CHAL", LAUTH_STR("Network unreachable"));
        return LAUTH_ERR_NETWORK;
    }

    lauth::json::Value chal_json;
    if (!lauth::json::parse(chal_resp.body, chal_json) || !chal_json.is_object()) {
        set_error(c, "E_CHAL_JSON", LAUTH_STR("Invalid server response"));
        return LAUTH_ERR_NETWORK;
    }

    if (chal_resp.status_code != 200) {
        set_reason_error(c, chal_json.get_string(LAUTH_STR("reason"), LAUTH_STR("denied")));
        return LAUTH_ERR_DENIED;
    }

    std::string nonce = chal_json.get_string(LAUTH_STR("nonce"));
    if (nonce.size() < 16) {
        set_error(c, "E_CHAL_NONCE", LAUTH_STR("Empty nonce"));
        return LAUTH_ERR_CRYPTO;
    }

    // Step 2: Generate ephemeral X25519 keypair
    uint8_t eph_priv[32] = {0};
    uint8_t eph_pub[32] = {0};
    if (!lauth::crypto::random_bytes(eph_priv, 32)) {
        set_error(c, "E_RNG", LAUTH_STR("CSPRNG failure"));
        return LAUTH_ERR_CRYPTO;
    }
    lauth::crypto::x25519_public_from_private(eph_pub, eph_priv);
    std::string eph_pub_b64 = lauth::crypto::to_base64url(eph_pub, 32);

    std::string verify_req = std::string("{") +
        lauth::json::escape_string(LAUTH_STR("project_id")) + ":" + lauth::json::escape_string(c->project_id) + "," +
        lauth::json::escape_string(LAUTH_STR("license_key")) + ":" + lauth::json::escape_string(license_key) + "," +
        lauth::json::escape_string(LAUTH_STR("nonce")) + ":" + lauth::json::escape_string(nonce) + "," +
        lauth::json::escape_string(LAUTH_STR("client_eph_pub")) + ":" + lauth::json::escape_string(eph_pub_b64) + "," +
        lauth::json::escape_string(LAUTH_STR("hwid")) + ":" + build_hwid_json(c->hwid) + "," +
        lauth::json::escape_string(LAUTH_STR("client_version")) + ":" + lauth::json::escape_string(c->client_version) + "}";

    auto verify_resp = lauth::http::post_json(c->api_base_url, LAUTH_STR("/api/verify"), verify_req, c->tls_spki_pin);
    if (verify_resp.insecure_url) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_INSEC_URL", LAUTH_STR("HTTPS required"));
        return LAUTH_ERR_INSECURE_URL;
    }
    if (verify_resp.tls_pin_mismatch) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_TLS_PIN", LAUTH_STR("TLS pin mismatch"));
        return LAUTH_ERR_TLS_PIN;
    }
    if (!verify_resp.transport_ok) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_NET_VER", LAUTH_STR("Network unreachable"));
        return LAUTH_ERR_NETWORK;
    }

    lauth::json::Value env_json;
    if (!lauth::json::parse(verify_resp.body, env_json) || !env_json.is_object()) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_VER_JSON", LAUTH_STR("Invalid server response"));
        return LAUTH_ERR_NETWORK;
    }

    if (verify_resp.status_code != 200 || env_json.get_string(LAUTH_STR("status")) != LAUTH_STR("ok")) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_reason_error(c, env_json.get_string(LAUTH_STR("reason"), LAUTH_STR("denied")));
        return LAUTH_ERR_DENIED;
    }

    // Step 3: Verify authenticated X25519 KEX transcript signature (kex_sig) BEFORE deriving or decrypting!
    // Defeats active MITM proxies attempting to substitute client_eph_pub or server_eph_pub.
    std::string server_eph_pub_b64 = env_json.get_string(LAUTH_STR("server_eph_pub"));
    std::string kex_sig_b64 = env_json.get_string(LAUTH_STR("kex_sig"));
    std::vector<uint8_t> kex_sig_bytes;
    if (!lauth::crypto::from_base64url(kex_sig_b64, kex_sig_bytes) || kex_sig_bytes.size() != 64) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_KEX_FMT", LAUTH_STR("Missing KEX signature"));
        return LAUTH_ERR_SIGNATURE;
    }

    std::string kex_transcript =
        LAUTH_STR("LAUTH-KEX-V1:") + c->project_id + ":" + nonce + ":" + eph_pub_b64 + ":" + server_eph_pub_b64;
    if (!verify_sig_with_keyring(c, kex_sig_bytes.data(), kex_transcript)) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_KEX_SIG", LAUTH_STR("KEX transcript signature invalid"));
        return LAUTH_ERR_SIGNATURE;
    }

    // Step 4: Open X25519 + HKDF-SHA256 + AES-256-GCM sealed envelope
    std::vector<uint8_t> server_pub, iv, ct_and_tag;
    if (!lauth::crypto::from_base64url(server_eph_pub_b64, server_pub) || server_pub.size() != 32 ||
        !lauth::crypto::from_base64url(env_json.get_string(LAUTH_STR("iv")), iv) || iv.size() != 12 ||
        !lauth::crypto::from_base64url(env_json.get_string(LAUTH_STR("ciphertext")), ct_and_tag) || ct_and_tag.size() < 16) {
        lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));
        set_error(c, "E_ENV_FMT", LAUTH_STR("Malformed envelope"));
        return LAUTH_ERR_CRYPTO;
    }

    uint8_t shared_secret[32] = {0};
    lauth::crypto::x25519_scalarmult(shared_secret, eph_priv, server_pub.data());
    lauth::crypto::secure_zero(eph_priv, sizeof(eph_priv));

    std::string hkdf_info = LAUTH_STR("LAUTH-ENVELOPE-V1:") + c->project_id;
    uint8_t enc_key[32] = {0};
    bool hkdf_ok = lauth::crypto::hkdf_sha256(
        shared_secret, 32,
        reinterpret_cast<const uint8_t*>(nonce.data()), nonce.size(),
        reinterpret_cast<const uint8_t*>(hkdf_info.data()), hkdf_info.size(),
        enc_key, 32
    );
    lauth::crypto::secure_zero(shared_secret, sizeof(shared_secret));

    if (!hkdf_ok) {
        set_error(c, "E_HKDF", LAUTH_STR("Key derivation failed"));
        return LAUTH_ERR_CRYPTO;
    }

    std::string aad =
        LAUTH_STR("LAUTH-V1:") + c->project_id + ":" + nonce + ":" + eph_pub_b64 + ":" + server_eph_pub_b64;
    size_t ct_len = ct_and_tag.size() - 16;
    const uint8_t* tag_ptr = ct_and_tag.data() + ct_len;

    std::vector<uint8_t> bundle_pt;
    bool dec_ok = lauth::crypto::aes256_gcm_decrypt(
        enc_key, iv.data(),
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
        ct_and_tag.data(), ct_len,
        tag_ptr,
        bundle_pt
    );
    lauth::crypto::secure_zero(enc_key, sizeof(enc_key));

    if (!dec_ok) {
        set_error(c, "E_GCM", LAUTH_STR("Envelope decryption failed"));
        return LAUTH_ERR_CRYPTO;
    }

    std::string bundle_str(reinterpret_cast<const char*>(bundle_pt.data()), bundle_pt.size());
    lauth::crypto::secure_zero(bundle_pt.data(), bundle_pt.size());

    lauth::json::Value bundle_json;
    if (!lauth::json::parse(bundle_str, bundle_json) || !bundle_json.is_object()) {
        lauth::crypto::secure_zero(bundle_str.data(), bundle_str.size());
        set_error(c, "E_BND_JSON", LAUTH_STR("Malformed bundle"));
        return LAUTH_ERR_CRYPTO;
    }

    const auto* tok_obj = bundle_json.get(LAUTH_STR("token"));
    if (!tok_obj || !tok_obj->is_object()) {
        lauth::crypto::secure_zero(bundle_str.data(), bundle_str.size());
        set_error(c, "E_BND_TOK", LAUTH_STR("Missing token"));
        return LAUTH_ERR_CRYPTO;
    }

    std::string payload_b64 = tok_obj->get_string(LAUTH_STR("payload"));
    std::string sig_b64 = tok_obj->get_string(LAUTH_STR("signature"));
    std::string asset_key_b64 = bundle_json.get_string(LAUTH_STR("asset_key"));
    int64_t server_time = bundle_json.get_int(LAUTH_STR("server_time"), static_cast<int64_t>(std::time(nullptr)));

    std::string feature_cfg_str = "{}";
    if (const auto* fc = bundle_json.get(LAUTH_STR("feature_config")); fc != nullptr) {
        feature_cfg_str = lauth::json::stringify(*fc);
    }

    std::vector<uint8_t> asset_key_raw;
    if (!lauth::crypto::from_base64url(asset_key_b64, asset_key_raw) || asset_key_raw.size() != 32) {
        lauth::crypto::secure_zero(bundle_str.data(), bundle_str.size());
        set_error(c, "E_ASSET_KEY", LAUTH_STR("Invalid asset key"));
        return LAUTH_ERR_CRYPTO;
    }

    // Step 5: Verify Ed25519 signature + echoed nonce + HWID against embedded keyring
    ParsedClaims claims;
    lauth_status_t vstat = verify_token_cryptographically(c, payload_b64, sig_b64, nonce, server_time, claims);
    if (vstat != LAUTH_OK) {
        lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
        lauth::crypto::secure_zero(bundle_str.data(), bundle_str.size());
        return vstat;
    }

    // Step 6: Persist DPAPI-encrypted local vault + advance anti-rollback watermark
    int64_t local_now = static_cast<int64_t>(std::time(nullptr));
    int64_t watermark = (std::max)(server_time, local_now);

    if (c->flags & LAUTH_FLAG_ALLOW_OFFLINE_CACHE) {
        lauth::storage::VaultRecord rec;
        rec.payload = payload_b64;
        rec.signature = sig_b64;
        rec.asset_key = asset_key_b64;
        rec.feature_config = feature_cfg_str;
        rec.last_seen_time = watermark;
        bool persist_ak = (c->flags & LAUTH_FLAG_NO_DISK_ASSET_KEY) == 0;
        lauth::storage::save_vault_record(c->project_id, rec, persist_ak);
        if (!rec.asset_key.empty()) lauth::crypto::secure_zero(rec.asset_key.data(), rec.asset_key.size());
    }
    lauth::storage::update_time_watermark(c->project_id, watermark);

    activate_session(c, claims, payload_b64, sig_b64, asset_key_raw.data(), feature_cfg_str, false, false);

    lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
    lauth::crypto::secure_zero(bundle_str.data(), bundle_str.size());
    return LAUTH_OK;
}

} // namespace

extern "C" {

LAUTH_API lauth_client_t* lauth_create(const lauth_config_t* config) {
    if (!config || !config->api_base_url || !config->project_id || !config->public_key_32) {
        return nullptr;
    }

    auto* c = new lauth_client();
    c->api_base_url = config->api_base_url;
    c->project_id = config->project_id;
    c->tls_spki_pin = config->tls_spki_sha256_pin ? config->tls_spki_sha256_pin : "";
    c->client_version = config->client_version ? config->client_version : "1.0.0";
    c->flags = config->flags ? config->flags : LAUTH_FLAG_DEFAULT;

    store_masked_key(config->public_key_32, c->pk_mask, c->pk_obf);
    if (config->secondary_public_key_32) {
        store_masked_key(config->secondary_public_key_32, c->pk2_mask, c->pk2_obf);
        c->has_secondary_pk = true;
    }

    c->hwid = lauth::collect_hwid(c->project_id);

    if (c->flags & LAUTH_FLAG_ENABLE_INTEGRITY_CHECK) {
        c->baseline = lauth::integrity::capture_code_baseline();
        c->stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (c->stop_event) {
            c->monitor_thread = CreateThread(nullptr, 0, integrity_monitor_proc, c, 0, nullptr);
        }
    }
    return c;
}

LAUTH_API void lauth_destroy(lauth_client_t* client) {
    if (!client) return;
    if (client->stop_event) {
        SetEvent(client->stop_event);
    }
    if (client->monitor_thread) {
        WaitForSingleObject(client->monitor_thread, 2000);
        CloseHandle(client->monitor_thread);
        client->monitor_thread = nullptr;
    }
    if (client->stop_event) {
        CloseHandle(client->stop_event);
        client->stop_event = nullptr;
    }

    lauth::crypto::secure_zero(client->pk_mask, sizeof(client->pk_mask));
    lauth::crypto::secure_zero(client->pk_obf, sizeof(client->pk_obf));
    lauth::crypto::secure_zero(client->pk2_mask, sizeof(client->pk2_mask));
    lauth::crypto::secure_zero(client->pk2_obf, sizeof(client->pk2_obf));
    lauth::crypto::secure_zero(client->ak_mask, sizeof(client->ak_mask));
    lauth::crypto::secure_zero(client->ak_obf, sizeof(client->ak_obf));
    if (!client->token_payload_b64.empty())
        lauth::crypto::secure_zero(client->token_payload_b64.data(), client->token_payload_b64.size());
    if (!client->token_signature_b64.empty())
        lauth::crypto::secure_zero(client->token_signature_b64.data(), client->token_signature_b64.size());
    delete client;
}

LAUTH_API int lauth_check_runtime_integrity(lauth_client_t* client) {
    if (!client) return 0;
    return run_security_checks(client) ? 1 : 0;
}

LAUTH_API lauth_status_t lauth_force_online_verify(
    lauth_client_t* client,
    const char* license_key,
    lauth_session_info_t* out_info
) {
    if (!client || !license_key || license_key[0] == '\0') {
        return LAUTH_ERR_INVALID_ARG;
    }

    if (!run_security_checks(client)) {
        set_error(client, "E_INT", LAUTH_STR("Integrity failure"));
        fill_session_info(client, out_info);
        return LAUTH_ERR_INTEGRITY;
    }

    lauth_status_t st = perform_online_verify(client, license_key);
    fill_session_info(client, out_info);
    return st;
}

LAUTH_API lauth_status_t lauth_verify(
    lauth_client_t* client,
    const char* license_key,
    lauth_session_info_t* out_info
) {
    if (!client || !license_key || license_key[0] == '\0') {
        return LAUTH_ERR_INVALID_ARG;
    }

    if (!run_security_checks(client)) {
        set_error(client, "E_INT", LAUTH_STR("Integrity failure"));
        fill_session_info(client, out_info);
        return LAUTH_ERR_INTEGRITY;
    }

    // Note [1]/[3]: Local std::time(nullptr) is attacker-controlled on the client machine.
    // Offline expiry + anti-rollback raise tampering cost; true enforcement lives on /api/compute.
    int64_t now = static_cast<int64_t>(std::time(nullptr));
    bool clock_rollback_detected = false;

    // Step 1: Attempt offline DPAPI cache verification if enabled
    if (client->flags & LAUTH_FLAG_ALLOW_OFFLINE_CACHE) {
        lauth::storage::VaultRecord vault_rec;
        if (lauth::storage::load_vault_record(client->project_id, vault_rec)) {
            int64_t vault_wm = vault_rec.last_seen_time;
            int64_t reg_wm = lauth::storage::load_time_watermark(client->project_id);
            int64_t watermark = (std::max)(vault_wm, reg_wm);

            if ((client->flags & LAUTH_FLAG_STRICT_ANTI_ROLLBACK) && watermark > 0 && (now + 300 < watermark)) {
                // [3] Clock rolled back below watermark: wipe cached vault immediately and force online verify
                clock_rollback_detected = true;
                lauth::storage::clear_vault(client->project_id);
                set_error(client, "E_ROLLBACK", LAUTH_STR("Clock rollback detected"));
            } else {
                const bool no_disk_ak = (client->flags & LAUTH_FLAG_NO_DISK_ASSET_KEY) != 0;
                std::vector<uint8_t> asset_key_raw;
                bool ak_present = !no_disk_ak &&
                                  !vault_rec.asset_key.empty() &&
                                  lauth::crypto::from_base64url(vault_rec.asset_key, asset_key_raw) &&
                                  asset_key_raw.size() == 32;
                bool ak_ok = ak_present || no_disk_ak;

                ParsedClaims claims;
                if (ak_ok &&
                    verify_token_cryptographically(
                        client, vault_rec.payload, vault_rec.signature, "", now, claims) == LAUTH_OK) {

                    const uint8_t* ak_ptr = ak_present ? asset_key_raw.data() : nullptr;

                    // Within soft-refresh period AND asset_key available (when disk cache is enabled): pure offline launch
                    if (now < claims.refresh_after && ak_present) {
                        lauth::storage::update_time_watermark(client->project_id, now);
                        activate_session(
                            client, claims, vault_rec.payload, vault_rec.signature,
                            ak_ptr, vault_rec.feature_config, true, false
                        );
                        lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
                        if (!vault_rec.asset_key.empty())
                            lauth::crypto::secure_zero(vault_rec.asset_key.data(), vault_rec.asset_key.size());
                        fill_session_info(client, out_info);
                        return LAUTH_OK;
                    }

                    // Either past soft-refresh OR F7 cold start without disk asset_key:
                    // ask server for a fresh token + in-RAM asset_key; fall back to offline token if network is down.
                    lauth_status_t online_st = perform_online_verify(client, license_key);
                    if (online_st == LAUTH_OK) {
                        if (!asset_key_raw.empty())
                            lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
                        if (!vault_rec.asset_key.empty())
                            lauth::crypto::secure_zero(vault_rec.asset_key.data(), vault_rec.asset_key.size());
                        fill_session_info(client, out_info);
                        return LAUTH_OK;
                    }
                    if (online_st == LAUTH_ERR_DENIED) {
                        lauth::storage::clear_vault(client->project_id);
                        if (!asset_key_raw.empty())
                            lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
                        if (!vault_rec.asset_key.empty())
                            lauth::crypto::secure_zero(vault_rec.asset_key.data(), vault_rec.asset_key.size());
                        fill_session_info(client, out_info);
                        return LAUTH_ERR_DENIED;
                    }

                    lauth::storage::update_time_watermark(client->project_id, now);
                    activate_session(
                        client, claims, vault_rec.payload, vault_rec.signature,
                        ak_ptr, vault_rec.feature_config, true, now >= claims.refresh_after
                    );
                    if (!asset_key_raw.empty())
                        lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
                    if (!vault_rec.asset_key.empty())
                        lauth::crypto::secure_zero(vault_rec.asset_key.data(), vault_rec.asset_key.size());
                    fill_session_info(client, out_info);
                    return LAUTH_OK;
                }
                if (!asset_key_raw.empty()) {
                    lauth::crypto::secure_zero(asset_key_raw.data(), asset_key_raw.size());
                }
            }
            if (!vault_rec.asset_key.empty()) {
                lauth::crypto::secure_zero(vault_rec.asset_key.data(), vault_rec.asset_key.size());
            }
        }
    }

    // Step 2: Online verification required (first launch, expired token, or clock rollback)
    lauth_status_t st = perform_online_verify(client, license_key);
    if (st != LAUTH_OK && clock_rollback_detected && st == LAUTH_ERR_NETWORK) {
        st = LAUTH_ERR_CLOCK_ROLLBACK;
    }
    fill_session_info(client, out_info);
    return st;
}

LAUTH_API lauth_status_t lauth_heartbeat(lauth_client_t* client) {
    if (!client) return LAUTH_ERR_INVALID_ARG;

    std::string payload_b64;
    std::string sig_b64;
    {
        std::lock_guard<std::mutex> lk(client->state_mu);
        if (!client->verified.load(std::memory_order_acquire)) return LAUTH_ERR_NOT_VERIFIED;
        payload_b64 = client->token_payload_b64;
        sig_b64 = client->token_signature_b64;
    }

    bool integrity_ok = run_security_checks(client);
    int64_t now = static_cast<int64_t>(std::time(nullptr));

    std::string req = std::string("{") +
        lauth::json::escape_string(LAUTH_STR("project_id")) + ":" + lauth::json::escape_string(client->project_id) + "," +
        lauth::json::escape_string(LAUTH_STR("token")) + ":{" +
            lauth::json::escape_string(LAUTH_STR("payload")) + ":" + lauth::json::escape_string(payload_b64) + "," +
            lauth::json::escape_string(LAUTH_STR("signature")) + ":" + lauth::json::escape_string(sig_b64) + "}," +
        lauth::json::escape_string(LAUTH_STR("hwid")) + ":" + build_hwid_json(client->hwid) + "," +
        lauth::json::escape_string(LAUTH_STR("integrity_ok")) + ":" + (integrity_ok ? "true" : "false") + "," +
        lauth::json::escape_string(LAUTH_STR("client_time")) + ":" + std::to_string(now) + "}";

    auto resp = lauth::http::post_json(client->api_base_url, LAUTH_STR("/api/heartbeat"), req, client->tls_spki_pin);
    if (resp.insecure_url) return LAUTH_ERR_INSECURE_URL;
    if (resp.tls_pin_mismatch) return LAUTH_ERR_TLS_PIN;
    if (!resp.transport_ok) return LAUTH_ERR_NETWORK;

    lauth::json::Value j;
    if (!lauth::json::parse(resp.body, j) || !j.is_object()) return LAUTH_ERR_NETWORK;

    if (resp.status_code != 200 || j.get_string(LAUTH_STR("status")) != LAUTH_STR("ok")) {
        std::string reason = j.get_string(LAUTH_STR("reason"), LAUTH_STR("denied"));
        {
            std::lock_guard<std::mutex> lk(client->state_mu);
            client->last_error = reason;
            if (resp.status_code == 403) {
                client->verified.store(false, std::memory_order_release);
                client->has_asset_key = false;
                lauth::crypto::secure_zero(client->ak_obf, sizeof(client->ak_obf));
                lauth::crypto::secure_zero(client->ak_mask, sizeof(client->ak_mask));
            }
        }
        if (resp.status_code == 403) {
            lauth::storage::clear_vault(client->project_id);
        }
        return LAUTH_ERR_DENIED;
    }

    int64_t server_time = j.get_int(LAUTH_STR("server_time"), now);
    lauth::storage::update_time_watermark(client->project_id, (std::max)(server_time, now));
    {
        std::lock_guard<std::mutex> lk(client->state_mu);
        client->should_refresh = j.get_bool(LAUTH_STR("should_refresh"), false);
    }
    return LAUTH_OK;
}

LAUTH_API lauth_status_t lauth_decrypt_asset(
    lauth_client_t* client,
    const uint8_t* encrypted_blob,
    size_t blob_len,
    uint8_t** out_plaintext,
    size_t* out_len
) {
    if (!client || !encrypted_blob || !out_plaintext || !out_len) {
        return LAUTH_ERR_INVALID_ARG;
    }
    *out_plaintext = nullptr;
    *out_len = 0;

    if (!run_security_checks(client)) {
        return (client->flags & LAUTH_FLAG_SILENT_DEGRADE) ? LAUTH_ERR_CRYPTO : LAUTH_ERR_INTEGRITY;
    }

    uint8_t asset_key[32] = {0};
    std::string token_kid;
    {
        std::lock_guard<std::mutex> lk(client->state_mu);
        if (!client->verified.load(std::memory_order_acquire) || !client->has_asset_key) {
            return LAUTH_ERR_NOT_VERIFIED;
        }
        unmask_key(client->ak_mask, client->ak_obf, asset_key);
        token_kid = client->token_kid;
    }

    if (blob_len < 36 || !lauth::crypto::constant_time_eq(encrypted_blob, ASSET_MAGIC, 8)) {
        lauth::crypto::secure_zero(asset_key, sizeof(asset_key));
        return LAUTH_ERR_CRYPTO;
    }

    const uint8_t* iv = encrypted_blob + 8;
    const uint8_t* tag = encrypted_blob + 20;
    const uint8_t* ct = encrypted_blob + 36;
    size_t ct_len = blob_len - 36;

    // [8] Asset AAD is bound to both project_id and token kid so old-kid assets fail after rotation
    std::string aad = LAUTH_STR("LAUTH-ASSET-V1:") + client->project_id + ":" + token_kid;
    std::vector<uint8_t> pt;
    bool ok = lauth::crypto::aes256_gcm_decrypt(
        asset_key, iv,
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
        ct, ct_len, tag, pt
    );
    lauth::crypto::secure_zero(asset_key, sizeof(asset_key));

    if (!ok) {
        return LAUTH_ERR_CRYPTO;
    }

    uint8_t* heap_buf = static_cast<uint8_t*>(std::malloc(pt.size() + 1));
    if (!heap_buf) {
        lauth::crypto::secure_zero(pt.data(), pt.size());
        return LAUTH_ERR_CRYPTO;
    }
    if (!pt.empty()) {
        std::memcpy(heap_buf, pt.data(), pt.size());
    }
    heap_buf[pt.size()] = '\0';
    lauth::crypto::secure_zero(pt.data(), pt.size());

    *out_plaintext = heap_buf;
    *out_len = pt.size();
    return LAUTH_OK;
}

LAUTH_API void lauth_secure_free(void* ptr, size_t len) {
    if (!ptr) return;
    if (len > 0) lauth::crypto::secure_zero(ptr, len);
    std::free(ptr);
}

LAUTH_API lauth_status_t lauth_server_compute(
    lauth_client_t* client,
    const char* action,
    const char* input_json,
    char* out_json_buf,
    size_t out_buf_cap
) {
    if (!client || !action || !input_json || !out_json_buf || out_buf_cap == 0) {
        return LAUTH_ERR_INVALID_ARG;
    }
    if (!run_security_checks(client)) return LAUTH_ERR_INTEGRITY;

    std::string payload_b64;
    std::string sig_b64;
    {
        std::lock_guard<std::mutex> lk(client->state_mu);
        if (!client->verified.load(std::memory_order_acquire)) return LAUTH_ERR_NOT_VERIFIED;
        payload_b64 = client->token_payload_b64;
        sig_b64 = client->token_signature_b64;
    }

    std::string req = std::string("{") +
        lauth::json::escape_string(LAUTH_STR("project_id")) + ":" + lauth::json::escape_string(client->project_id) + "," +
        lauth::json::escape_string(LAUTH_STR("token")) + ":{" +
            lauth::json::escape_string(LAUTH_STR("payload")) + ":" + lauth::json::escape_string(payload_b64) + "," +
            lauth::json::escape_string(LAUTH_STR("signature")) + ":" + lauth::json::escape_string(sig_b64) + "}," +
        lauth::json::escape_string(LAUTH_STR("hwid")) + ":" + build_hwid_json(client->hwid) + "," +
        lauth::json::escape_string(LAUTH_STR("input")) + ":" + std::string(input_json) + "}";

    auto resp = lauth::http::post_json(client->api_base_url, LAUTH_STR("/api/compute/") + action, req, client->tls_spki_pin);
    if (resp.insecure_url) return LAUTH_ERR_INSECURE_URL;
    if (resp.tls_pin_mismatch) return LAUTH_ERR_TLS_PIN;
    if (!resp.transport_ok) return LAUTH_ERR_NETWORK;
    if (resp.status_code != 200) return LAUTH_ERR_DENIED;
    if (resp.body.size() + 1 > out_buf_cap) return LAUTH_ERR_BUFFER_TOO_SMALL;

    std::memcpy(out_json_buf, resp.body.data(), resp.body.size());
    out_json_buf[resp.body.size()] = '\0';
    return LAUTH_OK;
}

LAUTH_API lauth_status_t lauth_get_hwid(const char* project_id, char out_machine_id[65]) {
    if (!project_id || !out_machine_id) return LAUTH_ERR_INVALID_ARG;
    auto h = lauth::collect_hwid(project_id);
    copy_str(out_machine_id, 65, h.machine_id);
    return LAUTH_OK;
}

LAUTH_API lauth_status_t lauth_clear_cache(const char* project_id) {
    if (!project_id) return LAUTH_ERR_INVALID_ARG;
    return lauth::storage::clear_vault(project_id) ? LAUTH_OK : LAUTH_ERR_STORAGE;
}

LAUTH_API const char* lauth_status_string(lauth_status_t status) {
    switch (status) {
        case LAUTH_OK: return "OK";
        case LAUTH_ERR_INVALID_ARG: return "INVALID_ARG";
        case LAUTH_ERR_NETWORK: return "NETWORK_ERROR";
        case LAUTH_ERR_DENIED: return "LICENSE_DENIED";
        case LAUTH_ERR_EXPIRED: return "TOKEN_EXPIRED";
        case LAUTH_ERR_SIGNATURE: return "INVALID_SIGNATURE";
        case LAUTH_ERR_HWID_MISMATCH: return "HWID_MISMATCH";
        case LAUTH_ERR_CLOCK_ROLLBACK: return "CLOCK_ROLLBACK_DETECTED";
        case LAUTH_ERR_CRYPTO: return "CRYPTO_ERROR";
        case LAUTH_ERR_STORAGE: return "STORAGE_ERROR";
        case LAUTH_ERR_INTEGRITY: return "INTEGRITY_CHECK_FAILED";
        case LAUTH_ERR_NOT_VERIFIED: return "NOT_VERIFIED";
        case LAUTH_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case LAUTH_ERR_TLS_PIN: return "TLS_PIN_MISMATCH";
        case LAUTH_ERR_INSECURE_URL: return "INSECURE_URL";
        default: return "UNKNOWN_ERROR";
    }
}

} // extern "C"
