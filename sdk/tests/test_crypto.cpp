// Unit test suite for L_AUTH Native C++ SDK:
// Verifies RFC 7748 X25519, RFC 8032 Ed25519, HKDF-SHA256, AES-256-GCM, HWID, and DPAPI storage.
#include "../include/lauth.h"
#include "../src/crypto_cng.h"
#include "../src/crypto_curve25519.h"
#include "../src/http_client.h"
#include "../src/hwid.h"
#include "../src/integrity.h"
#include "../src/json_min.h"
#include "../src/obfstr.h"
#include "../src/storage.h"

#include <cstdlib>
#include <filesystem>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static std::vector<uint8_t> from_hex(const char* hex) {
    std::vector<uint8_t> out;
    size_t n = std::strlen(hex);
    for (size_t i = 0; i + 1 < n; i += 2) {
        auto val = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
            return 0;
        };
        out.push_back(static_cast<uint8_t>((val(hex[i]) << 4) | val(hex[i + 1])));
    }
    return out;
}

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            std::fprintf(stderr, "[FAIL] %s (line %d)\n", msg, __LINE__);     \
            return 1;                                                         \
        }                                                                     \
        std::printf("[PASS] %s\n", msg);                                      \
    } while (0)

int main() {
    // 1. RFC 7748 Section 6.1 X25519 Test Vector
    {
        auto alice_priv = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        auto alice_pub_exp = from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        auto bob_priv = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        auto bob_pub_exp = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        auto shared_exp = from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        uint8_t alice_pub[32], bob_pub[32], shared_ab[32], shared_ba[32];
        lauth::crypto::x25519_public_from_private(alice_pub, alice_priv.data());
        lauth::crypto::x25519_public_from_private(bob_pub, bob_priv.data());
        lauth::crypto::x25519_scalarmult(shared_ab, alice_priv.data(), bob_pub);
        lauth::crypto::x25519_scalarmult(shared_ba, bob_priv.data(), alice_pub);

        CHECK(std::memcmp(alice_pub, alice_pub_exp.data(), 32) == 0, "RFC 7748 X25519 Alice pubkey");
        CHECK(std::memcmp(bob_pub, bob_pub_exp.data(), 32) == 0, "RFC 7748 X25519 Bob pubkey");
        CHECK(std::memcmp(shared_ab, shared_exp.data(), 32) == 0, "RFC 7748 X25519 Alice->Bob shared secret");
        CHECK(std::memcmp(shared_ba, shared_exp.data(), 32) == 0, "RFC 7748 X25519 Bob->Alice shared secret");
    }

    // 2. RFC 8032 Section 7.1 Ed25519 Test Vector 1 (empty message) & Test Vector 3 (2-byte msg "af82")
    {
        auto seed1 = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        auto pub1_exp = from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        auto sig1_exp = from_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );

        uint8_t pub1[32], sig1[64];
        CHECK(lauth::crypto::ed25519_public_from_seed(pub1, seed1.data()), "RFC 8032 Ed25519 keygen");
        CHECK(std::memcmp(pub1, pub1_exp.data(), 32) == 0, "RFC 8032 Ed25519 pubkey matches vector 1");
        CHECK(lauth::crypto::ed25519_sign(sig1, nullptr, 0, seed1.data(), pub1), "RFC 8032 Ed25519 sign vector 1");
        CHECK(std::memcmp(sig1, sig1_exp.data(), 64) == 0, "RFC 8032 Ed25519 signature matches vector 1");
        CHECK(lauth::crypto::ed25519_verify(sig1, nullptr, 0, pub1), "RFC 8032 Ed25519 verify vector 1");

        // Tampered signature must fail
        sig1[0] ^= 0x01;
        CHECK(!lauth::crypto::ed25519_verify(sig1, nullptr, 0, pub1), "Ed25519 rejects tampered signature");

        auto seed3 = from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        auto pub3_exp = from_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        auto msg3 = from_hex("af82");
        auto sig3_exp = from_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        uint8_t pub3[32], sig3[64];
        lauth::crypto::ed25519_public_from_seed(pub3, seed3.data());
        lauth::crypto::ed25519_sign(sig3, msg3.data(), msg3.size(), seed3.data(), pub3);
        CHECK(std::memcmp(pub3, pub3_exp.data(), 32) == 0, "RFC 8032 Ed25519 pubkey matches vector 3");
        CHECK(std::memcmp(sig3, sig3_exp.data(), 64) == 0, "RFC 8032 Ed25519 signature matches vector 3");
        CHECK(lauth::crypto::ed25519_verify(sig3, msg3.data(), msg3.size(), pub3), "RFC 8032 Ed25519 verify vector 3");
    }

    // 3. HKDF-SHA256 + AES-256-GCM round-trip
    {
        const char* ikm = "shared-secret-material-32bytes!!";
        const char* salt = "test-nonce-123";
        const char* info = "LAUTH-ENVELOPE-V1:demo_app";
        uint8_t key[32] = {0};
        CHECK(lauth::crypto::hkdf_sha256(
            reinterpret_cast<const uint8_t*>(ikm), std::strlen(ikm),
            reinterpret_cast<const uint8_t*>(salt), std::strlen(salt),
            reinterpret_cast<const uint8_t*>(info), std::strlen(info),
            key, 32), "HKDF-SHA256 derivation");

        uint8_t iv[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
        const char* aad = "LAUTH-V1:demo_app:test-nonce-123";
        const char* msg = "{\"secret_multiplier\":42,\"unlocked\":true}";
        std::vector<uint8_t> ct, pt;
        uint8_t tag[16] = {0};

        CHECK(lauth::crypto::aes256_gcm_encrypt(
            key, iv,
            reinterpret_cast<const uint8_t*>(aad), std::strlen(aad),
            reinterpret_cast<const uint8_t*>(msg), std::strlen(msg),
            ct, tag), "AES-256-GCM encrypt");

        CHECK(lauth::crypto::aes256_gcm_decrypt(
            key, iv,
            reinterpret_cast<const uint8_t*>(aad), std::strlen(aad),
            ct.data(), ct.size(), tag, pt), "AES-256-GCM decrypt");

        CHECK(pt.size() == std::strlen(msg) && std::memcmp(pt.data(), msg, pt.size()) == 0, "AES-256-GCM plaintext matches");

        // Wrong AAD must fail
        const char* bad_aad = "LAUTH-V1:other:test-nonce-123";
        CHECK(!lauth::crypto::aes256_gcm_decrypt(
            key, iv,
            reinterpret_cast<const uint8_t*>(bad_aad), std::strlen(bad_aad),
            ct.data(), ct.size(), tag, pt), "AES-256-GCM rejects mismatched AAD");
    }

    // 4. Hardware Fingerprint + Fuzzy Match
    {
        auto h = lauth::collect_hwid("unit_test_proj");
        CHECK(h.machine_id.size() == 64, "HWID machine_id is 64-char SHA-256 hex");
        CHECK(lauth::match_hwid(h.machine_id, h.smbios, h.machine_guid, h.disk, h.cpu, h), "HWID exact match");

        auto drifted = h;
        drifted.machine_id = std::string(64, '0');
        drifted.disk = std::string(64, 'f');
        CHECK(lauth::match_hwid(h.machine_id, h.smbios, h.machine_guid, h.disk, h.cpu, drifted), "HWID 3/4 fuzzy drift accepted");

        drifted.smbios = std::string(64, 'e');
        CHECK(!lauth::match_hwid(h.machine_id, h.smbios, h.machine_guid, h.disk, h.cpu, drifted), "HWID 2/4 different PC rejected");
    }

    // 5. Strict DPAPI Vault & Anti-Rollback Watermark (using LAUTH_VAULT_DIR inside temp)
    {
        auto tmp_vault = (std::filesystem::temp_directory_path() / "lauth_unit_test_vault").string();
        _putenv_s("LAUTH_VAULT_DIR", tmp_vault.c_str());
        const std::string test_proj = "__lauth_unit_test_vault__";
        lauth::storage::clear_vault(test_proj);
        CHECK(lauth::storage::save_vault(test_proj, "{\"hello\":\"dpapi\"}"), "Strict Windows DPAPI vault save");
        std::string loaded;
        CHECK(lauth::storage::load_vault(test_proj, loaded) && loaded == "{\"hello\":\"dpapi\"}", "Strict Windows DPAPI vault load");
        CHECK(lauth::storage::update_time_watermark(test_proj, 1800000000), "DPAPI watermark save");
        CHECK(lauth::storage::load_time_watermark(test_proj) == 1800000000, "DPAPI watermark load");
        lauth::storage::clear_vault(test_proj);
    }

    // 6. Compile-time string encryption (LAUTH_STR)
    {
        std::string s1 = LAUTH_STR("LAUTH-KEX-V1:verify-runtime-decrypt");
        CHECK(s1 == "LAUTH-KEX-V1:verify-runtime-decrypt", "Compile-time LAUTH_STR decryption");
    }

    // 7. M2: RFC 8032 Ed25519 edge vectors (small-order torsion pubkeys, non-canonical S, non-canonical R/pub)
    {
        auto msg = from_hex("af82");
        uint8_t zero_sig[64] = {0};
        // Small-order torsion points: identity (01 00..), order-2 (ec ff..7f), order-8, all-zero
        auto pk_identity = from_hex("0100000000000000000000000000000000000000000000000000000000000000");
        auto pk_order2   = from_hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        auto pk_order8   = from_hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
        auto pk_noncanon = from_hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"); // y == p

        // Signature with R = identity, S = 0 would satisfy [0]B + [h](-identity) = identity without small-order check!
        std::memcpy(zero_sig, pk_identity.data(), 32);
        CHECK(!lauth::crypto::ed25519_verify(zero_sig, msg.data(), msg.size(), pk_identity.data()),
              "M2: Ed25519 rejects identity small-order pubkey");
        CHECK(!lauth::crypto::ed25519_verify(zero_sig, msg.data(), msg.size(), pk_order2.data()),
              "M2: Ed25519 rejects order-2 torsion pubkey");
        CHECK(!lauth::crypto::ed25519_verify(zero_sig, msg.data(), msg.size(), pk_order8.data()),
              "M2: Ed25519 rejects order-8 torsion pubkey");
        CHECK(!lauth::crypto::ed25519_verify(zero_sig, msg.data(), msg.size(), pk_noncanon.data()),
              "M2: Ed25519 rejects non-canonical pubkey y >= p");

        // Non-canonical R (y == p) and non-canonical S (S == L)
        auto seed3 = from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        uint8_t pub3[32], sig3[64];
        lauth::crypto::ed25519_public_from_seed(pub3, seed3.data());
        lauth::crypto::ed25519_sign(sig3, msg.data(), msg.size(), seed3.data(), pub3);

        uint8_t bad_r[64];
        std::memcpy(bad_r, sig3, 64);
        std::memcpy(bad_r, pk_noncanon.data(), 32);
        CHECK(!lauth::crypto::ed25519_verify(bad_r, msg.data(), msg.size(), pub3),
              "M2: Ed25519 rejects non-canonical R y >= p");

        uint8_t bad_s[64];
        std::memcpy(bad_s, sig3, 64);
        auto l_order = from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        std::memcpy(bad_s + 32, l_order.data(), 32);
        CHECK(!lauth::crypto::ed25519_verify(bad_s, msg.data(), msg.size(), pub3),
              "M2: Ed25519 rejects non-canonical scalar S == L");
    }

    // 8. M2: Strict RFC 8259 JSON number grammar
    {
        lauth::json::Value v;
        CHECK(!lauth::json::parse("1.", v), "M2: json_min rejects '1.'");
        CHECK(!lauth::json::parse("1e", v), "M2: json_min rejects '1e'");
        CHECK(!lauth::json::parse("1e+", v), "M2: json_min rejects '1e+'");
        CHECK(!lauth::json::parse("01", v), "M2: json_min rejects leading zero '01'");
        CHECK(lauth::json::parse("0", v) && v.int_val == 0, "M2: json_min accepts '0'");
        CHECK(lauth::json::parse("-42", v) && v.int_val == -42, "M2: json_min accepts '-42'");
        CHECK(lauth::json::parse("3.14", v), "M2: json_min accepts '3.14'");
        CHECK(lauth::json::parse("1.5e-2", v), "M2: json_min accepts '1.5e-2'");
    }

    // 9. H5: Non-loopback plain HTTP refused unconditionally (even without TLS pin)
    {
        auto r = lauth::http::post_json("http://auth.example.com", "/api/challenge", "{}", "");
        CHECK(r.insecure_url && !r.transport_ok, "H5: Refuses non-loopback plain HTTP without pin");
    }

    // 10. [7] M1: Anti-debug enabled in LAUTH_FLAG_DEFAULT and clean on normal non-debugged run
    {
        CHECK((LAUTH_FLAG_DEFAULT & LAUTH_FLAG_ENABLE_ANTI_DEBUG) != 0, "[7] LAUTH_FLAG_DEFAULT enables anti-debug");
        CHECK(!lauth::integrity::detect_debugger_or_stepping(), "[7] M1: Anti-debug clean on normal non-debugged run (no VM timing false positives)");
    }

    // 11. [2] Fail-closed dual .text integrity seal (stamped passes; zeroed magic or wrong hash FAILS)
    {
        auto baseline = lauth::integrity::capture_code_baseline();
        CHECK(baseline.seal_active, "[2] sdk_tests.exe is stamped with DiskIntegritySeal");
        CHECK(lauth::integrity::verify_code_integrity(baseline), "[2] Stamped binary passes disk + memory .text seal");

        uint8_t fake_hash[32] = {0};
        CHECK(!lauth::integrity::verify_seal_values(0x00000000u, fake_hash, fake_hash),
              "[2] Zeroed stamped_magic fails closed (returns false)");
        CHECK(!lauth::integrity::verify_seal_values(0x5345414Cu, fake_hash, fake_hash),
              "[2] Mismatched .text SHA-256 fails closed (returns false)");
    }

    std::printf("\nAll native C++ SDK hardened cryptographic & platform tests PASSED!\n");
    return 0;
}
