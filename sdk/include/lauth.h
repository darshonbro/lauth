#pragma once
#ifndef LAUTH_H
#define LAUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
  #ifdef LAUTH_BUILD_DLL
    #define LAUTH_API __declspec(dllexport)
  #elif defined(LAUTH_USE_DLL)
    #define LAUTH_API __declspec(dllimport)
  #else
    #define LAUTH_API
  #endif
#else
  #define LAUTH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum lauth_status {
    LAUTH_OK = 0,
    LAUTH_ERR_INVALID_ARG = 1,
    LAUTH_ERR_NETWORK = 2,
    LAUTH_ERR_DENIED = 3,
    LAUTH_ERR_EXPIRED = 4,
    LAUTH_ERR_SIGNATURE = 5,
    LAUTH_ERR_HWID_MISMATCH = 6,
    LAUTH_ERR_CLOCK_ROLLBACK = 7,
    LAUTH_ERR_CRYPTO = 8,
    LAUTH_ERR_STORAGE = 9,
    LAUTH_ERR_INTEGRITY = 10,
    LAUTH_ERR_NOT_VERIFIED = 11,
    LAUTH_ERR_BUFFER_TOO_SMALL = 12,
    LAUTH_ERR_TLS_PIN = 13,
    LAUTH_ERR_INSECURE_URL = 14
} lauth_status_t;

enum lauth_flags {
    LAUTH_FLAG_NONE = 0,
    LAUTH_FLAG_ALLOW_OFFLINE_CACHE = (1u << 0),
    LAUTH_FLAG_STRICT_ANTI_ROLLBACK = (1u << 1),
    LAUTH_FLAG_ENABLE_INTEGRITY_CHECK = (1u << 2),
    LAUTH_FLAG_NO_DISK_ASSET_KEY = (1u << 3),
    LAUTH_FLAG_ENABLE_ANTI_DEBUG = (1u << 4),
    LAUTH_FLAG_SILENT_DEGRADE = (1u << 5),
    LAUTH_FLAG_REQUIRE_AUTHENTICODE = (1u << 6),
    LAUTH_FLAG_DEFAULT = LAUTH_FLAG_ALLOW_OFFLINE_CACHE |
                         LAUTH_FLAG_STRICT_ANTI_ROLLBACK |
                         LAUTH_FLAG_ENABLE_INTEGRITY_CHECK |
                         LAUTH_FLAG_NO_DISK_ASSET_KEY |
                         LAUTH_FLAG_ENABLE_ANTI_DEBUG
};

typedef struct lauth_config {
    const char* api_base_url;               /* e.g. "https://auth.example.com" */
    const char* project_id;                 /* e.g. "demo_app" */
    const uint8_t* public_key_32;           /* 32-byte raw primary Ed25519 project public key */
    const uint8_t* secondary_public_key_32; /* Optional 32-byte backup key for zero-downtime key rotation (or NULL) */
    const char* tls_spki_sha256_pin;        /* Optional 64-char hex or base64 SHA-256 of server cert SPKI (or NULL) */
    const char* client_version;             /* e.g. "1.0.0" */
    uint32_t flags;                         /* Bitmask of lauth_flags; 0 (LAUTH_FLAG_NONE) defaults to LAUTH_FLAG_DEFAULT */
} lauth_config_t;

typedef struct lauth_session_info {
    int verified;
    int from_offline_cache;
    int should_refresh;
    int64_t issued_at;
    int64_t refresh_after;
    int64_t expires_at;
    char machine_id[65];
    char entitlements[512];
    char feature_config[4096];
    char last_error[256];
} lauth_session_info_t;

typedef struct lauth_client lauth_client_t;

/* Lifecycle */
LAUTH_API lauth_client_t* lauth_create(const lauth_config_t* config);
LAUTH_API void lauth_destroy(lauth_client_t* client);

/* Primary verification (offline DPAPI cache + automatic soft-refresh + authenticated X25519 online verify) */
LAUTH_API lauth_status_t lauth_verify(
    lauth_client_t* client,
    const char* license_key,
    lauth_session_info_t* out_info
);

/* Force online verification bypassing offline cache */
LAUTH_API lauth_status_t lauth_force_online_verify(
    lauth_client_t* client,
    const char* license_key,
    lauth_session_info_t* out_info
);

/* Low-frequency heartbeat & revocation/integrity check */
LAUTH_API lauth_status_t lauth_heartbeat(lauth_client_t* client);

/*
 * Core Logic Gating:
 * Decrypts a build-time encrypted LAUTH1 asset blob into RAM using the server-delivered asset_key.
 * Fails immediately if the client does not hold a valid, verified, untampered session.
 * Caller MUST free the returned buffer with lauth_secure_free().
 */
LAUTH_API lauth_status_t lauth_decrypt_asset(
    lauth_client_t* client,
    const uint8_t* encrypted_blob,
    size_t blob_len,
    uint8_t** out_plaintext,
    size_t* out_len
);

/* Securely wipes and frees memory returned by lauth_decrypt_asset */
LAUTH_API void lauth_secure_free(void* ptr, size_t len);

/*
 * Tier-3 Server-Offloaded Computation:
 * Sends signed token + JSON input to POST /api/compute/<action> and writes response JSON.
 */
LAUTH_API lauth_status_t lauth_server_compute(
    lauth_client_t* client,
    const char* action,
    const char* input_json,
    char* out_json_buf,
    size_t out_buf_cap
);

/* Runtime + on-disk PE .text self-integrity check (returns 1 if intact, 0 if modified) */
LAUTH_API int lauth_check_runtime_integrity(lauth_client_t* client);

/* Utilities */
LAUTH_API lauth_status_t lauth_get_hwid(const char* project_id, char out_machine_id[65]);
LAUTH_API lauth_status_t lauth_clear_cache(const char* project_id);
LAUTH_API const char* lauth_status_string(lauth_status_t status);

#ifdef __cplusplus
} // extern "C"
#endif

#endif // LAUTH_H
