#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lauth::crypto {

void secure_zero(void* ptr, size_t len);

bool random_bytes(uint8_t* out, size_t len);

bool sha256(const uint8_t* data, size_t len, uint8_t out[32]);
bool sha512(const uint8_t* data, size_t len, uint8_t out[64]);

bool hmac_sha256(
    const uint8_t* key, size_t key_len,
    const uint8_t* data, size_t data_len,
    uint8_t out[32]
);

bool hkdf_sha256(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len
);

bool aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    std::vector<uint8_t>& out_ciphertext,
    uint8_t out_tag[16]
);

bool aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t tag[16],
    std::vector<uint8_t>& out_plaintext
);

std::string to_hex(const uint8_t* data, size_t len);
std::string to_base64url(const uint8_t* data, size_t len);
bool from_base64url(const std::string& input, std::vector<uint8_t>& out);
bool constant_time_eq(const uint8_t* a, const uint8_t* b, size_t len);

} // namespace lauth::crypto
