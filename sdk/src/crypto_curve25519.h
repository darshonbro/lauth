#pragma once
#include <cstddef>
#include <cstdint>

namespace lauth::crypto {

// RFC 7748 X25519 scalar multiplication
void x25519_scalarmult(uint8_t out_shared[32], const uint8_t scalar[32], const uint8_t point[32]);
void x25519_public_from_private(uint8_t out_pub[32], const uint8_t priv[32]);

// RFC 8032 Ed25519 key derivation, signing, and strict verification
bool ed25519_public_from_seed(uint8_t out_pub[32], const uint8_t seed[32]);
bool ed25519_sign(
    uint8_t out_sig[64],
    const uint8_t* msg, size_t msg_len,
    const uint8_t seed[32],
    const uint8_t pub[32]
);
bool ed25519_verify(
    const uint8_t sig[64],
    const uint8_t* msg, size_t msg_len,
    const uint8_t pub[32]
);

} // namespace lauth::crypto
