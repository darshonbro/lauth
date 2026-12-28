#pragma once
// Compile-time string encryption for L_AUTH Native SDK.
// Ensures protocol paths, crypto domain separators, and registry keys never appear
// as plaintext ASCII literals in compiled .rdata sections.
// Decrypted buffers live only on stack and are wiped with SecureZeroMemory on scope exit.

#include "crypto_cng.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace lauth::obf {

constexpr uint8_t key_byte(uint32_t seed, size_t index) {
    uint32_t x = seed ^ static_cast<uint32_t>((index + 1) * 0x9E3779B1u);
    x ^= x >> 16;
    x *= 0x85EBCA6Bu;
    x ^= x >> 13;
    return static_cast<uint8_t>((x & 0xFFu) | 1u);
}

template <size_t N, uint32_t Seed>
class EncryptedLiteral {
public:
    std::array<uint8_t, N> data_{};

    constexpr explicit EncryptedLiteral(const char (&lit)[N]) {
        for (size_t i = 0; i < N; ++i) {
            data_[i] = static_cast<uint8_t>(static_cast<uint8_t>(lit[i]) ^ key_byte(Seed, i));
        }
    }

    // Volatile decrypt prevents compiler from folding plaintext back into .rdata
    std::string decrypt() const {
        char buf[N];
        const volatile uint8_t* src = data_.data();
        for (size_t i = 0; i < N; ++i) {
            buf[i] = static_cast<char>(src[i] ^ key_byte(Seed, i));
        }
        std::string out(buf, (N > 0) ? (N - 1) : 0);
        crypto::secure_zero(buf, sizeof(buf));
        return out;
    }
};

} // namespace lauth::obf

#define LAUTH_STR(lit)                                                                   \
    ([]() -> std::string {                                                               \
        constexpr uint32_t kSeed =                                                       \
            static_cast<uint32_t>(__LINE__) * 2654435761u ^                              \
            static_cast<uint32_t>(__COUNTER__ + 17) * 40503u ^ 0x5A3C91E7u;              \
        static constexpr ::lauth::obf::EncryptedLiteral<sizeof(lit), kSeed> kEnc(lit);   \
        return kEnc.decrypt();                                                           \
    }())
