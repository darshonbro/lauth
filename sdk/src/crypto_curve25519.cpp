// Constant-time RFC 7748 X25519 & RFC 8032 Ed25519 over GF(2^255 - 19)
// Based on Daniel J. Bernstein's audited 16-limb TweetNaCl field arithmetic.
#include "crypto_curve25519.h"
#include "crypto_cng.h"

#include <cstring>
#include <vector>

namespace lauth::crypto {

namespace {

using gf = int64_t[16];

static const gf GF0 = {0};
static const gf GF1 = {1};
static const gf _121665 = {0xDB41, 1};
static const gf D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf X = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf Y = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static const uint8_t L_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static inline void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

static inline void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static inline void sel25519(gf p, gf q, int b) {
    int64_t c = ~(static_cast<int64_t>(b) - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t o[32], const gf n) {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

static int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return !constant_time_eq(c, d, 32);
}

static uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

static inline void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static inline void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static inline void S(gf o, const gf a) {
    M(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; --a) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    set25519(o, c);
}

static void pow2523(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 250; a >= 0; --a) {
        S(c, c);
        if (a != 1) M(c, c, i);
    }
    set25519(o, c);
}

static void add_pt(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]);
    Z(t, q[1], q[0]);
    M(a, a, t);
    A(b, p[0], p[1]);
    A(t, q[0], q[1]);
    M(b, b, t);
    M(c, p[3], q[3]);
    M(c, c, D2);
    M(d, p[2], q[2]);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);
    M(p[0], e, f);
    M(p[1], h, g);
    M(p[2], g, f);
    M(p[3], e, h);
}

static void cswap_pt(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; ++i) sel25519(p[i], q[i], b);
}

static void pack_pt(uint8_t r[32], gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

static void scalarmult_pt(gf p[4], gf q[4], const uint8_t s[32]) {
    set25519(p[0], GF0);
    set25519(p[1], GF1);
    set25519(p[2], GF1);
    set25519(p[3], GF0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        cswap_pt(p, q, b);
        add_pt(q, p);
        add_pt(p, p);
        cswap_pt(p, q, b);
    }
}

static void scalarbase_pt(gf p[4], const uint8_t s[32]) {
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], GF1);
    M(q[3], X, Y);
    scalarmult_pt(p, q, s);
}

static void modL(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L_ORDER[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * L_ORDER[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * L_ORDER[j];
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<uint8_t>(x[i] & 255);
    }
}

static void reduce_hash(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 64; ++i) r[i] = 0;
    modL(r, x);
}

static int unpackneg(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], GF1);
    unpack25519(r[1], p);
    S(num, r[1]);
    M(den, num, D);
    Z(num, num, r[2]);
    A(den, r[2], den);

    S(den2, den);
    S(den4, den2);
    M(den6, den4, den2);
    M(t, den6, num);
    M(t, t, den);

    pow2523(t, t);
    M(t, t, num);
    M(t, t, den);
    M(t, t, den);
    M(r[0], t, den);

    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) M(r[0], r[0], I);

    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) return -1;

    if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], GF0, r[0]);

    M(r[3], r[0], r[1]);
    return 0;
}

// Strict RFC 8032 check: ensure scalar s < L (reject malleable signatures)
static bool is_scalar_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < L_ORDER[i]) return true;
        if (s[i] > L_ORDER[i]) return false;
    }
    return false; // equal to L is non-canonical
}

// M2: Strict canonical field check — reject encoded point y >= p = 2^255 - 19
static bool is_field_canonical(const uint8_t enc[32]) {
    static const uint8_t P_BYTES[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    uint8_t y31 = enc[31] & 0x7f;
    if (y31 < P_BYTES[31]) return true;
    if (y31 > P_BYTES[31]) return false;
    for (int i = 30; i >= 0; --i) {
        if (enc[i] < P_BYTES[i]) return true;
        if (enc[i] > P_BYTES[i]) return false;
    }
    return false; // y == p is non-canonical
}

// M2: Reject the 8 small-order torsion points (identity + order 2/4/8): true iff [8]Q == O
static bool is_small_order_point(const gf q[4]) {
    gf t[4];
    for (int k = 0; k < 4; ++k) set25519(t[k], q[k]);
    // 3 point doublings => [8]Q
    add_pt(t, t);
    add_pt(t, t);
    add_pt(t, t);
    // Neutral element in extended twisted Edwards coordinates has X == 0 (mod p)
    uint8_t x_bytes[32];
    pack25519(x_bytes, t[0]);
    uint8_t acc = 0;
    for (int i = 0; i < 32; ++i) acc |= x_bytes[i];
    return acc == 0;
}

} // namespace

void x25519_scalarmult(uint8_t out_shared[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    std::memcpy(z, scalar, 32);
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;

    gf x, a, b, c, d, e, f;
    unpack25519(x, point);
    for (int i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, _121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(out_shared, a);
    secure_zero(z, sizeof(z));
}

void x25519_public_from_private(uint8_t out_pub[32], const uint8_t priv[32]) {
    static const uint8_t BASE9[32] = {9};
    x25519_scalarmult(out_pub, priv, BASE9);
}

bool ed25519_public_from_seed(uint8_t out_pub[32], const uint8_t seed[32]) {
    uint8_t d[64];
    if (!sha512(seed, 32, d)) return false;
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    gf p[4];
    scalarbase_pt(p, d);
    pack_pt(out_pub, p);
    secure_zero(d, sizeof(d));
    return true;
}

bool ed25519_sign(
    uint8_t out_sig[64],
    const uint8_t* msg, size_t msg_len,
    const uint8_t seed[32],
    const uint8_t pub[32]
) {
    uint8_t d[64], r[64], h[64];
    if (!sha512(seed, 32, d)) return false;
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    // r = SHA-512(d[32..64] || msg) mod L
    std::vector<uint8_t> buf(32 + msg_len);
    std::memcpy(buf.data(), d + 32, 32);
    if (msg_len > 0) std::memcpy(buf.data() + 32, msg, msg_len);
    if (!sha512(buf.data(), buf.size(), r)) {
        secure_zero(d, sizeof(d));
        return false;
    }
    reduce_hash(r);

    // R = [r]B
    gf p[4];
    scalarbase_pt(p, r);
    pack_pt(out_sig, p);

    // h = SHA-512(R || pub || msg) mod L
    std::vector<uint8_t> hbuf(64 + msg_len);
    std::memcpy(hbuf.data(), out_sig, 32);
    std::memcpy(hbuf.data() + 32, pub, 32);
    if (msg_len > 0) std::memcpy(hbuf.data() + 64, msg, msg_len);
    if (!sha512(hbuf.data(), hbuf.size(), h)) {
        secure_zero(d, sizeof(d));
        secure_zero(r, sizeof(r));
        return false;
    }
    reduce_hash(h);

    // S = (r + h * a) mod L
    int64_t x[64] = {0};
    for (int i = 0; i < 32; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<int64_t>(h[i]) * static_cast<int64_t>(d[j]);
        }
    }
    modL(out_sig + 32, x);

    secure_zero(d, sizeof(d));
    secure_zero(r, sizeof(r));
    secure_zero(h, sizeof(h));
    secure_zero(x, sizeof(x));
    return true;
}

bool ed25519_verify(
    const uint8_t sig[64],
    const uint8_t* msg, size_t msg_len,
    const uint8_t pub[32]
) {
    // M2: Reject non-canonical S, non-canonical pub/R field encodings, invalid R, and small-order pubkeys
    if (!is_scalar_canonical(sig + 32)) {
        return false;
    }
    if (!is_field_canonical(pub) || !is_field_canonical(sig)) {
        return false;
    }

    gf p[4], q[4], r_chk[4];
    if (unpackneg(q, pub) != 0) {
        return false;
    }
    if (is_small_order_point(q)) {
        return false;
    }
    if (unpackneg(r_chk, sig) != 0) {
        return false;
    }

    // h = SHA-512(R || pub || msg) mod L
    std::vector<uint8_t> hbuf(64 + msg_len);
    std::memcpy(hbuf.data(), sig, 32);
    std::memcpy(hbuf.data() + 32, pub, 32);
    if (msg_len > 0) std::memcpy(hbuf.data() + 64, msg, msg_len);

    uint8_t h[64];
    if (!sha512(hbuf.data(), hbuf.size(), h)) {
        return false;
    }
    reduce_hash(h);

    // Compute [S]B + [h](-A) and verify it equals R
    scalarmult_pt(p, q, h);
    scalarbase_pt(q, sig + 32);
    add_pt(p, q);

    uint8_t t[32];
    pack_pt(t, p);
    return constant_time_eq(sig, t, 32);
}

} // namespace lauth::crypto
