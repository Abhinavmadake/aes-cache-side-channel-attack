/* Constant-time AES-128 encryption.
 *
 * The S-box is computed arithmetically (GF(2^8) inverse via a fixed addition
 * chain, then the AES affine map) rather than read from a table, and
 * MixColumns uses xtime. No memory access or branch depends on secret data,
 * so there is no cache footprint for a Flush+Reload attacker to read. */
#include "aes_ct.h"

/* GF(2^8) multiply mod x^8+x^4+x^3+x+1 (0x11b), mask-based, no branches. */
static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        r ^= (uint8_t)(0u - (b & 1u)) & a;
        uint8_t hi = a & 0x80u;
        a = (uint8_t)(a << 1);
        a ^= (uint8_t)(0u - (uint8_t)(hi >> 7)) & 0x1bu;
        b = (uint8_t)(b >> 1);
    }
    return r;
}

/* Multiplicative inverse in GF(2^8): x^254 (0 maps to 0). The exponent is a
 * public constant, so the loop's control flow is data-independent. */
static uint8_t gf_inv(uint8_t x) {
    uint8_t r = 1, base = x;
    int e = 254;
    for (int i = 0; i < 8; i++) {
        if (e & 1) r = gf_mul(r, base);
        base = gf_mul(base, base);
        e >>= 1;
    }
    return r;
}

/* AES affine transform over GF(2), with constant 0x63. */
static uint8_t affine(uint8_t y) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t bit = (uint8_t)(((y >> i) & 1) ^ ((y >> ((i + 4) & 7)) & 1)
                     ^ ((y >> ((i + 5) & 7)) & 1) ^ ((y >> ((i + 6) & 7)) & 1)
                     ^ ((y >> ((i + 7) & 7)) & 1) ^ ((0x63 >> i) & 1));
        r |= (uint8_t)(bit << i);
    }
    return r;
}

uint8_t ct_sbox(uint8_t x) { return affine(gf_inv(x)); }

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((uint8_t)(0u - (uint8_t)(x >> 7)) & 0x1bu));
}

/* Round keys in column-major layout: rkb[round][r + 4*c]. */
static uint8_t rkb[11][16];

void ct_setkey(const uint8_t key[16]) {
    uint32_t w[44];
    static const uint32_t rcon[11] = {
        0, 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
        0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000
    };
    for (int i = 0; i < 4; i++)
        w[i] = ((uint32_t)key[4*i] << 24) | ((uint32_t)key[4*i+1] << 16)
             | ((uint32_t)key[4*i+2] << 8) | ((uint32_t)key[4*i+3]);
    for (int i = 4; i < 44; i++) {
        uint32_t t = w[i - 1];
        if (i % 4 == 0) {
            t = (t << 8) | (t >> 24);                      /* RotWord */
            t = ((uint32_t)ct_sbox((t >> 24) & 0xff) << 24)
              | ((uint32_t)ct_sbox((t >> 16) & 0xff) << 16)
              | ((uint32_t)ct_sbox((t >>  8) & 0xff) <<  8)
              | ((uint32_t)ct_sbox((t      ) & 0xff));      /* SubWord */
            t ^= rcon[i / 4];
        }
        w[i] = w[i - 4] ^ t;
    }
    for (int round = 0; round < 11; round++)
        for (int c = 0; c < 4; c++) {
            uint32_t word = w[4 * round + c];
            for (int r = 0; r < 4; r++)
                rkb[round][r + 4 * c] = (word >> (24 - 8 * r)) & 0xff;
        }
}

static void add_round_key(uint8_t s[16], int round) {
    for (int i = 0; i < 16; i++) s[i] ^= rkb[round][i];
}

static void sub_bytes(uint8_t s[16]) {
    for (int i = 0; i < 16; i++) s[i] = ct_sbox(s[i]);
}

static void shift_rows(uint8_t s[16]) {
    uint8_t t[16];
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            t[r + 4 * c] = s[r + 4 * ((c + r) & 3)];
    for (int i = 0; i < 16; i++) s[i] = t[i];
}

static void mix_columns(uint8_t s[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = s[4*c+0], a1 = s[4*c+1], a2 = s[4*c+2], a3 = s[4*c+3];
        s[4*c+0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        s[4*c+1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        s[4*c+2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        s[4*c+3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

void ct_encrypt(const uint8_t pt[16], uint8_t ct[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = pt[i];
    add_round_key(s, 0);
    for (int round = 1; round <= 9; round++) {
        sub_bytes(s); shift_rows(s); mix_columns(s); add_round_key(s, round);
    }
    sub_bytes(s); shift_rows(s); add_round_key(s, 10);
    for (int i = 0; i < 16; i++) ct[i] = s[i];
}
