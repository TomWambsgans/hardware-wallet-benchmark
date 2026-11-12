// Differential test of keccak_v3_thumb2.S (scripts/gen_keccak_v3.py) on the device's code path:
// every entry point of both variants (v3a, v3b) against a plain C Keccak-f[1600] on 64-bit lanes,
// on random states, plus Keccak-256 known answers. Thumb-2 only: built by
// tests/native/keccak_v3_check.sh (the assembly assembled with the device's compiler and flags)
// and run under qemu-arm. The binary is built once per KECCAK_PERM (3, 4): the public functions
// of keccak.c (keccak_permute, keccak_permute_from, keccak_state_encode / decode,
// keccak256_oneblock16, keccak256_chain16, the sponge) are tested as that build selects them.
//
//   keccak_v3_diff <cases> [seed]
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "keccak_v3_rot.h"

extern const uint32_t keccak_rc[48];
void                  keccakf1600_v2_asm(uint32_t s[50], const uint32_t *rc);
#define DECL(X)                                                                                            \
    void keccakf1600_v3##X##_from_asm(uint32_t dst[50], const uint32_t *rc, const uint32_t src[50]);      \
    void keccak_v3##X##_enc_asm(uint32_t dst[50], const uint32_t src[50]);                                \
    void keccak_v3##X##_dec_asm(uint32_t dst[50], const uint32_t src[50]);                                \
    void keccakf1600_v3##X##_asm(uint32_t s[50], const uint32_t *rc);                                     \
    void keccak256_oneblock16_v3##X##_asm(uint32_t out[4], const uint32_t block[16], uint32_t len,        \
                                          const uint32_t *rc);                                            \
    void keccak256_chain16_v3##X##_asm(uint32_t val[4], const uint32_t head[8], uint32_t p,               \
                                       uint32_t steps, const uint32_t *rc);
DECL(a)
DECL(b)

typedef struct {
    const char    *name;
    const uint8_t *rot;
    void (*from)(uint32_t *, const uint32_t *, const uint32_t *);
    void (*enc)(uint32_t *, const uint32_t *);
    void (*dec)(uint32_t *, const uint32_t *);
    void (*inplace)(uint32_t *, const uint32_t *);
    void (*oneblock)(uint32_t *, const uint32_t *, uint32_t, const uint32_t *);
    void (*chain)(uint32_t *, const uint32_t *, uint32_t, uint32_t, const uint32_t *);
} variant_t;

static const uint8_t ROT_A[50] = KECCAK_V3A_ROT, ROT_B[50] = KECCAK_V3B_ROT;
static const variant_t VARIANTS[2] = {
    {"v3a", ROT_A, keccakf1600_v3a_from_asm, keccak_v3a_enc_asm, keccak_v3a_dec_asm, keccakf1600_v3a_asm,
     keccak256_oneblock16_v3a_asm, keccak256_chain16_v3a_asm},
    {"v3b", ROT_B, keccakf1600_v3b_from_asm, keccak_v3b_enc_asm, keccak_v3b_dec_asm, keccakf1600_v3b_asm,
     keccak256_oneblock16_v3b_asm, keccak256_chain16_v3b_asm},
};

// ---- the reference: plain lanes ----
static const uint64_t RC[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808Aull, 0x8000000080008000ull,
    0x000000000000808Bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008Aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000Aull,
    0x000000008000808Bull, 0x800000000000008Bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800Aull, 0x800000008000000Aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};
static const uint8_t RHO[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

static uint64_t rotl64(uint64_t x, unsigned n) {
    return n ? (x << n) | (x >> (64 - n)) : x;
}

static void ref_permute(uint64_t a[25]) {
    uint64_t b[25], c[5], d;
    for (unsigned r = 0; r < 24; r++) {
        for (unsigned x = 0; x < 5; x++) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (unsigned x = 0; x < 5; x++) {
            d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
            for (unsigned y = 0; y < 25; y += 5) {
                a[x + y] ^= d;
            }
        }
        for (unsigned x = 0; x < 5; x++) {
            for (unsigned y = 0; y < 5; y++) {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y], RHO[x + 5 * y]);
            }
        }
        for (unsigned y = 0; y < 25; y += 5) {
            for (unsigned x = 0; x < 5; x++) {
                a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
            }
        }
        a[0] ^= RC[r];
    }
}

// Lanes <-> the device's interleaved words (even bits, odd bits).
static void lanes_to_words(uint32_t w[50], const uint64_t a[25]) {
    for (unsigned i = 0; i < 25; i++) {
        uint32_t lo = keccak_unzip32((uint32_t) a[i]), hi = keccak_unzip32((uint32_t) (a[i] >> 32));
        w[2 * i] = (lo & 0xFFFFu) | (hi << 16);
        w[2 * i + 1] = (lo >> 16) | (hi & 0xFFFF0000u);
    }
}

// Keccak-256 (first 32 bytes) of msg, one or more blocks, by the reference.
static void ref_keccak256(uint8_t out[32], const uint8_t *msg, uint32_t len) {
    uint64_t a[25];
    uint8_t  blk[136];
    memset(a, 0, sizeof(a));
    for (;;) {
        uint32_t take = len < 136 ? len : 136;
        memset(blk, 0, sizeof(blk));
        memcpy(blk, msg, take);
        if (take < 136) {
            blk[take] ^= 0x01;
            blk[135] ^= 0x80;
        }
        for (unsigned i = 0; i < 17; i++) {
            uint64_t l;
            memcpy(&l, blk + 8 * i, 8);
            a[i] ^= l;
        }
        ref_permute(a);
        if (take < 136) {
            break;
        }
        msg += 136;
        len -= 136;
    }
    memcpy(out, a, 32);
}

static uint64_t g_x = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) {
    g_x ^= g_x >> 12;
    g_x ^= g_x << 25;
    g_x ^= g_x >> 27;
    return g_x * 0x2545F4914F6CDD1Dull;
}

static uint32_t ror32(uint32_t x, uint32_t k) {
    k &= 31;
    return k ? (x >> k) | (x << (32 - k)) : x;
}

static unsigned long g_checks;
#define CHECK(cond, what)                                                         \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            printf("FAIL: %s (case %lu, line %d)\n", what, g_case, __LINE__);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)
static unsigned long g_case;

static uint32_t g_rc_ram[48];

static void known_answers(void) {
    static const uint8_t EMPTY[32] = {0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d,
                                      0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82,
                                      0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70};
    static const uint8_t ABC[32] = {0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b,
                                    0xa8, 0x26, 0xc8, 0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64,
                                    0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f, 0xa1, 0x2d, 0x6c, 0x45};
    uint8_t  d[32];
    uint32_t block[16], out[8], st[50];
    ref_keccak256(d, (const uint8_t *) "", 0);
    CHECK(memcmp(d, EMPTY, 32) == 0, "reference: Keccak-256 of the empty string");
    ref_keccak256(d, (const uint8_t *) "abc", 3);
    CHECK(memcmp(d, ABC, 32) == 0, "reference: Keccak-256 of abc");
    for (unsigned v = 0; v < 2; v++) {
        for (unsigned k = 0; k < 2; k++) {
            const uint8_t *want = k ? ABC : EMPTY;
            uint32_t       len = k ? 3 : 0;
            memset(block, 0, sizeof(block));
            memcpy(block, "abc", len);
            VARIANTS[v].oneblock(out, block, len, g_rc_ram);
            CHECK(memcmp(out, want, 16) == 0, "known answer, one-block hash");
            // the sponge by hand on a v3 state: absorb and pad plain, encode, permute, decode
            memset(st, 0, sizeof(st));
            keccak_absorb(st, block, (len + 3) / 4);
            keccak_pad(st, len);
            VARIANTS[v].enc(st, st);
            VARIANTS[v].from(st, g_rc_ram, st);
            VARIANTS[v].dec(st, st);
            keccak_squeeze(out, st, 8);
            CHECK(memcmp(out, want, 32) == 0, "known answer, 32 bytes through from");
        }
    }
    // the build's own sponge (keccak_permute as KECCAK_PERM selects it)
    for (unsigned k = 0; k < 2; k++) {
        uint32_t len = k ? 3 : 0;
        memset(block, 0, sizeof(block));
        memcpy(block, "abc", len);
        memset(st, 0, sizeof(st));
        keccak_absorb(st, block, (len + 3) / 4);
        keccak_pad(st, len);
        keccak_permute(st);
        keccak_squeeze(out, st, 8);
        CHECK(memcmp(out, k ? ABC : EMPTY, 32) == 0, "known answer, the build's sponge");
        keccak256_oneblock16(out, block, len);
        CHECK(memcmp(out, k ? ABC : EMPTY, 16) == 0, "known answer, keccak256_oneblock16");
    }
    // two blocks: 200 bytes, against the reference
    {
        uint8_t  msg[200];
        uint32_t words[50];
        for (unsigned i = 0; i < 200; i++) {
            msg[i] = (uint8_t) (i * 7 + 1);
        }
        ref_keccak256(d, msg, 200);
        memcpy(words, msg, 200);
        memset(st, 0, sizeof(st));
        keccak_absorb(st, words, 34);
        keccak_permute(st);
        keccak_absorb(st, words + 34, 16);
        keccak_pad(st, 64);
        keccak_permute(st);
        keccak_squeeze(out, st, 8);
        CHECK(memcmp(out, d, 32) == 0, "two-block sponge");
    }
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], NULL, 10) : 1000;
    if (argc > 2) {
        g_x ^= strtoull(argv[2], NULL, 10) * 0xD1342543DE82EF95ull;
    }
    memcpy(g_rc_ram, keccak_rc, sizeof(g_rc_ram));
    keccak_setup();
    known_answers();
    for (g_case = 0; g_case < cases; g_case++) {
        uint64_t lanes[25];
        uint32_t plain[50], want[50], enc[50], a[51], b[51];
        for (unsigned i = 0; i < 25; i++) {
            lanes[i] = g_case ? rnd() : 0;
        }
        if (g_case % 97 == 1) {  // sparse states
            for (unsigned i = 0; i < 25; i++) {
                lanes[i] = (rnd() % 5 == 0) ? 1ull << (rnd() % 64) : 0;
            }
        }
        lanes_to_words(plain, lanes);
        // one block and a chain from the same random bytes (before the lanes are permuted)
        uint32_t block[16], head[8], val[4], steps = 1 + (uint32_t) (rnd() % 3), p = (uint32_t) rnd(), len = (uint32_t) (rnd() % 65);
        uint8_t  hb[64], vb[16], hash_ref[32], chain_ref[16];
        memcpy(block, lanes, 64);
        memset((uint8_t *) block + len, 0, 64 - len);
        ref_keccak256(hash_ref, (const uint8_t *) block, len);
        memcpy(hb, lanes + 8, 64);
        memset(hb + 48, 0, 16);
        memcpy(vb, lanes + 16, 16);
        {
            uint8_t blk[48], d[32];
            memcpy(blk, hb, 48);
            memcpy(chain_ref, vb, 16);
            for (uint32_t k = 0; k < steps; k++) {
                uint32_t pk = p + k;
                memcpy(blk + 4, &pk, 4);
                memcpy(blk + 32, chain_ref, 16);
                ref_keccak256(d, blk, 48);
                memcpy(chain_ref, d, 16);
            }
        }
        ref_permute(lanes);
        lanes_to_words(want, lanes);

        // the device-proven second version agrees with the reference (a check of the reference)
        memcpy(a, plain, 200);
        keccakf1600_v2_asm(a, g_rc_ram);
        CHECK(memcmp(a, want, 200) == 0, "keccakf1600_v2_asm against the reference");

        for (unsigned v = 0; v < 2; v++) {
            const variant_t *V = &VARIANTS[v];
            for (unsigned i = 0; i < 50; i++) {
                enc[i] = ror32(plain[i], V->rot[i]);
            }
            a[50] = b[50] = 0xA5A5A5A5u;
            memset(a, 0x5A, 200);
            V->enc(a, plain);
            CHECK(memcmp(a, enc, 200) == 0, "enc");
            V->dec(b, a);
            CHECK(memcmp(b, plain, 200) == 0, "dec");
            memcpy(b, plain, 200);
            V->enc(b, b);
            CHECK(memcmp(b, enc, 200) == 0, "enc in place");
            // from: to another state, the input untouched
            memset(a, 0x5A, 200);
            V->from(a, g_rc_ram, b);
            CHECK(memcmp(b, enc, 200) == 0, "from: input changed");
            V->dec(a, a);
            CHECK(memcmp(a, want, 200) == 0, "from");
            // from: onto itself
            V->from(b, g_rc_ram, b);
            for (unsigned i = 0; i < 50; i++) {
                CHECK(ror32(b[i], 32u - V->rot[i]) == want[i], "from onto itself");
            }
            // in place, plain interleaved
            memcpy(a, plain, 200);
            V->inplace(a, g_rc_ram);
            CHECK(memcmp(a, want, 200) == 0, "in place");
            CHECK(a[50] == 0xA5A5A5A5u && b[50] == 0xA5A5A5A5u, "wrote past the state");
            // the one-block hash
            uint32_t out[4];
            V->oneblock(out, block, len, g_rc_ram);
            CHECK(memcmp(out, hash_ref, 16) == 0, "one-block hash");
            // the chain's assembly: head[0] the unzipped block word 0, head[2..7] and val in the v3 form
            memset(head, 0, sizeof(head));
            memset(val, 0, sizeof(val));
            {
                uint32_t hw[16], vw[4];
                memcpy(hw, hb, 64);
                memcpy(vw, vb, 16);
                keccak_absorb(head, hw, 8);
                head[0] = keccak_unzip32(hw[0]);
                keccak_absorb(val, vw, 4);
            }
            for (unsigned i = 2; i < 8; i++) {
                head[i] = ror32(head[i], V->rot[i]);
            }
            for (unsigned i = 0; i < 4; i++) {
                val[i] = ror32(val[i], V->rot[8 + i]);
            }
            V->chain(val, head, p, steps, g_rc_ram);
            for (unsigned i = 0; i < 4; i++) {
                val[i] = ror32(val[i], 32u - V->rot[8 + i]);
            }
            keccak_squeeze(out, val, 4);
            CHECK(memcmp(out, chain_ref, 16) == 0, "chain");
        }

        // the build's public functions (KECCAK_PERM)
        memcpy(a, plain, 200);
        keccak_permute(a);
        CHECK(memcmp(a, want, 200) == 0, "keccak_permute");
        memcpy(a, plain, 200);
        keccak_state_encode(a);
        memset(b, 0x5A, 200);
        keccak_permute_from(b, a);
        keccak_state_decode(b);
        CHECK(memcmp(b, want, 200) == 0, "keccak_permute_from");
        for (unsigned i = 0; i < 50; i++) {  // the accessors: one word in, one word out
            CHECK(keccak_st_get(a, i) == plain[i], "keccak_st_get");
        }
        {
            uint32_t out[4], vw[4], hw[16];
            keccak256_oneblock16(out, block, len);
            CHECK(memcmp(out, hash_ref, 16) == 0, "keccak256_oneblock16");
            memcpy(hw, hb, 64);
            memcpy(vw, vb, 16);
            keccak256_chain16(vw, hw, p, steps);
            CHECK(memcmp(vw, chain_ref, 16) == 0, "keccak256_chain16");
        }
    }
    printf("keccak_v3_diff (KECCAK_PERM=%d): %lu random states, %lu checks, v3a and v3b: enc, dec, from, onto itself, in place, "
           "one-block hash, chain (1 to 3 steps), the build's public functions, known answers: ALL PASS\n",
           KECCAK_PERM, cases, g_checks);
    return 0;
}
