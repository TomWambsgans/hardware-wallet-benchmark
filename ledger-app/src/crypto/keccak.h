#pragma once

// Keccak-f[1600] and the Keccak-256 sponge: rate 136 bytes, padding 0x01 ... 0x80 (the
// original Keccak, as Ethereum uses it; not SHA3-256). A state is 50 words in this
// platform's representation: on the device bit-interleaved (each 64-bit lane as a word of
// its even bits, then a word of its odd bits), elsewhere the plain little-endian lanes.

#include <stdint.h>

#define KECCAK_RATE_WORDS 34

// XORs n_words (<= 34) input words (the input's bytes) into the start of the rate.
void keccak_absorb(uint32_t s[50], const uint32_t *in, uint32_t n_words);

// XORs the padding of a final block holding n_bytes (< 136) of input.
void keccak_pad(uint32_t s[50], uint32_t n_bytes);

void keccak_permute(uint32_t s[50]);

// The first n_words (even) words of output.
void keccak_squeeze(uint32_t *out, const uint32_t s[50], uint32_t n_words);

// First 16 bytes of Keccak-256(block[0..len)), len <= 64, block zero-padded.
void keccak256_oneblock16(uint32_t out[4], const uint32_t block[16], uint32_t len);

// A WOTS chain of Keccak-256 Th steps (hash.h, th_chain): v = Keccak-256(block)[0..16)
// `steps` times, block word 1 = p, p + 1, ..., words 8..11 = v, 48 bytes.
void keccak256_chain16(uint32_t v[4], const uint32_t block[16], uint32_t p, uint32_t steps);

// Copies the assembly's round constants to RAM (loads from flash are slower). Device only; a no-op elsewhere.
void keccak_setup(void);

// ---- Additions for the single-block fast paths (ls_hash_fast.c) ----
//
// KECCAK_PERM selects the device's Keccak-f at build time: 2 (default) is keccak_v2_thumb2.S,
// which can read its input from another state; 1 is the base app's keccakf1600_asm
// (keccak_thumb2.S), in front of which keccak_permute_from copies the input. Both are always
// linked (the benchmark times both); host builds have the portable C only.
//
// 3 and 4 are keccak_v3_thumb2.S (scripts/gen_keccak_v3.py), variants v3a and v3b: the rho
// rotations folded into the operands of the round's instructions. Their states are in the "v3
// representation": word w of the bit-interleaved state rotated right by a constant
// (keccak_v3_rot.h), in the same slot. With KECCAK_PERM 3 or 4:
//   - keccak_permute_from reads and writes v3 states: a caller prepares its input with the
//     keccak_st_* accessors below and reads the output with them (one constant rotation a word);
//   - keccak_permute, keccak_absorb, keccak_pad, keccak_squeeze (the generic sponge) keep the
//     plain interleaved state: keccak_permute converts in and out (keccak_state_encode / decode);
//   - a value outside a state (ls_val_t, the keccak_lane_* accessors) is plain interleaved.
// With KECCAK_PERM 1 or 2, and on a host, the keccak_st_* accessors are the plain ones.
#ifndef KECCAK_PERM
#define KECCAK_PERM 2
#endif

// out = Keccak-f(in). in is only read (out may be in). Both in the permutation's representation
// (KECCAK_PERM 3, 4: the v3 representation).
void keccak_permute_from(uint32_t out[50], const uint32_t in[50]);

// A whole state between the plain interleaved form and the permutation's representation, in
// place: constant rotations in registers (assembly). Nothing unless KECCAK_PERM is 3 or 4 on the
// device. The set-up of an input state builds it plain and encodes it once; a caller that reads
// more than a few words of an output state decodes it once.
#if defined(__thumb2__) && KECCAK_PERM >= 3
void keccak_state_encode(uint32_t s[50]);
void keccak_state_decode(uint32_t s[50]);
#else
static inline void keccak_state_encode(uint32_t s[50]) {
    (void) s;
}

static inline void keccak_state_decode(uint32_t s[50]) {
    (void) s;
}
#endif

// Zeroes `words` words at p, in a way the compiler cannot drop. On the device the routine stores
// three words at a time and stops when it lands exactly on the end: a count that is 0 or not a
// multiple of 3 would run on through memory. So `words` must be a compile-time constant that is
// a non-zero multiple of 3, and EVERY call is checked by the compiler: keccak_wipe is a macro, the
// function behind it must not be called directly (safety review 2026-11-11, finding F6).
void keccak_wipe_words(uint32_t *p, uint32_t words);
#define KECCAK_WIPE_WORDS_OK(words) ((words) > 0 && (words) % 3 == 0)
#define keccak_wipe(p, words)                                                                          \
    ((void) sizeof(struct { int words_ok : (KECCAK_WIPE_WORDS_OK(words) ? 1 : -1); }), /* constant, or no build */ \
     keccak_wipe_words((p), (words)))

// Zeroes the stack that the permutation called just before, from the same function, left
// below the caller's frame (its second state and theta table: they determine the input).
// Device only (the assembly's frame is known: 288 bytes; 384 are cleared); a no-op elsewhere.
void keccak_stack_wipe(void);

// The bare permutations by number, for benchmarks: 1 the base's, 2 the second version. Elsewhere both are the C one.
void keccak_permute_variant(uint32_t s[50], uint32_t variant);

// TEST-build benchmarks (bench_perm.c): `count` permutations of s by variant 1 (the base's), 2 (the
// second version), 3 (v3a) or 4 (v3b), the state onto itself in THAT variant's representation (the
// zero state is zero in all of them); keccak_bench_decode then gives the plain interleaved state,
// in place. Elsewhere the C permutation and nothing.
void keccak_bench_permute(uint32_t s[50], uint32_t variant, uint32_t count);
void keccak_bench_decode(uint32_t s[50], uint32_t variant);

// A lane (8 input or output bytes) as its two little-endian words, in and out of a state in
// this platform's representation. s may be a state or any array of whole lanes.
#if defined(__thumb2__)
#define KECCAK_INTERLEAVED 1

// Even bits of x to the low half, odd bits to the high half.
static inline uint32_t keccak_unzip32(uint32_t x) {
    uint32_t t;
    t = (x ^ (x >> 1)) & 0x22222222u, x ^= t ^ (t << 1);
    t = (x ^ (x >> 2)) & 0x0C0C0C0Cu, x ^= t ^ (t << 2);
    t = (x ^ (x >> 4)) & 0x00F000F0u, x ^= t ^ (t << 4);
    t = (x ^ (x >> 8)) & 0x0000FF00u, x ^= t ^ (t << 8);
    return x;
}

static inline uint32_t keccak_zip32(uint32_t x) {
    uint32_t t;
    t = (x ^ (x >> 8)) & 0x0000FF00u, x ^= t ^ (t << 8);
    t = (x ^ (x >> 4)) & 0x00F000F0u, x ^= t ^ (t << 4);
    t = (x ^ (x >> 2)) & 0x0C0C0C0Cu, x ^= t ^ (t << 2);
    t = (x ^ (x >> 1)) & 0x22222222u, x ^= t ^ (t << 1);
    return x;
}

// The low word of a lane (its bytes 0..3), the high word untouched.
static inline void keccak_lane_set_lo(uint32_t *s, uint32_t lane, uint32_t lo) {
    uint32_t u = keccak_unzip32(lo);
    s[2 * lane] = (s[2 * lane] & 0xFFFF0000u) | (u & 0xFFFFu);
    s[2 * lane + 1] = (s[2 * lane + 1] & 0xFFFF0000u) | (u >> 16);
}

static inline void keccak_lane_set_hi(uint32_t *s, uint32_t lane, uint32_t hi) {
    uint32_t u = keccak_unzip32(hi);
    s[2 * lane] = (s[2 * lane] & 0xFFFFu) | (u << 16);
    s[2 * lane + 1] = (s[2 * lane + 1] & 0xFFFFu) | (u & 0xFFFF0000u);
}

static inline void keccak_lane_set(uint32_t *s, uint32_t lane, uint32_t lo, uint32_t hi) {
    uint32_t a = keccak_unzip32(lo), b = keccak_unzip32(hi);
    s[2 * lane] = (a & 0xFFFFu) | (b << 16);
    s[2 * lane + 1] = (a >> 16) | (b & 0xFFFF0000u);
}

static inline uint32_t keccak_lane_get_lo(const uint32_t *s, uint32_t lane) {
    return keccak_zip32((s[2 * lane] & 0xFFFFu) | (s[2 * lane + 1] << 16));
}

static inline uint32_t keccak_lane_get_hi(const uint32_t *s, uint32_t lane) {
    return keccak_zip32((s[2 * lane] >> 16) | (s[2 * lane + 1] & 0xFFFF0000u));
}

// Byte i of the lanes at s, without converting its neighbours.
static inline uint32_t keccak_get_byte(const uint32_t *s, uint32_t i) {
    uint32_t e = (s[2 * (i / 8)] >> (4 * (i % 8))) & 15u;
    uint32_t o = (s[2 * (i / 8) + 1] >> (4 * (i % 8))) & 15u;
    uint32_t x = e | (o << 8);            // each nibble's bits spread to every other bit
    x = (x | (x << 2)) & 0x3333u;
    x = (x | (x << 1)) & 0x5555u;
    return (x & 0xFFu) | (x >> 7);
}

// The words holding a lane's even bits and its odd bits (in a word's own bit order, not the lane's).
#define KECCAK_LANE_EVEN(s, lane) ((s)[2 * (lane)])
#define KECCAK_LANE_ODD(s, lane)  ((s)[2 * (lane) + 1])

// ---- A state in the permutation's representation (the input and output of keccak_permute_from) ----
// Word and lane numbers given to these accessors must be compile-time constants: the rotation
// is then an immediate (they are always inlined; the table below is never emitted). A loop over
// state words converts the whole state instead (keccak_state_encode / decode). There is no
// accessor that replaces part of a word: a caller writes whole words (put) or reads, changes
// and writes (get, put).
#define KECCAK_ST_INLINE static inline __attribute__((always_inline))
#if KECCAK_PERM >= 3
#include "keccak_v3_rot.h"
#define KECCAK_V3 1
static const uint8_t keccak_v3_rot[50] __attribute__((unused)) =
#if KECCAK_PERM == 3
    KECCAK_V3A_ROT;
#else
    KECCAK_V3B_ROT;
#endif
#define KECCAK_ROT(w) ((uint32_t) keccak_v3_rot[w])
#else
#define KECCAK_V3     0
#define KECCAK_ROT(w) 0u
#endif

KECCAK_ST_INLINE uint32_t keccak_ror32(uint32_t x, uint32_t k) {
    return (x >> (k & 31u)) | (x << ((32u - k) & 31u));
}

// State word w from / as the interleaved word v.
KECCAK_ST_INLINE void keccak_st_put(uint32_t *s, uint32_t w, uint32_t v) {
    s[w] = keccak_ror32(v, KECCAK_ROT(w));
}

KECCAK_ST_INLINE uint32_t keccak_st_get(const uint32_t *s, uint32_t w) {
    return keccak_ror32(s[w], 32u - KECCAK_ROT(w));
}

// Word ws of the state `from` becomes word wd of the state `to` (one rotation).
KECCAK_ST_INLINE void keccak_st_move(uint32_t *to, uint32_t wd, const uint32_t *from, uint32_t ws) {
    to[wd] = keccak_ror32(from[ws], KECCAK_ROT(wd) + 32u - KECCAK_ROT(ws));
}

KECCAK_ST_INLINE void keccak_st_lane_set(uint32_t *s, uint32_t lane, uint32_t lo, uint32_t hi) {
    uint32_t a = keccak_unzip32(lo), b = keccak_unzip32(hi);
    keccak_st_put(s, 2 * lane, (a & 0xFFFFu) | (b << 16));
    keccak_st_put(s, 2 * lane + 1, (a >> 16) | (b & 0xFFFF0000u));
}

#else
#define KECCAK_INTERLEAVED 0
#define KECCAK_V3          0

static inline void keccak_lane_set_lo(uint32_t *s, uint32_t lane, uint32_t lo) {
    s[2 * lane] = lo;
}

static inline void keccak_lane_set_hi(uint32_t *s, uint32_t lane, uint32_t hi) {
    s[2 * lane + 1] = hi;
}

static inline void keccak_lane_set(uint32_t *s, uint32_t lane, uint32_t lo, uint32_t hi) {
    s[2 * lane] = lo;
    s[2 * lane + 1] = hi;
}

static inline uint32_t keccak_lane_get_lo(const uint32_t *s, uint32_t lane) {
    return s[2 * lane];
}

static inline uint32_t keccak_lane_get_hi(const uint32_t *s, uint32_t lane) {
    return s[2 * lane + 1];
}

static inline uint32_t keccak_get_byte(const uint32_t *s, uint32_t i) {
    return (s[i / 4] >> (8 * (i % 4))) & 0xFFu;
}

// A state in the permutation's representation: here the plain lanes.
static inline void keccak_st_put(uint32_t *s, uint32_t w, uint32_t v) {
    s[w] = v;
}

static inline uint32_t keccak_st_get(const uint32_t *s, uint32_t w) {
    return s[w];
}

static inline void keccak_st_move(uint32_t *to, uint32_t wd, const uint32_t *from, uint32_t ws) {
    to[wd] = from[ws];
}

#define keccak_st_lane_set keccak_lane_set

#endif
