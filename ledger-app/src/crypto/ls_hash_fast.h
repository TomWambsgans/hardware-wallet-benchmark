#pragma once

// Single-block fast paths for the hashes of ls_hash.h (SPEC.md sections 1 and 2): the same
// results, computed on a prepared input state in the permutation's own representation
// (bit-interleaved on the device) instead of through a byte block, absorb, pad and squeeze.
//
//   - the constant part of an input (PK.seed, the address words that do not change, the
//     padding, SK.seed for PRF) is converted once into a 200-byte input state;
//   - a call rewrites only the lanes that change and permutes from that state into a
//     scratch state (keccak_permute_from: no copy of the input);
//   - 16-byte values that only feed the next hash (chain values, FORS nodes) stay in the
//     state's representation (ls_val_t) and are converted when they leave as bytes;
//   - the counter search reads the digit sum from the output lanes without converting them;
//     the randomizer grind rewrites one lane and reads the three bytes of the leaf field.
//
// LS_HASH_FAST = 1 (default): ls_hash.c's F, H, PRF, chain, Enc and H_msg use these paths,
// and ls_fors.c, ls_wots.c and ls_dev.c call the entry points below. LS_HASH_FAST = 0: those
// files use the generic code only (ls_hash.c as it was: byte block, absorb, pad, squeeze);
// this file is still compiled, so the differential tests can compare the two in one binary.
//
// Secrets: ls_prf_t holds SK.seed (as lanes); the owner wipes it with ls_prf_wipe. ls_prf_out
// and ls_prf_vals clear their scratch state and the permutation's dead stack frame before they
// return. An ls_th_t holds its last input and is wiped by whoever fed it secrets (ls_th_wipe);
// ls_tl_end wipes its context. The scratch state of F, H and a chain (the output state, in the
// dead frame of ls_th_f, ls_th_h, ls_th_chain) and the permutation's frame are left to the
// caller's stack scrub, exactly like the assembly's state on the generic path.

#include <stdint.h>

#include "keccak.h"  // KECCAK_V3: the layout of ls_th_t
#include "ls_hash.h"

#ifndef LS_HASH_FAST
#define LS_HASH_FAST 1
#endif

// A 16-byte value as two lanes in the state's representation.
typedef struct {
    uint32_t w[4];
} ls_val_t;

void ls_val_from_bytes(ls_val_t *v, const uint8_t in[LS_N]);
void ls_val_to_bytes(uint8_t out[LS_N], const ls_val_t *v);

// The input state of th for one PK.seed: PK.seed | ADRS | payload | padding. One object
// serves F, H and chains in any order.
typedef struct {
    uint32_t s[50];
    uint32_t type, key_pair, word2;  // the address words the state holds now
#if KECCAK_V3
    uint32_t u2;  // word2 as lane 5 holds it (keccak_unzip32 of its big-endian bytes): lane 5 is
                  // rewritten as two whole state words, never merged into the rotated ones
#endif
} ls_th_t;

void ls_th_init(ls_th_t *t, const uint8_t pk_seed[LS_N]);
// F (ls_th16). out may be in.
void ls_th_f(ls_val_t *out, ls_th_t *t, const ls_adrs_t *adrs, const ls_val_t *in);
// H (ls_th32). out may be left or right.
void ls_th_h(ls_val_t *out, ls_th_t *t, const ls_adrs_t *adrs, const ls_val_t *left, const ls_val_t *right);
// ls_th16_chain: adrs gives type, key pair and chain; the value never leaves the state's form.
// Returns the number of steps executed, counted next to each permutation (what a fault check
// on the walked steps should sum).
uint32_t ls_th_chain(ls_val_t *value, ls_th_t *t, const ls_adrs_t *adrs, uint32_t start, uint32_t steps);
// The state holds the last input (a FORS secret, a chain value): wipe it after secret work.
void ls_th_wipe(ls_th_t *t);

// PRF, PRF2 and PRF8 (SPEC 2.2): the sponge output of PK.seed | ADRS | SK.seed, the first out_len
// bytes (16: ls_prf; 32: Keccak-256, two secrets per call; 128: eight secrets per call; at most
// 136, one output block).
typedef ls_th_t ls_prf_t;

void ls_prf_init(ls_prf_t *p, const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES]);
void ls_prf_out(uint8_t *out, uint32_t out_len, ls_prf_t *p, const ls_adrs_t *adrs);
void ls_prf_wipe(ls_prf_t *p);
// The same output as values: n_vals = 1 (the first 16 bytes) or 2 (PRF2's two secrets).
void ls_prf_vals(ls_val_t *out, uint32_t n_vals, ls_prf_t *p, const ls_adrs_t *adrs);
// The whole output state into a state the CALLER owns and wipes (LS_PRF_STATE_WORDS words: it
// determines SK.seed). The sponge's output block is its first 136 bytes; value i (i = 0..7) of
// PRF8 (SPEC 2.2, layout 3) is words 4 i .. 4 i + 3, value 0 is PRF's, values 0 and 1 are PRF2's.
// No copy of the output and no wipe of a scratch state per call: only the permutation's dead
// frame is cleared before returning.
#define LS_PRF_STATE_WORDS 51u  // 50, rounded up to keccak_wipe's multiple of 3
void ls_prf_squeeze(uint32_t st[LS_PRF_STATE_WORDS], ls_prf_t *p, const ls_adrs_t *adrs);
static inline void ls_prf_squeezed(ls_val_t *out, const uint32_t *st, uint32_t i) {
    out->w[0] = st[4 * i];
    out->w[1] = st[4 * i + 1];
    out->w[2] = st[4 * i + 2];
    out->w[3] = st[4 * i + 3];
}

// T_l over values (ls_th_begin, ls_keccak_update per value, ls_th_end): the values are XORed
// into the sponge state as lanes, with no byte buffer. A value is two lanes; the prefix is six.
typedef struct {
    uint32_t s[50];
    uint32_t lane;  // the next lane of the rate to fill, 0..16
} ls_tl_t;

void ls_tl_begin(ls_tl_t *c, const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs);
void ls_tl_add(ls_tl_t *c, const ls_val_t *v);
// The context is consumed and wiped (T_v absorbs chain ends, which key generation derives from secrets).
void ls_tl_end(ls_tl_t *c, uint8_t out[LS_N]);

// Enc for a counter search: the input state of one (key, message), from the block that
// ls_enc_init prepared. A trial rewrites the counter's half lane, permutes into `state` and
// returns the sum of the 64 digits; ls_enc_fast_hash gives the 16 bytes of a trial's state.
typedef struct {
    uint32_t s[50];
} ls_enc_fast_t;

void     ls_enc_fast_init(ls_enc_fast_t *f, const ls_enc_t *e);
uint32_t ls_enc_fast_trial(uint32_t state[50], ls_enc_fast_t *f, uint32_t counter);
void     ls_enc_fast_hash(uint8_t out[LS_N], const uint32_t state[50]);

// H_msg for the randomizer grind: R | PK.seed | PK.root | M | BE32(0). ls_hmsg_leaf permutes
// into `state` and returns the digest's leaf field (LS_LEAF_INDEX_BYTES bytes, big-endian);
// ls_hmsg_digest gives the whole digest of that state; ls_hmsg_next adds 1 to R (big-endian,
// SPEC D7) in r and in the input state.
typedef struct {
    uint32_t s[50];
} ls_hmsg_t;

void     ls_hmsg_init(ls_hmsg_t *h, const uint8_t r[LS_N], const uint8_t pk_seed[LS_N], const uint8_t pk_root[LS_N],
                      const uint8_t msg[LS_MSG_BYTES]);
uint32_t ls_hmsg_leaf(uint32_t state[50], const ls_hmsg_t *h);
void     ls_hmsg_digest(uint8_t digest[LS_DIGEST_BYTES], const uint32_t state[50]);
void     ls_hmsg_next(ls_hmsg_t *h, uint8_t r[LS_N]);

// What ls_hash.c's functions call when LS_HASH_FAST is 1 (same arguments, same results).
void ls_fast_th16(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t in[LS_N]);
// Returns the number of steps executed (ls_th_chain).
uint32_t ls_fast_th16_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, uint32_t start,
                            uint32_t steps);
void ls_fast_th32(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t left[LS_N],
                  const uint8_t right[LS_N]);
void ls_fast_prf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES],
                 const ls_adrs_t *adrs);
void ls_fast_enc_hash(uint8_t out[LS_N], ls_enc_t *e, uint32_t counter);
void ls_fast_h_msg(uint8_t digest[LS_DIGEST_BYTES], const uint8_t r[LS_N], const uint8_t pk_seed[LS_N],
                   const uint8_t pk_root[LS_N], const uint8_t msg[LS_MSG_BYTES]);
