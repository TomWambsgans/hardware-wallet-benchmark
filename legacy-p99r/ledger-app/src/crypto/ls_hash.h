#pragma once

// The hashes of leanSPHINCS (one-layer family, ls_params.h), on Keccak-256 (keccak.h: Ethereum's
// padding 0x01 .. 0x80, rate 136 bytes), with exactly the input bytes of the Rust oracle
// (leanVM worktree ls-p99a, crates/signatures/src/lean_sphincs/hash.rs; "hash.rs:NN" below is a
// line of that file).
//
//   F, H, T_l :  Trunc_16(Keccak-256(PK.seed | ADRS | M))                 hash.rs:88  th
//   PRF       :  the same with M = SK.seed (32 bytes)                     hash.rs:98  prf
//   Enc       :  Trunc_16(Keccak-256(PK.seed | ADRS_enc | M | BE32(c)))   wots.rs:69-79
//   H_msg     :  Keccak-256(R | PK.seed | PK.root | M | BE32(0))[0..m)    hash.rs:134 h_msg
//   PRF_msg   :  Trunc_16(Keccak-256(SK.prf | opt_rand | M'))             hash.rs:120 prf_msg
//
// On the device, call keccak_setup() (keccak.h) once at startup before anything here: the
// assembly reads its round constants from RAM.
//
// Every function takes and returns plain byte strings of the stated length, at any alignment.
// An output may be the same buffer as an input (inputs are copied to a block first).
// Nothing here allocates; the largest objects are ls_keccak_t (340 bytes, in the caller's
// frame) and one 200-byte state.

#include <stdint.h>

#include "ls_params.h"

// Keccak-f[1600] permutations done by this module since the caller last reset it. Tests and
// benchmarks read it and set it to 0; nothing else depends on it.
extern uint32_t g_ls_permutations;

// ---- Wiping (added for the review fixes; no existing function changed) ----
// Zeroes n bytes through a volatile pointer: the compiler cannot drop it as a dead store.
void ls_wipe(void *p, uint32_t n);
// Zeroes LS_SCRUB_BYTES of the stack below the caller's frame, where the frames of the functions
// it has just called lay (C locals and the assembly's Keccak state alike). Call it from a
// function whose callees handled secrets, after they returned.
#ifndef LS_SCRUB_BYTES
#define LS_SCRUB_BYTES 3072u
#endif
void ls_stack_scrub(void);

// ---- ADRS (FIPS 205 section 4.2; hash.rs:18-78) ----
// 32 bytes, eight big-endian words: layer (bytes 0..4), tree (4..16), type (16..20), then three
// words whose meaning the type gives. The family has ONE layer and one tree, so the layer and
// tree words are always zero and only the last four words are kept here.
#define LS_ADRS_WOTS_HASH  0u  // a chain step: key pair, chain, position the step leaves
#define LS_ADRS_WOTS_PK    1u  // T_v over a one-time key's chain ends: key pair
#define LS_ADRS_TREE       2u  // an XMSS node: tree height, tree index (key pair 0)
#define LS_ADRS_FORS_TREE  3u  // a FORS leaf or node: key pair, tree height, tree index
#define LS_ADRS_FORS_ROOTS 4u  // T_k over the FORS roots: key pair
#define LS_ADRS_WOTS_PRF   5u  // a chain's secret start: key pair, chain
#define LS_ADRS_FORS_PRF   6u  // a FORS leaf's secret: key pair, tree index
#define LS_ADRS_WOTS_ENC   7u  // WOTS+C's encoding hash: key pair
// Type 8 (PRUNED_NODE) is the Rust test signer's; the device's signer defines its own (SPEC.md).

typedef struct {
    uint32_t type;      // ADRS bytes 16..20
    uint32_t key_pair;  // ADRS bytes 20..24: the leaf index of the one-time key or FORS instance
    uint32_t word2;     // ADRS bytes 24..28: chain address, or tree height
    uint32_t word3;     // ADRS bytes 28..32: hash address, or tree index
} ls_adrs_t;

// The 32 address bytes of a.
void ls_adrs_bytes(uint8_t out[LS_ADRS_BYTES], const ls_adrs_t *a);

// ---- Streaming Keccak-256 over bytes ----
typedef struct {
    uint32_t state[50];                    // the sponge, in keccak.h's representation
    uint32_t buf[LS_KECCAK_RATE / 4];      // pending input bytes (word-aligned storage)
    uint32_t buf_len;                      // how many, 0..135
} ls_keccak_t;

void ls_keccak_init(ls_keccak_t *c);
void ls_keccak_update(ls_keccak_t *c, const uint8_t *in, uint32_t len);
// Pads, permutes and writes the 32-byte digest. The context is consumed.
void ls_keccak_final(ls_keccak_t *c, uint8_t out[32]);

// ---- The tweaked hash th (hash.rs:88) ----
// F: one value in. 64 bytes hashed, one permutation.
void ls_th16(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t in[LS_N]);

// F iterated along a WOTS chain (wots.rs:55-62): `steps` times, value = F(ADRS with hash address
// start, start + 1, ...; value). adrs gives the type, key pair and chain; its word3 is ignored.
void ls_th16_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, uint32_t start,
                   uint32_t steps);

// The same chain; returns the number of steps actually executed, counted next to each hash call
// (the device's fault check sums these, SPEC 4.4 check 1). ls_th16_chain is this without the count.
uint32_t ls_th16_chain_walked(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs,
                              uint32_t start, uint32_t steps);

// H: two values in (left | right). 80 bytes hashed, one permutation.
void ls_th32(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t left[LS_N],
             const uint8_t right[LS_N]);

// T_l: any number of values in, streamed. begin absorbs PK.seed | ADRS; feed the values with
// ls_keccak_update; end writes the truncated digest.
void ls_th_begin(ls_keccak_t *c, const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs);
void ls_th_end(ls_keccak_t *c, uint8_t out[LS_N]);

// PRF(PK.seed, SK.seed, ADRS) = th(PK.seed, ADRS, SK.seed) (hash.rs:98). 80 bytes, one permutation.
void ls_prf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES],
            const ls_adrs_t *adrs);

// ---- WOTS+C's encoding hash (wots.rs:69-79) ----
// The 68-byte block PK.seed | ADRS_enc(key pair) | M | BE32(counter), prepared once per
// (key, message) so that a counter trial costs one word write and one permutation.
typedef struct {
    uint32_t block[17];
} ls_enc_t;

void ls_enc_init(ls_enc_t *e, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N]);
void ls_enc_hash(uint8_t out[LS_N], ls_enc_t *e, uint32_t counter);

// ---- The message digest (hash.rs:134) ----
// The first LS_DIGEST_BYTES bytes of Keccak-256(R | PK.seed | PK.root | M | BE32(0)); the
// message goes in unframed. 84 bytes, one permutation.
void ls_h_msg(uint8_t digest[LS_DIGEST_BYTES], const uint8_t r[LS_N], const uint8_t pk_seed[LS_N],
              const uint8_t pk_root[LS_N], const uint8_t msg[LS_MSG_BYTES]);

// ---- The reference signer's derivations (the verifier never computes these) ----
// PRF_msg (hash.rs:120): Trunc_16(Keccak-256(SK.prf | opt_rand | 0x00 | 11 | "leanSPHINCS" | M)).
void ls_prf_msg(uint8_t r[LS_N], const uint8_t sk_prf[LS_SEED_BYTES], const uint8_t opt_rand[LS_N],
                const uint8_t msg[LS_MSG_BYTES]);

// expand_key (hash.rs:155): PK.seed = Trunc_16(H("leanSPHINCS" | SK.seed | 0x00)) and
// SK.prf = H("leanSPHINCS" | SK.seed | 0x01). The device's key derivation (seed separation,
// SPEC.md) replaces this; it is here so that tests can replay the Rust signer.
void ls_ref_expand_key(uint8_t pk_seed[LS_N], uint8_t sk_prf[LS_SEED_BYTES], const uint8_t sk_seed[LS_SEED_BYTES]);
