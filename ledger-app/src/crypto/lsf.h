#pragma once

// leanSphincs, the final parameter set (lean-sphincs 3219d4a, parameters.tex; the reference is
// evm/gen.py's Scheme, copied as tests/signer/ref.py): hash and scheme primitives, the verifier,
// and the resumable signer of a hardware wallet that keeps the first 2^9 leaves of the top layer.
//
//   n = 18 bytes; hypertree of 3 layers, heights 6, 6, 22 (bottom first), h = 34;
//   FORS 18 trees of height 9; WOTS+C 36 chains of 16 (4-bit digits), target sum 340, 4-byte counter;
//   Th(P, ADRS, x) = Keccak-256(P || ADRS || x)[0..18), FIPS 205's 32-byte address;
//   secrets: SHAKE256(P || ADRS || SK.seed), 7 secrets of 18 bytes per call;
//   signature 5,826 bytes, public key P || root, 36 bytes, message 36 bytes.
//
// No SDK dependency and no malloc. Every hash goes through keccak.h's permutation (the assembly
// on the device); g_lsf_perms counts the permutations.

#include <stdbool.h>
#include <stdint.h>

#define LSF_N          18u
#define LSF_SEED_BYTES 32u
#define LSF_PRF_BYTES  32u
#define LSF_MSG_BYTES  36u
#define LSF_PK_BYTES   (2u * LSF_N)
#define LSF_LAYERS     3u
#define LSF_H0         6u   // bottom layer
#define LSF_H1         6u   // middle layer
#define LSF_HTOP       22u  // top layer
#define LSF_H          (LSF_H0 + LSF_H1 + LSF_HTOP)
#define LSF_K          18u
#define LSF_A          9u
#define LSF_V          36u
#define LSF_CHAIN      16u
#define LSF_T          340u
#define LSF_PER        7u   // secrets per derivation
#define LSF_KEPT_B     9u   // the kept subtree of the top layer: leaves 0 .. 2^9 - 1
#define LSF_KEPT       (1u << LSF_KEPT_B)
#ifndef LSF_LIFETIME
#define LSF_LIFETIME   715800u  // scripts/scheme.py LIMITS[reach(9) = 21]: signatures per key, proved at 143 bits
#endif

#define LSF_FORS_BYTES   (LSF_K * (LSF_A + 1u) * LSF_N)        // 3,240
#define LSF_LAYER_BYTES(h) (4u + LSF_V * LSF_N + (h) * LSF_N)
#define LSF_SIG_BYTES    (LSF_N + LSF_FORS_BYTES + LSF_LAYER_BYTES(LSF_H0) + LSF_LAYER_BYTES(LSF_H1) + LSF_LAYER_BYTES(LSF_HTOP))
#define LSF_OFF_FORS     LSF_N
#define LSF_OFF_LAYER0   (LSF_OFF_FORS + LSF_FORS_BYTES)
#define LSF_OFF_LAYER1   (LSF_OFF_LAYER0 + LSF_LAYER_BYTES(LSF_H0))
#define LSF_OFF_LAYER2   (LSF_OFF_LAYER1 + LSF_LAYER_BYTES(LSF_H1))

#define LSF_STATIC_ASSERT(cond, name) typedef char lsf_static_assert_##name[(cond) ? 1 : -1]
LSF_STATIC_ASSERT(LSF_SIG_BYTES == 5826u, signature_is_5826_bytes);

// Address types (evm/gen.py).
enum {
    LSF_WOTS_HASH = 0,
    LSF_WOTS_PK = 1,
    LSF_TREE = 2,
    LSF_FORS_TREE = 3,
    LSF_FORS_ROOTS = 4,
    LSF_WOTS_PRF = 5,
    LSF_FORS_PRF = 6,
    LSF_WOTS_ENC = 7,
    LSF_SURROGATE = 11,
    LSF_KEYGEN = 12,
};

extern uint32_t g_lsf_perms;

// The secrets and public values of a key.
typedef struct {
    uint8_t seed[LSF_SEED_BYTES];
    uint8_t P[LSF_N];
    uint8_t prf[LSF_PRF_BYTES];
    uint8_t root[LSF_N];
} lsf_key_t;

// A one-block hash whose first 40 bytes are fixed: P (18) and the address's layer, tree, type and
// the two high bytes of its key-pair word. The state holds them and the final padding bit; a call
// XORs bytes 40 .. into it, permutes from it and clears them again.
typedef struct {
    uint32_t s[50];
} lsf_tpl_t;

void lsf_tpl_init(lsf_tpl_t *t, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type);

// One permutation: bytes 40 .. 40 + tail_len of the block are `tail`, then the padding byte `pad`
// (0x01 Keccak-256, 0x1F SHAKE256), tail_len + 41 <= 136. Writes the first out_words (even) words
// of output, as bytes, to out.
void lsf_tpl_call(lsf_tpl_t *t, const uint8_t *tail, uint32_t tail_len, uint8_t pad, uint8_t *out, uint32_t out_words);

// An incremental Keccak sponge (rate 136) for the long inputs: one-time public keys, FORS roots,
// the randomizer and the digest.
typedef struct {
    uint32_t s[50];
    uint32_t blk[34];
    uint32_t used;
} lsf_sponge_t;

void lsf_sponge_init(lsf_sponge_t *c);
void lsf_sponge_absorb(lsf_sponge_t *c, const uint8_t *in, uint32_t len);
// Pads (pad: 0x01 or 0x1F), permutes and writes out_len <= 136 bytes.
void lsf_sponge_final(lsf_sponge_t *c, uint8_t pad, uint8_t *out, uint32_t out_len);

void lsf_adrs(uint8_t out[32], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair, uint32_t word2,
              uint32_t word3);

// ---- Scheme pieces (each the same as evm/gen.py's) ----

// P and SK.prf from the seed.
void lsf_keys(lsf_key_t *k, const uint8_t seed[LSF_SEED_BYTES]);

// One derivation call: 7 secrets for (keypair, word2, word3) under t_prf, the template of
// (layer, tree, LSF_WOTS_PRF or LSF_FORS_PRF): SHAKE256(P || ADRS || SK.seed), 126 bytes.
void lsf_prf7(lsf_tpl_t *t_prf, const uint8_t seed[LSF_SEED_BYTES], uint32_t keypair, uint32_t word2, uint32_t word3,
              uint8_t out[7 * LSF_N]);

// A tweakable hash of one block: Th(P, ADRS(t's layer, tree, type, keypair, word2, word3), x),
// x_len <= 46.
void lsf_th(lsf_tpl_t *t, uint32_t keypair, uint32_t word2, uint32_t word3, const uint8_t *x, uint32_t x_len,
            uint8_t out[LSF_N]);

// The digits of a WOTS+C encoding hash (its first 18 bytes), most significant first; returns their sum.
uint32_t lsf_digits(const uint8_t h[LSF_N], uint8_t x[LSF_V]);

// value <- `steps` chain steps from position `start` of chain i of the one-time key `leaf`.
// t is the template of (layer, tree, LSF_WOTS_HASH).
void lsf_chain(lsf_tpl_t *t, uint32_t leaf, uint32_t i, uint32_t start, uint32_t steps, uint8_t value[LSF_N]);

// The WOTS+C public key (leaf) of (layer, tree, leaf). If x is not NULL, the chain values at
// positions x[i] are also written to chains (36 x 18 bytes): the one-time signature of x.
void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,
                   uint8_t out[LSF_N]);

// The least counter, from *counter on, whose encoding of msg has digit sum T: at most `limit`
// attempts. Returns true with the digits in x and *counter the counter found; false if the limit
// was reached, *counter then being the next counter to try.
bool lsf_wots_counter(const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t msg[LSF_N],
                      uint32_t *counter, uint32_t limit, uint8_t x[LSF_V]);

// The surrogate node of the top layer at `level` (9 .. 21): Th(P, ADRS(0, 0, SURROGATE, 0, level), SK.seed).
void lsf_surrogate(const lsf_key_t *k, uint32_t level, uint8_t out[LSF_N]);

// A Merkle tree built leaf by leaf (a stack of at most height + 1 nodes), which collects the
// authentication path of one leaf. The node hash is Th(P, ADRS(t's layer, tree, type, keypair,
// level, (base << (height - level)) + index)) over left || right: base 0 for the hypertree's
// trees (keypair 0), c for FORS tree c.
typedef struct {
    uint8_t  node[10][LSF_N];
    uint8_t  level[10];
    uint32_t sp;
    uint32_t next;     // the next leaf to push
    uint32_t target;   // the leaf whose path is collected
    uint32_t height;
    uint32_t keypair;
    uint32_t base;
} lsf_treehash_t;

void lsf_treehash_init(lsf_treehash_t *th, uint32_t height, uint32_t target, uint32_t keypair, uint32_t base);
// Pushes leaf th->next; siblings of the target's path go to path[level * 18]. When the last leaf
// is pushed, the root is th->node[0].
void lsf_treehash_push(lsf_treehash_t *th, lsf_tpl_t *t_node, const uint8_t leaf[LSF_N], uint8_t *path);

// The randomizer walk: base and step from PRF_msg(SK.prf, P, m). R is 18 bytes little-endian.
void lsf_rand_init(const lsf_key_t *k, const uint8_t m[LSF_MSG_BYTES], uint8_t R0[LSF_N], uint8_t step[LSF_N]);
void lsf_rand_next(uint8_t R[LSF_N], const uint8_t step[LSF_N]);

// The digest of (P, root, m, R): its tree-leaf index (34 bits) and the 18 FORS leaves. A context
// holds the fixed part of the digest's block, so that a grinding attempt is one permutation.
typedef struct {
    lsf_tpl_t t;
    uint8_t   P6[6];  // P's first 6 bytes, which share the attempt's words with R
} lsf_digest_t;
void lsf_digest_init(lsf_digest_t *d, const uint8_t P[LSF_N], const uint8_t root[LSF_N], const uint8_t m[LSF_MSG_BYTES]);
void lsf_digest(lsf_digest_t *d, const uint8_t R[LSF_N], uint64_t *idx, uint16_t leaves[LSF_K]);

// The verifier: true if sig is a signature of m under pk (P || root).
bool lsf_verify(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES]);

// The same, and what the verifier itself derived from the signature: its index (34 bits) and the
// value its top one-time key signs (the root of the middle tree, recomputed from the signature's
// lower layers). The signer records and compares these, not its own working values (lsf_dev.h).
bool lsf_verify_top(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES],
                    uint64_t *idx_out, uint8_t top_msg[LSF_N]);

void lsf_wipe(void *p, uint32_t len);

// The stack the library uses is under 3.4 KB (dist/budget-*.txt); lsf_stack_scrub zeroes 3 KB
// below its caller's frame, which lsf_dev's entry points call last.
#define LSF_SCRUB_BYTES 3072u
void lsf_stack_scrub(void);
