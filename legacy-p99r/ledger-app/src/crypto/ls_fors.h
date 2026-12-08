#pragma once

// FORS, the few-time signature (plain FORS, FIPS 205 section 8): LS_K trees of height LS_A. The
// message digest picks one leaf per tree; the signature gives that leaf's secret and its
// authentication path (LS_FORS_OPENING_BYTES per tree, trees in order); the FORS public key is
// T_k over the LS_K roots. Oracle: crates/signatures/src/lean_sphincs/fors.rs ("fors.rs:NN").
//
// key_pair is the leaf index idx of the XMSS tree whose one-time key signs this FORS instance.
// `tree` is 0 .. LS_K - 1 and `leaf` is 0 .. 2^LS_A - 1.
//
// Signing is resumable per tree: ls_fors_sign_tree does one tree (2^LS_A secrets, 2^LS_A leaf
// hashes, 2^LS_A - 1 node hashes) and the caller keeps only the tree number and the running
// ls_fors_pk_t between calls.

#include <stdint.h>

#include "ls_hash.h"
#include "ls_hash_fast.h"
#include "ls_params.h"

// How a signer supplies the secret of leaf `leaf` of tree `tree` of the instance being used:
// it writes LS_N bytes to out. ctx is passed through unchanged. The reference derivation is
// ls_prf(PK.seed, SK.seed, {LS_ADRS_FORS_PRF, key_pair, 0, (tree << LS_A) + leaf}) (fors.rs:41-44).
typedef void (*ls_fors_secret_fn)(void *ctx, uint32_t tree, uint32_t leaf, uint8_t out[LS_N]);

// fors_leaf (fors.rs:47): the leaf hash F of a secret. One permutation.
void ls_fors_leaf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree, uint32_t leaf,
                  const uint8_t secret[LS_N]);

// fors_node (fors.rs:52): node `index` at height `height` (1 .. LS_A) of tree `tree`, from its
// two children. One permutation. out may be left or right.
void ls_fors_node(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree,
                  uint32_t height, uint32_t index, const uint8_t left[LS_N], const uint8_t right[LS_N]);

// Treehash of one whole tree: its root and, captured on the way, the secret of leaf `leaf`
// (LS_N bytes) and its authentication path (LS_A * LS_N bytes, the sibling at height 0 first).
// Memory: LS_A pending nodes (LS_A * LS_N bytes of stack). Each leaf's secret is asked for once.
// Costs 2^LS_A secret callbacks and 2^(LS_A + 1) - 1 permutations.
void ls_fors_treehash(uint8_t root[LS_N], uint8_t leaf_secret[LS_N], uint8_t *path, const uint8_t pk_seed[LS_N],
                      uint32_t key_pair, uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret, void *ctx);

// Signs with one tree (fors.rs:65-81, one iteration): the treehash, writing the opening of leaf
// `leaf` (secret | path, LS_FORS_OPENING_BYTES) and the tree's root.
void ls_fors_sign_tree(uint8_t *opening, uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                       uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret, void *ctx);

// The same with the secrets supplied in the hash state's representation (ls_hash_fast.h): no
// byte conversion between the PRF and the leaf hash. Only with LS_HASH_FAST.
typedef void (*ls_fors_secret_val_fn)(void *ctx, uint32_t tree, uint32_t leaf, ls_val_t *out);
void ls_fors_sign_tree_v(uint8_t *opening, uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         uint32_t tree, uint32_t leaf, ls_fors_secret_val_fn secret, void *ctx);

// The root one tree's opening reaches (fors.rs:96-100). Costs 1 + LS_A permutations.
void ls_fors_root_from_opening(uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree,
                               uint32_t leaf, const uint8_t *opening);

// fors_key (fors.rs:57): the roots' compression T_k, streamed: begin, add the LS_K roots in
// tree order, end. Costs LS_PERMS_FORS_PK permutations in all.
typedef struct {
    ls_keccak_t hash;
} ls_fors_pk_t;

void ls_fors_pk_begin(ls_fors_pk_t *p, const uint8_t pk_seed[LS_N], uint32_t key_pair);
void ls_fors_pk_add_root(ls_fors_pk_t *p, const uint8_t root[LS_N]);
void ls_fors_pk_end(ls_fors_pk_t *p, uint8_t fors_pk[LS_N]);

// fors_recover (fors.rs:88): the FORS public key a signature reaches. leaves are the LS_K leaf
// numbers the digest picks; fors_sig is LS_FORS_SIG_BYTES.
void ls_fors_pk_from_sig(uint8_t fors_pk[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint16_t leaves[LS_K], const uint8_t *fors_sig);
