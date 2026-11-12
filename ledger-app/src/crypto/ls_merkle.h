#pragma once

// The XMSS tree over the one-time public keys: its node hash and the root a leaf and its
// authentication path reach. Oracle: crates/signatures/src/lean_sphincs/scheme.rs (node, line
// 262; tree_fold, line 403) and crates/signatures/src/lib.rs (path_fold, line 27).
//
// Building the tree (which leaves exist, what stands in for the others) is the signer's
// business and is not here.

#include <stdint.h>

#include "ls_params.h"

// Node `index` at height `height` (1 .. LS_H; the leaves are height 0) from its two children:
// H(PK.seed, ADRS{TREE, key pair 0, height, index}, left | right). One permutation.
// out may be left or right.
void ls_merkle_node(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t height, uint32_t index,
                    const uint8_t left[LS_N], const uint8_t right[LS_N]);

// The root reached from leaf number leaf_index with value leaf, along path (height * LS_N
// bytes, the sibling at height 0 first). The caller keeps leaf_index below 2^height (ls_verify
// masks it). Costs `height` permutations. root may be the same buffer as leaf.
void ls_merkle_root_from_path(uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t leaf_index,
                              const uint8_t leaf[LS_N], const uint8_t *path, uint32_t height);
