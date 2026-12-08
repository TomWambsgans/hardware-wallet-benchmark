#include <string.h>

#include "ls_fors.h"
#include "ls_hash_fast.h"

// fors.rs:34-38 (fors_node_adrs): the tree index counts across the trees of the instance, so
// node `index` at height `height` of tree `tree` is number (tree << (LS_A - height)) + index.
static ls_adrs_t fors_node_adrs(uint32_t key_pair, uint32_t tree, uint32_t height, uint32_t index) {
    ls_adrs_t adrs = {LS_ADRS_FORS_TREE, key_pair, height, 0};
    adrs.word3 = (tree << (LS_A - height)) + index;
    return adrs;
}

void ls_fors_leaf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree, uint32_t leaf,
                  const uint8_t secret[LS_N]) {
    const ls_adrs_t adrs = fors_node_adrs(key_pair, tree, 0, leaf);
    ls_th16(out, pk_seed, &adrs, secret);
}

void ls_fors_node(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree,
                  uint32_t height, uint32_t index, const uint8_t left[LS_N], const uint8_t right[LS_N]) {
    const ls_adrs_t adrs = fors_node_adrs(key_pair, tree, height, index);
    ls_th32(out, pk_seed, &adrs, left, right);
}

#if LS_HASH_FAST
// The same walk on one prepared input state: the nodes stay in the state's representation
// (ls_val_t) and become bytes only where they enter the signature (the path, the root).
static void treehash(uint8_t root[LS_N], uint8_t leaf_secret[LS_N], uint8_t *path, const uint8_t pk_seed[LS_N],
                     uint32_t key_pair, uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret,
                     ls_fors_secret_val_fn secret_v, void *ctx) {
    ls_th_t   t;
    ls_val_t  pending[LS_A];
    ls_val_t  node;
    uint8_t   sec[LS_N] = {0};
    ls_adrs_t adrs = {LS_ADRS_FORS_TREE, key_pair, 0, 0};

    ls_th_init(&t, pk_seed);
    for (uint32_t i = 0; i < (1u << LS_A); i++) {
        uint32_t height = 0;
        uint32_t index = i;
        if (secret_v != NULL) {
            secret_v(ctx, tree, i, &node);
        } else {
            secret(ctx, tree, i, sec);
            ls_val_from_bytes(&node, sec);
        }
        if (i == leaf) {
            ls_val_to_bytes(leaf_secret, &node);
        }
        adrs.word2 = 0;
        adrs.word3 = (tree << LS_A) + i;
        ls_th_f(&node, &t, &adrs, &node);
        while (height < LS_A) {
            if (index == ((leaf >> height) ^ 1u)) {
                ls_val_to_bytes(path + height * LS_N, &node);
            }
            if ((index & 1u) == 0) {
                pending[height] = node;
                break;
            }
            adrs.word2 = height + 1;
            adrs.word3 = (tree << (LS_A - height - 1)) + (index >> 1);
            ls_th_h(&node, &t, &adrs, &pending[height], &node);
            height++;
            index >>= 1;
        }
    }
    ls_val_to_bytes(root, &node);
    ls_th_wipe(&t);  // the leaf secrets went through it
    memset(pending, 0, sizeof(pending));
    ls_wipe(sec, sizeof(sec));  // a FORS secret (byte-form callback); volatile stores, as the review fixes
}

void ls_fors_treehash(uint8_t root[LS_N], uint8_t leaf_secret[LS_N], uint8_t *path, const uint8_t pk_seed[LS_N],
                      uint32_t key_pair, uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret, void *ctx) {
    treehash(root, leaf_secret, path, pk_seed, key_pair, tree, leaf, secret, NULL, ctx);
}

void ls_fors_sign_tree_v(uint8_t *opening, uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         uint32_t tree, uint32_t leaf, ls_fors_secret_val_fn secret, void *ctx) {
    treehash(root, opening, opening + LS_N, pk_seed, key_pair, tree, leaf, NULL, secret, ctx);
}
#else
void ls_fors_treehash(uint8_t root[LS_N], uint8_t leaf_secret[LS_N], uint8_t *path, const uint8_t pk_seed[LS_N],
                      uint32_t key_pair, uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret, void *ctx) {
    // pending[z] is the left child at height z that waits for its right sibling.
    uint8_t pending[LS_A][LS_N];
    uint8_t node[LS_N];

    for (uint32_t i = 0; i < (1u << LS_A); i++) {
        // Leaf i: the secret, then F (fors.rs:66-70).
        uint32_t height = 0;
        uint32_t index = i;
        secret(ctx, tree, i, node);
        if (i == leaf) {
            // fors.rs:77: the picked leaf's secret is what the signature reveals.
            memcpy(leaf_secret, node, LS_N);
        }
        ls_fors_leaf(node, pk_seed, key_pair, tree, i, node);

        // Carry upwards: while the node is a right child, hash it with its pending left sibling.
        // The loop ends at a left child (stored) or at the root (height LS_A, index 0).
        while (height < LS_A) {
            // fors.rs:78: the path holds, at each height, the sibling of the leaf's ancestor.
            if (index == ((leaf >> height) ^ 1u)) {
                memcpy(path + height * LS_N, node, LS_N);
            }
            if ((index & 1u) == 0) {
                memcpy(pending[height], node, LS_N);
                break;
            }
            ls_fors_node(node, pk_seed, key_pair, tree, height + 1, index >> 1, pending[height], node);
            height++;
            index >>= 1;
        }
    }
    // After the last leaf the carry ran to the top: node is the root.
    memcpy(root, node, LS_N);
    memset(pending, 0, sizeof(pending));
}
#endif

void ls_fors_sign_tree(uint8_t *opening, uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                       uint32_t tree, uint32_t leaf, ls_fors_secret_fn secret, void *ctx) {
    // fors.rs:76-79: the picked leaf's secret, then its path.
    ls_fors_treehash(root, opening, opening + LS_N, pk_seed, key_pair, tree, leaf, secret, ctx);
}

#if LS_HASH_FAST
void ls_fors_root_from_opening(uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree,
                               uint32_t leaf, const uint8_t *opening) {
    const uint8_t *path = opening + LS_N;
    ls_th_t        t;
    ls_val_t       node, sibling;
    ls_adrs_t      adrs = {LS_ADRS_FORS_TREE, key_pair, 0, (tree << LS_A) + leaf};
    ls_th_init(&t, pk_seed);
    ls_val_from_bytes(&node, opening);
    ls_th_f(&node, &t, &adrs, &node);
    for (uint32_t z = 0; z < LS_A; z++) {
        ls_val_from_bytes(&sibling, path + z * LS_N);
        adrs.word2 = z + 1;
        adrs.word3 = (tree << (LS_A - z - 1)) + (leaf >> (z + 1));
        if ((leaf >> z) & 1u) {
            ls_th_h(&node, &t, &adrs, &sibling, &node);
        } else {
            ls_th_h(&node, &t, &adrs, &node, &sibling);
        }
    }
    ls_val_to_bytes(root, &node);
}
#else
void ls_fors_root_from_opening(uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t tree,
                               uint32_t leaf, const uint8_t *opening) {
    const uint8_t *path = opening + LS_N;
    uint8_t        node[LS_N];
    ls_fors_leaf(node, pk_seed, key_pair, tree, leaf, opening);
    for (uint32_t z = 0; z < LS_A; z++) {
        const uint8_t *sibling = path + z * LS_N;
        // lib.rs:34-43 (path_fold): bit z of the leaf says whether the node is the right child.
        if ((leaf >> z) & 1u) {
            ls_fors_node(node, pk_seed, key_pair, tree, z + 1, leaf >> (z + 1), sibling, node);
        } else {
            ls_fors_node(node, pk_seed, key_pair, tree, z + 1, leaf >> (z + 1), node, sibling);
        }
    }
    memcpy(root, node, LS_N);
}
#endif

void ls_fors_pk_begin(ls_fors_pk_t *p, const uint8_t pk_seed[LS_N], uint32_t key_pair) {
    const ls_adrs_t adrs = {LS_ADRS_FORS_ROOTS, key_pair, 0, 0};  // fors.rs:58: fors_adrs(idx, FORS_ROOTS)
    ls_th_begin(&p->hash, pk_seed, &adrs);
}

void ls_fors_pk_add_root(ls_fors_pk_t *p, const uint8_t root[LS_N]) {
    ls_keccak_update(&p->hash, root, LS_N);
}

void ls_fors_pk_end(ls_fors_pk_t *p, uint8_t fors_pk[LS_N]) {
    ls_th_end(&p->hash, fors_pk);
}

void ls_fors_pk_from_sig(uint8_t fors_pk[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint16_t leaves[LS_K], const uint8_t *fors_sig) {
    ls_fors_pk_t p;
    uint8_t      root[LS_N];
    ls_fors_pk_begin(&p, pk_seed, key_pair);
    for (uint32_t tree = 0; tree < LS_K; tree++) {
        ls_fors_root_from_opening(root, pk_seed, key_pair, tree, leaves[tree], fors_sig + tree * LS_FORS_OPENING_BYTES);
        ls_fors_pk_add_root(&p, root);
    }
    ls_fors_pk_end(&p, fors_pk);
}
