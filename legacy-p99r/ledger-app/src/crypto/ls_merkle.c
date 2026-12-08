#include <string.h>

#include "ls_hash.h"
#include "ls_merkle.h"

void ls_merkle_node(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], uint32_t height, uint32_t index,
                    const uint8_t left[LS_N], const uint8_t right[LS_N]) {
    // scheme.rs:262-268: key.tree_adrs().with_type(TREE).with_tree_height(z).with_tree_index(j);
    // with_type clears the key pair word.
    const ls_adrs_t adrs = {LS_ADRS_TREE, 0, height, index};
    ls_th32(out, pk_seed, &adrs, left, right);
}

void ls_merkle_root_from_path(uint8_t root[LS_N], const uint8_t pk_seed[LS_N], uint32_t leaf_index,
                              const uint8_t leaf[LS_N], const uint8_t *path, uint32_t height) {
    uint8_t node[LS_N];
    memcpy(node, leaf, LS_N);
    for (uint32_t z = 0; z < height; z++) {
        const uint8_t *sibling = path + z * LS_N;
        // lib.rs:34-43 (path_fold): bit z of the index says whether the node is the right
        // child; the parent is node (index >> (z + 1)) at height z + 1.
        uint32_t is_right = (leaf_index >> z) & 1;
        uint32_t parent = (z + 1 < 32) ? (leaf_index >> (z + 1)) : 0;
        if (is_right) {
            ls_merkle_node(node, pk_seed, z + 1, parent, sibling, node);
        } else {
            ls_merkle_node(node, pk_seed, z + 1, parent, node, sibling);
        }
    }
    memcpy(root, node, LS_N);
}
