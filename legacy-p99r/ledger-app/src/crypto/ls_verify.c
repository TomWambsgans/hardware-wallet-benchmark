#include <string.h>

#include "ls_fors.h"
#include "ls_hash.h"
#include "ls_merkle.h"
#include "ls_verify.h"
#include "ls_wots.h"

static uint32_t load_be32(const uint8_t *in) {
    return ((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16) | ((uint32_t) in[2] << 8) | (uint32_t) in[3];
}

void ls_digest_split(uint32_t *leaf_index, uint16_t fors_leaves[LS_K], const uint8_t digest[LS_DIGEST_BYTES]) {
    // scheme.rs:226-227: tree c's leaf is bits LS_A * c .. LS_A * c + LS_A - 1 of the digest,
    // bit p being bit (7 - p % 8) of byte p / 8.
    for (uint32_t c = 0; c < LS_K; c++) {
        uint32_t leaf = 0;
        for (uint32_t j = 0; j < LS_A; j++) {
            uint32_t p = LS_A * c + j;
            uint32_t bit = ((uint32_t) digest[p / 8] >> (7 - p % 8)) & 1u;
            leaf = (leaf << 1) | bit;
        }
        fors_leaves[c] = (uint16_t) leaf;
    }
    // scheme.rs:228-231: one layer, so no tree field; the leaf field is the digest's last
    // LS_LEAF_INDEX_BYTES bytes as a big-endian integer, cut to its low LS_H bits.
    uint32_t index = 0;
    for (uint32_t i = LS_MD_BYTES; i < LS_DIGEST_BYTES; i++) {
        index = (index << 8) | digest[i];
    }
    *leaf_index = index & LS_LEAF_INDEX_MASK;
}

// True if a and b (LS_N bytes) are equal. Both are public; the loop has no early exit anyway.
static bool equal_n(const uint8_t a[LS_N], const uint8_t b[LS_N]) {
    uint8_t diff = 0;
    for (uint32_t i = 0; i < LS_N; i++) {
        diff |= (uint8_t) (a[i] ^ b[i]);
    }
    return diff == 0;
}

// scheme.rs:416-436, one layer. Returns the reason; *leaf_index is set in every case.
static ls_verify_reason_t verify_steps(const uint8_t pk[LS_PK_BYTES], const uint8_t msg[LS_MSG_BYTES],
                                       const uint8_t sig[LS_SIG_BYTES], uint32_t *leaf_index,
                                       uint8_t fors_pk[LS_N]) {
    const uint8_t *pk_seed = pk;
    const uint8_t *pk_root = pk + LS_N;
    uint8_t        digest[LS_DIGEST_BYTES];
    uint16_t       fors_leaves[LS_K];
    uint8_t        digits[LS_V];
    uint8_t        node[LS_N];
    uint32_t       idx;

    // 1. The message digest picks the FORS leaves and the one-time key (scheme.rs:422-423).
    ls_h_msg(digest, sig + LS_SIG_OFF_R, pk_seed, pk_root, msg);
    ls_digest_split(&idx, fors_leaves, digest);
    *leaf_index = idx;

    // 2. The FORS public key the openings reach (scheme.rs:424).
    ls_fors_pk_from_sig(node, pk_seed, idx, fors_leaves, sig + LS_SIG_OFF_FORS);
    memcpy(fors_pk, node, LS_N);

    // 3. The counter must encode the FORS public key as a codeword (scheme.rs:427-428).
    if (!ls_wots_encode(digits, pk_seed, idx, node, load_be32(sig + LS_SIG_OFF_COUNTER))) {
        return LS_VERIFY_BAD_ENCODING;
    }

    // 4. The one-time public key the chain values reach: the XMSS leaf (scheme.rs:427).
    if (!ls_wots_pk_from_sig(node, pk_seed, idx, digits, sig + LS_SIG_OFF_WOTS)) {
        return LS_VERIFY_BAD_ENCODING;
    }

    // 5. The root the leaf and its path reach (scheme.rs:429), against PK.root (scheme.rs:431).
    ls_merkle_root_from_path(node, pk_seed, idx, node, sig + LS_SIG_OFF_PATH, LS_H);
    if (!equal_n(node, pk_root)) {
        return LS_VERIFY_ROOT_MISMATCH;
    }
    return LS_VERIFY_ACCEPT;
}

bool ls_verify(const uint8_t pk[LS_PK_BYTES], const uint8_t msg[LS_MSG_BYTES], const uint8_t sig[LS_SIG_BYTES],
               ls_verify_info_t *info) {
    uint32_t           before = g_ls_permutations;
    uint32_t           leaf_index = 0;
    uint8_t            fors_pk[LS_N];
    ls_verify_reason_t reason = verify_steps(pk, msg, sig, &leaf_index, fors_pk);
    if (info != NULL) {
        memcpy(info->fors_pk, fors_pk, LS_N);
        info->reason = reason;
        info->leaf_index = leaf_index;
        info->permutations = g_ls_permutations - before;
    }
    return reason == LS_VERIFY_ACCEPT;
}
