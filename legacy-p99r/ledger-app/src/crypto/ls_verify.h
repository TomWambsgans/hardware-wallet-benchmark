#pragma once

// The verifier of leanSPHINCS, one-layer family (ls_params.h): what the leanVM guest and the
// EVM contract check, in C. Oracle: crates/signatures/src/lean_sphincs/scheme.rs, verify (line
// 416) and digest_fields (line 225). The device runs it on its own signature before releasing
// it (PHASE3-LEDGER.md 3.8).
//
// Signature layout (scheme.rs:130-149), LS_SIG_BYTES in all:
//   R (16) | LS_K x [ FORS secret (16) | path (LS_A x 16) ] | counter (4, big-endian)
//   | LS_V x chain value (16) | XMSS path (LS_H x 16, the sibling at height 0 first)
// Public key: PK.seed (16) | PK.root (16).

#include <stdbool.h>
#include <stdint.h>

#include "ls_params.h"

typedef enum {
    LS_VERIFY_ACCEPT = 0,
    LS_VERIFY_BAD_ENCODING = 1,  // the counter's digits do not sum to LS_T (scheme.rs:428)
    LS_VERIFY_ROOT_MISMATCH = 2  // the walk does not reach PK.root (scheme.rs:434)
} ls_verify_reason_t;

// What a verification did, for tests and benchmarks.
typedef struct {
    ls_verify_reason_t reason;
    uint32_t           leaf_index;    // idx: the XMSS leaf (one-time key) the digest picks
    uint32_t           permutations;  // Keccak-f calls of this verification
    uint8_t            fors_pk[LS_N]; // P: the FORS public key the openings in sig reach (step 2)
} ls_verify_info_t;

// The digest's fields (scheme.rs:225-232, FIPS 205 Algorithm 19): the leaf each FORS tree opens
// (LS_A bits per tree, most significant first, from the first LS_MD_BYTES bytes) and the XMSS
// leaf index (the last LS_LEAF_INDEX_BYTES bytes, big-endian, cut to LS_H bits). The signer
// uses it too.
void ls_digest_split(uint32_t *leaf_index, uint16_t fors_leaves[LS_K], const uint8_t digest[LS_DIGEST_BYTES]);

// Ver: true if sig is a valid signature of msg under pk. info may be NULL.
// A valid signature costs LS_VERIFY_PERMS permutations (289 for P99r); a rejected one costs at
// most that (a bad encoding stops before the chains). Stack: under 1.5 KB on the device
// (arm-none-eabi-gcc -Os frame sizes, the assembly's included).
bool ls_verify(const uint8_t pk[LS_PK_BYTES], const uint8_t msg[LS_MSG_BYTES], const uint8_t sig[LS_SIG_BYTES],
               ls_verify_info_t *info);
