#pragma once

// leanSPHINCS, the one-layer family: one XMSS tree of height h over WOTS+C one-time keys, plain
// FORS (k trees of height a), Keccak-256 truncated to n = 16 bytes, FIPS 205's address layout.
// Oracle: leanVM worktree ls-p99a, crates/signatures/src/lean_sphincs/ (params.rs, mod.rs).
//
// THE SHAPE IS THIS FILE. The five constants of the next block choose it; everything else is
// derived from them and checked at compile time. Another shape of the family (for example
// h = 22, k = 13, a = 12, T = 124) is a change of these five lines and of the expected sizes
// in the last block, nothing else. A test build may override them with -DLS_H=8 etc.

#include <stdint.h>

// ---- The shape: P99r = 24|fors|a10|k17|w4|T127 (PHASE3-LEDGER.md section 2) ----
#ifndef LS_H
#define LS_H 24                  // height of the XMSS tree (params.rs LAYER_HEIGHTS = [24])
#endif
#ifndef LS_K
#define LS_K 17                  // FORS trees a signature opens (params.rs FORS_TREES)
#endif
#ifndef LS_A
#define LS_A 10                  // height of a FORS tree (params.rs FORS_HEIGHT)
#endif
#ifndef LS_T
#define LS_T 127                 // the sum every WOTS+C codeword has (params.rs TARGET_SUM)
#endif
#ifndef LS_LEAF_INDEX_BYTES_MIN
#define LS_LEAF_INDEX_BYTES_MIN 3 // least width of the digest's leaf field (params.rs)
#endif

// ---- Fixed for the whole family (mod.rs lines 38-66) ----
#define LS_N            16       // bytes of every hash value, of PK.seed and of PK.root
#define LS_MSG_BYTES    32       // the message is a 256-bit hash
#define LS_SEED_BYTES   32       // SK.seed and SK.prf of the reference key expansion
#define LS_COUNTER_BYTES 4       // the WOTS+C counter, big-endian in the signature
#define LS_W_BITS       2        // bits per WOTS+C digit
#define LS_CHAIN_LEN    4        // 2^LS_W_BITS positions per chain, so 3 steps end to end
#define LS_V            64       // chains: LS_W_BITS * LS_V = 8 * LS_N
#define LS_ADRS_BYTES   32       // FIPS 205's address

// ---- Derived (mod.rs lines 87-113) ----
#define LS_MD_BYTES         ((LS_K * LS_A + 7) / 8)              // the digest's FORS part
#define LS_LEAF_INDEX_BYTES_NATURAL ((LS_H + 7) / 8)
#define LS_LEAF_INDEX_BYTES (LS_LEAF_INDEX_BYTES_NATURAL < LS_LEAF_INDEX_BYTES_MIN ? LS_LEAF_INDEX_BYTES_MIN : LS_LEAF_INDEX_BYTES_NATURAL)
#define LS_DIGEST_BYTES     (LS_MD_BYTES + LS_LEAF_INDEX_BYTES)  // one layer: no tree-index field
#define LS_PK_BYTES         (2 * LS_N)                           // PK.seed | PK.root
// The low LS_H bits of a uint32_t: the leaf indices.
#define LS_LEAF_INDEX_MASK  (LS_H >= 32 ? 0xFFFFFFFFu : ((1u << (LS_H % 32)) - 1u))
#define LS_FORS_OPENING_BYTES ((1 + LS_A) * LS_N)                // one tree: secret | path
#define LS_FORS_SIG_BYTES   (LS_K * LS_FORS_OPENING_BYTES)
#define LS_WOTS_SIG_BYTES   (LS_V * LS_N)
#define LS_PATH_BYTES       (LS_H * LS_N)
#define LS_SIG_BYTES        (LS_N + LS_FORS_SIG_BYTES + LS_COUNTER_BYTES + LS_WOTS_SIG_BYTES + LS_PATH_BYTES)

// Where each part of a signature starts (scheme.rs to_bytes, lines 130-149).
#define LS_SIG_OFF_R        0
#define LS_SIG_OFF_FORS     (LS_N)
#define LS_SIG_OFF_COUNTER  (LS_SIG_OFF_FORS + LS_FORS_SIG_BYTES)
#define LS_SIG_OFF_WOTS     (LS_SIG_OFF_COUNTER + LS_COUNTER_BYTES)
#define LS_SIG_OFF_PATH     (LS_SIG_OFF_WOTS + LS_WOTS_SIG_BYTES)

// Keccak-256 permutations for an input of len bytes (primitives/src/hash.rs line 29).
#define LS_KECCAK_RATE      136
#define LS_PERMS(len)       ((len) / LS_KECCAK_RATE + 1)
#define LS_PREFIX_BYTES     (LS_N + LS_ADRS_BYTES)               // PK.seed | ADRS

// Permutations of one verification (mod.rs VERIFY_PERMUTATIONS, lines 117-122), term by term.
#define LS_PERMS_H_MSG      LS_PERMS(3 * LS_N + LS_MSG_BYTES + 4)
#define LS_PERMS_FORS_TREE_VERIFY (LS_PERMS(LS_PREFIX_BYTES + LS_N) + LS_A * LS_PERMS(LS_PREFIX_BYTES + 2 * LS_N))
#define LS_PERMS_FORS_PK    LS_PERMS(LS_PREFIX_BYTES + LS_K * LS_N)
#define LS_PERMS_WOTS_ENC   LS_PERMS(LS_PREFIX_BYTES + LS_N + LS_COUNTER_BYTES)
#define LS_PERMS_WOTS_PK    LS_PERMS(LS_PREFIX_BYTES + LS_V * LS_N)
#define LS_PERMS_CHAINS_VERIFY (LS_V * (LS_CHAIN_LEN - 1) - LS_T)
#define LS_PERMS_PATH       (LS_H * LS_PERMS(LS_PREFIX_BYTES + 2 * LS_N))
#define LS_VERIFY_PERMS     (LS_PERMS_H_MSG + LS_K * LS_PERMS_FORS_TREE_VERIFY + LS_PERMS_FORS_PK + LS_PERMS_WOTS_ENC \
                             + LS_PERMS_CHAINS_VERIFY + LS_PERMS_WOTS_PK + LS_PERMS_PATH)

// ---- Compile-time checks ----
// C99 has no _Static_assert: an array type of negative size stops the build instead.
#define LS_STATIC_ASSERT(cond, name) typedef char ls_static_assert_##name[(cond) ? 1 : -1]
// What the code relies on, for any shape.
LS_STATIC_ASSERT(LS_W_BITS * LS_V == 8 * LS_N, digits_fill_a_hash);  // the digits are exactly one hash value
LS_STATIC_ASSERT(LS_CHAIN_LEN == (1 << LS_W_BITS), chain_len);  // chain length
LS_STATIC_ASSERT(LS_T < LS_V * (LS_CHAIN_LEN - 1), target_sum);  // target sum below the maximum
LS_STATIC_ASSERT(LS_H >= 1 && LS_H <= 32, leaf_index_u32);  // the leaf index is a uint32_t
LS_STATIC_ASSERT(LS_LEAF_INDEX_BYTES <= 4, leaf_field_u32);  // the leaf field is read into a uint32_t
LS_STATIC_ASSERT(LS_A >= 1 && LS_A <= 16, fors_leaf_u16);  // a FORS leaf index is a uint16_t
LS_STATIC_ASSERT(LS_K >= 1 && LS_K <= (1 << (32 - LS_A)), fors_tree_index);  // FORS tree index fits the address word
LS_STATIC_ASSERT(LS_DIGEST_BYTES <= 32, one_h_msg_call);  // H_msg is one Keccak-256 call
LS_STATIC_ASSERT(LS_PK_BYTES == 32, pk_size);  // public key size

// The expected sizes of the shape above. Change these with the shape.
#if LS_H == 24 && LS_K == 17 && LS_A == 10 && LS_T == 127 && LS_LEAF_INDEX_BYTES_MIN == 3
#define LS_SHAPE_NAME "P99r"
LS_STATIC_ASSERT(LS_DIGEST_BYTES == 25, p99r_digest);  // P99r: digest 25 bytes (22 FORS, 3 leaf)
LS_STATIC_ASSERT(LS_SIG_BYTES == 4420, p99r_sig);  // P99r: signature 4,420 bytes
LS_STATIC_ASSERT(LS_VERIFY_PERMS == 289, p99r_perms);  // P99r: 289 verify permutations
LS_STATIC_ASSERT(LS_SIG_OFF_COUNTER == 3008 && LS_SIG_OFF_WOTS == 3012 && LS_SIG_OFF_PATH == 4036, p99r_layout);  // P99r: layout
#else
#define LS_SHAPE_NAME "custom"
#endif
