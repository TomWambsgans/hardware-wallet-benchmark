#pragma once

// hash.h plus a fourth H, standard SHA-256 (FIPS 180-4, with its length padding):
// "sha256-padded", what hash hardware and the EVM's SHA-256 precompile compute. A Th of
// L bytes costs ceil((L + 9) / 64) compressions: a 48-byte chain step stays one, a 64-byte
// tree node or PRF takes two. A platform with SHA-256 hardware can supply the whole hash
// (g_sha256_platform).
//
// hash_ext.c compiles hash.c (unchanged) with its entry points renamed and wraps them, so
// builds that use hash.c directly (the Ledger app, the Trezor Safe 3) stay as they are.
// Build hash_ext.c instead of hash.c, not both.

#include "hash.h"

#define HASH_SHA256_PADDED ((hash_id_t) HASH_COUNT)
#define HASH_EXT_COUNT     (HASH_COUNT + 1)

// Counters beside g_compressions (which stays in bare-compression units for every hash,
// sha256-padded included: ceil(L / 64) per call, the units of results/*.json):
extern uint32_t g_th_calls;       // calls of H: every Th, chain step, streamed hash
extern uint32_t g_padded_blocks;  // sha256-padded: real compressions, ceil((L + 9) / 64) per call

// SHA-256 (FIPS 180-4) of len bytes at in, the 32-byte digest to out. in is word-aligned
// and len a multiple of 4, at most HASH_EXT_STREAM_BYTES.
typedef void (*sha256_full_fn_t)(uint8_t out[32], const uint32_t *in, uint32_t len);

// NULL (the default): sha256-padded runs the compression function (sha256.c) with padding.
// Set: every sha256-padded hash goes through it whole; streamed inputs (WOTS leaves, FORS
// roots, randomizer, message digest) are collected first and hashed in one call, so the
// platform never has two hashes in flight.
extern sha256_full_fn_t g_sha256_platform;

// The longest streamed input: a WOTS leaf, tw || P || 42 chain tips.
#define HASH_EXT_STREAM_BYTES (32 + 42 * 16)

// Nonzero after a misuse of the platform path (two streams open at once, an overlong
// stream). Never set by the scheme as it is; checked by the callers anyway.
extern uint32_t g_hash_ext_error;

// SHA-256 (FIPS 180-4) of any input with the compression function, the 32-byte digest to
// out. in is word-aligned and len a multiple of 4. For tests and as the platform's reference.
void sha256_padded_sw(uint8_t out[32], const uint32_t *in, uint32_t len);
