#pragma once

// The generic single-block paths of ls_hash.c (byte block, absorb, pad, squeeze) under their
// own names, whatever LS_HASH_FAST is: ls_hash_generic.c compiles ls_hash.c a second time with
// LS_HASH_FAST = 0 and these names. For the differential tests and for the benchmark, which
// times both paths in one binary. Their permutations are counted in g_ls_generic_permutations.

#include "ls_hash.h"

extern uint32_t g_ls_generic_permutations;

void ls_generic_th16(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t in[LS_N]);
void ls_generic_th16_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, uint32_t start,
                           uint32_t steps);
uint32_t ls_generic_th16_chain_walked(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs,
                                      uint32_t start, uint32_t steps);
void ls_generic_th32(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t left[LS_N],
                     const uint8_t right[LS_N]);
void ls_generic_prf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES],
                    const ls_adrs_t *adrs);
void ls_generic_enc_init(ls_enc_t *e, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N]);
void ls_generic_enc_hash(uint8_t out[LS_N], ls_enc_t *e, uint32_t counter);
void ls_generic_h_msg(uint8_t digest[LS_DIGEST_BYTES], const uint8_t r[LS_N], const uint8_t pk_seed[LS_N],
                      const uint8_t pk_root[LS_N], const uint8_t msg[LS_MSG_BYTES]);
