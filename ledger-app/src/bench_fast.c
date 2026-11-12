#include <string.h>

#include "bench_fast.h"
#include "crypto/keccak.h"
#include "crypto/ls_hash.h"
#include "crypto/ls_hash_fast.h"
#include "crypto/ls_hash_generic.h"
#include "crypto/ls_wots.h"

// See bench_fast.h and APDU.md (BENCH). Every loop feeds its output back or folds it into an
// accumulator, so the host can check that the timed computation is the right one
// (host/poc_bench.py, bench_expected). All inputs are zero: PK.seed, SK.seed, PK.root, the
// message; the address is {WOTS_HASH, key pair 1, chain 2, hash 0} as in modes 1 to 3.

static void put_be32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) (x >> 24);
    p[1] = (uint8_t) (x >> 16);
    p[2] = (uint8_t) (x >> 8);
    p[3] = (uint8_t) x;
}

bool bench_fast(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    static const uint8_t zero[32] = {0};
    ls_adrs_t            adrs = {LS_ADRS_WOTS_HASH, 1, 2, 0};
    uint32_t             acc = 0;

    memset(out, 0, 16);
    if (p2 > 1) {
        return false;
    }
    switch (p1) {
        case 1:  // F, generic path (p2 = 1 only; p2 = 0 is main.c's)
            for (uint32_t i = 0; i < count; i++) {
                ls_generic_th16(out, zero, &adrs, out);
            }
            return p2 == 1;
        case 2:  // one chain of count steps, generic
            ls_generic_th16_chain(out, zero, &adrs, 0, count);
            return p2 == 1;
        case 3:  // H, generic
            for (uint32_t i = 0; i < count; i++) {
                ls_generic_th32(out, zero, &adrs, out, out);
            }
            return p2 == 1;
        case 6:  // bare Keccak-f, the base app's permutation (keccak_thumb2.S)
        case 7: {  // bare Keccak-f, the second version (keccak_v2_thumb2.S)
            uint32_t s[50] = {0};
            for (uint32_t i = 0; i < count; i++) {
                keccak_permute_variant(s, p1 == 6 ? 1 : 2);
            }
            memcpy(out, s, 16);
            return p2 == 0;
        }
        case 8: {  // PRF (80 bytes): SK.seed = the previous output | zeros
            uint8_t sk[LS_SEED_BYTES] = {0};
            for (uint32_t i = 0; i < count; i++) {
                memcpy(sk, out, LS_N);
                if (p2 == 0) {
                    ls_prf(out, zero, sk, &adrs);
                } else {
                    ls_generic_prf(out, zero, sk, &adrs);
                }
            }
            return true;
        }
        case 9: {  // PRF2 on a prepared state (the signer's secrets): hash address 0 .. count - 1
            ls_prf_t p;
            uint8_t  pair[32] = {0};
            ls_prf_init(&p, zero, zero);
            for (uint32_t i = 0; i < count; i++) {
                adrs.word3 = i;
                ls_prf_out(pair, 32, &p, &adrs);
            }
            ls_prf_wipe(&p);
            for (uint32_t i = 0; i < LS_N; i++) {
                out[i] = pair[i] ^ pair[LS_N + i];
            }
            return p2 == 0;
        }
        case 10: {  // Enc (68 bytes): counters 0 .. count - 1
            ls_enc_t e;
            ls_enc_init(&e, zero, 1, zero);
            for (uint32_t i = 0; i < count; i++) {
                if (p2 == 0) {
                    ls_enc_hash(out, &e, i);
                } else {
                    ls_generic_enc_hash(out, &e, i);
                }
            }
            return true;
        }
        case 11: {  // H_msg (84 bytes): R = the previous digest's first 16 bytes
            uint8_t digest[LS_DIGEST_BYTES];
            for (uint32_t i = 0; i < count; i++) {
                if (p2 == 0) {
                    ls_h_msg(digest, out, zero, zero, zero);
                } else {
                    ls_generic_h_msg(digest, out, zero, zero, zero);
                }
                memcpy(out, digest, LS_N);
            }
            return true;
        }
        case 12:  // a 3-step chain, count times, the end fed back
            for (uint32_t i = 0; i < count; i++) {
                if (p2 == 0) {
                    ls_th16_chain(out, zero, &adrs, 0, 3);
                } else {
                    ls_generic_th16_chain(out, zero, &adrs, 0, 3);
                }
            }
            return true;
        case 13: {  // count grind attempts from R = 0: acc = 31 acc + leaf field; response acc | R[4..16)
            uint8_t r[LS_N] = {0};
            if (p2 == 0) {
                ls_hmsg_t h;
                uint32_t  st[50];
                ls_hmsg_init(&h, r, zero, zero, zero);
                for (uint32_t i = 0; i < count; i++) {
                    acc = 31 * acc + ls_hmsg_leaf(st, &h);
                    ls_hmsg_next(&h, r);
                }
            } else {
                uint8_t digest[LS_DIGEST_BYTES];
                for (uint32_t i = 0; i < count; i++) {
                    uint32_t leaf = 0;
                    ls_generic_h_msg(digest, r, zero, zero, zero);
                    for (uint32_t j = 0; j < LS_LEAF_INDEX_BYTES; j++) {
                        leaf = (leaf << 8) | digest[LS_MD_BYTES + j];
                    }
                    acc = 31 * acc + leaf;
                    for (int j = LS_N - 1; j >= 0; j--) {
                        if (++r[j] != 0) {
                            break;
                        }
                    }
                }
            }
            memcpy(out, r, LS_N);
            put_be32(out, acc);
            return true;
        }
        case 14: {  // count counter trials 0 .. count - 1: acc = 31 acc + digit sum
            ls_enc_t e;
            ls_enc_init(&e, zero, 1, zero);
            if (p2 == 0) {
                ls_enc_fast_t f;
                uint32_t      st[50];
                ls_enc_fast_init(&f, &e);
                for (uint32_t i = 0; i < count; i++) {
                    acc = 31 * acc + ls_enc_fast_trial(st, &f, i);
                }
            } else {
                uint8_t hash[LS_N], digits[LS_V];
                for (uint32_t i = 0; i < count; i++) {
                    ls_generic_enc_hash(hash, &e, i);
                    acc = 31 * acc + ls_wots_digits(digits, hash);
                }
            }
            put_be32(out, acc);
            return true;
        }
        case 15:    // F on a prepared state, the value kept as lanes (as mode 1)
        case 16:    // H on a prepared state (as mode 3)
        case 17: {  // a 3-step chain on a prepared state (as mode 12)
            ls_th_t  t;
            ls_val_t v;
            ls_th_init(&t, zero);
            ls_val_from_bytes(&v, out);
            for (uint32_t i = 0; i < count; i++) {
                if (p1 == 15) {
                    ls_th_f(&v, &t, &adrs, &v);
                } else if (p1 == 16) {
                    ls_th_h(&v, &t, &adrs, &v, &v);
                } else {
                    ls_th_chain(&v, &t, &adrs, 0, 3);
                }
            }
            ls_val_to_bytes(out, &v);
            return p2 == 0;
        }
        default:
            return false;
    }
}
