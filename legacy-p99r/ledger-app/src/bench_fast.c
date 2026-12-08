#include <string.h>

#include "bench_fast.h"
#include "crypto/keccak.h"
#include "crypto/ls_dev.h"
#include "crypto/ls_fors.h"
#include "crypto/ls_hash.h"
#include "crypto/ls_hash_fast.h"
#include "crypto/ls_hash_generic.h"
#include "crypto/ls_wots.h"

// See bench_fast.h and APDU.md (BENCH). Every loop feeds its output back or folds it into an
// accumulator, so the host can check that the timed computation is the right one
// (host/poc_bench.py, bench_expected). All inputs are zero: PK.seed, SK.seed, PK.root, the
// message; the address is {WOTS_HASH, key pair 1, chain 2, hash 0} as in modes 1 to 3.

// Modes 18 to 20 exist in a test build only: a device-mode build has the reviewed app's modes.
#ifdef LS_TEST_MODE
#define BENCH_LAYOUT_MODES LS_TEST_MODE
#else
#define BENCH_LAYOUT_MODES 0
#endif

static void put_be32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) (x >> 24);
    p[1] = (uint8_t) (x >> 16);
    p[2] = (uint8_t) (x >> 8);
    p[3] = (uint8_t) x;
}

#if LS_HASH_FAST && BENCH_LAYOUT_MODES
// Modes 19 and 20: the secrets of one FORS tree or one WOTS+C key by layout 1, 2 or 3 (SPEC 3.4)
// from a zero PK.seed and SK.seed, so that ONE installed app times the three layouts. The same
// shape as ls_dev.c's value callbacks: one output state held, a PRF call per group.
typedef struct {
    ls_prf_t prf;
    uint32_t sq[LS_PRF_STATE_WORDS];
    uint32_t have, glog, layout, key_pair;
} bench_secret_t;

static const uint32_t BENCH_WOTS_TYPE[3] = {LS_ADRS_WOTS_PRF, LS_ADRS_WOTS_PRF2, LS_ADRS_WOTS_PRF8};
static const uint32_t BENCH_FORS_TYPE[3] = {LS_ADRS_FORS_PRF, LS_ADRS_FORS_PRF2, LS_ADRS_FORS_PRF8};
static const uint8_t  BENCH_GLOG[3] = {0, 1, 3};

static void bench_group(bench_secret_t *c, const ls_adrs_t *adrs, uint32_t group) {
    if (c->have != group + 1) {
        ls_prf_squeeze(c->sq, &c->prf, adrs);
        c->have = group + 1;
    }
}

static void bench_fors_secret(void *vctx, uint32_t tree, uint32_t leaf, ls_val_t *out) {
    bench_secret_t *c = (bench_secret_t *) vctx;
    uint32_t        group = (tree << (LS_A - c->glog)) + (leaf >> c->glog);
    const ls_adrs_t adrs = {BENCH_FORS_TYPE[c->layout - 1], c->key_pair, 0, group};
    bench_group(c, &adrs, group);
    ls_prf_squeezed(out, c->sq, leaf & ((1u << c->glog) - 1u));
}

static void bench_wots_secret(void *vctx, uint32_t chain, ls_val_t *out) {
    bench_secret_t *c = (bench_secret_t *) vctx;
    uint32_t        group = chain >> c->glog;
    const ls_adrs_t adrs = {BENCH_WOTS_TYPE[c->layout - 1], c->key_pair, group, 0};
    bench_group(c, &adrs, group);
    ls_prf_squeezed(out, c->sq, chain & ((1u << c->glog) - 1u));
}
#endif

bool bench_fast(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    static const uint8_t zero[32] = {0};
    ls_adrs_t            adrs = {LS_ADRS_WOTS_HASH, 1, 2, 0};
    uint32_t             acc = 0;

    memset(out, 0, 16);
    if (p2 > 1 && p1 != 19 && p1 != 20) {
        return false;
    }
    switch (p1) {
#if LS_HASH_FAST && BENCH_LAYOUT_MODES
        case 18: {  // PRF8 on a prepared state into a held output state (layout 3's secrets, the
                    // surrogates): hash address 0 .. count - 1; the XOR of the last call's 8 values
            ls_prf_t p;
            uint32_t sq[LS_PRF_STATE_WORDS] = {0};
            ls_prf_init(&p, zero, zero);
            for (uint32_t i = 0; i < count; i++) {
                adrs.word3 = i;
                ls_prf_squeeze(sq, &p, &adrs);
            }
            for (uint32_t i = 0; i < 8; i++) {
                ls_val_t v;
                uint8_t  b[LS_N];
                ls_prf_squeezed(&v, sq, i);
                ls_val_to_bytes(b, &v);
                for (uint32_t j = 0; j < LS_N; j++) {
                    out[j] ^= b[j];
                }
            }
            ls_prf_wipe(&p);
            keccak_wipe(sq, LS_PRF_STATE_WORDS);
            return p2 == 0;
        }
        case 19:    // count FORS trees (tree i mod 17 of instance 1, leaf i mod 1,024 opened) with the
                    // secrets of layout P2 + 1: the XOR of the roots
        case 20: {  // count WOTS+C public keys (key pairs 0 .. count - 1) with the secrets of layout
                    // P2 + 1: the XOR of the leaves
            bench_secret_t c;
            uint8_t        opening[LS_FORS_OPENING_BYTES], v[LS_N];
            if (p2 > 2) {
                return false;
            }
            c.layout = p2 + 1u;
            c.glog = BENCH_GLOG[p2];
            c.key_pair = 1;
            c.have = 0;
            ls_prf_init(&c.prf, zero, zero);
            for (uint32_t i = 0; i < count; i++) {
                if (p1 == 19) {
                    ls_fors_sign_tree_v(opening, v, zero, 1, i % LS_K, i & ((1u << LS_A) - 1u), bench_fors_secret, &c);
                } else {
                    c.key_pair = i;
                    c.have = 0;
                    ls_wots_pk_from_secret_v(v, zero, i, bench_wots_secret, &c);
                }
                for (uint32_t j = 0; j < LS_N; j++) {
                    out[j] ^= v[j];
                }
            }
            ls_prf_wipe(&c.prf);
            keccak_wipe(c.sq, LS_PRF_STATE_WORDS);
            return true;
        }
#endif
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
