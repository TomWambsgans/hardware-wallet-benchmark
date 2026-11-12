// Differential test of the single-block fast paths (ls_hash_fast.c) against the generic code.
//
//   ls_fast_diff [cases] [seed]
//
// Built by tests/native/ls_fast_check.sh with ls_hash.c compiled twice: as it is (its functions
// take the fast paths) and with -DLS_HASH_FAST=0 under the names ls_generic_* (the generic byte
// block, absorb, pad, squeeze). A third reference is the streaming sponge over the bytes of
// SPEC.md's layouts (ls_keccak_*). Every fast entry point is compared on random inputs: the
// six functions of ls_hash.h, the context forms (ls_th_f, ls_th_h, ls_th_chain, ls_prf_out for
// 16 and 32 bytes, ls_enc_fast_*, ls_hmsg_*), one context reused across mixed calls, values in
// and out of the state's representation, single output bytes, the permutation that leaves its
// input alone, and the permutation counter. Then known Keccak-256 values.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "ls_hash.h"
#include "ls_hash_fast.h"
#include "ls_hash_generic.h"
#include "ls_wots.h"

static uint64_t g_rng;

static uint32_t rnd(void) {  // splitmix64
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return (uint32_t) ((z ^ (z >> 31)) >> 16);
}

static void rnd_bytes(uint8_t *p, uint32_t n) {
    while (n-- > 0) {
        *p++ = (uint8_t) rnd();
    }
}

// Addresses that repeat words from the previous one half of the time (the contexts cache them)
// and take small and extreme values.
static ls_adrs_t g_last;
static uint32_t  rnd_word(uint32_t last) {
    switch (rnd() % 6) {
        case 0: return last;
        case 1: return rnd() % 8;
        case 2: return 0xFFFFFFFFu - rnd() % 3;
        case 3: return last + 1;
        default: return rnd();
    }
}
static ls_adrs_t rnd_adrs(void) {
    g_last.type = rnd_word(g_last.type);
    g_last.key_pair = rnd_word(g_last.key_pair);
    g_last.word2 = rnd_word(g_last.word2);
    g_last.word3 = rnd_word(g_last.word3);
    return g_last;
}

static uint64_t g_checks;
static void     same(const char *what, const void *a, const void *b, size_t n, uint32_t i) {
    g_checks++;
    if (memcmp(a, b, n) != 0) {
        printf("FAIL: %s differs at case %u\n", what, (unsigned) i);
        exit(1);
    }
}
static void equal(const char *what, uint32_t a, uint32_t b, uint32_t i) {
    g_checks++;
    if (a != b) {
        printf("FAIL: %s: %u != %u at case %u\n", what, (unsigned) a, (unsigned) b, (unsigned) i);
        exit(1);
    }
}

// Keccak-256 of the concatenation of up to four parts, by the streaming sponge.
static void sponge(uint8_t out[32], const uint8_t *a, uint32_t na, const uint8_t *b, uint32_t nb, const uint8_t *c,
                   uint32_t nc, const uint8_t *d, uint32_t nd) {
    ls_keccak_t k;
    ls_keccak_init(&k);
    ls_keccak_update(&k, a, na);
    ls_keccak_update(&k, b, nb);
    ls_keccak_update(&k, c, nc);
    ls_keccak_update(&k, d, nd);
    ls_keccak_final(&k, out);
}

static int known(const char *msg, const char *hex) {
    uint8_t out[32];
    char    got[65];
    sponge(out, (const uint8_t *) msg, (uint32_t) strlen(msg), NULL, 0, NULL, 0, NULL, 0);
    for (int i = 0; i < 32; i++) {
        sprintf(got + 2 * i, "%02x", out[i]);
    }
    if (strcmp(got, hex) != 0) {
        printf("FAIL: Keccak-256(\"%s\") = %s\n", msg, got);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    uint32_t cases = argc > 1 ? (uint32_t) strtoul(argv[1], NULL, 10) : 1000000;
    g_rng = argc > 2 ? strtoull(argv[2], NULL, 10) : 20261111;
    keccak_setup();

    ls_th_t  ctx;       // one th context reused across every case (re-initialised now and then)
    ls_prf_t prf;
    uint8_t  pk_seed[LS_N], sk_seed[LS_SEED_BYTES];
    rnd_bytes(pk_seed, LS_N);
    rnd_bytes(sk_seed, LS_SEED_BYTES);
    ls_th_init(&ctx, pk_seed);
    ls_prf_init(&prf, pk_seed, sk_seed);

    for (uint32_t i = 0; i < cases; i++) {
        uint8_t   a[LS_N], b[LS_N], msg[LS_MSG_BYTES], adrs_bytes[LS_ADRS_BYTES];
        uint8_t   fast[32], gen[32], ref[32], ctxo[32];
        ls_val_t  va, vb, vo;
        ls_adrs_t adrs = rnd_adrs();
        uint32_t  p0, pf;
        if (rnd() % 16 == 0) {  // a new key
            rnd_bytes(pk_seed, LS_N);
            rnd_bytes(sk_seed, LS_SEED_BYTES);
            ls_th_init(&ctx, pk_seed);
            ls_prf_init(&prf, pk_seed, sk_seed);
        }
        rnd_bytes(a, LS_N);
        rnd_bytes(b, LS_N);
        rnd_bytes(msg, LS_MSG_BYTES);
        ls_adrs_bytes(adrs_bytes, &adrs);

        // Values in and out of the state's representation.
        ls_val_from_bytes(&va, a);
        ls_val_from_bytes(&vb, b);
        ls_val_to_bytes(fast, &va);
        same("value round trip", fast, a, LS_N, i);
        for (uint32_t j = 0; j < LS_N; j++) {
            equal("single byte of a value", keccak_get_byte(va.w, j), a[j], i);
        }

        // F.
        p0 = g_ls_permutations;
        ls_th16(fast, pk_seed, &adrs, a);
        pf = g_ls_permutations - p0;
        ls_generic_th16(gen, pk_seed, &adrs, a);
        sponge(ref, pk_seed, LS_N, adrs_bytes, LS_ADRS_BYTES, a, LS_N, NULL, 0);
        ls_th_f(&vo, &ctx, &adrs, &va);
        ls_val_to_bytes(ctxo, &vo);
        same("F fast vs generic", fast, gen, LS_N, i);
        same("F fast vs sponge", fast, ref, LS_N, i);
        same("F context vs generic", ctxo, gen, LS_N, i);
        equal("F permutations", pf, 1, i);

        // H.
        ls_th32(fast, pk_seed, &adrs, a, b);
        ls_generic_th32(gen, pk_seed, &adrs, a, b);
        sponge(ref, pk_seed, LS_N, adrs_bytes, LS_ADRS_BYTES, a, LS_N, b, LS_N);
        vo = vb;
        ls_th_h(&vo, &ctx, &adrs, &va, &vo);  // the output aliases the right input
        ls_val_to_bytes(ctxo, &vo);
        same("H fast vs generic", fast, gen, LS_N, i);
        same("H fast vs sponge", fast, ref, LS_N, i);
        same("H context vs generic", ctxo, gen, LS_N, i);

        // A chain: 0 to 5 steps from a start that may wrap.
        {
            uint32_t steps = rnd() % 6, start = rnd() % 4 ? rnd() % 4 : 0xFFFFFFFFu - rnd() % 4;
            memcpy(fast, a, LS_N);
            memcpy(gen, a, LS_N);
            p0 = g_ls_permutations;
            ls_th16_chain(fast, pk_seed, &adrs, start, steps);
            pf = g_ls_permutations - p0;
            ls_generic_th16_chain(gen, pk_seed, &adrs, start, steps);
            vo = va;
            equal("chain steps executed", ls_th_chain(&vo, &ctx, &adrs, start, steps), steps, i);
            ls_val_to_bytes(ctxo, &vo);
            same("chain fast vs generic", fast, gen, LS_N, i);
            same("chain context vs generic", ctxo, gen, LS_N, i);
            equal("chain permutations", pf, steps, i);
        }

        // PRF (16 bytes) and PRF2 (32 bytes).
        ls_prf(fast, pk_seed, sk_seed, &adrs);
        ls_generic_prf(gen, pk_seed, sk_seed, &adrs);
        sponge(ref, pk_seed, LS_N, adrs_bytes, LS_ADRS_BYTES, sk_seed, LS_SEED_BYTES, NULL, 0);
        same("PRF fast vs generic", fast, gen, LS_N, i);
        ls_prf_out(ctxo, LS_N, &prf, &adrs);
        same("PRF context vs generic", ctxo, gen, LS_N, i);
        ls_prf_out(ctxo, 32, &prf, &adrs);
        same("PRF2 context vs sponge", ctxo, ref, 32, i);

        {
            ls_val_t pv[2];
            ls_prf_vals(pv, 2, &prf, &adrs);
            ls_val_to_bytes(ctxo, &pv[0]);
            ls_val_to_bytes(ctxo + LS_N, &pv[1]);
            same("PRF2 values vs sponge", ctxo, ref, 32, i);
            ls_prf_vals(pv, 1, &prf, &adrs);
            ls_val_to_bytes(ctxo, &pv[0]);
            same("PRF value vs generic", ctxo, gen, LS_N, i);
        }

        // PRF8 (SPEC 2.2, layout 3): the first 128 bytes of the output block, by ls_prf_squeeze
        // (a held output state, values read as lanes) and by ls_prf_out, against the generic
        // route (block, absorb, pad, permute, squeeze 32 words: ls_dev.c's sponge_short). Its
        // first 32 bytes are Keccak-256 (the streaming sponge above).
        {
            uint32_t sq[LS_PRF_STATE_WORDS], blockw[20] = {0}, stw[50] = {0}, outw[32];
            uint8_t  got[128], want[128];
            uint8_t *bb = (uint8_t *) blockw;
            ls_val_t v8;
            memcpy(bb, pk_seed, LS_N);
            memcpy(bb + LS_N, adrs_bytes, LS_ADRS_BYTES);
            memcpy(bb + LS_N + LS_ADRS_BYTES, sk_seed, LS_SEED_BYTES);
            keccak_absorb(stw, blockw, 20);
            keccak_pad(stw, 80);
            keccak_permute(stw);
            keccak_squeeze(outw, stw, 32);
            memcpy(want, outw, 128);
            same("PRF8 generic route, first 32 bytes vs sponge", want, ref, 32, i);
            p0 = g_ls_permutations;
            ls_prf_squeeze(sq, &prf, &adrs);
            if (g_ls_permutations - p0 != 1) {
                printf("FAIL: PRF8 squeeze counted %u permutations (case %u)\n", (unsigned) (g_ls_permutations - p0), (unsigned) i);
                exit(1);
            }
            for (uint32_t j = 0; j < 8; j++) {
                ls_prf_squeezed(&v8, sq, j);
                ls_val_to_bytes(got + LS_N * j, &v8);
            }
            same("PRF8 squeeze (8 values) vs generic route", got, want, 128, i);
            ls_prf_out(got, 128, &prf, &adrs);
            same("PRF8 ls_prf_out(128) vs generic route", got, want, 128, i);
        }

        // T_l over 0 to 70 values (block boundaries at 14, 31, 48, 65) against the byte stream.
        if (i % 8 == 0) {
            ls_keccak_t k;
            ls_tl_t     tl;
            uint32_t    n = rnd() % 71;
            p0 = g_ls_permutations;
            ls_tl_begin(&tl, pk_seed, &adrs);
            for (uint32_t j = 0; j < n; j++) {
                ls_tl_add(&tl, j % 2 ? &vb : &va);
            }
            ls_tl_end(&tl, fast);
            pf = g_ls_permutations - p0;
            ls_th_begin(&k, pk_seed, &adrs);
            for (uint32_t j = 0; j < n; j++) {
                ls_keccak_update(&k, j % 2 ? b : a, LS_N);
            }
            ls_th_end(&k, gen);
            same("T_l lanes vs byte stream", fast, gen, LS_N, i);
            equal("T_l permutations", pf, g_ls_permutations - p0 - pf, i);
        }

        // Enc: the hash, the digit sum of a trial, the bytes of a trial's state.
        {
            ls_enc_t      e, ge;
            ls_enc_fast_t f;
            uint32_t      st[50], counter = rnd_word(i), sum;
            uint8_t       digits[LS_V];
            ls_enc_init(&e, pk_seed, adrs.key_pair, a);
            ls_generic_enc_init(&ge, pk_seed, adrs.key_pair, a);
            ls_enc_hash(fast, &e, counter);
            ls_generic_enc_hash(gen, &ge, counter);
            same("Enc fast vs generic", fast, gen, LS_N, i);
            same("Enc block after the call", &e, &ge, sizeof(e), i);
            ls_enc_fast_init(&f, &ge);
            sum = ls_enc_fast_trial(st, &f, counter);
            equal("Enc digit sum", sum, ls_wots_digits(digits, gen), i);
            ls_enc_fast_hash(ctxo, st);
            same("Enc trial bytes vs generic", ctxo, gen, LS_N, i);
            ls_generic_enc_hash(gen, &ge, counter + 1);
            sum = ls_enc_fast_trial(st, &f, counter + 1);  // the same state, the next counter
            equal("Enc digit sum, next counter", sum, ls_wots_digits(digits, gen), i);
        }

        // H_msg: the digest, the leaf field, R + 1 with carries.
        {
            ls_hmsg_t h;
            uint32_t  st[50], leaf, want = 0;
            uint8_t   r[LS_N], r2[LS_N];
            memcpy(r, b, LS_N);
            for (uint32_t j = 0, n = rnd() % 4 ? rnd() % 3 : rnd() % 17; j < n; j++) {
                r[LS_N - 1 - j] = 0xFF;  // carries, up to a wrap of all 16 bytes
            }
            ls_h_msg(fast, r, pk_seed, a, msg);
            ls_generic_h_msg(gen, r, pk_seed, a, msg);
            same("H_msg fast vs generic", fast, gen, LS_DIGEST_BYTES, i);
            ls_hmsg_init(&h, r, pk_seed, a, msg);
            for (uint32_t step = 0; step < 3; step++) {
                memcpy(r2, r, LS_N);
                ls_generic_h_msg(gen, r, pk_seed, a, msg);
                leaf = ls_hmsg_leaf(st, &h);
                want = 0;
                for (uint32_t j = 0; j < LS_LEAF_INDEX_BYTES; j++) {
                    want = (want << 8) | gen[LS_MD_BYTES + j];
                }
                equal("H_msg leaf field", leaf, want, i);
                ls_hmsg_digest(ctxo, st);
                same("H_msg context digest vs generic", ctxo, gen, LS_DIGEST_BYTES, i);
                ls_hmsg_next(&h, r);
                for (int j = LS_N - 1; j >= 0; j--) {  // SPEC D7, as ls_dev.c's increment_r
                    if (++r2[j] != 0) {
                        break;
                    }
                }
                same("R + 1", r, r2, LS_N, i);
            }
        }

        // The permutation from another state: the input untouched, the result the in-place one.
        if (i % 64 == 0) {
            uint32_t in[50], keep[50], out[50];
            for (uint32_t j = 0; j < 50; j++) {
                in[j] = keep[j] = rnd();
            }
            // keccak_permute_from works in the permutation's representation (KECCAK_PERM 3, 4: the
            // v3 one; keccak_state_encode / decode do nothing otherwise): in and keep hold the
            // encoded input, plain its plain form; outputs are decoded before they are compared.
            uint32_t plain[50];
            memcpy(plain, in, sizeof(in));
            keccak_state_encode(in);
            keccak_state_encode(keep);
            keccak_permute_from(out, in);
            same("permute_from leaves its input", in, keep, sizeof(in), i);
            keccak_state_decode(out);
            memcpy(in, plain, sizeof(in));
            keccak_permute(in);
            same("permute_from vs permute", out, in, sizeof(in), i);
            memcpy(in, plain, sizeof(in));
            keccak_permute_variant(in, 1);
            same("permutation variant 1", out, in, sizeof(in), i);
            memcpy(in, plain, sizeof(in));
            keccak_permute_variant(in, 2);
            same("permutation variant 2", out, in, sizeof(in), i);
            keccak_permute_from(keep, keep);
            keccak_state_decode(keep);
            same("permute_from in place", out, keep, sizeof(in), i);
        }
    }
    if (known("", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        | known("abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        | known("testing", "5f16f4c7f149ac4f9510d9cf8cf384038ad348b3bcdc01915f95de12df9d1b02")) {
        return 1;
    }
    printf("fast paths equal the generic ones on %u random cases (%llu comparisons), shape %s, %s representation; "
           "3 known Keccak-256 values\nPASS\n",
           (unsigned) cases, (unsigned long long) g_checks, LS_SHAPE_NAME, KECCAK_INTERLEAVED ? "bit-interleaved" : "plain-lane");
    return 0;
}
