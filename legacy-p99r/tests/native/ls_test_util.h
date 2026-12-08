#pragma once

// Shared by the native tests of the leanSPHINCS C core (ls_test_vectors.c, ls_test_sign.c,
// ls_measure.c): the oracle's records (tests/native/ls_oracle/ls_oracle.rs writes them), hex,
// and the reference secret derivations as callbacks.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "ls_fors.h"
#include "ls_hash.h"
#include "ls_params.h"
#include "ls_wots.h"

// One record of a vectors file: a key, a message, the Rust signature and its intermediate values.
typedef struct {
    uint8_t sk_seed[LS_SEED_BYTES];
    uint8_t pk_seed[LS_N];
    uint8_t sk_prf[LS_SEED_BYTES];
    uint8_t pk[LS_PK_BYTES];
    uint8_t msg[LS_MSG_BYTES];
    uint8_t attempt[4];                  // randomizer grind attempts of the Rust test signer, big-endian
    uint8_t opt_rand[LS_N];
    uint8_t randomizer[LS_N];
    uint8_t digest[LS_DIGEST_BYTES];
    uint8_t idx[4];                      // big-endian
    uint8_t fors_leaves[2 * LS_K];       // big-endian 16-bit each
    uint8_t fors_secret0[LS_N];          // the secret of tree 0's opened leaf
    uint8_t fors_roots[LS_K * LS_N];
    uint8_t fors_pk[LS_N];
    uint8_t counter[4];                  // big-endian
    uint8_t enc_hash[LS_N];
    uint8_t digits[LS_V];
    uint8_t wots_secret0[LS_N];          // the secret start of chain 0 of the one-time key
    uint8_t wots_leaf[LS_N];
    uint8_t root[LS_N];
    uint8_t sig[LS_SIG_BYTES];
} ls_record_t;

typedef struct {
    const char *name;
    size_t      offset;
    size_t      len;
} ls_field_t;

#define LS_FIELD(f) {#f, offsetof(ls_record_t, f), sizeof(((ls_record_t *) 0)->f)}
static const ls_field_t LS_FIELDS[] = {
    LS_FIELD(sk_seed),    LS_FIELD(pk_seed),  LS_FIELD(sk_prf),       LS_FIELD(pk),         LS_FIELD(msg),
    LS_FIELD(attempt),    LS_FIELD(opt_rand), LS_FIELD(randomizer),   LS_FIELD(digest),     LS_FIELD(idx),
    LS_FIELD(fors_leaves), LS_FIELD(fors_secret0), LS_FIELD(fors_roots), LS_FIELD(fors_pk), LS_FIELD(counter),
    LS_FIELD(enc_hash),   LS_FIELD(digits),   LS_FIELD(wots_secret0), LS_FIELD(wots_leaf),  LS_FIELD(root),
    LS_FIELD(sig),
};
#define LS_FIELD_COUNT (sizeof(LS_FIELDS) / sizeof(LS_FIELDS[0]))

static inline void die(const char *what) {
    fprintf(stderr, "FAIL: %s\n", what);
    exit(1);
}

static inline uint32_t be32(const uint8_t *in) {
    return ((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16) | ((uint32_t) in[2] << 8) | (uint32_t) in[3];
}

static inline int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

// Decodes exactly len bytes of hex; dies on anything else.
static inline void unhex(uint8_t *out, size_t len, const char *hex, const char *name) {
    if (strlen(hex) != 2 * len) {
        fprintf(stderr, "field %s: %zu hex digits, expected %zu\n", name, strlen(hex), 2 * len);
        die("vector field length (is the file of this build's shape?)");
    }
    for (size_t i = 0; i < len; i++) {
        int hi = hex_digit(hex[2 * i]), lo = hex_digit(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) die("vector field is not hex");
        out[i] = (uint8_t) (hi * 16 + lo);
    }
}

static inline void put_hex(FILE *f, const uint8_t *in, size_t len) {
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%02x", in[i]);
    }
}

// Reads the file's first line, "shape=h24 k17 a10 T127 ...", and checks it is this build's.
static inline void read_shape(FILE *f) {
    char     line[256];
    unsigned h, k, a, t;
    if (fgets(line, sizeof(line), f) == NULL || sscanf(line, "shape=h%u k%u a%u T%u", &h, &k, &a, &t) != 4) {
        die("vectors file: no shape line");
    }
    if (h != LS_H || k != LS_K || a != LS_A || t != LS_T) {
        fprintf(stderr, "file: h%u k%u a%u T%u; build: h%d k%d a%d T%d\n", h, k, a, t, LS_H, LS_K, LS_A, LS_T);
        die("vectors file is of another shape than this build");
    }
}

// Reads the next record. Returns 0 at the end of the file. Every field must be present.
static inline int read_record(FILE *f, ls_record_t *r) {
    static char line[2 * LS_SIG_BYTES + 64];
    size_t      seen = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *eq = strchr(line, '=');
        if (eq == NULL) die("vectors file: a line without '='");
        *eq = '\0';
        char *value = eq + 1;
        value[strcspn(value, "\r\n")] = '\0';
        if (strcmp(line, "begin") == 0) continue;
        if (strcmp(line, "end") == 0) {
            if (seen != LS_FIELD_COUNT) die("vectors file: a record lacks fields");
            return 1;
        }
        size_t i = 0;
        while (i < LS_FIELD_COUNT && strcmp(line, LS_FIELDS[i].name) != 0) i++;
        if (i == LS_FIELD_COUNT) die("vectors file: unknown field");
        unhex((uint8_t *) r + LS_FIELDS[i].offset, LS_FIELDS[i].len, value, LS_FIELDS[i].name);
        seen++;
    }
    return 0;
}

// ---- The reference signer's secrets (wots.rs:48-51, fors.rs:41-44), as the callbacks ----
typedef struct {
    const uint8_t *pk_seed;
    const uint8_t *sk_seed;
    uint32_t       key_pair;
    uint32_t       calls;  // how many secrets were asked for
} ref_secrets_t;

static inline void ref_wots_secret(void *ctx, uint32_t chain, uint8_t out[LS_N]) {
    ref_secrets_t  *s = (ref_secrets_t *) ctx;
    const ls_adrs_t adrs = {LS_ADRS_WOTS_PRF, s->key_pair, chain, 0};
    ls_prf(out, s->pk_seed, s->sk_seed, &adrs);
    s->calls++;
}

static inline void ref_fors_secret(void *ctx, uint32_t tree, uint32_t leaf, uint8_t out[LS_N]) {
    ref_secrets_t  *s = (ref_secrets_t *) ctx;
    const ls_adrs_t adrs = {LS_ADRS_FORS_PRF, s->key_pair, 0, (tree << LS_A) + leaf};
    ls_prf(out, s->pk_seed, s->sk_seed, &adrs);
    s->calls++;
}
