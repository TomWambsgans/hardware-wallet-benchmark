// Native tests of the leanSPHINCS C core against the Rust oracle's records.
//
//   ls_test_vectors <vectors file> [exhaustive]
//
// (a) every Rust signature verifies, at exactly LS_VERIFY_PERMS permutations;
// (b) it is rejected after one bit flip in each region of the signature, in the message and in
//     the public key (with "exhaustive": also after each single bit flip of record 0);
// (c) every building block reproduces the oracle's intermediate values; the signing-side
//     primitives (FORS treehash, WOTS+C search, chain signing, key from secrets) reproduce the
//     Rust signature's own bytes from the reference secrets.
// The file's shape must be the one this binary was built for (ls_params.h, or -DLS_H=.. etc.).

#include <stddef.h>

#include "ls_merkle.h"
#include "ls_test_util.h"
#include "ls_verify.h"

static unsigned g_checks;        // comparisons made
static unsigned g_block_checks;  // those of part (c)

static void expect_eq(const uint8_t *got, const uint8_t *want, size_t len, const char *what, unsigned record) {
    g_checks++;
    if (memcmp(got, want, len) != 0) {
        fprintf(stderr, "record %u: %s differs\n  got  ", record, what);
        put_hex(stderr, got, len < 64 ? len : 64);
        fprintf(stderr, "\n  want ");
        put_hex(stderr, want, len < 64 ? len : 64);
        fprintf(stderr, "\n");
        die(what);
    }
}

static void expect(int cond, const char *what, unsigned record) {
    g_checks++;
    if (!cond) {
        fprintf(stderr, "record %u: %s\n", record, what);
        die(what);
    }
}

// ---- (a) ----
static void test_verify(const ls_record_t *r, unsigned record) {
    ls_verify_info_t info;
    expect(ls_verify(r->pk, r->msg, r->sig, &info), "(a) the Rust signature must verify", record);
    expect(info.reason == LS_VERIFY_ACCEPT, "(a) reason", record);
    expect(info.permutations == LS_VERIFY_PERMS, "(a) permutation count of a valid signature", record);
    expect(info.leaf_index == be32(r->idx), "(a) leaf index", record);
}

// ---- (b) ----
typedef struct {
    const char *name;
    size_t      start;  // first byte of the region in the signature
    size_t      len;
} region_t;

// The regions of a signature. The FORS regions take tree 1 (secret) and tree LS_K - 1 (path).
static const region_t REGIONS[] = {
    {"randomizer", LS_SIG_OFF_R, LS_N},
    {"FORS secret", LS_SIG_OFF_FORS + 1 * LS_FORS_OPENING_BYTES, LS_N},
    {"FORS path node", LS_SIG_OFF_FORS + (LS_K - 1) * LS_FORS_OPENING_BYTES + LS_N, LS_A * LS_N},
    {"counter", LS_SIG_OFF_COUNTER, LS_COUNTER_BYTES},
    {"chain value", LS_SIG_OFF_WOTS, LS_WOTS_SIG_BYTES},
    {"tree path node", LS_SIG_OFF_PATH, LS_PATH_BYTES},
};
#define REGION_COUNT (sizeof(REGIONS) / sizeof(REGIONS[0]))
#define FLIPS_PER_REGION 4

static unsigned g_flips, g_reject_encoding, g_reject_root;

// A small deterministic generator for the bit positions (xorshift32).
static uint32_t g_rng = 0x9E3779B9u;
static uint32_t rng_next(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static void expect_reject(const uint8_t *pk, const uint8_t *msg, const uint8_t *sig, const char *what,
                          unsigned record) {
    ls_verify_info_t info;
    g_flips++;
    if (ls_verify(pk, msg, sig, &info)) {
        fprintf(stderr, "record %u: accepted after a bit flip in the %s\n", record, what);
        die("(b) a tampered input verified");
    }
    expect(info.permutations <= LS_VERIFY_PERMS, "(b) a rejection costs at most a verification", record);
    if (info.reason == LS_VERIFY_BAD_ENCODING) {
        g_reject_encoding++;
    } else {
        g_reject_root++;
    }
}

static void test_bit_flips(const ls_record_t *r, unsigned record) {
    static uint8_t sig[LS_SIG_BYTES];
    uint8_t        pk[LS_PK_BYTES], msg[LS_MSG_BYTES];

    for (size_t i = 0; i < REGION_COUNT; i++) {
        for (unsigned n = 0; n < FLIPS_PER_REGION; n++) {
            uint32_t bit = rng_next() % (uint32_t) (8 * REGIONS[i].len);
            memcpy(sig, r->sig, LS_SIG_BYTES);
            sig[REGIONS[i].start + bit / 8] ^= (uint8_t) (1u << (bit % 8));
            expect_reject(r->pk, r->msg, sig, REGIONS[i].name, record);
        }
    }
    for (unsigned n = 0; n < FLIPS_PER_REGION; n++) {
        uint32_t bit = rng_next() % (8 * LS_MSG_BYTES);
        memcpy(msg, r->msg, LS_MSG_BYTES);
        msg[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(r->pk, msg, r->sig, "message", record);

        // The key: once in PK.seed, once in PK.root.
        bit = rng_next() % (8 * LS_N);
        memcpy(pk, r->pk, LS_PK_BYTES);
        pk[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(pk, r->msg, r->sig, "public key seed", record);
        bit = rng_next() % (8 * LS_N);
        memcpy(pk, r->pk, LS_PK_BYTES);
        pk[LS_N + bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(pk, r->msg, r->sig, "public key root", record);
    }
}

// Every single bit of the signature, the message and the key of one record.
static void test_bit_flips_exhaustive(const ls_record_t *r, unsigned record) {
    static uint8_t sig[LS_SIG_BYTES];
    uint8_t        pk[LS_PK_BYTES], msg[LS_MSG_BYTES];
    memcpy(sig, r->sig, LS_SIG_BYTES);
    for (uint32_t bit = 0; bit < 8 * LS_SIG_BYTES; bit++) {
        sig[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(r->pk, r->msg, sig, "signature (exhaustive)", record);
        sig[bit / 8] ^= (uint8_t) (1u << (bit % 8));
    }
    memcpy(msg, r->msg, LS_MSG_BYTES);
    for (uint32_t bit = 0; bit < 8 * LS_MSG_BYTES; bit++) {
        msg[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(r->pk, msg, r->sig, "message (exhaustive)", record);
        msg[bit / 8] ^= (uint8_t) (1u << (bit % 8));
    }
    memcpy(pk, r->pk, LS_PK_BYTES);
    for (uint32_t bit = 0; bit < 8 * LS_PK_BYTES; bit++) {
        pk[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        expect_reject(pk, r->msg, r->sig, "public key (exhaustive)", record);
        pk[bit / 8] ^= (uint8_t) (1u << (bit % 8));
    }
}

// ---- (c) ----
static void test_address_layout(void) {
    // hash.rs:175-194 (test address_layout), with layer 0 and tree 0 as in this family.
    const ls_adrs_t adrs = {LS_ADRS_FORS_TREE, 0x0708090Au, 0x0B0C0D0Eu, 0x0F101112u};
    const uint8_t   want[LS_ADRS_BYTES] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18};
    uint8_t         got[LS_ADRS_BYTES];
    ls_adrs_bytes(got, &adrs);
    expect_eq(got, want, LS_ADRS_BYTES, "(c) address layout", 0);
}

static void test_blocks(const ls_record_t *r, unsigned record) {
    const uint8_t *pk_seed = r->pk;
    const uint8_t *pk_root = r->pk + LS_N;
    const uint8_t *fors_sig = r->sig + LS_SIG_OFF_FORS;
    const uint8_t *wots_sig = r->sig + LS_SIG_OFF_WOTS;
    uint8_t        out[LS_SEED_BYTES], out2[LS_SEED_BYTES];
    uint8_t        digest[LS_DIGEST_BYTES];
    uint16_t       leaves[LS_K];
    uint32_t       idx, counter;
    uint8_t        digits[LS_V];
    ref_secrets_t  ref = {pk_seed, r->sk_seed, 0, 0};

    // The reference key expansion and the randomizer.
    ls_ref_expand_key(out, out2, r->sk_seed);
    expect_eq(out, r->pk_seed, LS_N, "(c) PK.seed from SK.seed", record);
    expect_eq(out2, r->sk_prf, LS_SEED_BYTES, "(c) SK.prf from SK.seed", record);
    expect_eq(r->pk_seed, pk_seed, LS_N, "(c) the public key starts with PK.seed", record);
    ls_prf_msg(out, r->sk_prf, r->opt_rand, r->msg);
    expect_eq(out, r->randomizer, LS_N, "(c) PRF_msg", record);
    expect_eq(out, r->sig + LS_SIG_OFF_R, LS_N, "(c) the signature starts with R", record);

    // The digest and its split.
    ls_h_msg(digest, r->randomizer, pk_seed, pk_root, r->msg);
    expect_eq(digest, r->digest, LS_DIGEST_BYTES, "(c) H_msg digest", record);
    ls_digest_split(&idx, leaves, digest);
    expect(idx == be32(r->idx), "(c) digest split: leaf index", record);
    for (uint32_t c = 0; c < LS_K; c++) {
        expect(leaves[c] == (uint16_t) ((r->fors_leaves[2 * c] << 8) | r->fors_leaves[2 * c + 1]),
               "(c) digest split: FORS leaf", record);
    }
    ref.key_pair = idx;

    // FORS: a secret, every root from its opening, the public key both ways.
    ref_fors_secret(&ref, 0, leaves[0], out);
    expect_eq(out, r->fors_secret0, LS_N, "(c) FORS secret (PRF)", record);
    ls_fors_pk_t fors_pk;
    ls_fors_pk_begin(&fors_pk, pk_seed, idx);
    for (uint32_t c = 0; c < LS_K; c++) {
        ls_fors_root_from_opening(out, pk_seed, idx, c, leaves[c], fors_sig + c * LS_FORS_OPENING_BYTES);
        expect_eq(out, r->fors_roots + c * LS_N, LS_N, "(c) FORS root from opening", record);
        ls_fors_pk_add_root(&fors_pk, r->fors_roots + c * LS_N);
    }
    ls_fors_pk_end(&fors_pk, out);
    expect_eq(out, r->fors_pk, LS_N, "(c) FORS public key from the roots", record);
    ls_fors_pk_from_sig(out, pk_seed, idx, leaves, fors_sig);
    expect_eq(out, r->fors_pk, LS_N, "(c) FORS public key from the signature", record);

    // FORS signing side: the treehash of every tree from the reference secrets gives the
    // Rust signature's opening and the oracle's root.
    for (uint32_t c = 0; c < LS_K; c++) {
        uint8_t  opening[LS_FORS_OPENING_BYTES];
        uint32_t before = g_ls_permutations;
        ref.calls = 0;
        ls_fors_sign_tree(opening, out, pk_seed, idx, c, leaves[c], ref_fors_secret, &ref);
        expect_eq(opening, fors_sig + c * LS_FORS_OPENING_BYTES, LS_FORS_OPENING_BYTES,
                  "(c) FORS opening from the treehash", record);
        expect_eq(out, r->fors_roots + c * LS_N, LS_N, "(c) FORS root from the treehash", record);
        expect(ref.calls == (1u << LS_A), "(c) FORS treehash: one secret per leaf", record);
        expect(g_ls_permutations - before == 3 * (1u << LS_A) - 1, "(c) FORS treehash permutations", record);
    }

    // WOTS+C: the encoding hash, the digits, the least counter.
    ls_enc_t enc;
    counter = be32(r->counter);
    expect(counter == be32(r->sig + LS_SIG_OFF_COUNTER), "(c) the counter's place in the signature", record);
    ls_enc_init(&enc, pk_seed, idx, r->fors_pk);
    ls_enc_hash(out, &enc, counter);
    expect_eq(out, r->enc_hash, LS_N, "(c) WOTS+C encoding hash", record);
    expect(ls_wots_digits(digits, out) == LS_T, "(c) WOTS+C digit sum", record);
    expect_eq(digits, r->digits, LS_V, "(c) WOTS+C digits", record);
    memset(digits, 0xFF, LS_V);
    expect(ls_wots_encode(digits, pk_seed, idx, r->fors_pk, counter), "(c) WOTS+C encode accepts", record);
    expect_eq(digits, r->digits, LS_V, "(c) WOTS+C encode digits", record);
    if (counter > 0) {
        expect(!ls_wots_encode(digits, pk_seed, idx, r->fors_pk, counter - 1), "(c) counter - 1 is not admissible",
               record);
    }

    // The resumable search, in slices of 777 trials, finds the Rust signer's (least) counter.
    ls_wots_search_t   search;
    ls_search_result_t found = LS_SEARCH_MORE;
    uint32_t           found_counter = 0xFFFFFFFFu, slices = 0;
    ls_wots_search_init(&search, pk_seed, idx, r->fors_pk);
    while (found == LS_SEARCH_MORE) {
        found = ls_wots_search(&search, 777, &found_counter, digits);
        slices++;
    }
    expect(found == LS_SEARCH_FOUND && found_counter == counter, "(c) counter search finds the least counter", record);
    expect(search.trials == counter + 1 && slices == counter / 777 + 1, "(c) counter search trials and slices", record);
    expect_eq(digits, r->digits, LS_V, "(c) counter search digits", record);
    found_counter = 0;
    expect(ls_wots_search(&search, 777, &found_counter, digits) == LS_SEARCH_FOUND && found_counter == counter,
           "(c) a finished search repeats its counter", record);

    // The end of the counter space (white box: start two counters before it): the search stops.
    if (record == 0) {
        ls_wots_search_init(&search, pk_seed, idx, r->fors_pk);
        search.next = 0xFFFFFFFEu;
        found = ls_wots_search(&search, 10, &found_counter, digits);
        // Either of the last two counters is admissible with probability 1e-4 each.
        expect(found == LS_SEARCH_EXHAUSTED || (found == LS_SEARCH_FOUND && found_counter >= 0xFFFFFFFEu),
               "(c) counter search stops at 2^32 - 1", record);
        if (found == LS_SEARCH_EXHAUSTED) {
            expect(search.trials == 2, "(c) counter search tried the last two counters", record);
            expect(ls_wots_search(&search, 10, &found_counter, digits) == LS_SEARCH_EXHAUSTED,
                   "(c) an exhausted search stays exhausted", record);
        }
    }

    // WOTS+C: a secret, a chain, the public key from the signature and from the secrets, and
    // the chain values from the secrets (the Rust signature's WOTS part).
    ref_wots_secret(&ref, 0, out);
    expect_eq(out, r->wots_secret0, LS_N, "(c) WOTS secret (PRF)", record);
    ls_wots_chain(out, pk_seed, idx, 0, 0, r->digits[0]);
    expect_eq(out, wots_sig, LS_N, "(c) WOTS chain 0 walked to its digit", record);
    expect(ls_wots_pk_from_sig(out, pk_seed, idx, r->digits, wots_sig), "(c) WOTS pk from signature", record);
    expect_eq(out, r->wots_leaf, LS_N, "(c) WOTS public key (leaf) from the signature", record);
    ls_wots_pk_from_secret(out, pk_seed, idx, ref_wots_secret, &ref);
    expect_eq(out, r->wots_leaf, LS_N, "(c) WOTS public key (leaf) from the secrets", record);
    static uint8_t wots_out[LS_WOTS_SIG_BYTES];
    expect(ls_wots_sign_digits(wots_out, pk_seed, idx, r->digits, ref_wots_secret, &ref), "(c) WOTS sign (digits)",
           record);
    expect_eq(wots_out, wots_sig, LS_WOTS_SIG_BYTES, "(c) WOTS chain values from the secrets and the digits", record);
    memset(wots_out, 0, sizeof(wots_out));
    expect(ls_wots_sign(wots_out, pk_seed, idx, r->fors_pk, counter, ref_wots_secret, &ref), "(c) WOTS sign (counter)",
           record);
    expect_eq(wots_out, wots_sig, LS_WOTS_SIG_BYTES, "(c) WOTS chain values from the secrets and the counter", record);
    expect(!ls_wots_sign(wots_out, pk_seed, idx, r->fors_pk, counter + 1, ref_wots_secret, &ref) ||
               ls_wots_encode(digits, pk_seed, idx, r->fors_pk, counter + 1),
           "(c) WOTS sign refuses an inadmissible counter", record);
    // The fault check: one digit raised by one must be refused.
    memcpy(digits, r->digits, LS_V);
    for (uint32_t i = 0; i < LS_V; i++) {
        if (digits[i] < LS_CHAIN_LEN - 1) {
            digits[i]++;
            break;
        }
    }
    memset(wots_out, 0xAA, sizeof(wots_out));
    expect(!ls_wots_sign_digits(wots_out, pk_seed, idx, digits, ref_wots_secret, &ref),
           "(c) WOTS sign refuses a wrong sum", record);
    for (uint32_t i = 0; i < LS_WOTS_SIG_BYTES; i++) {
        if (wots_out[i] != 0) die("(c) WOTS sign leaves chain values after refusing");
    }
    digits[0] = LS_CHAIN_LEN;
    expect(!ls_wots_sign_digits(wots_out, pk_seed, idx, digits, ref_wots_secret, &ref),
           "(c) WOTS sign refuses a digit of 4", record);
    expect(!ls_wots_pk_from_sig(out, pk_seed, idx, digits, wots_sig), "(c) WOTS pk refuses a digit of 4", record);

    // The XMSS tree: the root from the leaf and the path.
    ls_merkle_root_from_path(out, pk_seed, idx, r->wots_leaf, r->sig + LS_SIG_OFF_PATH, LS_H);
    expect_eq(out, r->root, LS_N, "(c) root from leaf and path", record);
    expect_eq(out, pk_root, LS_N, "(c) the root is PK.root", record);
}

int main(int argc, char **argv) {
    static ls_record_t r;
    unsigned           records = 0;
    int                exhaustive = argc > 2 && strcmp(argv[2], "exhaustive") == 0;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <vectors file> [exhaustive]\n", argv[0]);
        return 2;
    }
    keccak_setup();  // the device's Keccak needs its round constants in RAM; a no-op natively
    FILE *f = fopen(argv[1], "r");
    if (f == NULL) die("cannot open the vectors file");
    read_shape(f);
    test_address_layout();
    while (read_record(f, &r)) {
        test_verify(&r, records);
        test_bit_flips(&r, records);
        if (exhaustive && records == 0) {
            test_bit_flips_exhaustive(&r, records);
        }
        unsigned before = g_checks;
        test_blocks(&r, records);
        g_block_checks += g_checks - before;
        records++;
    }
    fclose(f);
    if (records == 0) die("no record in the vectors file");
    printf("shape %s (h %d, k %d, a %d, T %d): signature %d bytes, digest %d bytes\n", LS_SHAPE_NAME, LS_H, LS_K, LS_A,
           LS_T, LS_SIG_BYTES, LS_DIGEST_BYTES);
    printf("(a) %u Rust signatures verified, each at %d permutations\n", records, LS_VERIFY_PERMS);
    printf("(b) %u single-bit flips rejected (%u at the encoding, %u at the root)%s\n", g_flips, g_reject_encoding,
           g_reject_root, exhaustive ? ", every bit of record 0 included" : "");
    printf("(c) %u comparisons with the oracle's values passed\n", g_block_checks);
    printf("PASS\n");
    return 0;
}
