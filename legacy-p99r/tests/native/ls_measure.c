// Permutation counts of the leanSPHINCS C core, measured natively (g_ls_permutations).
//
//   ls_measure <P99r vectors file> [searches, default 2000]
//
// These are COUNTS of Keccak-f[1600] calls, the same on any machine. Nothing here is a device
// timing.

#include "ls_merkle.h"
#include "ls_test_util.h"
#include "ls_verify.h"

// A secret source that costs no permutation, to count the hashing of a tree or key alone.
static void free_wots_secret(void *ctx, uint32_t chain, uint8_t out[LS_N]) {
    (void) ctx;
    memset(out, (int) (chain + 1), LS_N);
}

static void free_fors_secret(void *ctx, uint32_t tree, uint32_t leaf, uint8_t out[LS_N]) {
    (void) ctx;
    memset(out, (int) (tree + leaf + 1), LS_N);
}

static int compare_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
    return x < y ? -1 : (x > y ? 1 : 0);
}

int main(int argc, char **argv) {
    static ls_record_t r;
    static uint8_t     wots_sig[LS_WOTS_SIG_BYTES];
    uint8_t            opening[LS_FORS_OPENING_BYTES], root[LS_N], leaf[LS_N], digits[LS_V];
    unsigned           searches = argc > 2 ? (unsigned) atoi(argv[2]) : 2000;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <vectors file> [searches]\n", argv[0]);
        return 2;
    }
    keccak_setup();  // the device's Keccak needs its round constants in RAM; a no-op natively
    FILE *f = fopen(argv[1], "r");
    if (f == NULL) die("cannot open the vectors file");
    read_shape(f);
    if (!read_record(f, &r)) die("no record");
    fclose(f);

    const uint8_t   *pk_seed = r.pk;
    uint32_t         idx = be32(r.idx);
    ref_secrets_t    ref = {pk_seed, r.sk_seed, idx, 0};
    ls_verify_info_t info;

    printf("shape %s: h %d, k %d, a %d, T %d\n", LS_SHAPE_NAME, LS_H, LS_K, LS_A, LS_T);

    // Verify.
    if (!ls_verify(r.pk, r.msg, r.sig, &info)) die("the record's signature does not verify");
    printf("verify: %u permutations (formula LS_VERIFY_PERMS = %d: H_msg %d, FORS %d x %d, FORS key %d, encoding %d, "
           "chains %d, WOTS key %d, path %d)\n",
           info.permutations, LS_VERIFY_PERMS, LS_PERMS_H_MSG, LS_K, LS_PERMS_FORS_TREE_VERIFY, LS_PERMS_FORS_PK,
           LS_PERMS_WOTS_ENC, LS_PERMS_CHAINS_VERIFY, LS_PERMS_WOTS_PK, LS_PERMS_PATH);

    // One FORS tree: hashing alone, then with the reference secrets (one PRF per leaf).
    g_ls_permutations = 0;
    ls_fors_sign_tree(opening, root, pk_seed, idx, 0, 5, free_fors_secret, NULL);
    printf("one FORS tree, hashing only: %u permutations (2^a leaves + 2^a - 1 nodes)\n", g_ls_permutations);
    g_ls_permutations = 0;
    ls_fors_sign_tree(opening, root, pk_seed, idx, 0, 5, ref_fors_secret, &ref);
    printf("one FORS tree, with one PRF per secret: %u permutations; all %d trees: %u; FORS key: %d\n",
           g_ls_permutations, LS_K, LS_K * g_ls_permutations, LS_PERMS_FORS_PK);

    // One WOTS+C public key (an XMSS leaf).
    g_ls_permutations = 0;
    ls_wots_pk_from_secret(leaf, pk_seed, idx, free_wots_secret, NULL);
    printf("one WOTS+C public key, hashing only: %u permutations (64 x 3 chain steps + %d for T_v)\n",
           g_ls_permutations, LS_PERMS_WOTS_PK);
    g_ls_permutations = 0;
    ls_wots_pk_from_secret(leaf, pk_seed, idx, ref_wots_secret, &ref);
    printf("one WOTS+C public key, with one PRF per secret: %u permutations\n", g_ls_permutations);

    // The WOTS+C chain values of a signature.
    g_ls_permutations = 0;
    if (!ls_wots_sign(wots_sig, pk_seed, idx, r.fors_pk, be32(r.counter), ref_wots_secret, &ref)) die("ls_wots_sign");
    printf("WOTS+C chain values of one signature, with one PRF per secret: %u permutations (1 encoding + 64 + T)\n",
           g_ls_permutations);

    // The counter search: `searches` different messages, each from counter 0.
    uint32_t *trials = (uint32_t *) malloc(searches * sizeof(uint32_t));
    if (trials == NULL) die("malloc");
    double sum = 0;
    g_ls_permutations = 0;
    for (unsigned i = 0; i < searches; i++) {
        // The message a key signs is a FORS public key: here 16 pseudorandom bytes per search.
        const ls_adrs_t  adrs = {LS_ADRS_FORS_ROOTS, i, 0x6D656173u, 0};
        uint8_t          msg[LS_N];
        ls_wots_search_t search;
        uint32_t         counter;
        ls_th16(msg, pk_seed, &adrs, r.fors_pk);
        ls_wots_search_init(&search, pk_seed, i & LS_LEAF_INDEX_MASK, msg);
        while (ls_wots_search(&search, 4096, &counter, digits) == LS_SEARCH_MORE) {
        }
        trials[i] = search.trials;
        sum += search.trials;
    }
    qsort(trials, searches, sizeof(uint32_t), compare_u32);
    printf("counter search over %u messages: mean %.1f trials (one permutation each), median %u, p99 %u, max %u\n",
           searches, sum / searches, trials[searches / 2], trials[(searches * 99) / 100], trials[searches - 1]);
    printf("counter search permutations in all: %u (includes %u message derivations)\n", g_ls_permutations, searches);
    free(trials);
    return 0;
}
