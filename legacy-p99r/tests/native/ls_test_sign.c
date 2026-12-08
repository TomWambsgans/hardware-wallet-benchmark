// (d) Signing with the C core's own functions, at a small height of the same family, whole tree.
//
//   ls_test_sign <vectors file of this build's shape> <out: signatures> <out: tampered signatures>
//
// Build with a small LS_H (ls_check.sh uses -DLS_H=8). For each record of the oracle's file it
// derives the key from SK.seed as the Rust signer does (reference derivations), builds the
// whole XMSS tree, signs the record's message and three more, and
//   - checks that key and signature are byte for byte the Rust ones (record's message),
//   - verifies every signature with ls_verify,
//   - writes "pk msg sig" lines for the Rust verifier (ls_oracle verify), and the same lines
//     with one bit flipped, which the Rust verifier must refuse.
// The tree building and the signing flow here are TEST code (no pruning, no state); the
// primitives they call are the device's.

#include "ls_merkle.h"
#include "ls_test_util.h"
#include "ls_verify.h"

// The whole tree is held in memory, so only for a small height.
LS_STATIC_ASSERT(LS_H <= 12, sign_test_small_height);

#define LEAVES (1u << LS_H)
#define EXTRA_MESSAGES 3

typedef struct {
    uint8_t sk_seed[LS_SEED_BYTES];
    uint8_t sk_prf[LS_SEED_BYTES];
    uint8_t pk[LS_PK_BYTES];                // PK.seed | PK.root
    uint8_t tree[LS_H + 1][LEAVES][LS_N];   // tree[z][j]: node j at height z
} test_key_t;

// scheme.rs:314-330 (keygen) with the whole tree kept: every one-time public key, then the levels.
static void test_keygen(test_key_t *key, const uint8_t sk_seed[LS_SEED_BYTES]) {
    ref_secrets_t ref = {key->pk, key->sk_seed, 0, 0};
    memcpy(key->sk_seed, sk_seed, LS_SEED_BYTES);
    ls_ref_expand_key(key->pk, key->sk_prf, sk_seed);
    for (uint32_t i = 0; i < LEAVES; i++) {
        ref.key_pair = i;
        ls_wots_pk_from_secret(key->tree[0][i], key->pk, i, ref_wots_secret, &ref);
    }
    for (uint32_t z = 0; z < LS_H; z++) {
        for (uint32_t j = 0; j < (LEAVES >> (z + 1)); j++) {
            ls_merkle_node(key->tree[z + 1][j], key->pk, z + 1, j, key->tree[z][2 * j], key->tree[z][2 * j + 1]);
        }
    }
    memcpy(key->pk + LS_N, key->tree[LS_H][0], LS_N);
}

// scheme.rs:348-401 (sign_with) for a whole tree: one randomizer attempt, opt_rand = PK.seed.
// Returns the number of counter trials.
static uint32_t test_sign(uint8_t sig[LS_SIG_BYTES], const test_key_t *key, const uint8_t msg[LS_MSG_BYTES]) {
    const uint8_t *pk_seed = key->pk;
    uint8_t        digest[LS_DIGEST_BYTES];
    uint16_t       leaves[LS_K];
    uint32_t       idx;
    uint8_t        root[LS_N], fors_pk[LS_N], digits[LS_V];
    ref_secrets_t  ref = {pk_seed, key->sk_seed, 0, 0};

    // The randomizer and the digest.
    ls_prf_msg(sig + LS_SIG_OFF_R, key->sk_prf, pk_seed, msg);
    ls_h_msg(digest, sig + LS_SIG_OFF_R, pk_seed, key->pk + LS_N, msg);
    ls_digest_split(&idx, leaves, digest);
    ref.key_pair = idx;

    // FORS, one tree at a time.
    ls_fors_pk_t p;
    ls_fors_pk_begin(&p, pk_seed, idx);
    for (uint32_t c = 0; c < LS_K; c++) {
        ls_fors_sign_tree(sig + LS_SIG_OFF_FORS + c * LS_FORS_OPENING_BYTES, root, pk_seed, idx, c, leaves[c],
                          ref_fors_secret, &ref);
        ls_fors_pk_add_root(&p, root);
    }
    ls_fors_pk_end(&p, fors_pk);

    // WOTS+C: the counter in slices of 1,000 trials, then the chain values.
    ls_wots_search_t   search;
    ls_search_result_t found = LS_SEARCH_MORE;
    uint32_t           counter = 0;
    ls_wots_search_init(&search, pk_seed, idx, fors_pk);
    while (found == LS_SEARCH_MORE) {
        found = ls_wots_search(&search, 1000, &counter, digits);
    }
    if (found != LS_SEARCH_FOUND) die("(d) no admissible counter");
    sig[LS_SIG_OFF_COUNTER] = (uint8_t) (counter >> 24);
    sig[LS_SIG_OFF_COUNTER + 1] = (uint8_t) (counter >> 16);
    sig[LS_SIG_OFF_COUNTER + 2] = (uint8_t) (counter >> 8);
    sig[LS_SIG_OFF_COUNTER + 3] = (uint8_t) counter;
    if (!ls_wots_sign(sig + LS_SIG_OFF_WOTS, pk_seed, idx, fors_pk, counter, ref_wots_secret, &ref)) {
        die("(d) ls_wots_sign refused the counter the search found");
    }

    // The path of leaf idx: the sibling of its ancestor at each height (scheme.rs:387-389).
    for (uint32_t z = 0; z < LS_H; z++) {
        memcpy(sig + LS_SIG_OFF_PATH + z * LS_N, key->tree[z][(idx >> z) ^ 1u], LS_N);
    }
    return search.trials;
}

static void write_line(FILE *f, const uint8_t *pk, const uint8_t *msg, const uint8_t *sig) {
    put_hex(f, pk, LS_PK_BYTES);
    fputc(' ', f);
    put_hex(f, msg, LS_MSG_BYTES);
    fputc(' ', f);
    put_hex(f, sig, LS_SIG_BYTES);
    fputc('\n', f);
}

int main(int argc, char **argv) {
    static ls_record_t r;
    static test_key_t  key;
    static uint8_t     sig[LS_SIG_BYTES];
    unsigned           records = 0, signatures = 0, identical = 0;
    if (argc != 4) {
        fprintf(stderr, "usage: %s <vectors file> <out signatures> <out tampered>\n", argv[0]);
        return 2;
    }
    keccak_setup();  // the device's Keccak needs its round constants in RAM; a no-op natively
    FILE *in = fopen(argv[1], "r");
    FILE *out = fopen(argv[2], "w");
    FILE *bad = fopen(argv[3], "w");
    if (in == NULL || out == NULL || bad == NULL) die("cannot open a file");
    read_shape(in);
    while (read_record(in, &r)) {
        test_keygen(&key, r.sk_seed);
        if (memcmp(key.pk, r.pk, LS_PK_BYTES) != 0) die("(d) the C key generation gives another public key than Rust");
        for (unsigned m = 0; m <= EXTRA_MESSAGES; m++) {
            uint8_t          msg[LS_MSG_BYTES];
            ls_verify_info_t info;
            // Message 0 is the record's; the others differ from it in every byte.
            for (unsigned i = 0; i < LS_MSG_BYTES; i++) {
                msg[i] = (uint8_t) (r.msg[i] + 83 * m + 5 * m * i);
            }
            memset(sig, 0, sizeof(sig));
            test_sign(sig, &key, msg);
            if (!ls_verify(key.pk, msg, sig, &info) || info.permutations != LS_VERIFY_PERMS) {
                die("(d) ls_verify refuses a signature made by the C functions");
            }
            if (m == 0) {
                if (memcmp(sig, r.sig, LS_SIG_BYTES) != 0) die("(d) the C signature differs from the Rust signature");
                identical++;
            }
            write_line(out, key.pk, msg, sig);
            // One flipped bit, at a position that moves through the whole signature.
            uint32_t bit = (signatures * 7919u + 13u) % (8u * LS_SIG_BYTES);
            sig[bit / 8] ^= (uint8_t) (1u << (bit % 8));
            write_line(bad, key.pk, msg, sig);
            signatures++;
        }
        records++;
    }
    fclose(in);
    fclose(out);
    fclose(bad);
    if (records == 0) die("no record in the vectors file");
    printf("shape h %d, k %d, a %d, T %d: signature %d bytes\n", LS_H, LS_K, LS_A, LS_T, LS_SIG_BYTES);
    printf("(d) %u keys generated in C (2^%d one-time keys each): public keys equal to Rust's\n", records, LS_H);
    printf("(d) %u signatures made in C and verified by ls_verify; %u of them equal to the Rust signature byte for byte\n",
           signatures, identical);
    printf("(d) wrote %u lines for the Rust verifier, and %u tampered ones\n", signatures, signatures);
    printf("PASS (C side)\n");
    return 0;
}
