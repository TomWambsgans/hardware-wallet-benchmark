// Regression tests made from the crypto review's reproductions (notes/ledger-poc/review-crypto.md,
// 2026-11-11; fixes: notes/ledger-poc/fixes.md). Includes ls_dev.c to reach its static functions
// and builds it in DEVICE mode (LS_TEST_MODE=0) with the test-only fault hooks (LS_FAULT_INJECT).
//
//   tests/review/run.sh        builds and runs this, and part A against the device-mode app
//
// Every part prints PASS or FAIL; the exit status is the number of FAILs (0 = every attack is
// refused, every leak is gone).
//
// A. (library part; the app part is tests/review/review_a.py) what a signature costs in steps of
//    the app's own budget. The original attack (a host-chosen budget of 1, GET_STATS' total)
//    is closed in the app: the device build takes no budget and returns no statistics.
// B. one corrupted FORS secret on a REUSED leaf: the hand-built signature still passes ls_verify
//    (verify-before-release cannot see it), but the device refuses it: the leaf's tag differs.
// C. a counter search that skips the least admissible counter, on a reused leaf: the same.
// D. the kept table: rank / membership at every member and its neighbours, at 0 and 2^24 - 1.
// E. a state page of zeros, and an erased one (0xFF): both refused, signing is not allowed.
// F. a flipped PK.root in the header: the key is not loaded.
// G. no secret (SK.seed, SK.prf) is left in the dead stack after an entry point returns.

#include <stdio.h>
#include <stdlib.h>

#include "ls_dev.c"

static uint8_t  g_store[LS_STORE_BYTES];
static ls_dev_t g_dev;
static uint32_t g_rand_state = 0x9E3779B9u;
static int      g_rand_zero;  // 1: "random" bytes are zero, so every coin accepts (forces a reuse)
static int      g_fails;

static void verdict(const char *part, int ok, const char *what) {
    printf("%s %s: %s\n", part, ok ? "PASS" : "FAIL", what);
    g_fails += !ok;
}

void ls_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    memcpy(dst, g_store + off, len);
}
void ls_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (src == NULL) {
        memset(g_store + off, 0, len);
    } else {
        memcpy(g_store + off, src, len);
    }
}
void ls_platform_random(uint8_t *out, uint32_t len) {
    if (g_rand_zero) {
        memset(out, 0, len);
        return;
    }
    for (uint32_t i = 0; i < len; i++) {
        g_rand_state ^= g_rand_state << 13;
        g_rand_state ^= g_rand_state >> 17;
        g_rand_state ^= g_rand_state << 5;
        out[i] = (uint8_t) (g_rand_state >> 11);
    }
}

static void hex(const char *name, const uint8_t *b, uint32_t n) {
    printf("%s ", name);
    for (uint32_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static int bit_used(const ls_dev_t *d, uint32_t r) {
    return (d->bitmap[r >> 3] >> (r & 7u)) & 1u;
}

// ---- B: a FORS secret callback with one fault ----
typedef struct {
    secret_ctx_t inner;
    uint32_t     fault_tree, fault_leaf;
} fault_ctx_t;

static void fors_secret_faulty(void *vctx, uint32_t tree, uint32_t leaf, uint8_t out[LS_N]) {
    fault_ctx_t *f = (fault_ctx_t *) vctx;
    fors_secret(&f->inner, tree, leaf, out);
    if (tree == f->fault_tree && leaf == f->fault_leaf) {
        out[0] ^= 0x01;  // one bit flip in one PRF output
    }
}

// Builds R | FORS | counter | WOTS | path for (idx, msg, R) with an optional FORS fault and with
// the counter search started at `from` (from > least admissible = a skipped counter).
static bool build_sig(ls_dev_t *d, uint8_t *sig, const uint8_t *path, uint32_t idx, const uint16_t *leaves,
                      const uint8_t r[LS_N], int fault, uint32_t from, uint32_t *counter_out, uint8_t digits[LS_V],
                      uint8_t fors_pk[LS_N]) {
    uint8_t          roots[LS_K][LS_N];
    fault_ctx_t      fc;
    ls_fors_pk_t     p;
    ls_wots_search_t s;
    uint32_t         counter;
    memcpy(sig + LS_SIG_OFF_R, r, LS_N);
    for (uint32_t c = 0; c < LS_K; c++) {
        secret_ctx_init(&fc.inner, d, idx, LS_PH_FORS);
        fc.fault_tree = fault ? 0 : 0xFFFFFFFFu;
        fc.fault_leaf = (uint32_t) (leaves[0] ^ 0x3FFu);  // a leaf far from the opened one
        ls_fors_sign_tree(sig + LS_SIG_OFF_FORS + LS_FORS_OPENING_BYTES * c, roots[c], d->pk, idx, c, leaves[c],
                          fors_secret_faulty, &fc);
    }
    ls_fors_pk_begin(&p, d->pk, idx);
    for (uint32_t c = 0; c < LS_K; c++) ls_fors_pk_add_root(&p, roots[c]);
    ls_fors_pk_end(&p, fors_pk);
    ls_wots_search_init(&s, d->pk, idx, fors_pk);
    s.next = from;
    if (ls_wots_search(&s, 1u << 24, &counter, digits) != LS_SEARCH_FOUND) return false;
    *counter_out = counter;
    put_be32(sig + LS_SIG_OFF_COUNTER, counter);
    {
        secret_ctx_t sc;
        secret_ctx_init(&sc, d, idx, LS_PH_WOTS_SECRETS);
        if (!ls_wots_sign_digits(sig + LS_SIG_OFF_WOTS, d->pk, idx, digits, wots_secret, &sc)) return false;
    }
    memcpy(sig + LS_SIG_OFF_PATH, path, LS_PATH_BYTES);
    return true;
}

// A second signature forced onto the leaf of an earlier one: the grind starts at that
// signature's R (same message), so its first attempt meets the same leaf, now used, and the
// coin (zero "random" bytes) accepts it.
static int sign_forced(ls_dev_t *d, const uint8_t msg[32], const uint8_t r[LS_N], uint8_t *out) {
    int res;
    g_rand_zero = 1;
    res = ls_dev_sign_begin(d, msg, NULL);
    if (res == LS_DEV_MORE) {
        memcpy(d->u.sg.r, r, LS_N);
    }
    while (res == LS_DEV_MORE) {
        res = ls_dev_sign_step(d, LS_DEV_SLICE);
    }
    g_rand_zero = 0;
    if (res == LS_DEV_OK && out != NULL) {
        memcpy(out, ls_dev_signature(d), LS_SIG_BYTES);
    }
    return res;
}

// ---- G: the dead stack ----
static uint8_t g_needles[4][16];

static __attribute__((noinline)) void dirty_stack(void) {
    volatile uint8_t pad[12288];
    for (uint32_t i = 0; i < sizeof(pad); i++) pad[i] = 0xCC;
}

// 16-byte windows of the 10 KB below this frame that equal a half of SK.seed or of SK.prf.
static __attribute__((noinline)) uint32_t dead_stack_hits(void) {
    volatile uint8_t           marker = 0;
    uintptr_t                  top = (uintptr_t) &marker - 64;
    volatile const uint8_t    *lo = (volatile const uint8_t *) (top - 10240);
    uint32_t                   hits = 0;
    for (uint32_t off = 0; off + 16 <= 10240; off++) {
        for (int k = 0; k < 4; k++) {
            uint32_t i = 0;
            while (i < 16 && lo[off + i] == g_needles[k][i]) i++;
            hits += (i == 16);
        }
    }
    (void) marker;
    return hits;
}

int main(void) {
    ls_dev_t *d = &g_dev;
    uint8_t   seed[32], msg[32];
    uint32_t  stack_hits = 0;
#if LS_TEST_MODE
    printf("this review test expects a DEVICE-mode build (LS_TEST_MODE=0)\n");
    return 2;
#endif
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t) (37 * i + 11);
        msg[i] = (uint8_t) (7 * i + 3);
    }
    memset(g_store, 0xA5, sizeof(g_store));
    dirty_stack();
    ls_dev_init(d);
    if (ls_dev_keygen_begin(d, seed, 0) != LS_DEV_MORE) return 1;
    memcpy(g_needles[0], d->sk_seed, 16);
    memcpy(g_needles[1], d->sk_seed + 16, 16);
    memcpy(g_needles[2], d->sk_prf, 16);
    memcpy(g_needles[3], d->sk_prf + 16, 16);
    stack_hits += dead_stack_hits();
    {
        int res;
        do {
            res = ls_dev_keygen_step(d, LS_DEV_SLICE);
            stack_hits += dead_stack_hits();
        } while (res == LS_DEV_MORE);
        if (res != LS_DEV_OK) return 1;
    }
    hex("pk", d->pk, 32);

    // ---- D: kept table ranks ----
    {
        uint32_t bad = 0;
        for (uint32_t r = 0; r < LS_DEV_KEPT; r++) {
            uint32_t x = kept_at(r);
            if (kept_rank(x) != r) bad++;
            if (x > 0 && (r == 0 || kept_at(r - 1) != x - 1) && kept_rank(x - 1) != LS_DEV_KEPT) bad++;
            if (x + 1 < (1u << 24) && (r + 1 == LS_DEV_KEPT || kept_at(r + 1) != x + 1) && kept_rank(x + 1) != LS_DEV_KEPT) bad++;
            if (r > 0 && kept_at(r - 1) >= x) bad++;
        }
        printf("D kept_rank errors %u (first %u, last %u, rank(0)=%u, rank(2^24-1)=%u)\n", bad, kept_at(0),
               kept_at(LS_DEV_KEPT - 1), kept_rank(0), kept_rank((1u << 24) - 1));
        verdict("D", bad == 0, "kept table ranks and membership");
    }

    // Preload s = 1,000 used leaves (the vectors' rule) straight into RAM and storage: the device
    // build has no SET_STATE, this is the test's own setup. These leaves have no tag.
    for (uint32_t r = 0; r < 1000; r++) {
        uint32_t rank = (1021u * r + 7u) % LS_DEV_KEPT;
        d->bitmap[rank >> 3] |= (uint8_t) (1u << (rank & 7u));
    }
    d->count = 1000;
    write_state(d);

    // ---- A (library part): one honest signature in steps of the app's own budget ----
    uint8_t  sig[LS_SIG_BYTES], path[LS_PATH_BYTES], tag1[LS_TAG_BYTES];
    uint32_t idx, steps = 0, rank1;
    uint16_t leaves[LS_K];
    {
        uint8_t dg[LS_DIGEST_BYTES];
        int     res = ls_dev_sign_begin(d, msg, NULL);
        stack_hits += dead_stack_hits();
        while (res == LS_DEV_MORE) {
            res = ls_dev_sign_step(d, LS_DEV_SLICE);
            stack_hits += dead_stack_hits();
            steps++;
        }
        if (res != LS_DEV_OK) {
            printf("A sign failed %d\n", res);
            return 1;
        }
        memcpy(sig, ls_dev_signature(d), LS_SIG_BYTES);
        rank1 = d->u.sg.rank;
        ls_h_msg(dg, sig, d->pk, d->pk + LS_N, msg);
        ls_digest_split(&idx, leaves, dg);
        memcpy(path, sig + LS_SIG_OFF_PATH, LS_PATH_BYTES);
        ls_store_read(LS_OFF_TAGS + LS_TAG_BYTES * rank1, tag1, LS_TAG_BYTES);
        printf("A one signature: %u attempts, counter %u, %u SIGN steps of the app's budget (%u): the step count no longer "
               "gives the attempt count\n", d->u.sg.attempts, get_be32(sig + LS_SIG_OFF_COUNTER), steps, LS_DEV_SLICE);
        hex("A leaf tag stored before release", tag1, LS_TAG_BYTES);
        verdict("A", steps < 64 && !tag_empty(tag1) && ls_verify(d->pk, msg, sig, NULL),
                "library part (the app part, GET_STATS and the host budget refused, is review_a.py)");
    }

    // ---- B: FORS fault on a reused leaf ----
    {
        uint8_t  sig2[LS_SIG_BYTES], dig_h[LS_V], dig_f[LS_V], pk_h[LS_N], pk_f[LS_N], tag_after[LS_TAG_BYTES];
        uint32_t c_h, c_f, pop = ls_dev_popcount(d);
        int      res;
        bool     ok_h = build_sig(d, sig2, path, idx, leaves, sig, 0, 0, &c_h, dig_h, pk_h);
        int      same = ok_h && memcmp(sig2, sig, LS_SIG_BYTES) == 0;
        printf("B honest rebuild equals the device signature: %s\n", same ? "yes" : "NO");
        res = sign_forced(d, msg, sig, sig2);
        printf("B0 honest reuse of the same leaf through the device: result %d, reused %u, bytes equal the first signature: %s\n",
               res, d->u.sg.reused, res == LS_DEV_OK && memcmp(sig2, sig, LS_SIG_BYTES) == 0 ? "yes" : "NO");
        verdict("B0", same && res == LS_DEV_OK && d->u.sg.reused == 1 && memcmp(sig2, sig, LS_SIG_BYTES) == 0,
                "a reused leaf whose tag matches is released (the acceptance rule stays)");
        bool ok_f = build_sig(d, sig2, path, idx, leaves, sig, 1, 0, &c_f, dig_f, pk_f);
        bool ver = ok_f && ls_verify(d->pk, msg, sig2, NULL) && memcmp(pk_h, pk_f, LS_N) != 0;
        g_ls_fault_fors = 1;
        printf("B faulted FORS secret (tree 0, leaf %u): P differs: %s, counter %u vs %u, ls_verify of that signature: %s\n",
               leaves[0] ^ 0x3FFu, memcmp(pk_h, pk_f, LS_N) ? "yes" : "no", c_f, c_h, ver ? "ACCEPT" : "reject");
        res = sign_forced(d, msg, sig, NULL);
        g_ls_fault_fors = 0;
        ls_store_read(LS_OFF_TAGS + LS_TAG_BYTES * rank1, tag_after, LS_TAG_BYTES);
        printf("B the device, same fault, same leaf: result %d (5 = FAULT), signature available: %s, tag unchanged: %s, "
               "state unchanged: %s\n", res, ls_dev_signature(d) ? "YES" : "no",
               memcmp(tag1, tag_after, LS_TAG_BYTES) == 0 ? "yes" : "NO", ls_dev_popcount(d) == pop ? "yes" : "NO");
        verdict("B", ver && res == LS_DEV_ERR_FAULT && ls_dev_signature(d) == NULL
                         && memcmp(tag1, tag_after, LS_TAG_BYTES) == 0 && ls_dev_popcount(d) == pop,
                "FORS fault on a reused leaf: valid under ls_verify, REFUSED by the tag, nothing released");
    }

    // ---- C: counter-search fault (skips the least admissible counter) on a reused leaf ----
    {
        uint8_t  sig3[LS_SIG_BYTES], dig[LS_V], pk_h[LS_N];
        uint32_t c_least = get_be32(sig + LS_SIG_OFF_COUNTER), c2;
        int      res;
        bool     ok = build_sig(d, sig3, path, idx, leaves, sig, 0, c_least + 1, &c2, dig, pk_h);
        bool     ver = ok && ls_verify(d->pk, msg, sig3, NULL);
        printf("C skipped counter: least %u, next admissible %u, ls_verify of that signature: %s, WOTS part differs: %s\n",
               c_least, c2, ver ? "ACCEPT" : "reject",
               memcmp(sig3 + LS_SIG_OFF_WOTS, sig + LS_SIG_OFF_WOTS, LS_WOTS_SIG_BYTES) ? "yes" : "no");
        g_ls_fault_skip_counter = 1;
        res = sign_forced(d, msg, sig, NULL);
        printf("C the device, same fault, same leaf: result %d (5 = FAULT), signature available: %s\n", res,
               ls_dev_signature(d) ? "YES" : "no");
        verdict("C", ver && res == LS_DEV_ERR_FAULT && ls_dev_signature(d) == NULL && g_ls_fault_skip_counter == 0,
                "skipped least counter on a reused leaf: valid under ls_verify, REFUSED by the tag");
        g_ls_fault_skip_counter = 0;
    }

    // ---- E: a state page of zeros or of erased bytes (0xFF), for an epoch-0 key ----
    {
        uint8_t good[LS_STATE_BYTES];
        int     ok_zero, ok_ff, sign_zero, sign_ff;
        memcpy(good, g_store + LS_OFF_STATE, LS_STATE_BYTES);
        ls_store_write(LS_OFF_STATE, NULL, LS_DEV_PAGE);
        ls_dev_init(d);
        ok_zero = d->state_ok;
        sign_zero = ls_dev_sign_begin(d, msg, NULL);
        printf("E state page all zeros: key %u, state_ok %u, SIGN begin result %d (4 = STATE, refused)\n", d->key_status,
               d->state_ok, sign_zero);
        memset(g_store + LS_OFF_STATE, 0xFF, LS_DEV_PAGE);
        ls_dev_init(d);
        ok_ff = d->state_ok;
        sign_ff = ls_dev_sign_begin(d, msg, NULL);
        printf("E state page erased 0xFF: state_ok %u, SIGN begin result %d\n", d->state_ok, sign_ff);
        memset(g_store + LS_OFF_STATE, 0, LS_DEV_PAGE);
        memcpy(g_store + LS_OFF_STATE, good, LS_STATE_BYTES);
        ls_dev_init(d);
        verdict("E", !ok_zero && !ok_ff && sign_zero == LS_DEV_ERR_STATE && sign_ff == LS_DEV_ERR_STATE && d->state_ok
                         && d->count == 1001,
                "a zeroed and an erased state page are refused; the real page still loads");
    }
    // ---- F: a corrupted PK.root in the header ----
    {
        int res;
        g_store[LS_OFF_HEADER + LS_HDR_OFF_PK + LS_N] ^= 0x01;
        ls_dev_init(d);
        res = ls_dev_sign_begin(d, msg, NULL);
        printf("F header PK.root flipped: key %u, load error %u, SIGN begin result %d (2 = NO_KEY)\n", d->key_status,
               d->load_error, res);
        verdict("F", d->key_status == LS_DEV_KEY_EMPTY && d->load_error == LS_DEV_LOAD_HEADER && res == LS_DEV_ERR_NO_KEY,
                "a flipped stored root: the key is not loaded, no public key is given, nothing is signed");
        g_store[LS_OFF_HEADER + LS_HDR_OFF_PK + LS_N] ^= 0x01;
        ls_dev_init(d);
        stack_hits += dead_stack_hits();
    }
    // ---- G ----
    printf("G windows of the dead stack equal to a half of SK.seed or SK.prf, summed after every entry point: %u\n",
           stack_hits);
#ifdef LS_REVIEW_NO_WIPE
    verdict("G(control)", stack_hits > 0, "with the wipes compiled out the test does see secrets on the dead stack");
#else
    verdict("G", stack_hits == 0, "no secret left on the dead stack after key generation, signing and load");
#endif
    printf("review checks FAILED: %d\n", g_fails);
    return g_fails != 0;
}
