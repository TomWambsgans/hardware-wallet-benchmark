#include <string.h>

#include "keccak.h"
#include "ls_dev.h"
#include "ls_hash_fast.h"
#include "ls_merkle.h"
#include "ls_verify.h"

// See ls_dev.h. Reference: host/leansphincs_ref.py; "ref:" below names its functions.

// The flash plan, the 3-byte kept table and the level arithmetic are P99r's.
LS_STATIC_ASSERT(LS_H == 24 && LS_K == 17 && LS_A == 10 && LS_T == 127 && LS_N == 16, ls_dev_is_p99r);
LS_STATIC_ASSERT(LS_DEV_LAYOUT == 1 || LS_DEV_LAYOUT == 2, ls_dev_layout);
LS_STATIC_ASSERT(sizeof(ls_dev_node_t) == 20, ls_dev_node_is_the_checkpoint_entry);
LS_STATIC_ASSERT(LS_STORE_BYTES == 187904 && LS_CKPT_BYTES <= LS_DEV_PAGE, ls_dev_store_plan);
LS_STATIC_ASSERT(LS_STATE_BYTES == 286 && LS_OFF_TAGS % LS_DEV_PAGE == 0, ls_dev_state_page);

#if defined(__GNUC__) || defined(__clang__)
#define LS_NOINLINE __attribute__((noinline))
#define LS_MAYBE_UNUSED __attribute__((unused))
#else
#define LS_NOINLINE
#define LS_MAYBE_UNUSED
#endif

#ifdef LS_FAULT_INJECT
// Tests only (tests/native, tests/review): a model of one fault. Never defined in an app build
// (main.c refuses to compile with it).
uint32_t g_ls_fault_fors;          // 1: flip one bit of the secret of FORS tree 0, leaf (opened leaf ^ 0x3FF)
uint32_t g_ls_fault_skip_counter;  // 1: the counter search misses the least admissible counter (once)
#endif
LS_STATIC_ASSERT(LS_OFF_LEAF % LS_DEV_PAGE == 0 && LS_OFF_LEVELS % LS_DEV_PAGE == 0, ls_dev_page_aligned);

// Permutations of one WOTS+C public key and of one FORS tree, with the secrets.
#if LS_DEV_LAYOUT == 2
#define LEAF_PERMS (LS_V / 2 + LS_V * (LS_CHAIN_LEN - 1) + LS_PERMS_WOTS_PK)  // 232
#define TREE_PERMS ((1u << (LS_A - 1)) + (2u << LS_A) - 1u)                   // 2,559
#else
#define LEAF_PERMS (LS_V + LS_V * (LS_CHAIN_LEN - 1) + LS_PERMS_WOTS_PK)      // 264
#define TREE_PERMS ((1u << LS_A) + (2u << LS_A) - 1u)                         // 3,071
#endif
// What the last step of a signature may cost (secrets, chains, path, checks): 518 at most for
// the vector key (SPEC 4.5); only used to decide whether it still fits the current step.
#define FINISH_PERMS 600u

static const char LEDGER_TAG[] = "leanSPHINCS-ledger-v1";  // SPEC 3.1, 21 bytes
static const char MAGIC[] = "LSP1";
static const char STATE_MAGIC[] = "LSS1";              // SPEC 4.1, the state page
static const char LEAF_TAG[] = "leanSPHINCS-ledger-leaf-tag";  // SPEC 4.6, 27 bytes
#if LS_TEST_MODE
static const char TEST_RNG_TAG[] = "leanSPHINCS-ledger-test-rng";  // SPEC 6.1, 27 bytes
#endif

// ---- Bytes ----

static void put_be32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) (x >> 24);
    p[1] = (uint8_t) (x >> 16);
    p[2] = (uint8_t) (x >> 8);
    p[3] = (uint8_t) x;
}

static uint32_t get_be24(const uint8_t *p) {
    return ((uint32_t) p[0] << 16) | ((uint32_t) p[1] << 8) | (uint32_t) p[2];
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | get_be24(p + 1);
}

// Clears secrets; a plain memset before a variable dies may be removed by the compiler.
static void wipe(void *p, uint32_t n) {
    ls_wipe(p, n);
}

// FNV-1a, the check word of the checkpoint page (against a torn write, not against an attacker).
static uint32_t fnv1a(const uint8_t *p, uint32_t n) {
    uint32_t h = 2166136261u;
    while (n-- > 0) {
        h = (h ^ *p++) * 16777619u;
    }
    return h;
}

static uint32_t bit_length(uint32_t x) {
    uint32_t n = 0;
    while (x != 0) {
        n++;
        x >>= 1;
    }
    return n;
}

// ---- Permutation accounting ----

static void account(ls_dev_t *d) {
    d->perms[d->phase] += g_ls_permutations - d->mark;
    d->mark = g_ls_permutations;
}

// Counts what ran so far to the old phase, switches; returns the old phase.
static uint8_t set_phase(ls_dev_t *d, uint8_t phase) {
    uint8_t old = d->phase;
    account(d);
    d->phase = phase;
    return old;
}

static void op_start(ls_dev_t *d, uint8_t phase) {
    memset(d->perms, 0, sizeof(d->perms));
    d->mark = g_ls_permutations;
    d->phase = phase;
}

uint32_t ls_dev_perms_total(const ls_dev_t *d) {
    uint32_t total = 0;
    for (uint32_t i = 0; i < LS_PH_COUNT; i++) {
        if (i != LS_PH_TEST_RNG) {
            total += d->perms[i];
        }
    }
    return total;
}

// ---- Hashes the core does not have ----

// Keccak-256 of len < 136 bytes at the start of a zeroed word block: one permutation, 32 bytes.
static void k256_short(uint8_t out[32], const uint32_t *block, uint32_t len) {
    uint32_t state[50];
    uint32_t digest[8];
    memset(state, 0, sizeof(state));
    keccak_absorb(state, block, (len + 3) / 4);
    keccak_pad(state, len);
    keccak_permute(state);
    g_ls_permutations++;
    keccak_squeeze(digest, state, 8);
    memcpy(out, digest, 32);
    // Every caller hashes a secret (seed, seed', the test DRBG's seed): the state gives it back.
    wipe(state, sizeof(state));
    wipe(digest, sizeof(digest));
}

// The leaf tag (SPEC 4.6): what the one-time key of leaf idx signed, the FORS public key P and
// the WOTS+C counter. Trunc8(Keccak-256(tag string | PK.seed | BE32(idx) | P | BE32(c))), the low
// bit of the first byte set so that a tag is never the all-zero "no tag" slot. 67 bytes, 1 perm.
static void leaf_tag(const ls_dev_t *d, uint32_t idx, const uint8_t fors_pk[LS_N], uint32_t counter,
                     uint8_t out[LS_TAG_BYTES]) {
    uint32_t block[17];
    uint8_t  h[32];
    uint8_t *b = (uint8_t *) block;
    memset(block, 0, sizeof(block));
    memcpy(b, LEAF_TAG, 27);
    memcpy(b + 27, d->pk, LS_N);
    put_be32(b + 27 + LS_N, idx);
    memcpy(b + 31 + LS_N, fors_pk, LS_N);
    put_be32(b + 31 + 2 * LS_N, counter);
    k256_short(h, block, 35 + 2 * LS_N);
    memcpy(out, h, LS_TAG_BYTES);
    out[0] |= 1u;
}

static bool tag_empty(const uint8_t t[LS_TAG_BYTES]) {
    uint8_t x = 0;
    for (uint32_t i = 0; i < LS_TAG_BYTES; i++) {
        x |= t[i];
    }
    return x == 0;
}

// PRF2 (SPEC 2.2): Keccak-256(PK.seed | ADRS | SK.seed), the whole 32 bytes.
static void prf2(const ls_dev_t *d, uint8_t out[32], uint32_t type, uint32_t key_pair, uint32_t word2,
                 uint32_t word3) {
    const ls_adrs_t adrs = {type, key_pair, word2, word3};
    uint32_t        block[20];
    uint8_t        *b = (uint8_t *) block;
    memcpy(b, d->pk, LS_N);
    ls_adrs_bytes(b + LS_N, &adrs);
    memcpy(b + LS_PREFIX_BYTES, d->sk_seed, LS_SEED_BYTES);
    k256_short(out, block, LS_PREFIX_BYTES + LS_SEED_BYTES);
    wipe(block, sizeof(block));
}

// SPEC 3.1: seed' = Keccak-256(tag | enc | seed), then leanVM's expand_key on seed'.
// Sets sk_seed, sk_prf and PK.seed (pk[0..16]). 3 permutations.
static void derive_key(ls_dev_t *d, const uint8_t seed[32], uint32_t epoch) {
    uint32_t block[19];  // 73 bytes
    uint8_t *b = (uint8_t *) block;
    uint8_t *enc = b + 21;
    memset(block, 0, sizeof(block));
    memcpy(b, LEDGER_TAG, 21);
    enc[0] = LS_DEV_PROFILE;       // profile layout version
    enc[1] = 0;                    // FTS kind: plain FORS
    enc[2] = LS_N;
    enc[3] = LS_H;
    enc[4] = 1;                    // layers
    enc[5] = LS_K;
    enc[6] = LS_A;
    enc[7] = LS_V;
    enc[8] = LS_W_BITS;
    enc[9] = (uint8_t) (LS_T >> 8);
    enc[10] = (uint8_t) LS_T;
    enc[11] = LS_DIGEST_BYTES;
    enc[12] = 1;                   // digest layout: leanVM's H_msg
    enc[13] = LS_DEV_B;
    enc[14] = 1;                   // kept-set layout
    enc[15] = LS_DEV_LAYOUT;       // secret layout
    put_be32(enc + 16, epoch);
    memcpy(b + 41, seed, 32);
    k256_short(d->sk_seed, block, 73);
    wipe(block, sizeof(block));
    ls_ref_expand_key(d->pk, d->sk_prf, d->sk_seed);
    d->epoch = epoch;
}

// SPEC 3.3: the value of a node with no kept leaf below it.
static void surrogate_value(const ls_dev_t *d, uint32_t z, uint32_t j, uint8_t out[LS_N]) {
    const ls_adrs_t adrs = {LS_ADRS_PRUNED_NODE, 0, z, j};
    ls_prf(out, d->pk, d->sk_seed, &adrs);
}

// ---- Secrets (SPEC 3.4), given to the core through its callbacks ----

typedef struct {
    ls_dev_t *d;
    uint32_t  idx;
    uint32_t  have;          // layout 2: 1 + the pair held in `pair`, 0 = none
    uint8_t   secret_phase;  // the phase the PRF calls are counted to
    uint8_t   pair[32];
#if LS_HASH_FAST
    ls_prf_t  prf;           // PK.seed | ADRS | SK.seed as an input state (wiped with the context)
    uint32_t  have_v;        // as `have`, for pair_v
    ls_val_t  pair_v[2];     // the pair as values (ls_hash_fast.h)
#endif
} secret_ctx_t;

static void secret_ctx_init(secret_ctx_t *c, ls_dev_t *d, uint32_t idx, uint8_t secret_phase) {
    c->d = d;
    c->idx = idx;
    c->have = 0;
    c->secret_phase = secret_phase;
#if LS_HASH_FAST
    c->have_v = 0;
    ls_prf_init(&c->prf, d->pk, d->sk_seed);
    keccak_stack_wipe();  // what the conversion of SK.seed left below this frame
#endif
}

static void wots_secret(void *vctx, uint32_t chain, uint8_t out[LS_N]) {
    secret_ctx_t *c = (secret_ctx_t *) vctx;
    uint8_t       old = set_phase(c->d, c->secret_phase);
#if LS_DEV_LAYOUT == 2
    uint32_t pair = chain >> 1;
    if (c->have != pair + 1) {
#if LS_HASH_FAST
        const ls_adrs_t adrs2 = {LS_ADRS_WOTS_PRF2, c->idx, pair, 0};
        ls_prf_out(c->pair, 32, &c->prf, &adrs2);
#else
        prf2(c->d, c->pair, LS_ADRS_WOTS_PRF2, c->idx, pair, 0);
#endif
        c->have = pair + 1;
    }
    memcpy(out, c->pair + LS_N * (chain & 1u), LS_N);
#else
    const ls_adrs_t adrs = {LS_ADRS_WOTS_PRF, c->idx, chain, 0};
#if LS_HASH_FAST
    ls_prf_out(out, LS_N, &c->prf, &adrs);
#else
    ls_prf(out, c->d->pk, c->d->sk_seed, &adrs);
#endif
#endif
    set_phase(c->d, old);
}

// The fast build signs FORS through fors_secret_v; this byte form stays for LS_HASH_FAST = 0 and
// for tests/review (review_attacks.c wraps it in a faulty callback).
LS_MAYBE_UNUSED static void fors_secret(void *vctx, uint32_t tree, uint32_t leaf, uint8_t out[LS_N]) {
    secret_ctx_t *c = (secret_ctx_t *) vctx;
    uint8_t       old = set_phase(c->d, c->secret_phase);
#if LS_DEV_LAYOUT == 2
    uint32_t pair = (tree << (LS_A - 1)) + (leaf >> 1);
    if (c->have != pair + 1) {
#if LS_HASH_FAST
        const ls_adrs_t adrs2 = {LS_ADRS_FORS_PRF2, c->idx, 0, pair};
        ls_prf_out(c->pair, 32, &c->prf, &adrs2);
#else
        prf2(c->d, c->pair, LS_ADRS_FORS_PRF2, c->idx, 0, pair);
#endif
        c->have = pair + 1;
    }
    memcpy(out, c->pair + LS_N * (leaf & 1u), LS_N);
#else
    const ls_adrs_t adrs = {LS_ADRS_FORS_PRF, c->idx, 0, (tree << LS_A) + leaf};
#if LS_HASH_FAST
    ls_prf_out(out, LS_N, &c->prf, &adrs);
#else
    ls_prf(out, c->d->pk, c->d->sk_seed, &adrs);
#endif
#endif
#ifdef LS_FAULT_INJECT
    if (g_ls_fault_fors && tree == 0 && leaf == ((uint32_t) c->d->u.sg.fors_leaves[0] ^ 0x3FFu)) {
        out[0] ^= 0x01;
    }
#endif
    set_phase(c->d, old);
}

#if LS_HASH_FAST
// The same secrets as values in the hash state's representation: the PRF's output lanes go to
// the next hash without becoming bytes. The phase is switched only around a PRF call.
static void wots_secret_v(void *vctx, uint32_t chain, ls_val_t *out) {
    secret_ctx_t *c = (secret_ctx_t *) vctx;
#if LS_DEV_LAYOUT == 2
    uint32_t pair = chain >> 1;
    if (c->have_v != pair + 1) {
        const ls_adrs_t adrs2 = {LS_ADRS_WOTS_PRF2, c->idx, pair, 0};
        uint8_t         old = set_phase(c->d, c->secret_phase);
        ls_prf_vals(c->pair_v, 2, &c->prf, &adrs2);
        set_phase(c->d, old);
        c->have_v = pair + 1;
    }
    *out = c->pair_v[chain & 1u];
#else
    const ls_adrs_t adrs = {LS_ADRS_WOTS_PRF, c->idx, chain, 0};
    uint8_t         old = set_phase(c->d, c->secret_phase);
    ls_prf_vals(out, 1, &c->prf, &adrs);
    set_phase(c->d, old);
#endif
}

static void fors_secret_v(void *vctx, uint32_t tree, uint32_t leaf, ls_val_t *out) {
    secret_ctx_t *c = (secret_ctx_t *) vctx;
#if LS_DEV_LAYOUT == 2
    uint32_t pair = (tree << (LS_A - 1)) + (leaf >> 1);
    if (c->have_v != pair + 1) {
        const ls_adrs_t adrs2 = {LS_ADRS_FORS_PRF2, c->idx, 0, pair};
        uint8_t         old = set_phase(c->d, c->secret_phase);
        ls_prf_vals(c->pair_v, 2, &c->prf, &adrs2);
        set_phase(c->d, old);
        c->have_v = pair + 1;
    }
    *out = c->pair_v[leaf & 1u];
#else
    const ls_adrs_t adrs = {LS_ADRS_FORS_PRF, c->idx, 0, (tree << LS_A) + leaf};
    uint8_t         old = set_phase(c->d, c->secret_phase);
    ls_prf_vals(out, 1, &c->prf, &adrs);
    set_phase(c->d, old);
#endif
#ifdef LS_FAULT_INJECT
    // fors_secret's fault: bit 0 of byte 0 of the secret, which is bit 0 of word 0 in both
    // representations (lane 0's bit 0; ls_hash_fast.c). The cached pair is not touched.
    if (g_ls_fault_fors && tree == 0 && leaf == ((uint32_t) c->d->u.sg.fors_leaves[0] ^ 0x3FFu)) {
        out->w[0] ^= 0x01u;
    }
#endif
}
#endif

// ---- The kept table in storage (SPEC 3.2) ----

static uint32_t kept_at(uint32_t r) {
    uint8_t b[3];
    ls_store_read(LS_OFF_KEPT + 3 * r, b, 3);
    return get_be24(b);
}

// The number of kept leaves below x (x up to 2^24): the rank of x if it is kept.
// LS_DEV_KEPT_INTERPOLATE = 1 (default): the first probes are placed by interpolation. The kept
// leaves are PRF outputs, close to uniform below 2^LS_H, so the slot where x would sit among
// evenly spread values is a few slots from its rank and about 4 probes replace the bisection's
// 11 (each a 3-byte read of the table through ls_store_read; the grind does this once per
// attempt). `below` is a value < x (or 0) left of lo, `above` a value >= x (or 2^LS_H) at hi:
// any probe inside [lo, hi) keeps the search correct, whatever the table holds, and after
// 8 probes the search bisects, so the worst case is 8 + log2(KEPT) probes. 0: bisection only.
#ifndef LS_DEV_KEPT_INTERPOLATE
#define LS_DEV_KEPT_INTERPOLATE 1
#endif
LS_STATIC_ASSERT(LS_H <= 28 && LS_DEV_KEPT <= (1u << 11), kept_interpolation_fits_32_bits);

static uint32_t kept_lower_bound(uint32_t x) {
    uint32_t lo = 0, hi = LS_DEV_KEPT;
#if LS_DEV_KEPT_INTERPOLATE
    uint32_t below = 0, above = 1u << LS_H, probes = 0;
#endif
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        uint32_t v;
#if LS_DEV_KEPT_INTERPOLATE
        uint32_t span = (above - below) >> 4;  // 16 units: the product below stays under 2^31
        if (probes++ < 8 && span != 0) {
            mid = lo + (((x - below) >> 4) * (hi - lo)) / span;
            if (mid >= hi) {
                mid = hi - 1;
            }
        }
#endif
        v = kept_at(mid);
        if (v < x) {
            lo = mid + 1;
#if LS_DEV_KEPT_INTERPOLATE
            below = v;
#endif
        } else {
            hi = mid;
#if LS_DEV_KEPT_INTERPOLATE
            above = v;
#endif
        }
    }
    return lo;
}

// The rank of idx, or LS_DEV_KEPT if it is not kept.
static uint32_t kept_rank(uint32_t idx) {
    uint32_t r = kept_lower_bound(idx);
    return (r < LS_DEV_KEPT && kept_at(r) == idx) ? r : LS_DEV_KEPT;
}

// ---- The tree walk shared by key generation and the path (SPEC 4.2 phase B) ----

// Where val(z, j) of a cached level sits (SPEC 4.1).
static uint32_t level_off(uint32_t z, uint32_t j) {
    return LS_OFF_LEVELS + LS_N * ((1u << 13) - (1u << (25u - z)) + j);
}

static void kg_emit(ls_dev_t *d, uint32_t z, uint32_t j, const uint8_t v[LS_N]);
static void kg_check(ls_dev_t *d, uint32_t z, uint32_t j, const uint8_t v[LS_N]);

typedef struct {
    ls_dev_node_t *stack;
    uint8_t       *depth;
    uint8_t        ph_node, ph_surrogate;  // phases the hashes are counted to
    bool           store;                  // key generation: nodes of levels 12..23 go to storage
    bool           check;                  // the re-check: nodes of levels 12..23 are compared with storage
} walk_t;

// store(z, j, v) of SPEC 4.2, or its comparison in phase V.
static void walk_emit(ls_dev_t *d, const walk_t *w, uint32_t z, uint32_t j, const uint8_t v[LS_N]) {
    if (w->store) {
        kg_emit(d, z, j, v);
    } else if (w->check) {
        kg_check(d, z, j, v);
    }
}

static void walk_surrogate(ls_dev_t *d, const walk_t *w, uint32_t z, uint32_t j, uint8_t out[LS_N]) {
    set_phase(d, w->ph_surrogate);
    surrogate_value(d, z, j, out);
    walk_emit(d, w, z, j, out);
}

// One kept leaf x with value v: climbs while the node is complete. `top` is the level of the
// lowest common ancestor with the next kept leaf; the climb stops at that ancestor's left child,
// which is pushed. For the last leaf (`last`), top is the level of the root wanted and v ends as
// its value.
static void climb(ls_dev_t *d, const walk_t *w, uint32_t x, uint32_t top, bool last, uint8_t v[LS_N]) {
    uint32_t z = 0, j = x;
    uint8_t  sibling[LS_N];
    while (z < top) {
        const uint8_t *left, *right;
        if (z + 1 == top && !last) {
            break;
        }
        if (j & 1u) {
            ls_dev_node_t *t = (*w->depth > 0) ? &w->stack[*w->depth - 1] : NULL;
            if (t != NULL && t->z == z && get_be24(t->j) == j - 1) {
                (*w->depth)--;  // the entry stays readable until the next push
                left = t->v;
            } else {
                walk_surrogate(d, w, z, j - 1, sibling);
                left = sibling;
            }
            right = v;
        } else {
            left = v;
            walk_surrogate(d, w, z, j + 1, sibling);
            right = sibling;
        }
        walk_emit(d, w, z, j, v);
        z++;
        j >>= 1;
        set_phase(d, w->ph_node);
        ls_merkle_node(v, d->pk, z, j, left, right);
    }
    if (!last) {
        ls_dev_node_t *t = &w->stack[*w->depth];
        walk_emit(d, w, z, j, v);
        t->z = (uint8_t) z;
        t->j[0] = (uint8_t) (j >> 16);
        t->j[1] = (uint8_t) (j >> 8);
        t->j[2] = (uint8_t) j;
        memcpy(t->v, v, LS_N);
        (*w->depth)++;
    }
}

// The climb's permutations without doing them (nodes and surrogates), for the slice rule.
static uint32_t climb_cost(const ls_dev_keygen_t *kg, uint32_t x, uint32_t top, bool last) {
    uint32_t z = 0, j = x, cost = 0, depth = kg->depth;
    while (z < top) {
        if (z + 1 == top && !last) {
            break;
        }
        if ((j & 1u) && depth > 0 && kg->stack[depth - 1].z == z && get_be24(kg->stack[depth - 1].j) == j - 1) {
            depth--;
        } else {
            cost++;  // a surrogate
        }
        cost++;  // the parent
        z++;
        j >>= 1;
    }
    return cost;
}

// ---- Key generation (SPEC 4.2) ----

// Write-back streams: 0 = the leaf cache, 1..8 = levels 12..19, 9 = levels 20..23 (one page).
// Every stream is written in increasing page order; pages it skips are written as zeros.
static uint32_t stream_base(uint32_t s) {
    if (s == 0) {
        return LS_OFF_LEAF;
    }
    return level_off(s <= 8 ? s + 11 : 20, 0);
}

static uint32_t stream_pages(uint32_t s) {
    if (s == 0) {
        return LS_LEAF_BYTES / LS_DEV_PAGE;
    }
    return s <= 8 ? (1u << (8u - s)) : 1u;
}

static void wb_flush(ls_dev_t *d, uint32_t s) {
    ls_dev_keygen_t *kg = &d->u.kg;
    if (kg->m.wb.page_no[s] >= 0 && kg->m.wb.dirty[s]) {
        ls_store_write(stream_base(s) + LS_DEV_PAGE * (uint32_t) kg->m.wb.page_no[s], kg->m.wb.page[s], LS_DEV_PAGE);
        kg->m.wb.dirty[s] = 0;
    }
}

// Puts the 16-byte slot at storage offset off (in stream s) into the stream's page buffer.
static void wb_put(ls_dev_t *d, uint32_t s, uint32_t off, const uint8_t v[LS_N]) {
    ls_dev_keygen_t *kg = &d->u.kg;
    uint32_t         base = stream_base(s);
    uint32_t         page = (off - base) / LS_DEV_PAGE;
    if (kg->m.wb.page_no[s] != (int16_t) page) {
        uint32_t begun = kg->cursor[s];
        wb_flush(d, s);
        if (page < begun) {
            // A page begun before a checkpoint (after a resume): take it back from storage.
            ls_store_read(base + LS_DEV_PAGE * page, kg->m.wb.page[s], LS_DEV_PAGE);
        } else {
            if (page > begun) {
                ls_store_write(base + LS_DEV_PAGE * begun, NULL, LS_DEV_PAGE * (page - begun));
            }
            memset(kg->m.wb.page[s], 0, LS_DEV_PAGE);
            kg->cursor[s] = (uint8_t) (page + 1);
        }
        kg->m.wb.page_no[s] = (int16_t) page;
    }
    memcpy(kg->m.wb.page[s] + (off - base) % LS_DEV_PAGE, v, LS_N);
    kg->m.wb.dirty[s] = 1;
}

// store(z, j, v) of SPEC 4.2: levels 12..23 only.
static void kg_emit(ls_dev_t *d, uint32_t z, uint32_t j, const uint8_t v[LS_N]) {
    if (z >= LS_DEV_CACHE_LEVEL && z < LS_H) {
        wb_put(d, z <= 19 ? z - 11 : 9, level_off(z, j), v);
    }
}

// Phase V: the stored slot of a node of levels 12..23 must be the value just recomputed.
static void kg_check(ls_dev_t *d, uint32_t z, uint32_t j, const uint8_t v[LS_N]) {
    if (z >= LS_DEV_CACHE_LEVEL && z < LS_H) {
        uint8_t stored[LS_N];
        ls_store_read(level_off(z, j), stored, LS_N);
        if (memcmp(stored, v, LS_N) != 0) {
            d->u.kg.mismatch = 1;
        }
    }
}

static void wb_reset(ls_dev_keygen_t *kg) {
    for (uint32_t s = 0; s < LS_DEV_STREAMS; s++) {
        kg->m.wb.page_no[s] = -1;
        kg->m.wb.dirty[s] = 0;
    }
}

static void write_checkpoint(const ls_dev_keygen_t *kg) {
    uint8_t page[LS_CKPT_BYTES];
    page[0] = (uint8_t) (kg->next_rank >> 8);
    page[1] = (uint8_t) kg->next_rank;
    page[2] = kg->depth;
    memcpy(page + LS_CKPT_OFF_STACK, kg->stack, sizeof(kg->stack));
    memcpy(page + LS_CKPT_OFF_CURSORS, kg->cursor, LS_DEV_STREAMS);
    put_be32(page + LS_CKPT_OFF_CHECK, fnv1a(page, LS_CKPT_OFF_CHECK));
    ls_store_write(LS_OFF_CKPT, page, sizeof(page));
}

// The state page (SPEC 4.1): bitmap | count | epoch | "LSS1" | PK.root | check word.
static void write_state(const ls_dev_t *d) {
    uint8_t page[LS_STATE_BYTES];
    memcpy(page, d->bitmap, LS_DEV_BITMAP_BYTES);
    page[LS_STATE_OFF_COUNT] = (uint8_t) (d->count >> 8);
    page[LS_STATE_OFF_COUNT + 1] = (uint8_t) d->count;
    put_be32(page + LS_STATE_OFF_EPOCH, d->epoch);
    memcpy(page + LS_STATE_OFF_MAGIC, STATE_MAGIC, 4);
    memcpy(page + LS_STATE_OFF_ROOT, d->pk + LS_N, LS_N);
    put_be32(page + LS_STATE_OFF_CHECK, fnv1a(page, LS_STATE_OFF_CHECK));
    ls_store_write(LS_OFF_STATE, page, sizeof(page));
}

// Loads the state page into d; true if it is a whole page written for this key: the magic and
// the check word (so not a page of zeros, an erased or a torn one), this key's epoch and root,
// and a count equal to the bitmap's popcount.
static bool load_state(ls_dev_t *d) {
    uint8_t page[LS_STATE_BYTES];
    ls_store_read(LS_OFF_STATE, page, sizeof(page));
    memcpy(d->bitmap, page, LS_DEV_BITMAP_BYTES);
    d->count = (uint16_t) ((page[LS_STATE_OFF_COUNT] << 8) | page[LS_STATE_OFF_COUNT + 1]);
    return memcmp(page + LS_STATE_OFF_MAGIC, STATE_MAGIC, 4) == 0
           && get_be32(page + LS_STATE_OFF_CHECK) == fnv1a(page, LS_STATE_OFF_CHECK)
           && get_be32(page + LS_STATE_OFF_EPOCH) == d->epoch
           && memcmp(page + LS_STATE_OFF_ROOT, d->pk + LS_N, LS_N) == 0 && ls_dev_popcount(d) == d->count;
}

// Phase A, the kept set: 24-bit fields of PRF2 blocks, first occurrences, kept sorted in RAM.
static void build_kept(ls_dev_t *d) {
    uint32_t *kept = d->u.kg.m.kept;
    uint8_t  *bytes = (uint8_t *) kept;
    uint8_t   blk[32];
    uint32_t  n = 0;
    for (uint32_t q = 0; n < LS_DEV_KEPT; q++) {
        prf2(d, blk, LS_ADRS_KEPT_SET, 0, 0, q);
        for (uint32_t t = 0; t < 10 && n < LS_DEV_KEPT; t++) {
            uint32_t x = get_be24(blk + 3 * t);
            uint32_t lo = 0, hi = n;
            while (lo < hi) {
                uint32_t mid = (lo + hi) / 2;
                if (kept[mid] < x) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if (lo < n && kept[lo] == x) {
                continue;  // a repeat
            }
            memmove(&kept[lo + 1], &kept[lo], (n - lo) * sizeof(uint32_t));
            kept[lo] = x;
            n++;
        }
    }
    // The table: 3 bytes big-endian per entry, packed in place (entry r is read before bytes
    // 3r .. 3r + 2 are written, and those never reach entry r + 1).
    for (uint32_t r = 0; r < LS_DEV_KEPT; r++) {
        uint32_t x = kept[r];
        bytes[3 * r] = (uint8_t) (x >> 16);
        bytes[3 * r + 1] = (uint8_t) (x >> 8);
        bytes[3 * r + 2] = (uint8_t) x;
    }
    ls_store_write(LS_OFF_KEPT, bytes, LS_KEPT_BYTES);
    wipe(blk, sizeof(blk));
    wipe(kept, sizeof(d->u.kg.m.kept));
}

static LS_NOINLINE int keygen_begin(ls_dev_t *d, const uint8_t seed[32], uint32_t epoch) {
    ls_dev_keygen_t *kg = &d->u.kg;
    uint8_t          hdr[LS_HDR_BYTES];
    uint8_t          status = LS_DEV_KEY_KEYGEN;

    d->key_status = LS_DEV_KEY_EMPTY;
    d->state_ok = 0;
    d->load_error = LS_DEV_LOAD_OK;
    d->op = LS_DEV_OP_NONE;
    wipe(&d->u, sizeof(d->u));
    op_start(d, LS_PH_KG_SEED);

    // The header first, as "empty": any earlier key is gone from here on.
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, MAGIC, 4);
    hdr[LS_HDR_OFF_PROFILE] = LS_DEV_PROFILE;
    hdr[LS_HDR_OFF_LAYOUT] = LS_DEV_LAYOUT;
    hdr[LS_HDR_OFF_STATUS] = LS_DEV_KEY_EMPTY;
    put_be32(hdr + LS_HDR_OFF_EPOCH, epoch);
    memcpy(hdr + LS_HDR_OFF_SEED, seed, 32);
    hdr[LS_HDR_OFF_MODE] = LS_DEV_MODE;
    ls_store_write(LS_OFF_HEADER, hdr, sizeof(hdr));
    wipe(hdr, sizeof(hdr));

    derive_key(d, seed, epoch);
    memset(d->pk + LS_N, 0, LS_N);
    set_phase(d, LS_PH_KG_KEPT);
    build_kept(d);
    account(d);

    kg->next_rank = 0;
    kg->depth = 0;
    memset(kg->cursor, 0, sizeof(kg->cursor));
    wb_reset(kg);
    write_checkpoint(kg);
    // Status 1 last: from here an interrupted key generation resumes at its checkpoint.
    ls_store_write(LS_OFF_HEADER + LS_HDR_OFF_STATUS, &status, 1);
    d->key_status = LS_DEV_KEY_KEYGEN;
    d->op = LS_DEV_OP_KEYGEN;
    return LS_DEV_MORE;
}

// Phase V (SPEC 4.2): the tree again from the stored kept table and leaf cache, every node of
// levels 12..23 compared with its stored slot, the root with phase B's. Then phase C.
static int keygen_recheck_step(ls_dev_t *d, uint32_t budget) {
    ls_dev_keygen_t *kg = &d->u.kg;
    walk_t           w;
    uint8_t          v[LS_N];
    uint32_t         used = 0;
    bool             done = false;

    w.stack = kg->stack;
    w.depth = &kg->depth;
    w.ph_node = LS_PH_KG_RECHECK;
    w.ph_surrogate = LS_PH_KG_RECHECK;
    w.store = false;
    w.check = true;
    while (!done) {
        uint32_t r = kg->vrank;
        uint32_t x = kept_at(r);
        bool     last = (r + 1 == LS_DEV_KEPT);
        uint32_t top = last ? LS_H : bit_length(x ^ kept_at(r + 1));
        uint32_t cost = climb_cost(kg, x, top, last);
        if (used != 0 && used + cost > budget) {
            break;
        }
        set_phase(d, LS_PH_KG_RECHECK);
        ls_store_read(LS_OFF_LEAF + LS_N * r, v, LS_N);
        climb(d, &w, x, top, last, v);
        used += cost;
        kg->vrank = (uint16_t) (r + 1);
        done = last;
    }
    account(d);
    kg->recheck_slices++;
    kg->last_slice_perms = used;
    if (!done) {
        return LS_DEV_MORE;
    }
    if (kg->mismatch || memcmp(v, kg->root, LS_N) != 0) {
        // The stored caches do not give the root (a damaged page): the key is not made usable.
        uint8_t status = LS_DEV_KEY_EMPTY;
        ls_store_write(LS_OFF_HEADER + LS_HDR_OFF_STATUS, &status, 1);
        wipe(&d->u, sizeof(d->u));
        wipe(d->sk_seed, sizeof(d->sk_seed));
        wipe(d->sk_prf, sizeof(d->sk_prf));
        d->key_status = LS_DEV_KEY_EMPTY;
        d->op = LS_DEV_OP_NONE;
        return LS_DEV_ERR_FAULT;
    }

    // Phase C, in this order: the tag store empty, the state page (empty bitmap), then the
    // public key and status 2, which make the key usable.
    ls_store_write(LS_OFF_TAGS, NULL, LS_TAGS_BYTES);
    memcpy(d->pk + LS_N, kg->root, LS_N);  // PK.root = val(24, 0)
    memset(d->bitmap, 0, sizeof(d->bitmap));
    d->count = 0;
    write_state(d);
    {
        uint8_t tail[LS_PK_BYTES];
        uint8_t status = LS_DEV_KEY_READY;
        memcpy(tail, d->pk, LS_PK_BYTES);
        ls_store_write(LS_OFF_HEADER + LS_HDR_OFF_PK, tail, sizeof(tail));
        ls_store_write(LS_OFF_HEADER + LS_HDR_OFF_STATUS, &status, 1);
    }
    wipe(&d->u, sizeof(d->u));
    d->key_status = LS_DEV_KEY_READY;
    d->state_ok = 1;
    d->op = LS_DEV_OP_NONE;
    return LS_DEV_OK;
}

// The tree is complete: phase V starts from rank 0 with an empty stack.
static void recheck_begin(ls_dev_keygen_t *kg, const uint8_t root[LS_N]) {
    memcpy(kg->root, root, LS_N);
    kg->depth = 0;
    kg->vrank = 0;
    kg->mismatch = 0;
    kg->recheck_slices = 0;
}

static LS_NOINLINE int keygen_step(ls_dev_t *d, uint32_t budget) {
    ls_dev_keygen_t *kg = &d->u.kg;
    walk_t           w;
    uint8_t          v[LS_N];
    uint32_t         used = 0;
    bool             done = false;

    if (d->op != LS_DEV_OP_KEYGEN) {
        return LS_DEV_ERR_SEQUENCE;
    }
    d->mark = g_ls_permutations;
    if (kg->next_rank >= LS_DEV_KEPT) {
        return keygen_recheck_step(d, budget);
    }
    w.stack = kg->stack;
    w.depth = &kg->depth;
    w.ph_node = LS_PH_KG_NODES;
    w.ph_surrogate = LS_PH_KG_SURROGATES;
    w.store = true;
    w.check = false;

    while (!done) {
        uint32_t     r = kg->next_rank;
        uint32_t     x = kept_at(r);
        bool         last = (r + 1 == LS_DEV_KEPT);
        uint32_t     top = last ? LS_H : bit_length(x ^ kept_at(r + 1));
        uint32_t     cost = LEAF_PERMS + climb_cost(kg, x, top, last);
        secret_ctx_t sc;
        // ref: keygen. A slice ends before the leaf that would pass the budget.
        if (used != 0 && used + cost > budget) {
            break;
        }
        // leaf(x): the WOTS+C public key of leaf x.
        set_phase(d, LS_PH_KG_LEAVES);
        secret_ctx_init(&sc, d, x, LS_PH_KG_LEAVES);
#if LS_HASH_FAST
        ls_wots_pk_from_secret_v(v, d->pk, x, wots_secret_v, &sc);
#else
        ls_wots_pk_from_secret(v, d->pk, x, wots_secret, &sc);
#endif
        wipe(&sc, sizeof(sc));
        wb_put(d, 0, LS_OFF_LEAF + LS_N * r, v);
        climb(d, &w, x, top, last, v);
        used += cost;
        kg->next_rank = (uint16_t) (r + 1);
        done = last;
    }
    account(d);
    kg->slices++;
    kg->last_slice_perms = used;

    for (uint32_t s = 0; s < LS_DEV_STREAMS; s++) {
        wb_flush(d, s);
    }
    if (done) {
        ls_dev_node_t *t = &kg->stack[0];
        // Pages no stream reached are zeros (SPEC 4.1: slots never read are zero).
        for (uint32_t s = 1; s < LS_DEV_STREAMS; s++) {
            uint32_t begun = kg->cursor[s], pages = stream_pages(s);
            if (begun < pages) {
                ls_store_write(stream_base(s) + LS_DEV_PAGE * begun, NULL, LS_DEV_PAGE * (pages - begun));
            }
        }
        // The last checkpoint: next rank 2,048 and the root as the only stack entry. A restart
        // from here runs phase V again from its start.
        t->z = (uint8_t) LS_H;
        t->j[0] = t->j[1] = t->j[2] = 0;
        memcpy(t->v, v, LS_N);
        kg->depth = 1;
    }
    // The checkpoint commits the slice: a power cut before it repeats the slice, whose
    // writes are the same bytes again.
    write_checkpoint(kg);
    if (done) {
        recheck_begin(kg, v);
    }
    return LS_DEV_MORE;
}

int ls_dev_keygen_begin(ls_dev_t *d, const uint8_t seed[32], uint32_t epoch) {
    int result = keygen_begin(d, seed, epoch);
    ls_stack_scrub();
    return result;
}

int ls_dev_keygen_step(ls_dev_t *d, uint32_t budget) {
    int result = keygen_step(d, budget);
    ls_stack_scrub();
    return result;
}

// ---- Loading ----

uint32_t ls_dev_popcount(const ls_dev_t *d) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < LS_DEV_BITMAP_BYTES; i++) {
        for (uint32_t x = d->bitmap[i]; x != 0; x &= x - 1) {
            n++;
        }
    }
    return n;
}

static LS_NOINLINE void dev_init(ls_dev_t *d) {
    uint8_t hdr[LS_HDR_BYTES];
    memset(d, 0, sizeof(*d));
    ls_store_read(LS_OFF_HEADER, hdr, sizeof(hdr));
    if (memcmp(hdr, MAGIC, 4) == 0 && hdr[LS_HDR_OFF_PROFILE] == LS_DEV_PROFILE && hdr[LS_HDR_OFF_LAYOUT] == LS_DEV_LAYOUT
        && (hdr[LS_HDR_OFF_STATUS] == LS_DEV_KEY_KEYGEN || hdr[LS_HDR_OFF_STATUS] == LS_DEV_KEY_READY)) {
        if (hdr[LS_HDR_OFF_MODE] != LS_DEV_MODE) {
            // A key made by the other build (test / device): never loaded.
            d->load_error = LS_DEV_LOAD_MODE;
            wipe(hdr, sizeof(hdr));
            return;
        }
        op_start(d, LS_PH_KG_SEED);
        derive_key(d, hdr + LS_HDR_OFF_SEED, get_be32(hdr + LS_HDR_OFF_EPOCH));
        if (hdr[LS_HDR_OFF_STATUS] == LS_DEV_KEY_READY) {
            // The header's public key: PK.seed is the derived one, and PK.root is H over the two
            // stored nodes of level 23 (1 permutation). Otherwise the key is not loaded.
            uint8_t top[2 * LS_N], root[LS_N];
            ls_store_read(level_off(LS_H - 1, 0), top, sizeof(top));
            ls_merkle_node(root, d->pk, LS_H, 0, top, top + LS_N);
            account(d);
            if (memcmp(hdr + LS_HDR_OFF_PK, d->pk, LS_N) != 0 || memcmp(hdr + LS_HDR_OFF_PK + LS_N, root, LS_N) != 0) {
                wipe(d, sizeof(*d));
                d->load_error = LS_DEV_LOAD_HEADER;
            } else {
                memcpy(d->pk + LS_N, root, LS_N);
                d->state_ok = load_state(d) ? 1 : 0;
                d->key_status = LS_DEV_KEY_READY;
            }
        } else {
            ls_dev_keygen_t *kg = &d->u.kg;
            uint8_t          page[LS_CKPT_BYTES];
            account(d);
            ls_store_read(LS_OFF_CKPT, page, sizeof(page));
            kg->next_rank = (uint16_t) ((page[0] << 8) | page[1]);
            kg->depth = page[2];
            memcpy(kg->stack, page + LS_CKPT_OFF_STACK, sizeof(kg->stack));
            memcpy(kg->cursor, page + LS_CKPT_OFF_CURSORS, LS_DEV_STREAMS);
            wb_reset(kg);
            if (kg->next_rank <= LS_DEV_KEPT && kg->depth <= LS_H
                && get_be32(page + LS_CKPT_OFF_CHECK) == fnv1a(page, LS_CKPT_OFF_CHECK)
                && (kg->next_rank < LS_DEV_KEPT || (kg->depth == 1 && kg->stack[0].z == LS_H))) {
                if (kg->next_rank == LS_DEV_KEPT) {
                    uint8_t root[LS_N];
                    memcpy(root, kg->stack[0].v, LS_N);
                    recheck_begin(kg, root);  // the tree was complete: phase V from its start
                }
                d->key_status = LS_DEV_KEY_KEYGEN;
                d->op = LS_DEV_OP_KEYGEN;
            } else {
                wipe(d, sizeof(*d));  // an unreadable checkpoint: no key
            }
        }
    }
    wipe(hdr, sizeof(hdr));
}

void ls_dev_init(ls_dev_t *d) {
    dev_init(d);
    ls_stack_scrub();
}

bool ls_dev_stored_seed(uint8_t seed[32], uint32_t *epoch) {
    uint8_t hdr[LS_HDR_BYTES];
    bool    ok;
    ls_store_read(LS_OFF_HEADER, hdr, sizeof(hdr));
    ok = memcmp(hdr, MAGIC, 4) == 0 && hdr[LS_HDR_OFF_PROFILE] == LS_DEV_PROFILE
         && hdr[LS_HDR_OFF_LAYOUT] == LS_DEV_LAYOUT && hdr[LS_HDR_OFF_MODE] == LS_DEV_MODE
         && hdr[LS_HDR_OFF_STATUS] == LS_DEV_KEY_READY;
    if (ok) {
        memcpy(seed, hdr + LS_HDR_OFF_SEED, 32);
        *epoch = get_be32(hdr + LS_HDR_OFF_EPOCH);
    }
    wipe(hdr, sizeof(hdr));
    return ok;
}

int ls_dev_next_epoch(uint8_t seed[32], uint32_t *epoch) {
    if (!ls_dev_stored_seed(seed, epoch)) {
        return LS_DEV_ERR_NO_KEY;
    }
    if (*epoch == 0xFFFFFFFFu) {
        wipe(seed, 32);
        return LS_DEV_ERR_EPOCH;  // epoch + 1 would wrap to epoch 0, the first key
    }
    (*epoch)++;
    return LS_DEV_OK;
}

void ls_dev_reset(ls_dev_t *d) {
    ls_store_write(LS_OFF_HEADER, NULL, LS_OFF_LEAF);  // header, checkpoint, state, kept table
    wipe(d, sizeof(*d));
}

#if LS_TEST_MODE
int ls_dev_set_state_preload(ls_dev_t *d, uint32_t s) {
    if (d->key_status != LS_DEV_KEY_READY) {
        return LS_DEV_ERR_NO_KEY;
    }
    if (s > LS_DEV_KEPT) {
        return LS_DEV_ERR_PARAM;
    }
    if (d->op != LS_DEV_OP_NONE) {
        wipe(&d->u, sizeof(d->u));
        d->op = LS_DEV_OP_NONE;
    }
    memset(d->bitmap, 0, sizeof(d->bitmap));
    for (uint32_t r = 0; r < s; r++) {
        uint32_t rank = (1021u * r + 7u) % LS_DEV_KEPT;
        d->bitmap[rank >> 3] |= (uint8_t) (1u << (rank & 7u));
    }
    d->count = (uint16_t) s;
    // A preloaded leaf has no tag: it will never be reused (SPEC 4.6).
    ls_store_write(LS_OFF_TAGS, NULL, LS_TAGS_BYTES);
    write_state(d);
    d->state_ok = 1;
    return LS_DEV_OK;
}
#endif

// ---- Signing (SPEC 4.3) ----

// rand(n): the device's randomness, or in test mode the DRBG of SPEC 6.1.
static void rng_bytes(ls_dev_t *d, uint8_t *out, uint32_t n) {
    ls_dev_sign_t *sg = &d->u.sg;
    sg->rng_used += n;
#if LS_TEST_MODE
    if (sg->rng_test) {
        while (n > 0) {
            if (sg->rng_have == 0) {
                uint32_t block[16];
                uint8_t *b = (uint8_t *) block;
                uint8_t  old = set_phase(d, LS_PH_TEST_RNG);
                memset(block, 0, sizeof(block));
                memcpy(b, TEST_RNG_TAG, 27);
                memcpy(b + 27, sg->rnd_seed, 32);
                put_be32(b + 59, sg->rng_j++);
                k256_short(sg->rng_buf, block, 63);
                set_phase(d, old);
                sg->rng_have = 32;
            }
            *out++ = sg->rng_buf[32 - sg->rng_have];
            sg->rng_have--;
            n--;
        }
        return;
    }
#endif
    ls_platform_random(out, n);
}

static int sign_fail(ls_dev_t *d, int result) {
    account(d);
    wipe(&d->u, sizeof(d->u));
    d->op = LS_DEV_OP_NONE;
    return result;
}

static LS_NOINLINE int sign_begin(ls_dev_t *d, const uint8_t msg[LS_MSG_BYTES], const uint8_t *test_rnd_seed) {
    ls_dev_sign_t *sg = &d->u.sg;
    uint8_t        opt_rand[LS_N];
    uint32_t       s;

    if (d->key_status != LS_DEV_KEY_READY) {
        return LS_DEV_ERR_NO_KEY;
    }
#if !LS_TEST_MODE
    if (test_rnd_seed != NULL) {
        return LS_DEV_ERR_PARAM;
    }
#endif
    wipe(&d->u, sizeof(d->u));
    d->op = LS_DEV_OP_NONE;
    op_start(d, LS_PH_PRF_MSG);
    if (!d->state_ok) {
        return LS_DEV_ERR_STATE;
    }
    // Step 1: the cap.
    s = ls_dev_popcount(d);
    if (s >= LS_DEV_CAP || d->count >= LS_DEV_CAP) {
        return LS_DEV_ERR_EXHAUSTED;
    }
    sg->s = (uint16_t) s;
    memcpy(sg->msg, msg, LS_MSG_BYTES);
#if LS_TEST_MODE
    if (test_rnd_seed != NULL) {
        sg->rng_test = 1;
        memcpy(sg->rnd_seed, test_rnd_seed, 32);
    }
#endif
    // Step 2: R0 = PRF_msg(SK.prf, opt_rand, M), hedged with rand(16).
    rng_bytes(d, opt_rand, LS_N);
    set_phase(d, LS_PH_PRF_MSG);
    ls_prf_msg(sg->r, d->sk_prf, opt_rand, msg);
    account(d);
    wipe(opt_rand, sizeof(opt_rand));
    sg->stage = LS_SG_GRIND;
    d->op = LS_DEV_OP_SIGN;
    return LS_DEV_MORE;
}

#if !LS_HASH_FAST  // the fast path: ls_hmsg_next
// R + 1 mod 2^128, big-endian (SPEC D7).
static void increment_r(uint8_t r[LS_N]) {
    for (int i = LS_N - 1; i >= 0; i--) {
        if (++r[i] != 0) {
            break;
        }
    }
}
#endif

// Step 3: attempts until a leaf is accepted or the budget is spent. True when accepted.
static bool grind(ls_dev_t *d, uint32_t budget, uint32_t *spent, int *error) {
    ls_dev_sign_t *sg = &d->u.sg;
    uint8_t        digest[LS_DIGEST_BYTES];
#if LS_HASH_FAST
    // One input state for the whole call: an attempt rewrites R's changed lane and reads the
    // leaf field from the output; the digest is converted only for an accepted leaf.
    ls_hmsg_t hm;
    uint32_t  hm_out[50];
    ls_hmsg_init(&hm, sg->r, d->pk, d->pk + LS_N, sg->msg);
#endif
    set_phase(d, LS_PH_GRIND);
    while (*spent < budget) {
        uint32_t idx, rank;
        if (sg->attempts == LS_DEV_MAX_GRIND) {
            *error = LS_DEV_ERR_CEILING;
            return false;
        }
#if LS_HASH_FAST
        idx = ls_hmsg_leaf(hm_out, &hm);
#else
        ls_h_msg(digest, sg->r, d->pk, d->pk + LS_N, sg->msg);
        idx = get_be24(digest + LS_MD_BYTES);
#endif
        sg->attempts++;
        (*spent)++;
        rank = kept_rank(idx);
        if (rank < LS_DEV_KEPT) {
            bool accept;
            sg->kept_hits++;
            if (((uint32_t) d->bitmap[rank >> 3] >> (rank & 7u)) & 1u) {
                sg->used_hits++;
#if LS_NEVER_REUSE
                accept = false;
#else
                // The coin: u uniform below 2^24 - s by rejection, accept iff u < 2^11 - s.
                for (;;) {
                    uint8_t  b[3];
                    uint32_t u;
                    rng_bytes(d, b, 3);
                    sg->coin_draws++;
                    u = get_be24(b);
                    if (u < (1u << LS_H) - sg->s) {
                        accept = (u < LS_DEV_KEPT - sg->s);
                        break;
                    }
                }
                if (accept) {
                    // A used leaf is signed again only if what it signed is on record. No tag
                    // (a preload, or a power cut between the state write and the tag write):
                    // never reused, the grind moves on.
                    uint8_t tag[LS_TAG_BYTES];
                    ls_store_read(LS_OFF_TAGS + LS_TAG_BYTES * rank, tag, LS_TAG_BYTES);
                    if (tag_empty(tag)) {
                        sg->tagless_skips++;
                        accept = false;
                    }
                }
                sg->reused = accept ? 1 : 0;
#endif
            } else {
                accept = true;
            }
            if (accept) {
                uint32_t idx_split;
#if LS_HASH_FAST
                ls_hmsg_digest(digest, hm_out);
#endif
                ls_digest_split(&idx_split, sg->fors_leaves, digest);
                if (idx_split != idx) {
                    *error = LS_DEV_ERR_FAULT;
                    return false;
                }
                sg->idx = idx;
                sg->rank = (uint16_t) rank;
                return true;
            }
        }
#if LS_HASH_FAST
        ls_hmsg_next(&hm, sg->r);
#else
        increment_r(sg->r);
#endif
    }
    return false;
}

// Step 8: the 24 path nodes. Levels >= 12 from the level cache; below, val() of SPEC 3.3 over
// the kept leaves of the node's range, from the leaf cache and surrogates.
static void path_node(ls_dev_t *d, uint32_t z, uint32_t j, uint8_t out[LS_N]) {
    ls_dev_node_t stack[LS_DEV_CACHE_LEVEL];
    uint8_t       depth = 0;
    walk_t        w;
    uint32_t      lo, hi, x;
    if (z >= LS_DEV_CACHE_LEVEL) {
        ls_store_read(level_off(z, j), out, LS_N);
        return;
    }
    lo = kept_lower_bound(j << z);
    hi = kept_lower_bound((j + 1) << z);
    if (lo == hi) {
        surrogate_value(d, z, j, out);
        return;
    }
    w.stack = stack;
    w.depth = &depth;
    w.ph_node = LS_PH_PATH;
    w.ph_surrogate = LS_PH_PATH;
    w.store = false;
    x = kept_at(lo);
    for (uint32_t r = lo; r < hi; r++) {
        bool     last = (r + 1 == hi);
        uint32_t next = last ? 0 : kept_at(r + 1);
        ls_store_read(LS_OFF_LEAF + LS_N * r, out, LS_N);
        climb(d, &w, x, last ? z : bit_length(x ^ next), last, out);
        x = next;
    }
}

// Steps 7 (chains), 8 (path) and 9 (the fault checks of SPEC 4.4).
static int finish(ls_dev_t *d) {
    ls_dev_sign_t *sg = &d->u.sg;
    secret_ctx_t   sc;
    uint8_t        digest[LS_DIGEST_BYTES];
    uint16_t       leaves[LS_K];
    uint32_t       idx;
    uint8_t        stored;
    bool           ok;
    ls_verify_info_t vi;
    uint8_t        tag[LS_TAG_BYTES], slot[LS_TAG_BYTES];

    put_be32(sg->sig + LS_SIG_OFF_COUNTER, sg->counter);
    // The chains; check 1: the steps walked must sum to T and each be at most 3 (the core
    // counts them while walking and zeroes its output otherwise).
    set_phase(d, LS_PH_WOTS_CHAINS);
    secret_ctx_init(&sc, d, sg->idx, LS_PH_WOTS_SECRETS);
    ok = ls_wots_sign_digits(sg->sig + LS_SIG_OFF_WOTS, d->pk, sg->idx, sg->digits, wots_secret, &sc);
    wipe(&sc, sizeof(sc));
    if (!ok) {
        return LS_DEV_ERR_FAULT;
    }
    set_phase(d, LS_PH_PATH);
    for (uint32_t z = 0; z < LS_H; z++) {
        path_node(d, z, (sg->idx >> z) ^ 1u, sg->sig + LS_SIG_OFF_PATH + LS_N * z);
    }
    // Check 2: the digest again, from the R in the signature buffer; the leaf must be the one
    // used, be kept, and be marked used in the STORED state.
    set_phase(d, LS_PH_CHECK_DIGEST);
    ls_h_msg(digest, sg->sig + LS_SIG_OFF_R, d->pk, d->pk + LS_N, sg->msg);
    ls_digest_split(&idx, leaves, digest);
    ls_store_read(LS_OFF_STATE + (sg->rank >> 3), &stored, 1);
    if (idx != sg->idx || memcmp(leaves, sg->fors_leaves, sizeof(leaves)) != 0 || kept_rank(idx) != sg->rank
        || (((uint32_t) stored >> (sg->rank & 7u)) & 1u) == 0) {
        return LS_DEV_ERR_FAULT;
    }
    // Check 3: verify before release.
    set_phase(d, LS_PH_CHECK_VERIFY);
    if (!ls_verify(d->pk, sg->msg, sg->sig, &vi) || vi.leaf_index != sg->idx) {
        return LS_DEV_ERR_FAULT;
    }
    // Check 4, the leaf tag (SPEC 4.6): computed from what is about to be released, the FORS
    // public key the verifier just recomputed from the signature buffer and the counter in it.
    // The decision is taken on the STORED slot, not on the grind's "reused" flag: an empty slot
    // is written (first signature of this leaf) and read back; a filled slot must be equal.
    set_phase(d, LS_PH_TAG);
    leaf_tag(d, vi.leaf_index, vi.fors_pk, get_be32(sg->sig + LS_SIG_OFF_COUNTER), tag);
    ls_store_read(LS_OFF_TAGS + LS_TAG_BYTES * sg->rank, slot, LS_TAG_BYTES);
    if (tag_empty(slot)) {
        if (sg->reused) {
            return LS_DEV_ERR_FAULT;  // the grind saw a tag, now there is none
        }
        ls_store_write(LS_OFF_TAGS + LS_TAG_BYTES * sg->rank, tag, LS_TAG_BYTES);
        ls_store_read(LS_OFF_TAGS + LS_TAG_BYTES * sg->rank, slot, LS_TAG_BYTES);
    }
    if (memcmp(slot, tag, LS_TAG_BYTES) != 0) {
        return LS_DEV_ERR_FAULT;  // this one-time key has signed something else: nothing is released
    }
    return LS_DEV_OK;
}

int ls_dev_sign_begin(ls_dev_t *d, const uint8_t msg[LS_MSG_BYTES], const uint8_t *test_rnd_seed) {
    int result = sign_begin(d, msg, test_rnd_seed);
    ls_stack_scrub();
    return result;
}

static LS_NOINLINE int sign_step(ls_dev_t *d, uint32_t budget) {
    ls_dev_sign_t *sg = &d->u.sg;
    uint32_t       spent = 0;

    if (d->op != LS_DEV_OP_SIGN) {
        return LS_DEV_ERR_SEQUENCE;
    }
    d->mark = g_ls_permutations;
    sg->steps++;

    if (sg->stage == LS_SG_GRIND) {
        int error = LS_DEV_OK;
        if (!grind(d, budget, &spent, &error)) {
            if (error != LS_DEV_OK) {
                return sign_fail(d, error);
            }
            account(d);
            return LS_DEV_MORE;
        }
        // Steps 4 and 5: the leaf is accepted. A fresh leaf is recorded NOW, before any work
        // that depends on it; a reused leaf leaves the state as it is.
        memcpy(sg->sig + LS_SIG_OFF_R, sg->r, LS_N);
        if (!sg->reused) {
            d->bitmap[sg->rank >> 3] |= (uint8_t) (1u << (sg->rank & 7u));
            d->count = (uint16_t) (sg->s + 1);
            write_state(d);
        }
        sg->stage = LS_SG_FORS;
    }

    if (sg->stage == LS_SG_FORS) {
        // Step 6: one tree per unit.
        secret_ctx_t sc;
        set_phase(d, LS_PH_FORS);
        while (sg->tree < LS_K) {
            if (spent != 0 && spent + TREE_PERMS > budget) {
                account(d);
                return LS_DEV_MORE;
            }
            secret_ctx_init(&sc, d, sg->idx, LS_PH_FORS);
#if LS_HASH_FAST
            ls_fors_sign_tree_v(sg->sig + LS_SIG_OFF_FORS + LS_FORS_OPENING_BYTES * sg->tree, sg->roots[sg->tree],
                                d->pk, sg->idx, sg->tree, sg->fors_leaves[sg->tree], fors_secret_v, &sc);
#else
            ls_fors_sign_tree(sg->sig + LS_SIG_OFF_FORS + LS_FORS_OPENING_BYTES * sg->tree, sg->roots[sg->tree], d->pk,
                              sg->idx, sg->tree, sg->fors_leaves[sg->tree], fors_secret, &sc);
#endif
            wipe(&sc, sizeof(sc));
            spent += TREE_PERMS;
            sg->tree++;
        }
        {
            ls_fors_pk_t p;
            uint8_t      fors_pk[LS_N];
            ls_fors_pk_begin(&p, d->pk, sg->idx);
            for (uint32_t c = 0; c < LS_K; c++) {
                ls_fors_pk_add_root(&p, sg->roots[c]);
            }
            ls_fors_pk_end(&p, fors_pk);
            spent += LS_PERMS_FORS_PK;
            ls_wots_search_init(&sg->search, d->pk, sg->idx, fors_pk);
        }
        sg->stage = LS_SG_SEARCH;
    }

    if (sg->stage == LS_SG_SEARCH) {
        // Step 7: the least admissible counter, from 0, never randomized.
        uint32_t           left = (spent < budget) ? budget - spent : 0;
        uint32_t           before = sg->search.trials;
        ls_search_result_t res;
        if (left == 0 && spent != 0) {
            account(d);
            return LS_DEV_MORE;
        }
        if (left == 0) {
            left = 1;
        }
        if (sg->search.next >= LS_DEV_MAX_GRIND) {
            return sign_fail(d, LS_DEV_ERR_CEILING);
        }
        if (left > LS_DEV_MAX_GRIND - sg->search.next) {
            left = LS_DEV_MAX_GRIND - sg->search.next;
        }
        set_phase(d, LS_PH_WOTS_COUNTER);
        res = ls_wots_search(&sg->search, left, &sg->counter, sg->digits);
        spent += sg->search.trials - before;
#ifdef LS_FAULT_INJECT
        if (res == LS_SEARCH_FOUND && g_ls_fault_skip_counter) {
            g_ls_fault_skip_counter = 0;
            sg->search.state = LS_SEARCH_MORE;
            sg->search.next++;
            res = LS_SEARCH_MORE;
        }
#endif
        if (res != LS_SEARCH_FOUND) {
            account(d);
            return LS_DEV_MORE;
        }
        sg->stage = LS_SG_FINISH;
    }

    if (sg->stage == LS_SG_FINISH) {
        int result;
        if (spent != 0 && spent + FINISH_PERMS > budget) {
            account(d);
            return LS_DEV_MORE;
        }
        result = finish(d);
        if (result != LS_DEV_OK) {
            return sign_fail(d, result);
        }
        account(d);
        sg->stage = LS_SG_DONE;
        d->op = LS_DEV_OP_SIG_READY;
        return LS_DEV_OK;
    }
    return sign_fail(d, LS_DEV_ERR_SEQUENCE);
}

int ls_dev_sign_step(ls_dev_t *d, uint32_t budget) {
    int result = sign_step(d, budget);
    ls_stack_scrub();
    return result;
}

const uint8_t *ls_dev_signature(const ls_dev_t *d) {
    return (d->op == LS_DEV_OP_SIG_READY) ? d->u.sg.sig : NULL;
}
