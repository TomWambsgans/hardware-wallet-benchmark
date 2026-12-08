// The hardware-wallet signer of leanSphincs, final set (lsf_dev.h).

#include <string.h>

#include "lsf_dev.h"

// ---- Byte helpers ----

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) v;
    p[1] = (uint8_t) (v >> 8);
    p[2] = (uint8_t) (v >> 16);
    p[3] = (uint8_t) (v >> 24);
}

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static bool equal(const uint8_t *a, const uint8_t *b, uint32_t len) {
    uint8_t diff = 0;
    for (uint32_t i = 0; i < len; i++) {
        diff |= (uint8_t) (a[i] ^ b[i]);
    }
    return diff == 0;
}

// The first 8 bytes of Keccak-256(tag (4) || P (18, or zeros) || index (4) || data).
static void check8(const char tag[4], const uint8_t *P, uint32_t index, const uint8_t *data, uint32_t len, uint8_t out[8]) {
    static const uint8_t zeros[LSF_N] = {0};
    lsf_sponge_t c;
    uint8_t      ix[4];
    put_be32(ix, index);
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, (const uint8_t *) tag, 4);
    lsf_sponge_absorb(&c, P != NULL ? P : zeros, LSF_N);
    lsf_sponge_absorb(&c, ix, 4);
    lsf_sponge_absorb(&c, data, len);
    lsf_sponge_final(&c, 0x01, out, 8);
}

// ---- The header ----
//   0 magic "LSF1" | 4 version 1 | 5 mode | 6 status | 7 0 | 8 seq | 12 kg_pages | 16 seed (32) | 48 P (18)
//   | 66 SK.prf (32) | 98 root (18) | 116 surrogates (13 x 18) | 350 check (8) | 358
#define HDR_MAGIC   0x3146534Cu  // "LSF1" little-endian
#define HDR_VERSION 1u
#define HDR_DATA    350u
#define HDR_BYTES   358u
#define MODE_BYTE   ((uint8_t) (LSF_TEST_MODE ? 0x54 : 0x44))  // 'T' or 'D'

static void hdr_write(lsf_dev_t *d) {
    uint8_t h[HDR_BYTES];
    memset(h, 0, sizeof(h));
    put_le32(h, HDR_MAGIC);
    h[4] = HDR_VERSION;
    h[5] = MODE_BYTE;
    h[6] = d->key_status;
    d->seq++;
    put_le32(h + 8, d->seq);
    put_le32(h + 12, d->kg_pages);
    memcpy(h + 16, d->key.seed, LSF_SEED_BYTES);
    memcpy(h + 48, d->key.P, LSF_N);
    memcpy(h + 66, d->key.prf, LSF_PRF_BYTES);
    memcpy(h + 98, d->key.root, LSF_N);
    memcpy(h + 116, d->sur, sizeof(d->sur));
    check8("LSFH", NULL, d->seq, h, HDR_DATA, h + HDR_DATA);
    lsf_store_write(LSF_HDR_OFF + (d->seq & 1u) * LSF_PAGE, h, HDR_BYTES);
    lsf_wipe(h, sizeof(h));
}

// 1 if slot i holds a valid header of this build's mode (then *seq), 0 if none, -1 if a valid
// header of the other mode.
static int hdr_read(uint32_t i, uint8_t h[HDR_BYTES], uint32_t *seq) {
    uint8_t ck[8];
    lsf_store_read(LSF_HDR_OFF + i * LSF_PAGE, h, HDR_BYTES);
    if (get_le32(h) != HDR_MAGIC || h[4] != HDR_VERSION) {
        return 0;
    }
    check8("LSFH", NULL, get_le32(h + 8), h, HDR_DATA, ck);
    if (!equal(ck, h + HDR_DATA, 8) || (h[6] != LSF_KEY_KEYGEN && h[6] != LSF_KEY_READY)
        || get_le32(h + 12) > LSF_LEAF_PAGES || (get_le32(h + 8) & 1u) != i) {
        return 0;
    }
    if (h[5] != MODE_BYTE) {
        return -1;
    }
    *seq = get_le32(h + 8);
    return 1;
}

// ---- The subtree ----

static uint32_t node_index(uint32_t level, uint32_t j) {
    return (2u * LSF_KEPT - (2u * LSF_KEPT >> level)) + j;  // levels one after the other, leaves first
}

static uint32_t page_off(uint32_t p) {
    return LSF_TREE_OFF + p * LSF_PAGE;
}

static void page_seal_write(lsf_dev_t *d, uint32_t p) {
    check8("LSFT", d->key.P, p, d->u.page, LSF_NODES_PER_PG * LSF_N, d->u.page + LSF_NODES_PER_PG * LSF_N);
    lsf_store_write(page_off(p), d->u.page, LSF_NODES_PER_PG * LSF_N + 8u);
}

static bool page_ok(const lsf_dev_t *d, uint32_t p) {
    uint8_t buf[LSF_NODES_PER_PG * LSF_N + 8u];
    uint8_t ck[8];
    lsf_store_read(page_off(p), buf, sizeof(buf));
    check8("LSFT", d->key.P, p, buf, LSF_NODES_PER_PG * LSF_N, ck);
    return equal(ck, buf + LSF_NODES_PER_PG * LSF_N, 8);
}

static void read_node(uint32_t g, uint8_t out[LSF_N]) {
    lsf_store_read(page_off(g / LSF_NODES_PER_PG) + (g % LSF_NODES_PER_PG) * LSF_N, out, LSF_N);
}

// ---- The counter ring: magic "LSFC" | count (4) | root (18) | check (8) ----
#define RING_MAGIC 0x4346534Cu
#define RING_BYTES 34u

static bool ring_read(const lsf_dev_t *d, uint32_t slot, uint32_t *count) {
    uint8_t r[RING_BYTES], ck[8];
    lsf_store_read(LSF_RING_OFF + slot * LSF_PAGE, r, RING_BYTES);
    if (get_le32(r) != RING_MAGIC || !equal(r + 8, d->key.root, LSF_N)) {
        return false;
    }
    check8("LSFC", d->key.P, slot, r, 26, ck);
    if (!equal(ck, r + 26, 8)) {
        return false;
    }
    *count = get_le32(r + 4);
    return (*count % LSF_RING_SLOTS) == slot && *count <= LSF_LIFETIME;
}

static uint32_t ring_count(const lsf_dev_t *d) {
    uint32_t best = 0;
    for (uint32_t s = 0; s < LSF_RING_SLOTS; s++) {
        uint32_t c;
        if (ring_read(d, s, &c) && c > best) {
            best = c;
        }
    }
    return best;
}

static bool ring_write(lsf_dev_t *d, uint32_t count) {
    uint8_t  r[RING_BYTES];
    uint32_t slot = count % LSF_RING_SLOTS, back;
    put_le32(r, RING_MAGIC);
    put_le32(r + 4, count);
    memcpy(r + 8, d->key.root, LSF_N);
    check8("LSFC", d->key.P, slot, r, 26, r + 26);
    lsf_store_write(LSF_RING_OFF + slot * LSF_PAGE, r, RING_BYTES);
    return ring_read(d, slot, &back) && back == count;
}

static void ring_clear(void) {
    for (uint32_t s = 0; s < LSF_RING_SLOTS; s++) {
        lsf_store_write(LSF_RING_OFF + s * LSF_PAGE, NULL, RING_BYTES);
    }
}

// ---- Init and reset ----

static void forget(lsf_dev_t *d) {
    uint8_t ls = d->load_error;
    lsf_wipe(d, sizeof(*d));
    d->load_error = ls;
}

void lsf_dev_init(lsf_dev_t *d) {
    uint8_t  h[2][HDR_BYTES];
    uint32_t seq[2] = {0, 0};
    int      ok[2];
    int      pick;
    lsf_wipe(d, sizeof(*d));
    ok[0] = hdr_read(0, h[0], &seq[0]);
    ok[1] = hdr_read(1, h[1], &seq[1]);
    if (ok[0] != 1 && ok[1] != 1) {
        d->load_error = (ok[0] == -1 || ok[1] == -1) ? LSF_LOAD_MODE : LSF_LOAD_OK;
        lsf_wipe(h, sizeof(h));
        return;
    }
    pick = (ok[0] == 1 && (ok[1] != 1 || seq[0] > seq[1])) ? 0 : 1;
    d->seq = seq[pick];
    d->key_status = h[pick][6];
    d->kg_pages = get_le32(h[pick] + 12);
    memcpy(d->key.seed, h[pick] + 16, LSF_SEED_BYTES);
    memcpy(d->key.P, h[pick] + 48, LSF_N);
    memcpy(d->key.prf, h[pick] + 66, LSF_PRF_BYTES);
    memcpy(d->key.root, h[pick] + 98, LSF_N);
    memcpy(d->sur, h[pick] + 116, sizeof(d->sur));
    lsf_wipe(h, sizeof(h));
    if (d->key_status == LSF_KEY_KEYGEN) {
        d->op = LSF_OP_KEYGEN;  // resumes at page kg_pages
        return;
    }
    for (uint32_t p = 0; p < LSF_TREE_PAGES; p++) {
        if (!page_ok(d, p)) {
            d->load_error = LSF_LOAD_TREE;
            d->key_status = LSF_KEY_NONE;
            return;
        }
    }
    d->count = ring_count(d);
    lsf_stack_scrub();
}

void lsf_dev_reset(lsf_dev_t *d) {
    lsf_store_write(LSF_HDR_OFF, NULL, HDR_BYTES);
    lsf_store_write(LSF_HDR_OFF + LSF_PAGE, NULL, HDR_BYTES);
    for (uint32_t p = 0; p < LSF_TREE_PAGES; p++) {
        lsf_store_write(page_off(p), NULL, LSF_PAGE);
    }
    ring_clear();
    lsf_wipe(d, sizeof(*d));
}

// ---- Key generation ----

int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    uint32_t seq = d->seq;
    forget(d);
    d->seq = seq;
    d->load_error = LSF_LOAD_OK;
    g_lsf_perms = 0;
    lsf_keys(&d->key, seed);
    ring_clear();  // before any header says READY for this key
    d->key_status = LSF_KEY_KEYGEN;
    d->kg_pages = 0;
    hdr_write(d);
    d->op = LSF_OP_KEYGEN;
    lsf_stack_scrub();
    return LSF_MORE;
}

// The last unit: leaves 504 .. 511, every node above them, the surrogates and the root.
static void keygen_top(lsf_dev_t *d) {
    lsf_tpl_t t;
    uint32_t  cur = LSF_LEAF_PAGES;  // the page being filled
    uint8_t   lr[2 * LSF_N], node[LSF_N];
    memset(d->u.page, 0, sizeof(d->u.page));
    lsf_tpl_init(&t, d->key.P, LSF_LAYERS - 1u, 0, LSF_TREE);
    for (uint32_t g = LSF_LEAF_PAGES * LSF_NODES_PER_PG; g < LSF_NODES; g++) {
        uint8_t *slot;
        if (g / LSF_NODES_PER_PG != cur) {
            page_seal_write(d, cur);
            cur++;
            memset(d->u.page, 0, sizeof(d->u.page));
        }
        slot = d->u.page + (g % LSF_NODES_PER_PG) * LSF_N;
        if (g < LSF_KEPT) {
            lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, g, NULL, NULL, slot);
        } else {
            uint32_t level = 1, j;
            while (g >= node_index(level + 1u, 0)) {
                level++;
            }
            j = g - node_index(level, 0);
            for (uint32_t side = 0; side < 2; side++) {
                uint32_t cg = node_index(level - 1u, 2u * j + side);
                if (cg / LSF_NODES_PER_PG == cur) {
                    memcpy(lr + side * LSF_N, d->u.page + (cg % LSF_NODES_PER_PG) * LSF_N, LSF_N);
                } else {
                    read_node(cg, lr + side * LSF_N);
                }
            }
            lsf_th(&t, 0, level, j, lr, 2 * LSF_N, slot);
        }
    }
    memcpy(node, d->u.page + ((LSF_NODES - 1u) % LSF_NODES_PER_PG) * LSF_N, LSF_N);  // the kept subtree's root
    page_seal_write(d, cur);
    // The surrogates above the kept subtree (it starts at leaf 0: it is always the left child).
    for (uint32_t level = LSF_KEPT_B; level < LSF_HTOP; level++) {
        lsf_surrogate(&d->key, level, d->sur[level - LSF_KEPT_B]);
        memcpy(lr, node, LSF_N);
        memcpy(lr + LSF_N, d->sur[level - LSF_KEPT_B], LSF_N);
        lsf_th(&t, 0, level + 1u, 0, lr, 2 * LSF_N, node);
    }
    memcpy(d->key.root, node, LSF_N);
}

static int keygen_step(lsf_dev_t *d, uint32_t budget);

int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget) {
    int r = keygen_step(d, budget);
    lsf_stack_scrub();
    return r;
}

static int keygen_step(lsf_dev_t *d, uint32_t budget) {
    uint32_t start = g_lsf_perms;
    if (d->op != LSF_OP_KEYGEN || d->key_status != LSF_KEY_KEYGEN) {
        return LSF_ERR_SEQUENCE;
    }
    do {
        if (d->kg_pages < LSF_LEAF_PAGES) {
            uint32_t p = d->kg_pages;
            for (uint32_t s = 0; s < LSF_NODES_PER_PG; s++) {
                lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, p * LSF_NODES_PER_PG + s, NULL, NULL, d->u.page + s * LSF_N);
            }
            page_seal_write(d, p);
            d->kg_pages = p + 1u;
            hdr_write(d);
        } else {
            keygen_top(d);
            for (uint32_t p = 0; p < LSF_TREE_PAGES; p++) {
                if (!page_ok(d, p)) {
                    d->op = LSF_OP_NONE;
                    return LSF_ERR_STORE;
                }
            }
            d->key_status = LSF_KEY_READY;
            hdr_write(d);
            d->count = ring_count(d);
            d->op = LSF_OP_NONE;
            d->perms_total += g_lsf_perms - start;
            return LSF_OK;
        }
    } while (g_lsf_perms - start < budget);
    d->perms_total += g_lsf_perms - start;
    return LSF_MORE;
}

// ---- Signing ----

static const uint32_t HEIGHTS[LSF_LAYERS] = {LSF_H0, LSF_H1, LSF_HTOP};
static const uint32_t LAYER_OFF[LSF_LAYERS] = {LSF_OFF_LAYER0, LSF_OFF_LAYER1, LSF_OFF_LAYER2};

static void layer_pos(const lsf_dev_t *d, uint32_t layer, uint32_t *tree, uint32_t *leaf) {
    uint32_t below = 0;
    uint64_t e;
    for (uint32_t i = 0; i < layer; i++) {
        below += HEIGHTS[i];
    }
    e = d->u.s.idx >> below;
    *tree = (uint32_t) (e >> HEIGHTS[layer]);
    *leaf = (uint32_t) (e & ((1u << HEIGHTS[layer]) - 1u));
}

int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t m[LSF_MSG_BYTES]) {
    if (d->key_status != LSF_KEY_READY || d->op == LSF_OP_KEYGEN) {
        return LSF_ERR_NO_KEY;
    }
    if (d->count >= LSF_LIFETIME) {
        return LSF_ERR_LIFETIME;
    }
    lsf_wipe(&d->u, sizeof(d->u));
    lsf_wipe(d->sig, sizeof(d->sig));
    memset(d->perms_phase, 0, sizeof(d->perms_phase));
    g_lsf_perms = 0;
    memcpy(d->u.s.m, m, LSF_MSG_BYTES);
    lsf_rand_init(&d->key, m, d->u.s.R, d->u.s.step);
    d->u.s.phase = LSF_PH_GRIND;
    d->op = LSF_OP_SIGN;
    d->perms_phase[LSF_PH_GRIND] += g_lsf_perms;
    d->perms_total = g_lsf_perms;
    lsf_stack_scrub();
    return LSF_MORE;
}

// One FORS tree: its 512 leaf secrets, leaves and nodes; the opening into the signature.
static void fors_tree(lsf_dev_t *d, uint32_t c) {
    lsf_tpl_t t_prf, t_fors;
    uint8_t   sec[7 * LSF_N], leaf[LSF_N];
    uint32_t  tree = (uint32_t) (d->u.s.idx >> LSF_H0), keypair = (uint32_t) (d->u.s.idx & ((1u << LSF_H0) - 1u));
    uint32_t  s = d->u.s.leaves[c];
    uint8_t  *open = d->sig + LSF_OFF_FORS + c * (LSF_A + 1u) * LSF_N;
    lsf_tpl_init(&t_prf, d->key.P, 0, tree, LSF_FORS_PRF);
    lsf_tpl_init(&t_fors, d->key.P, 0, tree, LSF_FORS_TREE);
    lsf_treehash_init(&d->u.s.th, LSF_A, s, keypair, c);
    for (uint32_t j = 0; j < (1u << LSF_A); j++) {
        uint8_t *v = sec + LSF_N * (j % LSF_PER);
        if (j % LSF_PER == 0) {
            lsf_prf7(&t_prf, d->key.seed, keypair, 0, (c << LSF_A) + j, sec);
        }
        if (j == s) {
            memcpy(open, v, LSF_N);
        }
        lsf_th(&t_fors, keypair, 0, (c << LSF_A) + j, v, LSF_N, leaf);
        lsf_treehash_push(&d->u.s.th, &t_fors, leaf, open + LSF_N);
    }
    memcpy(d->u.s.roots[c], d->u.s.th.node[0], LSF_N);
    lsf_wipe(sec, sizeof(sec));
    lsf_wipe(&t_prf, sizeof(t_prf));
}

static void fors_key(lsf_dev_t *d) {
    lsf_sponge_t c;
    uint8_t      adrs[32];
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, d->key.P, LSF_N);
    lsf_adrs(adrs, 0, (uint32_t) (d->u.s.idx >> LSF_H0), LSF_FORS_ROOTS, (uint32_t) (d->u.s.idx & ((1u << LSF_H0) - 1u)),
             0, 0);
    lsf_sponge_absorb(&c, adrs, 32);
    lsf_sponge_absorb(&c, &d->u.s.roots[0][0], sizeof(d->u.s.roots));
    lsf_sponge_final(&c, 0x01, d->u.s.msg, LSF_N);
}

static void fail(lsf_dev_t *d) {
    lsf_wipe(d->sig, sizeof(d->sig));
    lsf_wipe(&d->u, sizeof(d->u));
    d->op = LSF_OP_NONE;
}

// One unit of signing; returns LSF_MORE, LSF_OK (the signature is ready) or an error.
static int sign_unit(lsf_dev_t *d) {
    uint32_t tree, leaf;
    switch (d->u.s.phase) {
        case LSF_PH_GRIND: {
            lsf_digest_t dg;
            lsf_digest_init(&dg, d->key.P, d->key.root, d->u.s.m);
            // A run of attempts (one permutation each), at most 4,096 per unit.
            for (uint32_t n = 0; n < 4096u; n++) {
                lsf_digest(&dg, d->u.s.R, &d->u.s.idx, d->u.s.leaves);
                if ((d->u.s.idx >> (LSF_H0 + LSF_H1)) < LSF_KEPT) {
                    memcpy(d->sig, d->u.s.R, LSF_N);
                    d->u.s.phase = LSF_PH_FORS;
                    d->u.s.c = 0;
                    return LSF_MORE;
                }
                lsf_rand_next(d->u.s.R, d->u.s.step);
                if (++d->u.s.attempts >= LSF_MAX_GRIND) {
                    return LSF_ERR_CEILING;
                }
            }
            return LSF_MORE;
        }
        case LSF_PH_FORS:
            fors_tree(d, d->u.s.c);
            if (++d->u.s.c == LSF_K) {
                fors_key(d);
                d->u.s.layer = 0;
                d->u.s.counter = 0;
                d->u.s.phase = LSF_PH_COUNTER;
            }
            return LSF_MORE;
        case LSF_PH_COUNTER:
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            if (!lsf_wots_counter(d->key.P, d->u.s.layer, tree, leaf, d->u.s.msg, &d->u.s.counter, 4096u, d->u.s.x)) {
                if (d->u.s.counter >= LSF_MAX_GRIND) {
                    return LSF_ERR_CEILING;
                }
                return LSF_MORE;
            }
            put_be32(d->sig + LAYER_OFF[d->u.s.layer], d->u.s.counter);
            if (d->u.s.layer < LSF_LAYERS - 1u) {
                lsf_treehash_init(&d->u.s.th, HEIGHTS[d->u.s.layer], leaf, 0, 0);
                d->u.s.phase = LSF_PH_TREE;
            } else {
                d->u.s.phase = LSF_PH_TOP;
            }
            return LSF_MORE;
        case LSF_PH_TREE: {
            lsf_tpl_t t;
            uint8_t   lv[LSF_N];
            uint8_t  *base = d->sig + LAYER_OFF[d->u.s.layer] + 4u;
            uint32_t  j = d->u.s.th.next;
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, j == leaf ? d->u.s.x : NULL, base, lv);
            lsf_tpl_init(&t, d->key.P, d->u.s.layer, tree, LSF_TREE);
            lsf_treehash_push(&d->u.s.th, &t, lv, base + LSF_V * LSF_N);
            if (d->u.s.th.next == (1u << HEIGHTS[d->u.s.layer])) {
                memcpy(d->u.s.msg, d->u.s.th.node[0], LSF_N);
                d->u.s.layer++;
                d->u.s.counter = 0;
                d->u.s.phase = LSF_PH_COUNTER;
            }
            return LSF_MORE;
        }
        case LSF_PH_TOP: {
            uint8_t  lv[LSF_N], cached[LSF_N];
            uint8_t *base = d->sig + LSF_OFF_LAYER2 + 4u;
            uint8_t *path = base + LSF_V * LSF_N;
            layer_pos(d, LSF_LAYERS - 1u, &tree, &leaf);
            if (tree != 0 || leaf >= LSF_KEPT) {
                return LSF_ERR_FAULT;
            }
            lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, leaf, d->u.s.x, base, lv);
            read_node(node_index(0, leaf), cached);
            if (!equal(lv, cached, LSF_N)) {
                return LSF_ERR_FAULT;  // the one-time key differs from the cached leaf
            }
            for (uint32_t z = 0; z < LSF_HTOP; z++) {
                if (z < LSF_KEPT_B) {
                    read_node(node_index(z, (leaf >> z) ^ 1u), path + z * LSF_N);
                } else {
                    memcpy(path + z * LSF_N, d->sur[z - LSF_KEPT_B], LSF_N);
                }
            }
            d->u.s.phase = LSF_PH_VERIFY;
            return LSF_MORE;
        }
        case LSF_PH_VERIFY: {
            uint8_t pk[LSF_PK_BYTES];
            memcpy(pk, d->key.P, LSF_N);
            memcpy(pk + LSF_N, d->key.root, LSF_N);
            if (!lsf_verify(pk, d->u.s.m, d->sig)) {
                return LSF_ERR_FAULT;
            }
            // The counter is written, and read back, before the signature can be read.
            if (d->count >= LSF_LIFETIME) {
                return LSF_ERR_LIFETIME;
            }
            if (!ring_write(d, d->count + 1u)) {
                return LSF_ERR_STORE;
            }
            d->count++;
            return LSF_OK;
        }
        default:
            return LSF_ERR_SEQUENCE;
    }
}

static int sign_step(lsf_dev_t *d, uint32_t budget);

int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget) {
    int r = sign_step(d, budget);
    lsf_stack_scrub();
    return r;
}

static int sign_step(lsf_dev_t *d, uint32_t budget) {
    uint32_t start = g_lsf_perms;
    int      r;
    if (d->op != LSF_OP_SIGN) {
        return LSF_ERR_SEQUENCE;
    }
    do {
        uint32_t before = g_lsf_perms, phase = d->u.s.phase;
        r = sign_unit(d);
        d->perms_phase[phase < LSF_PH_N ? phase : 0] += g_lsf_perms - before;
        if (r != LSF_MORE) {
            break;
        }
    } while (g_lsf_perms - start < budget);
    d->perms_total += g_lsf_perms - start;
    if (r == LSF_OK) {
        d->op = LSF_OP_SIG_READY;
    } else if (r < 0) {
        fail(d);
    }
    return r;
}

const uint8_t *lsf_dev_signature(const lsf_dev_t *d) {
    return d->op == LSF_OP_SIG_READY ? d->sig : NULL;
}
