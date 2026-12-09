// The hardware-wallet signer of leanSphincs, final set (lsf_dev.h).

#include <string.h>

#include "lsf_dev.h"

#if LSF_FAULT_HOOK
uint32_t g_lsf_fault;
// True once when the injector is armed at this point (then disarmed).
static bool fault_at(uint32_t point) {
    if (g_lsf_fault != point) {
        return false;
    }
    g_lsf_fault = LSF_FP_NONE;
    return true;
}
#else
#define fault_at(point) false
#endif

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

#if LSF_CM_TOP_TAGS
static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}
#endif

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

// ---- The top-layer tags: one 32-byte record per kept top leaf ----
//   0 middle root (18) | 18 counter (4, big-endian) | 22 check (8) | 30 kind | 31 zero
// kind 0xE5: empty, written when the key is made (root and counter zero); kind 0x7A: what the leaf's
// key signed at its first signature. The check covers kind, root, counter, the leaf and the key
// (P, root). Anything else, zeros (an erased page) included, is a damaged record.
#define TAG_KIND_EMPTY 0xE5u
#define TAG_KIND_TAG   0x7Au

static void tag_clear(void) {
    for (uint32_t p = 0; p < LSF_TAG_PAGES; p++) {
        lsf_store_write(LSF_TAG_OFF + p * LSF_PAGE, NULL, LSF_PAGE);
    }
}

#if LSF_CM_TOP_TAGS
static void tag_check(const lsf_dev_t *d, uint32_t leaf, uint8_t kind, const uint8_t root[LSF_N], uint32_t counter,
                      uint8_t out[8]) {
    uint8_t b[2u * LSF_N + 5u];
    b[0] = kind;
    memcpy(b + 1u, root, LSF_N);
    put_be32(b + 1u + LSF_N, counter);
    memcpy(b + 5u + LSF_N, d->key.root, LSF_N);
    check8("LSFG", d->key.P, leaf, b, sizeof(b), out);
}

static uint32_t tag_off(uint32_t leaf) {
    return LSF_TAG_OFF + (leaf / LSF_TAGS_PER_PG) * LSF_PAGE + (leaf % LSF_TAGS_PER_PG) * LSF_TAG_SLOT;
}

static void tag_build(const lsf_dev_t *d, uint32_t leaf, uint8_t kind, const uint8_t root[LSF_N], uint32_t counter,
                      uint8_t s[LSF_TAG_SLOT]) {
    memcpy(s, root, LSF_N);
    put_be32(s + LSF_N, counter);
    tag_check(d, leaf, kind, root, counter, s + LSF_N + 4u);
    s[30] = kind;
    s[31] = 0;
}

// LSF_TAG_EMPTY, LSF_TAG_VALID (then root and *counter), or LSF_ERR_STORE (a damaged record).
static int tag_read(const lsf_dev_t *d, uint32_t leaf, uint8_t root[LSF_N], uint32_t *counter) {
    uint8_t  s[LSF_TAG_SLOT], ck[8];
    uint8_t  any = 0;
    uint32_t c;
    if (leaf >= LSF_KEPT) {
        return LSF_ERR_STORE;
    }
    lsf_store_read(tag_off(leaf), s, LSF_TAG_SLOT);
    if ((s[30] != TAG_KIND_EMPTY && s[30] != TAG_KIND_TAG) || s[31] != 0) {
        return LSF_ERR_STORE;
    }
    c = get_be32(s + LSF_N);
    tag_check(d, leaf, s[30], s, c, ck);
    if (!equal(ck, s + LSF_N + 4u, 8)) {
        return LSF_ERR_STORE;
    }
    if (s[30] == TAG_KIND_EMPTY) {
        for (uint32_t i = 0; i < LSF_N + 4u; i++) {
            any |= s[i];
        }
        return any == 0 ? LSF_TAG_EMPTY : LSF_ERR_STORE;
    }
    memcpy(root, s, LSF_N);
    *counter = c;
    return LSF_TAG_VALID;
}

// Writes the tag of a leaf whose record is empty, and reads it back. A record that is not empty is
// never written: a tag is not overwritten.
static bool tag_write(const lsf_dev_t *d, uint32_t leaf, const uint8_t root[LSF_N], uint32_t counter) {
    uint8_t  s[LSF_TAG_SLOT], back[LSF_N];
    uint32_t bc = 0;
    if (tag_read(d, leaf, back, &bc) != LSF_TAG_EMPTY) {
        return false;
    }
    tag_build(d, leaf, TAG_KIND_TAG, root, counter, s);
    lsf_store_write(tag_off(leaf), s, LSF_TAG_SLOT);
    return tag_read(d, leaf, back, &bc) == LSF_TAG_VALID && equal(back, root, LSF_N) && bc == counter;
}

// Every record written empty for this key (its root is known), a page at a time, and read back.
// Uses the key-generation page buffer.
static bool tags_arm(lsf_dev_t *d) {
    static const uint8_t zeros[LSF_N] = {0};
    uint8_t              back[LSF_N];
    uint32_t             bc;
    for (uint32_t p = 0; p < LSF_TAG_PAGES; p++) {
        for (uint32_t i = 0; i < LSF_TAGS_PER_PG; i++) {
            tag_build(d, p * LSF_TAGS_PER_PG + i, TAG_KIND_EMPTY, zeros, 0, d->u.page + i * LSF_TAG_SLOT);
        }
        lsf_store_write(LSF_TAG_OFF + p * LSF_PAGE, d->u.page, LSF_PAGE);
    }
    for (uint32_t leaf = 0; leaf < LSF_KEPT; leaf++) {
        if (tag_read(d, leaf, back, &bc) != LSF_TAG_EMPTY) {
            return false;
        }
    }
    return true;
}
#endif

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
    tag_clear();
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
    // The counter ring and the tags are not touched here: they belong to the stored key until the
    // new one's headers have replaced its header in both slots. They are cleared and written anew
    // in the last unit of key generation, before any header says READY for the new key.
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
            // The counter at zero and every top leaf's tag empty, for this key. A reset before the
            // READY header below repeats this whole unit.
            ring_clear();
#if LSF_CM_TOP_TAGS
            if (!tags_arm(d)) {
                d->op = LSF_OP_NONE;
                return LSF_ERR_STORE;
            }
#else
            tag_clear();
#endif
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

// One FORS tree: its 512 leaf secrets, leaves and nodes, its root into root_out; the opening into
// the signature, or (second computation: nothing of the first is read) into the scratch buffer.
static void fors_tree(lsf_dev_t *d, uint32_t c, bool to_sig, uint8_t root_out[LSF_N]) {
    lsf_tpl_t t_prf, t_fors;
    uint8_t   sec[7 * LSF_N], leaf[LSF_N];
    uint32_t  tree = (uint32_t) (d->u.s.idx >> LSF_H0), keypair = (uint32_t) (d->u.s.idx & ((1u << LSF_H0) - 1u));
    uint32_t  s = d->u.s.leaves[c];
    uint8_t  *open = to_sig ? d->sig + LSF_OFF_FORS + c * (LSF_A + 1u) * LSF_N : d->u.s.scratch;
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
        if (c == 0 && j == (s ^ 1u) && fault_at(to_sig ? LSF_FP_FORS_KEY : LSF_FP_FORS_KEY2)) {
            leaf[0] ^= 1u;
        }
        lsf_treehash_push(&d->u.s.th, &t_fors, leaf, open + LSF_N);
    }
    memcpy(root_out, d->u.s.th.node[0], LSF_N);
    lsf_wipe(sec, sizeof(sec));
    lsf_wipe(&t_prf, sizeof(t_prf));
    if (!to_sig) {
        lsf_wipe(d->u.s.scratch, sizeof(d->u.s.scratch));
    }
}

static void fors_key(const lsf_dev_t *d, const uint8_t roots[LSF_K][LSF_N], uint8_t out[LSF_N]) {
    lsf_sponge_t c;
    uint8_t      adrs[32];
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, d->key.P, LSF_N);
    lsf_adrs(adrs, 0, (uint32_t) (d->u.s.idx >> LSF_H0), LSF_FORS_ROOTS, (uint32_t) (d->u.s.idx & ((1u << LSF_H0) - 1u)),
             0, 0);
    lsf_sponge_absorb(&c, adrs, 32);
    lsf_sponge_absorb(&c, &roots[0][0], LSF_K * LSF_N);
    lsf_sponge_final(&c, 0x01, out, LSF_N);
}

// After the least counter of the current layer is found (and found again): the counter into the
// signature, then this layer's tree, or the top layer.
static void counter_done(lsf_dev_t *d, uint32_t leaf) {
    put_be32(d->sig + LAYER_OFF[d->u.s.layer], d->u.s.counter);
    if (d->u.s.layer < LSF_LAYERS - 1u) {
        lsf_treehash_init(&d->u.s.th, HEIGHTS[d->u.s.layer], leaf, 0, 0);
        d->u.s.phase = LSF_PH_TREE;
    } else {
        d->u.s.phase = LSF_PH_TOP;
    }
}

static void layer_done(lsf_dev_t *d) {
    d->u.s.layer++;
    d->u.s.counter = 0;
    d->u.s.phase = LSF_PH_COUNTER;
}

static void fail(lsf_dev_t *d) {
    lsf_wipe(d->sig, sizeof(d->sig));
    lsf_wipe(&d->u, sizeof(d->u));
    d->op = LSF_OP_NONE;
}

// The checks a signature must have passed; the middle tree's is asked for where it applies.
#define CHECKS_ALWAYS                                                                          \
    (LSF_CK_TOP_LEAF | (LSF_CM_DOUBLE_FORS ? LSF_CK_FORS : 0u) | (LSF_CM_DOUBLE_BOTTOM ? LSF_CK_BOTTOM : 0u) \
     | (LSF_CM_COUNTER_RECHECK ? LSF_CK_COUNTER0 * 7u : 0u))

// One unit of signing; returns LSF_MORE, LSF_OK (the signature is ready) or an error. The bounds
// at the head of each phase cannot fail in a correct run: they keep a disturbed state from walking
// out of the buffers.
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
#if LSF_CM_TOP_TAGS
                    {
                        // What this top leaf's key signed first, if it has signed: read before any work.
                        int ts = tag_read(d, (uint32_t) (d->u.s.idx >> (LSF_H0 + LSF_H1)), d->u.s.tag_root,
                                          &d->u.s.tag_counter);
                        if (ts < 0) {
                            return LSF_ERR_STORE;  // a damaged record: this leaf does not sign (fail closed)
                        }
                        d->u.s.tag_state = (uint32_t) ts;
                    }
#endif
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
            if (d->u.s.c >= LSF_K) {
                return LSF_ERR_FAULT;
            }
            fors_tree(d, d->u.s.c, true, d->u.s.roots[d->u.s.c]);
            if (++d->u.s.c == LSF_K) {
                fors_key(d, (const uint8_t(*)[LSF_N]) d->u.s.roots, d->u.s.msg);
                d->u.s.layer = 0;
                d->u.s.counter = 0;
                d->u.s.c = 0;
                d->u.s.phase = LSF_CM_DOUBLE_FORS ? LSF_PH_FORS2 : LSF_PH_COUNTER;
            }
            return LSF_MORE;
        case LSF_PH_FORS2: {
            // The FORS key again, from 18 trees built again: the bottom key signs it only if both agree.
            uint8_t again[LSF_N];
            if (d->u.s.c >= LSF_K || d->u.s.layer != 0) {
                return LSF_ERR_FAULT;
            }
            fors_tree(d, d->u.s.c, false, d->u.s.roots2[d->u.s.c]);
            if (++d->u.s.c < LSF_K) {
                return LSF_MORE;
            }
            fors_key(d, (const uint8_t(*)[LSF_N]) d->u.s.roots2, again);
            if (!equal(again, d->u.s.msg, LSF_N)) {
                return LSF_ERR_FAULT;
            }
            d->u.s.checks |= LSF_CK_FORS;
            d->u.s.phase = LSF_PH_COUNTER;
            return LSF_MORE;
        }
        case LSF_PH_COUNTER:
            if (d->u.s.layer >= LSF_LAYERS) {
                return LSF_ERR_FAULT;
            }
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            if (!lsf_wots_counter(d->key.P, d->u.s.layer, tree, leaf, d->u.s.msg, &d->u.s.counter, 4096u, d->u.s.x)) {
                if (d->u.s.counter >= LSF_MAX_GRIND) {
                    return LSF_ERR_CEILING;
                }
                return LSF_MORE;
            }
            if (fault_at(LSF_FP_COUNTER0 + d->u.s.layer)) {
                d->u.s.counter++;  // the least counter skipped: the search goes on to the next one
                return LSF_MORE;
            }
#if LSF_CM_COUNTER_RECHECK
            d->u.s.counter2 = 0;
            d->u.s.phase = LSF_PH_RECHECK;
#else
            counter_done(d, leaf);
#endif
            return LSF_MORE;
        case LSF_PH_RECHECK: {
            // The search again from 0: it must first succeed at the same counter, with the same digits.
            uint32_t left;
            if (d->u.s.layer >= LSF_LAYERS || d->u.s.counter2 > d->u.s.counter) {
                return LSF_ERR_FAULT;
            }
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            left = d->u.s.counter - d->u.s.counter2 + 1u;
            if (!lsf_wots_counter(d->key.P, d->u.s.layer, tree, leaf, d->u.s.msg, &d->u.s.counter2,
                                  left < 4096u ? left : 4096u, d->u.s.x2)) {
                return d->u.s.counter2 > d->u.s.counter ? LSF_ERR_FAULT : LSF_MORE;
            }
            if (d->u.s.counter2 != d->u.s.counter || !equal(d->u.s.x2, d->u.s.x, LSF_V)) {
                return LSF_ERR_FAULT;
            }
            d->u.s.checks |= LSF_CK_COUNTER0 << d->u.s.layer;
            counter_done(d, leaf);
            return LSF_MORE;
        }
        case LSF_PH_TREE: {
            lsf_tpl_t t;
            uint8_t   lv[LSF_N];
            uint8_t  *base;
            uint32_t  j = d->u.s.th.next;
            if (d->u.s.layer >= LSF_LAYERS - 1u || j >= (1u << HEIGHTS[d->u.s.layer])) {
                return LSF_ERR_FAULT;
            }
            base = d->sig + LAYER_OFF[d->u.s.layer] + 4u;
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, j == leaf ? d->u.s.x : NULL, base, lv);
            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT : LSF_FP_MIDDLE_ROOT)) {
                lv[0] ^= 1u;
            }
            lsf_tpl_init(&t, d->key.P, d->u.s.layer, tree, LSF_TREE);
            lsf_treehash_push(&d->u.s.th, &t, lv, base + LSF_V * LSF_N);
            if (d->u.s.th.next == (1u << HEIGHTS[d->u.s.layer])) {
                bool again;
                memcpy(d->u.s.msg, d->u.s.th.node[0], LSF_N);
                if (d->u.s.layer == 0) {
                    again = LSF_CM_DOUBLE_BOTTOM;
                } else {
                    // The middle tree: twice where no tag will catch it (the first use of its top
                    // leaf, which the tag then records; every time if there are no tags).
                    again = LSF_CM_DOUBLE_MIDDLE && (!LSF_CM_TOP_TAGS || d->u.s.tag_state != LSF_TAG_VALID);
                }
                if (again) {
                    lsf_treehash_init(&d->u.s.th, HEIGHTS[d->u.s.layer], 0, 0, 0);
                    d->u.s.phase = LSF_PH_TREE2;
                } else {
                    layer_done(d);
                }
            }
            return LSF_MORE;
        }
        case LSF_PH_TREE2: {
            // This layer's tree built again, leaf by leaf (nothing of the first build is read); its
            // root must equal the one about to be signed.
            lsf_tpl_t t;
            uint8_t   lv[LSF_N];
            uint32_t  j = d->u.s.th.next;
            if (d->u.s.layer >= LSF_LAYERS - 1u || j >= (1u << HEIGHTS[d->u.s.layer])) {
                return LSF_ERR_FAULT;
            }
            layer_pos(d, d->u.s.layer, &tree, &leaf);
            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv);
            if (j == (leaf ^ 1u) && d->u.s.layer == 0 && fault_at(LSF_FP_BOTTOM_ROOT2)) {
                lv[0] ^= 1u;
            }
            lsf_tpl_init(&t, d->key.P, d->u.s.layer, tree, LSF_TREE);
            lsf_treehash_push(&d->u.s.th, &t, lv, d->u.s.scratch);
            if (d->u.s.th.next == (1u << HEIGHTS[d->u.s.layer])) {
                if (!equal(d->u.s.th.node[0], d->u.s.msg, LSF_N)) {
                    return LSF_ERR_FAULT;
                }
                d->u.s.checks |= d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE;
                layer_done(d);
            }
            return LSF_MORE;
        }
        case LSF_PH_TOP: {
            uint8_t  lv[LSF_N], cached[LSF_N];
            uint8_t *base = d->sig + LSF_OFF_LAYER2 + 4u;
            uint8_t *path = base + LSF_V * LSF_N;
            layer_pos(d, LSF_LAYERS - 1u, &tree, &leaf);
            if (tree != 0 || leaf >= LSF_KEPT || d->u.s.layer != LSF_LAYERS - 1u) {
                return LSF_ERR_FAULT;
            }
            // An early stop: a top key that has signed does not even compute a signature of anything
            // else. (What decides is the comparison of the finished signature with the record in
            // flash, in LSF_PH_VERIFY.)
            if (d->u.s.tag_state == LSF_TAG_VALID
                && (!equal(d->u.s.msg, d->u.s.tag_root, LSF_N) || d->u.s.counter != d->u.s.tag_counter)) {
                return LSF_ERR_FAULT;
            }
            lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, leaf, d->u.s.x, base, lv);
            read_node(node_index(0, leaf), cached);
            if (!equal(lv, cached, LSF_N)) {
                return LSF_ERR_FAULT;  // the one-time key differs from the cached leaf
            }
            d->u.s.checks |= LSF_CK_TOP_LEAF;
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
            uint8_t  pk[LSF_PK_BYTES], top_msg[LSF_N];
            uint64_t idx = 0;
            uint32_t need = CHECKS_ALWAYS;
            memcpy(pk, d->key.P, LSF_N);
            memcpy(pk + LSF_N, d->key.root, LSF_N);
            // The verifier's own reading of the signature: its index and what its top key signs.
            if (!lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg)) {
                return LSF_ERR_FAULT;
            }
            if (d->count >= LSF_LIFETIME) {
                return LSF_ERR_LIFETIME;
            }
#if LSF_CM_TOP_TAGS
            {
                // The top leaf's record, read from flash now. A tag: this signature's top key must
                // sign exactly what the tag says. Empty: this is the leaf's first signature.
                uint8_t  root[LSF_N];
                uint32_t counter = 0, top_counter = get_be32(d->sig + LSF_OFF_LAYER2);
                uint32_t top_leaf = (uint32_t) (idx >> (LSF_H0 + LSF_H1));
                int      ts = tag_read(d, top_leaf, root, &counter);
                if (ts < 0) {
                    return LSF_ERR_STORE;
                }
                if (ts == LSF_TAG_VALID) {
                    if (!equal(top_msg, root, LSF_N) || top_counter != counter) {
                        return LSF_ERR_FAULT;
                    }
                } else {
                    need |= LSF_CM_DOUBLE_MIDDLE ? LSF_CK_MIDDLE : 0u;
                }
                if ((d->u.s.checks & need) != need) {
                    return LSF_ERR_FAULT;
                }
                // The first signature under a top leaf records what its key signed, written and read
                // back before the signature can be read.
                if (ts == LSF_TAG_EMPTY && !tag_write(d, top_leaf, top_msg, top_counter)) {
                    return LSF_ERR_STORE;
                }
                if (fault_at(LSF_FP_CUT_AFTER_TAG)) {
                    return LSF_ERR_SEQUENCE;  // test only: as if the power was cut here
                }
            }
#else
            need |= LSF_CM_DOUBLE_MIDDLE ? LSF_CK_MIDDLE : 0u;
            if ((d->u.s.checks & need) != need) {
                return LSF_ERR_FAULT;
            }
#endif
            // The counter is written, and read back, before the signature can be read.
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
