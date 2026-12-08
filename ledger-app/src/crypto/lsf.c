// leanSphincs, final parameter set: hashes, scheme pieces and the verifier (lsf.h).
// Every function computes what tests/signer/ref.py (lean-sphincs evm/gen.py, 3219d4a) computes.

#include <string.h>

#include "keccak.h"
#include "lsf.h"

uint32_t g_lsf_perms;

static const uint8_t FRAME[13] = {0x00, 0x0B, 'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S'};

#define PAD_KECCAK 0x01u
#define PAD_SHAKE  0x1Fu

// Word-wise wipe of secrets left in buffers (volatile: not removed by the compiler).
static void wipe_words(uint32_t *p, uint32_t n) {
    volatile uint32_t *v = p;
    while (n-- > 0) {
        *v++ = 0;
    }
}

// Zeroes `bytes` of stack below the caller's frame: what the hashes of a step left there (states,
// secrets, chain values). Called by lsf_dev at the end of every operation step.
__attribute__((noinline)) void lsf_stack_scrub(void) {
    uint32_t pad[LSF_SCRUB_BYTES / 4];
    wipe_words(pad, LSF_SCRUB_BYTES / 4);
}

void lsf_wipe(void *p, uint32_t len) {
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (len-- > 0) {
        *v++ = 0;
    }
}

static void copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
}

static void zero_words(uint32_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        p[i] = 0;
    }
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

// ADRS: layer (4) | tree (12) | type (4) | key pair (4) | word2 (4) | word3 (4), big-endian.
void lsf_adrs(uint8_t out[32], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair, uint32_t word2,
              uint32_t word3) {
    for (uint32_t i = 0; i < 32; i++) {
        out[i] = 0;
    }
    put_be32(out, layer);
    put_be32(out + 12, tree);  // the low 4 bytes of the 12-byte tree field
    put_be32(out + 16, type);
    put_be32(out + 20, keypair);
    put_be32(out + 24, word2);
    put_be32(out + 28, word3);
}

// ---- Templates: one-block hashes with a fixed head ----

// The state of a block whose words [w0, w0 + nw) are left zero (the caller's), `block` the other
// bytes with their padding.
static void tpl_from_block(lsf_tpl_t *t, uint32_t blk[34], uint32_t w0, uint32_t nw) {
    zero_words(blk + w0, nw);
    zero_words(t->s, 50);
    keccak_absorb(t->s, blk, 34);
}

// XORs var into words [w0, w0 + nw) (zero in the template; w0 and nw even), permutes from the
// template, clears those words again and writes out_len bytes of output.
static void tpl_run(lsf_tpl_t *t, uint32_t w0, const uint32_t *var, uint32_t nw, uint8_t *out, uint32_t out_len) {
    uint32_t st[50];
    uint32_t o[34];
    uint32_t ow = ((out_len + 3u) / 4u + 1u) & ~1u;
    keccak_absorb(t->s + w0, var, nw);
    keccak_permute_from(st, t->s);
    g_lsf_perms++;
    zero_words(t->s + w0, nw);
    keccak_squeeze(o, st, ow);
    copy_bytes(out, (const uint8_t *) o, out_len);
    // st and o are not wiped here: lsf_dev scrubs the stack after every step (lsf_stack_scrub).
}

void lsf_tpl_init(lsf_tpl_t *t, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type) {
    uint32_t blk[34];
    uint8_t *b = (uint8_t *) blk;
    uint8_t  adrs[32];
    zero_words(blk, 34);
    lsf_adrs(adrs, layer, tree, type, 0, 0, 0);
    copy_bytes(b, P, LSF_N);
    copy_bytes(b + LSF_N, adrs, 22);  // bytes 18 .. 39: up to the key pair's two high bytes (always 0)
    b[135] ^= 0x80;
    tpl_from_block(t, blk, 10, 22);
}

void lsf_tpl_call(lsf_tpl_t *t, const uint8_t *tail, uint32_t tail_len, uint8_t pad, uint8_t *out, uint32_t out_len) {
    uint32_t var[22];
    uint8_t *v = (uint8_t *) var;
    uint32_t nw = ((tail_len + 1u + 3u) / 4u + 1u) & ~1u;  // words 10 .. 10 + nw cover the tail and its pad
    zero_words(var, nw);
    copy_bytes(v, tail, tail_len);
    v[tail_len] ^= pad;
    tpl_run(t, 10, var, nw, out, out_len);
}

// The tail of a hash under a template: the key pair's low bytes, word2, word3, then x.
static uint32_t tail_head(uint8_t *tail, uint32_t keypair, uint32_t word2, uint32_t word3) {
    tail[0] = (uint8_t) (keypair >> 8);
    tail[1] = (uint8_t) keypair;
    put_be32(tail + 2, word2);
    put_be32(tail + 6, word3);
    return 10;
}

void lsf_th(lsf_tpl_t *t, uint32_t keypair, uint32_t word2, uint32_t word3, const uint8_t *x, uint32_t x_len,
            uint8_t out[LSF_N]) {
    uint8_t  tail[10 + 2 * LSF_N];
    uint32_t at = tail_head(tail, keypair, word2, word3);
    copy_bytes(tail + at, x, x_len);
    lsf_tpl_call(t, tail, at + x_len, PAD_KECCAK, out, LSF_N);
}

void lsf_prf7(lsf_tpl_t *t_prf, const uint8_t seed[LSF_SEED_BYTES], uint32_t keypair, uint32_t word2, uint32_t word3,
              uint8_t out[7 * LSF_N]) {
    uint8_t  tail[10 + LSF_SEED_BYTES];
    uint32_t at = tail_head(tail, keypair, word2, word3);
    copy_bytes(tail + at, seed, LSF_SEED_BYTES);
    lsf_tpl_call(t_prf, tail, at + LSF_SEED_BYTES, PAD_SHAKE, out, 7 * LSF_N);
    lsf_wipe(tail, sizeof(tail));
}

// ---- The sponge, for longer inputs ----

void lsf_sponge_init(lsf_sponge_t *c) {
    zero_words(c->s, 50);
    zero_words(c->blk, 34);
    c->used = 0;
}

void lsf_sponge_absorb(lsf_sponge_t *c, const uint8_t *in, uint32_t len) {
    uint8_t *b = (uint8_t *) c->blk;
    while (len > 0) {
        uint32_t take = 136u - c->used;
        if (take > len) {
            take = len;
        }
        copy_bytes(b + c->used, in, take);
        c->used += take;
        in += take;
        len -= take;
        if (c->used == 136u) {
            keccak_absorb(c->s, c->blk, 34);
            keccak_permute(c->s);
            g_lsf_perms++;
            zero_words(c->blk, 34);
            c->used = 0;
        }
    }
}

void lsf_sponge_final(lsf_sponge_t *c, uint8_t pad, uint8_t *out, uint32_t out_len) {
    uint8_t *b = (uint8_t *) c->blk;
    uint32_t o[34];
    b[c->used] ^= pad;
    b[135] ^= 0x80;
    keccak_absorb(c->s, c->blk, 34);
    keccak_permute(c->s);
    g_lsf_perms++;
    keccak_squeeze(o, c->s, ((out_len + 3u) / 4u + 1u) & ~1u);
    copy_bytes(out, (const uint8_t *) o, out_len);
    wipe_words(o, 34);
    wipe_words(c->s, 50);
    wipe_words(c->blk, 34);
}

static void sponge_adrs(lsf_sponge_t *c, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type,
                        uint32_t keypair) {
    uint8_t adrs[32];
    lsf_sponge_init(c);
    lsf_sponge_absorb(c, P, LSF_N);
    lsf_adrs(adrs, layer, tree, type, keypair, 0, 0);
    lsf_sponge_absorb(c, adrs, 32);
}

// ---- Keys ----

void lsf_keys(lsf_key_t *k, const uint8_t seed[LSF_SEED_BYTES]) {
    static const uint8_t tag[LSF_N] = {'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S', 0, 0, 0, 0, 0, 0, 0};
    lsf_tpl_t t;
    uint8_t   tail[10 + LSF_SEED_BYTES];
    uint8_t   out[LSF_N + LSF_PRF_BYTES];
    uint32_t  at;
    copy_bytes(k->seed, seed, LSF_SEED_BYTES);
    lsf_tpl_init(&t, tag, 0, 0, LSF_KEYGEN);
    at = tail_head(tail, 0, 0, 0);
    copy_bytes(tail + at, seed, LSF_SEED_BYTES);
    lsf_tpl_call(&t, tail, at + LSF_SEED_BYTES, PAD_SHAKE, out, sizeof(out));
    copy_bytes(k->P, out, LSF_N);
    copy_bytes(k->prf, out + LSF_N, LSF_PRF_BYTES);
    lsf_wipe(out, sizeof(out));
    lsf_wipe(tail, sizeof(tail));
    lsf_wipe(&t, sizeof(t));
}

// ---- WOTS+C ----

uint32_t lsf_digits(const uint8_t h[LSF_N], uint8_t x[LSF_V]) {
    uint32_t sum = 0;
    for (uint32_t j = 0; j < LSF_N; j++) {
        x[2 * j] = (uint8_t) (h[j] >> 4);
        x[2 * j + 1] = (uint8_t) (h[j] & 15u);
        sum += (uint32_t) x[2 * j] + x[2 * j + 1];
    }
    return sum;
}

// The hot loop (about three quarters of all permutations): the tail (key pair, i, j, value, pad) is
// kept as the 8 words the template takes, only j and the value change from step to step.
void lsf_chain(lsf_tpl_t *t, uint32_t leaf, uint32_t i, uint32_t start, uint32_t steps, uint8_t value[LSF_N]) {
    uint32_t var[8], st[50], o[6];
    uint8_t *v = (uint8_t *) var;
    if (steps == 0) {
        return;
    }
    zero_words(var, 8);
    tail_head(v, leaf, i, 0);
    copy_bytes(v + 10, value, LSF_N);
    v[10 + LSF_N] = PAD_KECCAK;
    for (uint32_t j = start; j < start + steps; j++) {
        put_be32(v + 6, j);
        keccak_absorb(t->s + 10, var, 8);
        keccak_permute_from(st, t->s);
        g_lsf_perms++;
        zero_words(t->s + 10, 8);
        keccak_squeeze(o, st, 6);
        copy_bytes(v + 10, (const uint8_t *) o, LSF_N);
    }
    copy_bytes(value, v + 10, LSF_N);
}

void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,
                   uint8_t out[LSF_N]) {
    lsf_tpl_t    t_prf, t_hash;
    lsf_sponge_t pk;
    uint8_t      sec[7 * LSF_N];
    lsf_tpl_init(&t_prf, k->P, layer, tree, LSF_WOTS_PRF);
    lsf_tpl_init(&t_hash, k->P, layer, tree, LSF_WOTS_HASH);
    sponge_adrs(&pk, k->P, layer, tree, LSF_WOTS_PK, leaf);
    for (uint32_t i = 0; i < LSF_V; i++) {
        uint8_t *v = sec + LSF_N * (i % LSF_PER);
        if (i % LSF_PER == 0) {
            lsf_prf7(&t_prf, k->seed, leaf, i, 0, sec);
        }
        if (x != NULL) {
            lsf_chain(&t_hash, leaf, i, 0, x[i], v);
            copy_bytes(chains + LSF_N * i, v, LSF_N);
            lsf_chain(&t_hash, leaf, i, x[i], LSF_CHAIN - 1u - x[i], v);
        } else {
            lsf_chain(&t_hash, leaf, i, 0, LSF_CHAIN - 1u, v);
        }
        lsf_sponge_absorb(&pk, v, LSF_N);
    }
    lsf_sponge_final(&pk, PAD_KECCAK, out, LSF_N);
    lsf_wipe(sec, sizeof(sec));
    lsf_wipe(&t_prf, sizeof(t_prf));
}

bool lsf_wots_counter(const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t msg[LSF_N],
                      uint32_t *counter, uint32_t limit, uint8_t x[LSF_V]) {
    lsf_tpl_t t;
    uint8_t   tail[10 + LSF_N + 4];
    uint8_t   h[LSF_N];
    uint32_t  at;
    lsf_tpl_init(&t, P, layer, tree, LSF_WOTS_ENC);
    at = tail_head(tail, leaf, 0, 0);
    copy_bytes(tail + at, msg, LSF_N);
    for (uint32_t n = 0; n < limit; n++, (*counter)++) {
        put_be32(tail + at + LSF_N, *counter);
        lsf_tpl_call(&t, tail, at + LSF_N + 4, PAD_KECCAK, h, LSF_N);
        if (lsf_digits(h, x) == LSF_T) {
            return true;
        }
    }
    return false;
}

void lsf_surrogate(const lsf_key_t *k, uint32_t level, uint8_t out[LSF_N]) {
    lsf_tpl_t t;
    lsf_tpl_init(&t, k->P, 0, 0, LSF_SURROGATE);
    lsf_th(&t, 0, level, 0, k->seed, LSF_SEED_BYTES, out);
    lsf_wipe(&t, sizeof(t));
}

// ---- Merkle trees ----

void lsf_treehash_init(lsf_treehash_t *th, uint32_t height, uint32_t target, uint32_t keypair, uint32_t base) {
    th->sp = 0;
    th->next = 0;
    th->target = target;
    th->height = height;
    th->keypair = keypair;
    th->base = base;
}

void lsf_treehash_push(lsf_treehash_t *th, lsf_tpl_t *t_node, const uint8_t leaf[LSF_N], uint8_t *path) {
    uint32_t j = th->next++;
    uint32_t level = 0;
    if (th->sp >= 10u) {
        return;  // cannot happen for height <= 9; never write outside the stack
    }
    copy_bytes(th->node[th->sp], leaf, LSF_N);
    th->level[th->sp] = 0;
    th->sp++;
    if (j == (th->target ^ 1u)) {
        copy_bytes(path, leaf, LSF_N);
    }
    while (th->sp >= 2 && th->level[th->sp - 1] == th->level[th->sp - 2]) {
        uint8_t  lr[2 * LSF_N];
        uint32_t idx;
        level = th->level[th->sp - 1] + 1u;
        idx = j >> level;
        copy_bytes(lr, th->node[th->sp - 2], LSF_N);
        copy_bytes(lr + LSF_N, th->node[th->sp - 1], LSF_N);
        th->sp--;
        lsf_th(t_node, th->keypair, level, (th->base << (th->height - level)) + idx, lr, 2 * LSF_N,
               th->node[th->sp - 1]);
        th->level[th->sp - 1] = (uint8_t) level;
        if (level < th->height && idx == ((th->target >> level) ^ 1u)) {
            copy_bytes(path + LSF_N * level, th->node[th->sp - 1], LSF_N);
        }
    }
}

// ---- The randomizer and the digest ----

void lsf_rand_init(const lsf_key_t *k, const uint8_t m[LSF_MSG_BYTES], uint8_t R0[LSF_N], uint8_t step[LSF_N]) {
    lsf_sponge_t c;
    uint8_t      out[32];
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, k->prf, LSF_PRF_BYTES);
    lsf_sponge_absorb(&c, k->P, LSF_N);
    lsf_sponge_absorb(&c, FRAME, sizeof(FRAME));
    lsf_sponge_absorb(&c, m, LSF_MSG_BYTES);
    lsf_sponge_final(&c, PAD_KECCAK, out, 32);
    copy_bytes(R0, out, LSF_N);
    copy_bytes(step, out + LSF_N, 32 - LSF_N);  // 14 bytes, little-endian, lowest bit set
    for (uint32_t i = 32 - LSF_N; i < LSF_N; i++) {
        step[i] = 0;
    }
    step[0] |= 1u;
    lsf_wipe(out, sizeof(out));
}

void lsf_rand_next(uint8_t R[LSF_N], const uint8_t step[LSF_N]) {
    uint32_t carry = 0;
    for (uint32_t i = 0; i < LSF_N; i++) {
        uint32_t s = (uint32_t) R[i] + step[i] + carry;
        R[i] = (uint8_t) s;
        carry = s >> 8;
    }
}

// The block R (18) | P (18) | root (18) | M' (13 + 36), 103 bytes: words 0 .. 5 (R and P's first
// 6 bytes) are the attempt's.
void lsf_digest_init(lsf_digest_t *d, const uint8_t P[LSF_N], const uint8_t root[LSF_N], const uint8_t m[LSF_MSG_BYTES]) {
    uint32_t blk[34];
    uint8_t *b = (uint8_t *) blk;
    zero_words(blk, 34);
    copy_bytes(b + LSF_N, P, LSF_N);
    copy_bytes(b + 2 * LSF_N, root, LSF_N);
    copy_bytes(b + 3 * LSF_N, FRAME, sizeof(FRAME));
    copy_bytes(b + 3 * LSF_N + sizeof(FRAME), m, LSF_MSG_BYTES);
    b[3 * LSF_N + sizeof(FRAME) + LSF_MSG_BYTES] ^= PAD_KECCAK;
    b[135] ^= 0x80;
    copy_bytes(d->P6, P, 6);
    tpl_from_block(&d->t, blk, 0, 6);
}

void lsf_digest(lsf_digest_t *d, const uint8_t R[LSF_N], uint64_t *idx, uint16_t leaves[LSF_K]) {
    uint32_t var[6];
    uint8_t *v = (uint8_t *) var;
    uint8_t  D[32];
    copy_bytes(v, R, LSF_N);
    copy_bytes(v + LSF_N, d->P6, 6);
    tpl_run(&d->t, 0, var, 6, D, 32);
    {
        uint32_t tree = (((uint32_t) D[0] << 24) | ((uint32_t) D[1] << 16) | ((uint32_t) D[2] << 8) | D[3])
                        & ((1u << (LSF_H - LSF_H0)) - 1u);
        uint32_t leaf = D[4] & ((1u << LSF_H0) - 1u);
        *idx = ((uint64_t) tree << LSF_H0) | leaf;
    }
    for (uint32_t c = 0; c < LSF_K; c++) {
        uint32_t bit = 40u + LSF_A * c;
        uint32_t w = ((uint32_t) D[bit / 8] << 8) | D[bit / 8 + 1];
        leaves[c] = (uint16_t) ((w >> (16u - (bit % 8u) - LSF_A)) & ((1u << LSF_A) - 1u));
    }
}

// ---- The verifier ----

bool lsf_verify_top(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES],
                    uint64_t *idx_out, uint8_t top_msg[LSF_N]) {
    static const uint32_t heights[LSF_LAYERS] = {LSF_H0, LSF_H1, LSF_HTOP};
    const uint8_t *P = pk, *root = pk + LSF_N;
    lsf_digest_t   d;
    lsf_tpl_t      t;
    lsf_sponge_t   c;
    uint64_t       idx;
    uint16_t       leaves[LSF_K];
    uint8_t        msg[LSF_N], node[LSF_N], lr[2 * LSF_N];
    uint32_t       at = LSF_N, tree, keypair, below = 0;

    lsf_digest_init(&d, P, root, m);
    lsf_digest(&d, sig, &idx, leaves);
    if (idx_out != NULL) {
        *idx_out = idx;
    }
    tree = (uint32_t) (idx >> LSF_H0);
    keypair = (uint32_t) (idx & ((1u << LSF_H0) - 1u));

    // FORS
    lsf_tpl_init(&t, P, 0, tree, LSF_FORS_TREE);
    sponge_adrs(&c, P, 0, tree, LSF_FORS_ROOTS, keypair);
    for (uint32_t k = 0; k < LSF_K; k++) {
        uint32_t s = leaves[k];
        lsf_th(&t, keypair, 0, (k << LSF_A) + s, sig + at, LSF_N, node);
        for (uint32_t z = 1; z <= LSF_A; z++) {
            const uint8_t *sib = sig + at + LSF_N * z;
            if (((s >> (z - 1)) & 1u) == 0) {
                memcpy(lr, node, LSF_N);
                memcpy(lr + LSF_N, sib, LSF_N);
            } else {
                memcpy(lr, sib, LSF_N);
                memcpy(lr + LSF_N, node, LSF_N);
            }
            lsf_th(&t, keypair, z, (k << (LSF_A - z)) + (s >> z), lr, 2 * LSF_N, node);
        }
        lsf_sponge_absorb(&c, node, LSF_N);
        at += LSF_N * (LSF_A + 1u);
    }
    lsf_sponge_final(&c, PAD_KECCAK, msg, LSF_N);

    // The layers, bottom up.
    for (uint32_t layer = 0; layer < LSF_LAYERS; layer++) {
        uint32_t h = heights[layer];
        uint64_t e = idx >> below;
        uint32_t ltree = (uint32_t) (e >> h), leaf = (uint32_t) (e & ((1u << h) - 1u));
        uint32_t counter = ((uint32_t) sig[at] << 24) | ((uint32_t) sig[at + 1] << 16) | ((uint32_t) sig[at + 2] << 8)
                           | sig[at + 3];
        uint8_t  x[LSF_V];
        uint32_t cnt = counter;
        if (layer == LSF_LAYERS - 1u && top_msg != NULL) {
            memcpy(top_msg, msg, LSF_N);  // what the top one-time key signs
        }
        // One attempt at exactly this counter: the digit sum must be T.
        if (!lsf_wots_counter(P, layer, ltree, leaf, msg, &cnt, 1, x)) {
            return false;
        }
        at += 4;
        lsf_tpl_init(&t, P, layer, ltree, LSF_WOTS_HASH);
        sponge_adrs(&c, P, layer, ltree, LSF_WOTS_PK, leaf);
        for (uint32_t i = 0; i < LSF_V; i++) {
            memcpy(node, sig + at, LSF_N);
            lsf_chain(&t, leaf, i, x[i], LSF_CHAIN - 1u - x[i], node);
            lsf_sponge_absorb(&c, node, LSF_N);
            at += LSF_N;
        }
        lsf_sponge_final(&c, PAD_KECCAK, node, LSF_N);
        lsf_tpl_init(&t, P, layer, ltree, LSF_TREE);
        for (uint32_t level = 0; level < h; level++) {
            const uint8_t *sib = sig + at;
            if (((leaf >> level) & 1u) == 0) {
                memcpy(lr, node, LSF_N);
                memcpy(lr + LSF_N, sib, LSF_N);
            } else {
                memcpy(lr, sib, LSF_N);
                memcpy(lr + LSF_N, node, LSF_N);
            }
            lsf_th(&t, 0, level + 1u, leaf >> (level + 1u), lr, 2 * LSF_N, node);
            at += LSF_N;
        }
        memcpy(msg, node, LSF_N);
        below += h;
    }
    {
        uint8_t diff = 0;
        for (uint32_t i = 0; i < LSF_N; i++) {
            diff |= (uint8_t) (msg[i] ^ root[i]);
        }
        return diff == 0 && at == LSF_SIG_BYTES;
    }
}

bool lsf_verify(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES]) {
    return lsf_verify_top(pk, m, sig, NULL, NULL);
}
