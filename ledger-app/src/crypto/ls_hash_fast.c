#include "keccak.h"
#include "ls_hash_fast.h"

// See ls_hash_fast.h. Input layouts (SPEC.md 2; ls_hash.h), as lanes of 8 bytes:
//
//   th      PK.seed            lanes 0-1
//           ADRS               lanes 2-5: 2 and 3 zero (layer, tree); 4 = BE32(type) | BE32(key pair);
//                              5 = BE32(word2) | BE32(word3)
//           F:   value         lanes 6-7,  0x01 at byte 64 (lane 8, bit 0)
//           H:   left | right  lanes 6-9,  0x01 at byte 80 (lane 10, bit 0)
//           PRF: SK.seed       lanes 6-9,  0x01 at byte 80
//   Enc     as th with type 7, M in lanes 6-7, BE32(counter) in lane 8's low word,
//           0x01 at byte 68 (lane 8's high word, bit 0)
//   H_msg   R lanes 0-1, PK.seed 2-3, PK.root 4-5, M 6-9, BE32(0) in lane 10's low word,
//           0x01 at byte 84 (lane 10's high word, bit 0)
//   all     0x80 at byte 135: bit 63 of lane 16, which is bit 31 of state word 33 in both
//           representations. A lane's bit 0 is bit 0 of state word 2 * lane in both.
//
// Nothing here calls memcpy or memset (byte loops in the device's SDK).
//
// States and values. An input state (ls_th_t.s and the like) and the output state of
// keccak_permute_from are in the PERMUTATION's representation (with KECCAK_PERM 3 or 4 each word
// carries a constant rotation, keccak.h; otherwise it is the plain one). A set-up function builds
// its state plain and encodes it once (keccak_state_encode); the hot paths rewrite and read single
// words through keccak.h's keccak_st_* accessors with constant word numbers (one immediate
// rotation each); a reader of many words decodes the output state once. An ls_val_t is always
// plain: two lanes as the platform's words. T_l (ls_tl_t) uses the generic in-place
// keccak_permute and keeps a plain state.

LS_STATIC_ASSERT(LS_N == 16 && LS_ADRS_BYTES == 32 && LS_SEED_BYTES == 32 && LS_MSG_BYTES == 32, fast_layout);
LS_STATIC_ASSERT(LS_DIGEST_BYTES <= 32 && LS_LEAF_INDEX_BYTES <= 4, fast_digest);
LS_STATIC_ASSERT(LS_MD_BYTES / 8 == (LS_MD_BYTES + LS_LEAF_INDEX_BYTES - 1) / 8
                     || LS_MD_BYTES / 8 + 1 == (LS_MD_BYTES + LS_LEAF_INDEX_BYTES - 1) / 8,
                 leaf_field_in_two_lanes);

#define PAD_LAST 0x80000000u  // state word 33

#ifdef LS_FAULT_INJECT
// ls_hash.c (tests only): 1 = the next chain of two or more steps stops after its first step.
extern uint32_t g_ls_fault_chain_stop;
#endif

// Wipes of secrets (not the set-up of a state). tests/review's control build (LS_REVIEW_NO_WIPE)
// compiles them out, as ls_hash.c's LOCAL_WIPE, so its dead-stack test sees what they remove.
#ifdef LS_REVIEW_NO_WIPE
#define SECRET_WIPE(p, words) ((void) (p))
#define SECRET_STACK_WIPE()   ((void) 0)
#else
#define SECRET_WIPE(p, words) keccak_wipe((p), (words))
#define SECRET_STACK_WIPE()   keccak_stack_wipe()
#endif

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) x;
    p[1] = (uint8_t) (x >> 8);
    p[2] = (uint8_t) (x >> 16);
    p[3] = (uint8_t) (x >> 24);
}

// The little-endian word whose bytes are BE32(x).
static inline uint32_t be32(uint32_t x) {
    return __builtin_bswap32(x);
}

// The byte conversions are compact on purpose: one out-of-line loop each, built for size. On the
// device (notes/ledger-poc/keccak-opt2.md, section 2) code outside the permutation's loop costs
// about 0.45 cycle per DISTINCT byte executed on top of its instructions, and clang -O3 had
// inlined and unrolled these into about 1 KB of straight-line code per set-up function, which
// made the one-call F slower than the generic one. The hot loops do not call them: they move
// lanes and rewrite single words (th_adrs, ls_th_f, ls_th_h, ls_th_chain, the trials).
#if defined(__clang__)
#define LS_COMPACT __attribute__((noinline, minsize))
#elif defined(__GNUC__)
#define LS_COMPACT __attribute__((noinline, optimize("Os")))
#else
#define LS_COMPACT
#endif

// Lanes first .. first + n - 1 of s from 8 n bytes (s: plain lanes, a value or T_l's state).
static LS_COMPACT void lanes_from_bytes(uint32_t *s, uint32_t first, const uint8_t *in, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        keccak_lane_set(s, first + i, load_le32(in + 8 * i), load_le32(in + 8 * i + 4));
    }
}

// The first n bytes of the lanes at s (plain lanes).
static LS_COMPACT void bytes_from_lanes(uint8_t *out, const uint32_t *s, uint32_t n) {
    uint32_t i = 0;
    for (; i + 4 <= n; i += 4) {
        store_le32(out + i, (i & 4u) ? keccak_lane_get_hi(s, i / 8) : keccak_lane_get_lo(s, i / 8));
    }
    for (; i < n; i++) {
        out[i] = (uint8_t) keccak_get_byte(s, i);
    }
}

// keccak_wipe and not a loop: the SDK's compiler turns a zeroing loop into its byte-wise memset.
static void zero_state(uint32_t *s) {
    keccak_wipe(s, 48);
    s[48] = 0;
    s[49] = 0;
}

// ---- Values ----

void ls_val_from_bytes(ls_val_t *v, const uint8_t in[LS_N]) {
    lanes_from_bytes(v->w, 0, in, 2);
}

void ls_val_to_bytes(uint8_t out[LS_N], const ls_val_t *v) {
    bytes_from_lanes(out, v->w, LS_N);
}

// ---- th ----

void ls_th_init(ls_th_t *t, const uint8_t pk_seed[LS_N]) {
    zero_state(t->s);
    lanes_from_bytes(t->s, 0, pk_seed, 2);
    t->s[33] = PAD_LAST;
    keccak_state_encode(t->s);
    t->type = 0;
    t->key_pair = 0;
    t->word2 = 0;
#if KECCAK_V3
    t->u2 = 0;
#endif
}

#if KECCAK_V3
// Lane 5 (ADRS words 2 and 3) from the cached word 2 and `word3`: two whole state words.
static inline void th_lane5(ls_th_t *t, uint32_t word3) {
    uint32_t u3 = keccak_unzip32(be32(word3));
    keccak_st_put(t->s, 10, (t->u2 & 0xFFFFu) | (u3 << 16));
    keccak_st_put(t->s, 11, (t->u2 >> 16) | (u3 & 0xFFFF0000u));
}
#endif

// Lanes 4 and 5 for adrs: only what differs from the last call is converted.
static inline void th_adrs(ls_th_t *t, const ls_adrs_t *adrs) {
    if (adrs->type != t->type || adrs->key_pair != t->key_pair) {
        keccak_st_lane_set(t->s, 4, be32(adrs->type), be32(adrs->key_pair));
        t->type = adrs->type;
        t->key_pair = adrs->key_pair;
    }
#if KECCAK_V3
    if (adrs->word2 != t->word2) {
        t->u2 = keccak_unzip32(be32(adrs->word2));
        t->word2 = adrs->word2;
    }
    th_lane5(t, adrs->word3);
#else
    if (adrs->word2 != t->word2) {
        keccak_lane_set_lo(t->s, 5, be32(adrs->word2));
        t->word2 = adrs->word2;
    }
    keccak_lane_set_hi(t->s, 5, be32(adrs->word3));
#endif
}

void ls_th_f(ls_val_t *out, ls_th_t *t, const ls_adrs_t *adrs, const ls_val_t *in) {
    uint32_t  st[50];
    uint32_t *s = t->s;
    th_adrs(t, adrs);
    keccak_st_put(s, 12, in->w[0]);
    keccak_st_put(s, 13, in->w[1]);
    keccak_st_put(s, 14, in->w[2]);
    keccak_st_put(s, 15, in->w[3]);
    keccak_st_put(s, 16, 1);  // 0x01 at byte 64
    s[17] = 0;
    s[18] = 0;
    s[19] = 0;
    s[20] = 0;
    s[21] = 0;
    keccak_permute_from(st, s);
    g_ls_permutations++;
    out->w[0] = keccak_st_get(st, 0);
    out->w[1] = keccak_st_get(st, 1);
    out->w[2] = keccak_st_get(st, 2);
    out->w[3] = keccak_st_get(st, 3);
}

void ls_th_h(ls_val_t *out, ls_th_t *t, const ls_adrs_t *adrs, const ls_val_t *left, const ls_val_t *right) {
    uint32_t  st[50];
    uint32_t *s = t->s;
    th_adrs(t, adrs);
    keccak_st_put(s, 12, left->w[0]);
    keccak_st_put(s, 13, left->w[1]);
    keccak_st_put(s, 14, left->w[2]);
    keccak_st_put(s, 15, left->w[3]);
    keccak_st_put(s, 16, right->w[0]);
    keccak_st_put(s, 17, right->w[1]);
    keccak_st_put(s, 18, right->w[2]);
    keccak_st_put(s, 19, right->w[3]);
    keccak_st_put(s, 20, 1);  // 0x01 at byte 80
    s[21] = 0;
    keccak_permute_from(st, s);
    g_ls_permutations++;
    out->w[0] = keccak_st_get(st, 0);
    out->w[1] = keccak_st_get(st, 1);
    out->w[2] = keccak_st_get(st, 2);
    out->w[3] = keccak_st_get(st, 3);
}

uint32_t ls_th_chain(ls_val_t *value, ls_th_t *t, const ls_adrs_t *adrs, uint32_t start, uint32_t steps) {
    uint32_t  st[50];
    uint32_t *s = t->s;
    ls_adrs_t a = *adrs;
    uint32_t  walked = 0;
    if (steps == 0) {
        return 0;
    }
    a.word3 = start;
    th_adrs(t, &a);
    keccak_st_put(s, 12, value->w[0]);
    keccak_st_put(s, 13, value->w[1]);
    keccak_st_put(s, 14, value->w[2]);
    keccak_st_put(s, 15, value->w[3]);
    keccak_st_put(s, 16, 1);
    s[17] = 0;
    s[18] = 0;
    s[19] = 0;
    s[20] = 0;
    s[21] = 0;
    for (uint32_t i = 0;;) {
        keccak_permute_from(st, s);
        g_ls_permutations++;
        walked++;  // one step executed
        if (++i == steps) {
            break;
        }
#ifdef LS_FAULT_INJECT
        // The generic chain's fault (ls_th16_chain_walked): the loop stops after its first step.
        if (g_ls_fault_chain_stop && i == 1) {
            g_ls_fault_chain_stop = 0;
            break;
        }
#endif
        // The digest's first two lanes are the next value; the hash address is the position
        // the step leaves (wots.rs:59-61).
        keccak_st_move(s, 12, st, 0);
        keccak_st_move(s, 13, st, 1);
        keccak_st_move(s, 14, st, 2);
        keccak_st_move(s, 15, st, 3);
#if KECCAK_V3
        th_lane5(t, start + i);
#else
        keccak_lane_set_hi(s, 5, be32(start + i));
#endif
    }
    value->w[0] = keccak_st_get(st, 0);
    value->w[1] = keccak_st_get(st, 1);
    value->w[2] = keccak_st_get(st, 2);
    value->w[3] = keccak_st_get(st, 3);
    return walked;
}

void ls_th_wipe(ls_th_t *t) {
#ifdef LS_REVIEW_NO_WIPE
    (void) t;
#else
    keccak_wipe((uint32_t *) t, 51);  // the state and `type`
    t->key_pair = 0;
    t->word2 = 0;
#if KECCAK_V3
    t->u2 = 0;
#endif
#endif
}

// ---- PRF ----

void ls_prf_init(ls_prf_t *p, const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES]) {
#if KECCAK_V3
    zero_state(p->s);  // as ls_th_init, with SK.seed and its padding, built plain and encoded once
    lanes_from_bytes(p->s, 0, pk_seed, 2);
    lanes_from_bytes(p->s, 6, sk_seed, 4);
    p->s[20] = 1;  // 0x01 at byte 80
    p->s[33] = PAD_LAST;
    keccak_state_encode(p->s);
    p->type = 0;
    p->key_pair = 0;
    p->word2 = 0;
    p->u2 = 0;
#else
    ls_th_init(p, pk_seed);
    lanes_from_bytes(p->s, 6, sk_seed, 4);
    p->s[20] = 1;  // 0x01 at byte 80
#endif
}

void ls_prf_out(uint8_t *out, uint32_t out_len, ls_prf_t *p, const ls_adrs_t *adrs) {
    uint32_t st[51];  // 51: keccak_wipe takes a multiple of 3
    th_adrs(p, adrs);
    keccak_permute_from(st, p->s);
    g_ls_permutations++;
    keccak_state_decode(st);
    bytes_from_lanes(out, st, out_len);
    // The output state and the permutation's last-but-one state (in its dead frame) each
    // determine SK.seed.
    SECRET_WIPE(st, 51);
    SECRET_STACK_WIPE();
}

void ls_prf_vals(ls_val_t *out, uint32_t n_vals, ls_prf_t *p, const ls_adrs_t *adrs) {
    uint32_t st[51];
    th_adrs(p, adrs);
    keccak_permute_from(st, p->s);
    g_ls_permutations++;
#if KECCAK_V3
    // n_vals is 1 or 2 (ls_hash_fast.h): constant word numbers.
    out[0].w[0] = keccak_st_get(st, 0);
    out[0].w[1] = keccak_st_get(st, 1);
    out[0].w[2] = keccak_st_get(st, 2);
    out[0].w[3] = keccak_st_get(st, 3);
    if (n_vals > 1) {
        out[1].w[0] = keccak_st_get(st, 4);
        out[1].w[1] = keccak_st_get(st, 5);
        out[1].w[2] = keccak_st_get(st, 6);
        out[1].w[3] = keccak_st_get(st, 7);
    }
#else
    for (uint32_t i = 0; i < n_vals; i++) {
        out[i].w[0] = st[4 * i];
        out[i].w[1] = st[4 * i + 1];
        out[i].w[2] = st[4 * i + 2];
        out[i].w[3] = st[4 * i + 3];
    }
#endif
    SECRET_WIPE(st, 51);
    SECRET_STACK_WIPE();
}

void ls_prf_squeeze(uint32_t st[LS_PRF_STATE_WORDS], ls_prf_t *p, const ls_adrs_t *adrs) {
    th_adrs(p, adrs);
    keccak_permute_from(st, p->s);
    g_ls_permutations++;
    // The caller reads plain lanes (ls_prf_squeezed): one conversion of the whole state, in
    // place and in registers (nothing with KECCAK_PERM 1 or 2).
    keccak_state_decode(st);
    // st is the caller's to wipe; the permutation's last-but-one state is in its dead frame.
    SECRET_STACK_WIPE();
}

void ls_prf_wipe(ls_prf_t *p) {
    ls_th_wipe(p);
}

// ---- T_l ----

void ls_tl_begin(ls_tl_t *c, const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs) {
    zero_state(c->s);
    lanes_from_bytes(c->s, 0, pk_seed, 2);
    keccak_lane_set(c->s, 4, be32(adrs->type), be32(adrs->key_pair));
    keccak_lane_set(c->s, 5, be32(adrs->word2), be32(adrs->word3));
    c->lane = LS_PREFIX_BYTES / 8;
}

void ls_tl_add(ls_tl_t *c, const ls_val_t *v) {
    for (uint32_t i = 0; i < 2; i++) {
        c->s[2 * c->lane] ^= v->w[2 * i];
        c->s[2 * c->lane + 1] ^= v->w[2 * i + 1];
        // A full block is permuted at once, as ls_keccak_update does.
        if (++c->lane == LS_KECCAK_RATE / 8) {
            keccak_permute(c->s);
            g_ls_permutations++;
            c->lane = 0;
        }
    }
}

void ls_tl_end(ls_tl_t *c, uint8_t out[LS_N]) {
    c->s[2 * c->lane] ^= 1;  // 0x01 after the last value
    c->s[33] ^= PAD_LAST;
    keccak_permute(c->s);
    g_ls_permutations++;
    bytes_from_lanes(out, c->s, LS_N);
    SECRET_WIPE((uint32_t *) c, 51);  // the whole context
}

// ---- Enc ----

void ls_enc_fast_init(ls_enc_fast_t *f, const ls_enc_t *e) {
    zero_state(f->s);
    for (uint32_t i = 0; i < 8; i++) {  // PK.seed | ADRS_enc | M
        keccak_lane_set(f->s, i, e->block[2 * i], e->block[2 * i + 1]);
    }
    keccak_lane_set_hi(f->s, 8, 1);  // 0x01 at byte 68
    f->s[33] = PAD_LAST;
    keccak_state_encode(f->s);
}

// Per-byte bit counts of x.
static inline uint32_t count8(uint32_t x) {
    x = x - ((x >> 1) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (x + (x >> 4)) & 0x0F0F0F0Fu;
}

// The sum of the 64 two-bit digits of the first 16 output bytes (ls_wots_digits): a digit is
// an (even bit, odd bit) pair of a lane, so the sum is the number of even bits set plus twice
// the number of odd bits set, in lanes 0 and 1. A bit count does not see a word's rotation, and
// the v3 representation keeps a word in its slot: no conversion.
static inline uint32_t digit_sum(const uint32_t *st) {
#if KECCAK_INTERLEAVED
    uint32_t t = count8(st[0]) + count8(st[2]) + 2 * (count8(st[1]) + count8(st[3]));
#else
    uint32_t t = 0;
    for (uint32_t i = 0; i < 4; i++) {
        t += count8(st[i] & 0x55555555u) + 2 * count8(st[i] & 0xAAAAAAAAu);
    }
#endif
    return (t * 0x01010101u) >> 24;  // at most 48 a byte, 192 in all
}

uint32_t ls_enc_fast_trial(uint32_t state[50], ls_enc_fast_t *f, uint32_t counter) {
#if KECCAK_V3
    keccak_st_lane_set(f->s, 8, be32(counter), 1);  // the whole lane: the counter and 0x01 at byte 68
#else
    keccak_lane_set_lo(f->s, 8, be32(counter));
#endif
    keccak_permute_from(state, f->s);
    g_ls_permutations++;
    return digit_sum(state);
}

void ls_enc_fast_hash(uint8_t out[LS_N], const uint32_t state[50]) {
#if KECCAK_V3
    ls_val_t v;  // the two output lanes, plain (a public hash value)
    v.w[0] = keccak_st_get(state, 0);
    v.w[1] = keccak_st_get(state, 1);
    v.w[2] = keccak_st_get(state, 2);
    v.w[3] = keccak_st_get(state, 3);
    state = v.w;
#endif
    bytes_from_lanes(out, state, LS_N);
}

// ---- H_msg ----

void ls_hmsg_init(ls_hmsg_t *h, const uint8_t r[LS_N], const uint8_t pk_seed[LS_N], const uint8_t pk_root[LS_N],
                  const uint8_t msg[LS_MSG_BYTES]) {
    zero_state(h->s);
    lanes_from_bytes(h->s, 0, r, 2);
    lanes_from_bytes(h->s, 2, pk_seed, 2);
    lanes_from_bytes(h->s, 4, pk_root, 2);
    lanes_from_bytes(h->s, 6, msg, 4);
    keccak_lane_set_hi(h->s, 10, 1);  // BE32(0), then 0x01 at byte 84
    h->s[33] = PAD_LAST;
    keccak_state_encode(h->s);
}

uint32_t ls_hmsg_leaf(uint32_t state[50], const ls_hmsg_t *h) {
    uint32_t leaf = 0;
    keccak_permute_from(state, h->s);
    g_ls_permutations++;
#if KECCAK_V3
    // The leaf field lies in at most two lanes: their four words, plain (constant word numbers).
    enum { L0 = LS_MD_BYTES / 8 };
    uint32_t w[4];
    w[0] = keccak_st_get(state, 2 * L0);
    w[1] = keccak_st_get(state, 2 * L0 + 1);
    w[2] = keccak_st_get(state, 2 * L0 + 2);
    w[3] = keccak_st_get(state, 2 * L0 + 3);
    for (uint32_t i = 0; i < LS_LEAF_INDEX_BYTES; i++) {
        leaf = (leaf << 8) | keccak_get_byte(w, LS_MD_BYTES - 8 * L0 + i);
    }
#else
    for (uint32_t i = 0; i < LS_LEAF_INDEX_BYTES; i++) {
        leaf = (leaf << 8) | keccak_get_byte(state, LS_MD_BYTES + i);
    }
#endif
    return leaf;
}

void ls_hmsg_digest(uint8_t digest[LS_DIGEST_BYTES], const uint32_t state[50]) {
#if KECCAK_V3
    uint32_t w[8];  // the digest's four lanes (LS_DIGEST_BYTES <= 32), plain; public
    w[0] = keccak_st_get(state, 0);
    w[1] = keccak_st_get(state, 1);
    w[2] = keccak_st_get(state, 2);
    w[3] = keccak_st_get(state, 3);
    w[4] = keccak_st_get(state, 4);
    w[5] = keccak_st_get(state, 5);
    w[6] = keccak_st_get(state, 6);
    w[7] = keccak_st_get(state, 7);
    state = w;
#endif
    bytes_from_lanes(digest, state, LS_DIGEST_BYTES);
}

void ls_hmsg_next(ls_hmsg_t *h, uint8_t r[LS_N]) {
    int i;
    for (i = LS_N - 1; i >= 0; i--) {
        if (++r[i] != 0) {
            break;
        }
    }
    // Nearly always only the last byte changed: the high word of lane 1.
    if (i >= 12) {
#if KECCAK_V3
        uint32_t u = keccak_unzip32(load_le32(r + 12));  // lane 1's high half: read, change, write
        keccak_st_put(h->s, 2, (keccak_st_get(h->s, 2) & 0xFFFFu) | (u << 16));
        keccak_st_put(h->s, 3, (keccak_st_get(h->s, 3) & 0xFFFFu) | (u & 0xFFFF0000u));
#else
        keccak_lane_set_hi(h->s, 1, load_le32(r + 12));
#endif
    } else {
#if KECCAK_V3
        keccak_st_lane_set(h->s, 0, load_le32(r), load_le32(r + 4));  // constant lane numbers
        keccak_st_lane_set(h->s, 1, load_le32(r + 8), load_le32(r + 12));
#else
        lanes_from_bytes(h->s, 0, r, 2);
#endif
    }
}

// ---- ls_hash.h's functions on these paths ----

void ls_fast_th16(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t in[LS_N]) {
    ls_th_t  t;
    ls_val_t v;
    ls_th_init(&t, pk_seed);
    ls_val_from_bytes(&v, in);
    ls_th_f(&v, &t, adrs, &v);
    ls_val_to_bytes(out, &v);
    ls_th_wipe(&t);  // the value may be a FORS secret
}

uint32_t ls_fast_th16_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, uint32_t start,
                            uint32_t steps) {
    ls_th_t  t;
    ls_val_t v;
    uint32_t walked;
    if (steps == 0) {
        return 0;
    }
    ls_th_init(&t, pk_seed);
    ls_val_from_bytes(&v, value);
    walked = ls_th_chain(&v, &t, adrs, start, steps);
    ls_val_to_bytes(value, &v);
    ls_th_wipe(&t);  // chain values below the released position are secret
    return walked;
}

void ls_fast_th32(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t left[LS_N],
                  const uint8_t right[LS_N]) {
    ls_th_t  t;
    ls_val_t l, r;
    ls_th_init(&t, pk_seed);
    ls_val_from_bytes(&l, left);
    ls_val_from_bytes(&r, right);
    ls_th_h(&l, &t, adrs, &l, &r);
    ls_val_to_bytes(out, &l);
}

void ls_fast_prf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES],
                 const ls_adrs_t *adrs) {
    ls_prf_t p;
    ls_prf_init(&p, pk_seed, sk_seed);
    ls_prf_out(out, LS_N, &p, adrs);
    ls_prf_wipe(&p);
    // What ls_prf_init and ls_prf_out left of SK.seed in their dead frames.
    SECRET_STACK_WIPE();
}

void ls_fast_enc_hash(uint8_t out[LS_N], ls_enc_t *e, uint32_t counter) {
    ls_enc_fast_t f;
    uint32_t      st[50];
    e->block[16] = be32(counter);  // as ls_enc_hash leaves the block
    ls_enc_fast_init(&f, e);
    ls_enc_fast_trial(st, &f, counter);
    ls_enc_fast_hash(out, st);
}

void ls_fast_h_msg(uint8_t digest[LS_DIGEST_BYTES], const uint8_t r[LS_N], const uint8_t pk_seed[LS_N],
                   const uint8_t pk_root[LS_N], const uint8_t msg[LS_MSG_BYTES]) {
    ls_hmsg_t h;
    uint32_t  st[50];
    ls_hmsg_init(&h, r, pk_seed, pk_root, msg);
    ls_hmsg_leaf(st, &h);
    ls_hmsg_digest(digest, st);
}
