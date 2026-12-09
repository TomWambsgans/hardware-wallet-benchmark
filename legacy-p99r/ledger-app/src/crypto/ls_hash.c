#include <string.h>

#include "keccak.h"
#include "ls_hash.h"
#include "ls_hash_fast.h"

// See ls_hash.h. Every input is first copied into a word-aligned block, because keccak.h's
// absorb takes 32-bit words (on the device it bit-interleaves them). A block is always zeroed
// past the message, as keccak_absorb reads whole words.

uint32_t g_ls_permutations;

#ifdef LS_FAULT_INJECT
// Tests only: 1 = the next chain of two or more steps stops after its first step (one skipped
// loop iteration, the fault that SPEC 4.4 check 1 must see). Cleared when it fires.
uint32_t g_ls_fault_chain_stop;
#endif

#if defined(__GNUC__) || defined(__clang__)
#define LS_NOINLINE __attribute__((noinline))
#else
#define LS_NOINLINE
#endif

// The stores go through a volatile lvalue, so they are not dead stores to the compiler (a plain
// memset before a variable dies may be removed). Whole words when the buffer allows it: the
// SDK's memset is a byte loop.
void ls_wipe(void *p, uint32_t n) {
    if ((((uintptr_t) p) & 3u) == 0 && (n & 3u) == 0) {
        volatile uint32_t *w = (volatile uint32_t *) p;
        for (n /= 4; n > 0; n--) {
            *w++ = 0;
        }
    } else {
        volatile uint8_t *b = (volatile uint8_t *) p;
        while (n-- > 0) {
            *b++ = 0;
        }
    }
}

// tests/review only: LS_REVIEW_NO_WIPE compiles out the wipes of this file's locals and the
// stack scrub, to show that the dead-stack test does see a secret when they are missing.
#ifdef LS_REVIEW_NO_WIPE
#define LOCAL_WIPE(p, n) ((void) (p))
#else
#define LOCAL_WIPE(p, n) ls_wipe((p), (n))
#endif

LS_NOINLINE void ls_stack_scrub(void) {
    volatile uint32_t pad[LS_SCRUB_BYTES / 4];
    LOCAL_WIPE((void *) pad, sizeof(pad));
#ifdef LS_REVIEW_NO_WIPE
    pad[0] = 0;
#endif
}

// Byte offsets inside a th block: PK.seed | ADRS | payload.
#define TH_OFF_ADRS    LS_N
#define TH_OFF_PAYLOAD LS_PREFIX_BYTES

static void store_be32(uint8_t *out, uint32_t x) {
    out[0] = (uint8_t) (x >> 24);
    out[1] = (uint8_t) (x >> 16);
    out[2] = (uint8_t) (x >> 8);
    out[3] = (uint8_t) x;
}

// hash.rs:37-78 (Adrs::new, with_type, with_key_pair, with_chain / with_tree_height,
// with_hash / with_tree_index), layer 0 and tree 0.
void ls_adrs_bytes(uint8_t out[LS_ADRS_BYTES], const ls_adrs_t *a) {
    memset(out, 0, 16);
    store_be32(out + 16, a->type);
    store_be32(out + 20, a->key_pair);
    store_be32(out + 24, a->word2);
    store_be32(out + 28, a->word3);
}

#if !LS_HASH_FAST  // only the generic bodies below use it (ls_hash_generic.c compiles them)
// Keccak-256 of a message of len < 136 bytes that sits at the start of a zeroed block:
// one permutation, the first out_words (4 or 8) words of the digest.
static void keccak256_short(uint32_t *out, uint32_t out_words, const uint32_t *block, uint32_t len) {
    uint32_t state[50];
    memset(state, 0, sizeof(state));
    keccak_absorb(state, block, (len + 3) / 4);
    keccak_pad(state, len);
    keccak_permute(state);
    g_ls_permutations++;
    keccak_squeeze(out, state, out_words);
}
#endif

// The same for a block that holds a secret: Keccak-f can be inverted, so the state after the
// permutation gives the block back. The state is wiped; the caller wipes its block and digest.
static void keccak256_short_secret(uint32_t *out, uint32_t out_words, const uint32_t *block, uint32_t len) {
    uint32_t state[50];
    memset(state, 0, sizeof(state));
    keccak_absorb(state, block, (len + 3) / 4);
    keccak_pad(state, len);
    keccak_permute(state);
    g_ls_permutations++;
    keccak_squeeze(out, state, out_words);
    LOCAL_WIPE(state, sizeof(state));
}

// ---- Streaming (primitives/src/hash.rs:280-315, Hasher) ----

void ls_keccak_init(ls_keccak_t *c) {
    memset(c->state, 0, sizeof(c->state));
    c->buf_len = 0;
}

void ls_keccak_update(ls_keccak_t *c, const uint8_t *in, uint32_t len) {
    uint8_t *buf = (uint8_t *) c->buf;
    while (len > 0) {
        uint32_t take = LS_KECCAK_RATE - c->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(buf + c->buf_len, in, take);
        c->buf_len += take;
        in += take;
        len -= take;
        // A full block is absorbed at once, so buf_len stays below the rate (primitives/src/hash.rs:302).
        if (c->buf_len == LS_KECCAK_RATE) {
            keccak_absorb(c->state, c->buf, KECCAK_RATE_WORDS);
            keccak_permute(c->state);
            g_ls_permutations++;
            c->buf_len = 0;
        }
    }
}

void ls_keccak_final(ls_keccak_t *c, uint8_t out[32]) {
    uint32_t digest[8];
    // Zero the tail of the last word that holds input: absorb reads whole words.
    memset((uint8_t *) c->buf + c->buf_len, 0, LS_KECCAK_RATE - c->buf_len);
    keccak_absorb(c->state, c->buf, (c->buf_len + 3) / 4);
    keccak_pad(c->state, c->buf_len);
    keccak_permute(c->state);
    g_ls_permutations++;
    keccak_squeeze(digest, c->state, 8);
    memcpy(out, digest, 32);
    // The context is consumed: T_v absorbs chain ends, which key generation derives from secrets.
    LOCAL_WIPE(c, sizeof(*c));
    LOCAL_WIPE(digest, sizeof(digest));
}

// ---- th ----

// Writes PK.seed | ADRS at the start of a block of at least 48 bytes.
static void th_prefix(uint8_t *block, const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs) {
    memcpy(block, pk_seed, LS_N);
    ls_adrs_bytes(block + TH_OFF_ADRS, adrs);
}

void ls_th16(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t in[LS_N]) {
#if LS_HASH_FAST
    ls_fast_th16(out, pk_seed, adrs, in);
    return;
#else
    uint32_t block[16];  // 64 bytes: PK.seed | ADRS | value
    uint32_t digest[4];
    th_prefix((uint8_t *) block, pk_seed, adrs);
    memcpy((uint8_t *) block + TH_OFF_PAYLOAD, in, LS_N);
    // The base app's one-block routine (assembly on the device) takes up to 64 bytes.
    keccak256_oneblock16(digest, block, 64);
    g_ls_permutations++;
    memcpy(out, digest, LS_N);
    // The value may be a FORS secret. (The one-block routine's own state is in its dead frame:
    // ls_stack_scrub, called by the signer's entry points, clears that.)
    LOCAL_WIPE(block, sizeof(block));
    LOCAL_WIPE(digest, sizeof(digest));
#endif
}

void ls_th16_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, uint32_t start,
                   uint32_t steps) {
    (void) ls_th16_chain_walked(value, pk_seed, adrs, start, steps);
}

uint32_t ls_th16_chain_walked(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs,
                              uint32_t start, uint32_t steps) {
#if LS_HASH_FAST
    // The steps executed, counted next to each permutation in ls_th_chain (which also carries
    // the LS_FAULT_INJECT chain stop below).
    return ls_fast_th16_chain(value, pk_seed, adrs, start, steps);
#else
    uint32_t block[16];  // 64 bytes: PK.seed | ADRS | value; words 12..15 are the value
    uint32_t digest[4];
    uint32_t walked = 0;
    uint8_t *bytes = (uint8_t *) block;
    th_prefix(bytes, pk_seed, adrs);
    memcpy(bytes + TH_OFF_PAYLOAD, value, LS_N);
    for (uint32_t i = 0; i < steps; i++) {
#ifdef LS_FAULT_INJECT
        if (g_ls_fault_chain_stop && i == 1) {
            g_ls_fault_chain_stop = 0;
            break;
        }
#endif
        // The hash address (ADRS bytes 28..32) is the position this step leaves (wots.rs:59-61).
        store_be32(bytes + TH_OFF_ADRS + 28, start + i);
        keccak256_oneblock16(digest, block, 64);
        g_ls_permutations++;
        // The digest's first 16 bytes are the next value (block words 12..15).
        block[12] = digest[0];
        block[13] = digest[1];
        block[14] = digest[2];
        block[15] = digest[3];
        walked++;  // one step executed
    }
    memcpy(value, bytes + TH_OFF_PAYLOAD, LS_N);
    // Chain values below the released position are secret.
    LOCAL_WIPE(block, sizeof(block));
    LOCAL_WIPE(digest, sizeof(digest));
    return walked;
#endif
}

void ls_th32(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs, const uint8_t left[LS_N],
             const uint8_t right[LS_N]) {
#if LS_HASH_FAST
    ls_fast_th32(out, pk_seed, adrs, left, right);
    return;
#else
    uint32_t block[20];  // 80 bytes: PK.seed | ADRS | left | right
    uint32_t digest[4];
    th_prefix((uint8_t *) block, pk_seed, adrs);
    memcpy((uint8_t *) block + TH_OFF_PAYLOAD, left, LS_N);
    memcpy((uint8_t *) block + TH_OFF_PAYLOAD + LS_N, right, LS_N);
    keccak256_short(digest, 4, block, 80);
    memcpy(out, digest, LS_N);
#endif
}

void ls_th_begin(ls_keccak_t *c, const uint8_t pk_seed[LS_N], const ls_adrs_t *adrs) {
    uint8_t prefix[LS_PREFIX_BYTES];
    th_prefix(prefix, pk_seed, adrs);
    ls_keccak_init(c);
    ls_keccak_update(c, prefix, LS_PREFIX_BYTES);
}

void ls_th_end(ls_keccak_t *c, uint8_t out[LS_N]) {
    uint8_t digest[32];
    ls_keccak_final(c, digest);
    memcpy(out, digest, LS_N);
}

void ls_prf(uint8_t out[LS_N], const uint8_t pk_seed[LS_N], const uint8_t sk_seed[LS_SEED_BYTES],
            const ls_adrs_t *adrs) {
#if LS_HASH_FAST
    ls_fast_prf(out, pk_seed, sk_seed, adrs);
    return;
#else
    uint32_t block[20];  // 80 bytes: PK.seed | ADRS | SK.seed
    uint32_t digest[4];
    th_prefix((uint8_t *) block, pk_seed, adrs);
    memcpy((uint8_t *) block + TH_OFF_PAYLOAD, sk_seed, LS_SEED_BYTES);
    keccak256_short_secret(digest, 4, block, 80);
    memcpy(out, digest, LS_N);
    // The block held the secret seed; the digest is a secret (or a surrogate node).
    LOCAL_WIPE(block, sizeof(block));
    LOCAL_WIPE(digest, sizeof(digest));
#endif
}

// ---- Enc ----

void ls_enc_init(ls_enc_t *e, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N]) {
    const ls_adrs_t adrs = {LS_ADRS_WOTS_ENC, key_pair, 0, 0};  // wots.rs:70: key.adrs(WOTS_ENC)
    uint8_t        *bytes = (uint8_t *) e->block;
    memset(e->block, 0, sizeof(e->block));
    th_prefix(bytes, pk_seed, &adrs);
    memcpy(bytes + TH_OFF_PAYLOAD, msg, LS_N);
}

void ls_enc_hash(uint8_t out[LS_N], ls_enc_t *e, uint32_t counter) {
#if LS_HASH_FAST
    ls_fast_enc_hash(out, e, counter);
    return;
#else
    uint32_t digest[4];
    // wots.rs:78: the counter follows the message, big-endian.
    store_be32((uint8_t *) e->block + TH_OFF_PAYLOAD + LS_N, counter);
    keccak256_short(digest, 4, e->block, TH_OFF_PAYLOAD + LS_N + LS_COUNTER_BYTES);
    memcpy(out, digest, LS_N);
#endif
}

// ---- H_msg ----

void ls_h_msg(uint8_t digest[LS_DIGEST_BYTES], const uint8_t r[LS_N], const uint8_t pk_seed[LS_N],
              const uint8_t pk_root[LS_N], const uint8_t msg[LS_MSG_BYTES]) {
#if LS_HASH_FAST
    ls_fast_h_msg(digest, r, pk_seed, pk_root, msg);
    return;
#else
    uint32_t block[21];  // 84 bytes: R | PK.seed | PK.root | M | BE32(0)
    uint32_t out[8];
    uint8_t *bytes = (uint8_t *) block;
    memcpy(bytes, r, LS_N);
    memcpy(bytes + LS_N, pk_seed, LS_N);
    memcpy(bytes + 2 * LS_N, pk_root, LS_N);
    memcpy(bytes + 3 * LS_N, msg, LS_MSG_BYTES);
    // hash.rs:138-140: call i appends BE32(i); the digest needs call 0 only (LS_DIGEST_BYTES <= 32).
    store_be32(bytes + 3 * LS_N + LS_MSG_BYTES, 0);
    keccak256_short(out, 8, block, 3 * LS_N + LS_MSG_BYTES + 4);
    memcpy(digest, out, LS_DIGEST_BYTES);
#endif
}

// ---- The reference signer's derivations ----

// mod.rs:42 (SEED_TAG) and hash.rs:105 (CONTEXT): the scheme's tag, also PRF_msg's context string.
static const uint8_t LS_TAG[11] = {'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S'};

void ls_prf_msg(uint8_t r[LS_N], const uint8_t sk_prf[LS_SEED_BYTES], const uint8_t opt_rand[LS_N],
                const uint8_t msg[LS_MSG_BYTES]) {
    uint32_t block[24];  // 93 bytes: SK.prf | opt_rand | 0x00 | len(ctx) | ctx | M
    uint32_t digest[4];
    uint8_t *bytes = (uint8_t *) block;
    uint32_t at = 0;
    memset(block, 0, sizeof(block));
    memcpy(bytes + at, sk_prf, LS_SEED_BYTES);
    at += LS_SEED_BYTES;
    memcpy(bytes + at, opt_rand, LS_N);
    at += LS_N;
    // hash.rs:111-117 (framed): M' = 0x00 | len(ctx) | ctx | M.
    bytes[at] = 0x00;
    bytes[at + 1] = (uint8_t) sizeof(LS_TAG);
    at += 2;
    memcpy(bytes + at, LS_TAG, sizeof(LS_TAG));
    at += sizeof(LS_TAG);
    memcpy(bytes + at, msg, LS_MSG_BYTES);
    at += LS_MSG_BYTES;
    keccak256_short_secret(digest, 4, block, at);
    memcpy(r, digest, LS_N);
    LOCAL_WIPE(block, sizeof(block));  // SK.prf and opt_rand
    LOCAL_WIPE(digest, sizeof(digest));
}

void ls_ref_expand_key(uint8_t pk_seed[LS_N], uint8_t sk_prf[LS_SEED_BYTES], const uint8_t sk_seed[LS_SEED_BYTES]) {
    uint32_t block[11];  // 44 bytes: tag | SK.seed | domain
    uint32_t digest[8];
    uint8_t *bytes = (uint8_t *) block;
    memset(block, 0, sizeof(block));
    memcpy(bytes, LS_TAG, sizeof(LS_TAG));
    memcpy(bytes + sizeof(LS_TAG), sk_seed, LS_SEED_BYTES);
    // hash.rs:155-169: domain 0 gives PK.seed (truncated), domain 1 gives SK.prf (whole).
    bytes[sizeof(LS_TAG) + LS_SEED_BYTES] = 0;
    keccak256_short_secret(digest, 8, block, sizeof(LS_TAG) + LS_SEED_BYTES + 1);
    memcpy(pk_seed, digest, LS_N);
    bytes[sizeof(LS_TAG) + LS_SEED_BYTES] = 1;
    keccak256_short_secret(digest, 8, block, sizeof(LS_TAG) + LS_SEED_BYTES + 1);
    memcpy(sk_prf, digest, LS_SEED_BYTES);
    LOCAL_WIPE(block, sizeof(block));
    LOCAL_WIPE(digest, sizeof(digest));
}
