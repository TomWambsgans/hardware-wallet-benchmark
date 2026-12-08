// hash.c with a fourth H, standard SHA-256 ("sha256-padded", hash_ext.h).
//
// hash.c is compiled here unchanged, its five entry points renamed base_*; the wrappers
// below handle sha256-padded and pass every other hash through to them. The Ledger app
// and the Trezor Safe 3 build hash.c itself, so their code is not touched.

#include <stdbool.h>
#include <string.h>

#include "hash_ext.h"
#include "sha256.h"

#define th_oneblock    base_th_oneblock
#define th_chain       base_th_chain
#define h_init         base_h_init
#define h_update_words base_h_update_words
#define h_final        base_h_final

void th_oneblock(uint32_t out[4], const uint32_t block[16], uint32_t len);
void th_chain(uint32_t v[4], uint32_t block[16], uint32_t p, uint32_t steps);
void h_init(hctx_t *c);
void h_update_words(hctx_t *c, const uint32_t *w, uint32_t n_words);
void h_final(hctx_t *c, uint32_t out[8]);

#include "hash.c"

#undef th_oneblock
#undef th_chain
#undef h_init
#undef h_update_words
#undef h_final

uint32_t         g_th_calls;
uint32_t         g_padded_blocks;
uint32_t         g_hash_ext_error;
sha256_full_fn_t g_sha256_platform;

static inline uint32_t padded_blocks(uint32_t len) {
    return (len + 9 + 63) / 64;
}

static inline uint32_t bare_blocks(uint32_t len) {
    return len == 0 ? 1 : (len + 63) / 64;
}

// The digest's bytes, big-endian words of h.
static void put_digest(uint8_t out[32], const uint32_t h[8]) {
    for (unsigned i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t) (h[i] >> 24);
        out[4 * i + 1] = (uint8_t) (h[i] >> 16);
        out[4 * i + 2] = (uint8_t) (h[i] >> 8);
        out[4 * i + 3] = (uint8_t) h[i];
    }
}

// The last 1 or 2 compressions of SHA-256: h holds the state after every whole block
// before tail, tail_bytes <= 64 (a multiple of 4) remain, total is the message length.
static void pad_and_finish(uint32_t h[8], const uint32_t *tail, uint32_t tail_bytes, uint32_t total,
                           uint8_t out[32]) {
    uint32_t blk[32];
    uint8_t *b = (uint8_t *) blk;
    uint32_t n = tail_bytes + 9 <= 64 ? 1 : 2;
    uint32_t i;

    for (i = 0; i < tail_bytes / 4; i++) {
        blk[i] = tail[i];
    }
    for (; i < 32; i++) {
        blk[i] = 0;
    }
    b[tail_bytes] = 0x80;
    uint64_t bits = (uint64_t) total * 8;
    for (i = 0; i < 8; i++) {
        b[64 * n - 1 - i] = (uint8_t) (bits >> (8 * i));
    }
    sha256_compress(h, blk);
    if (n == 2) {
        sha256_compress(h, blk + 16);
    }
    put_digest(out, h);
}

void sha256_padded_sw(uint8_t out[32], const uint32_t *in, uint32_t len) {
    uint32_t h[8];
    uint32_t off = 0;
    sha256_init_state(h);
    for (; len - off > 64; off += 64) {
        sha256_compress(h, in + off / 4);
    }
    pad_and_finish(h, in + off / 4, len - off, len, out);
}

void th_oneblock(uint32_t out[4], const uint32_t block[16], uint32_t len) {
    g_th_calls++;
    if (g_hash != HASH_SHA256_PADDED) {
        base_th_oneblock(out, block, len);
        return;
    }
    uint32_t d[8];
    g_compressions++;
    g_padded_blocks += padded_blocks(len);
    if (g_sha256_platform != NULL) {
        g_sha256_platform((uint8_t *) d, block, len);
    } else {
        uint32_t h[8];
        sha256_init_state(h);
        pad_and_finish(h, block, len, len, (uint8_t *) d);
    }
    out[0] = d[0];
    out[1] = d[1];
    out[2] = d[2];
    out[3] = d[3];
}

void th_chain(uint32_t v[4], uint32_t block[16], uint32_t p, uint32_t steps) {
    if (g_hash != HASH_SHA256_PADDED) {
        g_th_calls += steps;
        base_th_chain(v, block, p, steps);
        return;
    }
    for (; steps > 0; steps--, p++) {
        block[1] = p;
        block[8] = v[0];
        block[9] = v[1];
        block[10] = v[2];
        block[11] = v[3];
        th_oneblock(v, block, 48);
    }
}

// The platform path collects a streamed input here and hashes it at h_final. The scheme
// never has two streams open (a WOTS leaf's or the FORS roots' stream is open while one-
// block hashes run, never another stream), which g_hash_ext_error checks.
static uint32_t s_stream[HASH_EXT_STREAM_BYTES / 4];
static uint32_t s_stream_words;
static bool     s_stream_open;

void h_init(hctx_t *c) {
    if (g_hash != HASH_SHA256_PADDED) {
        base_h_init(c);
        return;
    }
    c->buf_words = 0;
    c->t = 0;
    if (g_sha256_platform != NULL) {
        if (s_stream_open) {
            g_hash_ext_error = 1;
        }
        s_stream_open = true;
        s_stream_words = 0;
        return;
    }
    sha256_init_state(c->h);
}

void h_update_words(hctx_t *c, const uint32_t *w, uint32_t n_words) {
    if (g_hash != HASH_SHA256_PADDED) {
        base_h_update_words(c, w, n_words);
        return;
    }
    if (g_sha256_platform != NULL) {
        if (s_stream_words + n_words > HASH_EXT_STREAM_BYTES / 4) {
            g_hash_ext_error = 2;
            return;
        }
        for (uint32_t i = 0; i < n_words; i++) {
            s_stream[s_stream_words + i] = w[i];
        }
        s_stream_words += n_words;
        return;
    }
    // As hash.c: a full block is compressed only once more input arrives.
    while (n_words > 0) {
        if (c->buf_words == 16) {
            c->t += 64;
            g_compressions++;
            sha256_compress(c->h, c->buf);
            c->buf_words = 0;
        }
        uint32_t take = 16 - c->buf_words;
        if (take > n_words) {
            take = n_words;
        }
        for (uint32_t i = 0; i < take; i++) {
            c->buf[c->buf_words + i] = w[i];
        }
        c->buf_words += take;
        w += take;
        n_words -= take;
    }
}

void h_final(hctx_t *c, uint32_t out[8]) {
    g_th_calls++;
    if (g_hash != HASH_SHA256_PADDED) {
        base_h_final(c, out);
        return;
    }
    if (g_sha256_platform != NULL) {
        uint32_t len = 4 * s_stream_words;
        g_compressions += bare_blocks(len);
        g_padded_blocks += padded_blocks(len);
        g_sha256_platform((uint8_t *) out, s_stream, len);
        s_stream_open = false;
        return;
    }
    uint32_t len = c->t + 4 * c->buf_words;
    g_compressions++;
    g_padded_blocks += padded_blocks(len);
    pad_and_finish(c->h, c->buf, 4 * c->buf_words, len, (uint8_t *) out);
}
