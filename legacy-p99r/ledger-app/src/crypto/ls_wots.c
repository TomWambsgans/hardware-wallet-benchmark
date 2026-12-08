#include <string.h>

#include "ls_hash_fast.h"
#include "ls_wots.h"

// See ls_wots.h. The digit extraction below is written for two-bit digits.
LS_STATIC_ASSERT(LS_W_BITS == 2 && LS_V == 4 * LS_N, wots_two_bit_digits);

void ls_wots_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t chain,
                   uint32_t start, uint32_t steps) {
    // wots.rs:57: key.adrs(WOTS_HASH).with_chain(i); the hash address is set per step.
    const ls_adrs_t adrs = {LS_ADRS_WOTS_HASH, key_pair, chain, 0};
    ls_th16_chain(value, pk_seed, &adrs, start, steps);
}

uint32_t ls_wots_chain_walked(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t chain,
                              uint32_t start, uint32_t steps) {
    const ls_adrs_t adrs = {LS_ADRS_WOTS_HASH, key_pair, chain, 0};
    return ls_th16_chain_walked(value, pk_seed, &adrs, start, steps);
}

uint32_t ls_wots_digits(uint8_t digits[LS_V], const uint8_t enc_hash[LS_N]) {
    uint32_t sum = 0;
    // wots.rs:84-86: the hash as a 128-bit big-endian integer, cut into 64 chunks of 2 bits,
    // most significant first: byte b gives digits 4b .. 4b + 3 from its top bits down.
    for (uint32_t b = 0; b < LS_N; b++) {
        for (uint32_t j = 0; j < 4; j++) {
            uint8_t digit = (uint8_t) ((enc_hash[b] >> (6 - 2 * j)) & 3);
            digits[4 * b + j] = digit;
            sum += digit;
        }
    }
    return sum;
}

bool ls_wots_encode(uint8_t digits[LS_V], const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N],
                    uint32_t counter) {
    ls_enc_t enc;
    uint8_t  enc_hash[LS_N];
    ls_enc_init(&enc, pk_seed, key_pair, msg);
    ls_enc_hash(enc_hash, &enc, counter);
    return ls_wots_digits(digits, enc_hash) == LS_T;
}

#if LS_HASH_FAST
// A chain on a prepared input state (one per one-time key): bytes in, bytes out.
// Returns the steps executed (ls_th_chain).
static uint32_t chain_on(ls_th_t *t, uint8_t value[LS_N], uint32_t key_pair, uint32_t chain, uint32_t start,
                         uint32_t steps) {
    const ls_adrs_t adrs = {LS_ADRS_WOTS_HASH, key_pair, chain, 0};
    ls_val_t        v;
    uint32_t        walked;
    if (steps == 0) {
        return 0;
    }
    ls_val_from_bytes(&v, value);
    walked = ls_th_chain(&v, t, &adrs, start, steps);
    ls_val_to_bytes(value, &v);
    return walked;
}
#define CHAIN_STATE(t, pk_seed) ls_th_t t; ls_th_init(&t, pk_seed)
#define CHAIN(t, value, pk_seed, key_pair, chain, start, steps) (void) chain_on(&t, value, key_pair, chain, start, steps)
#define CHAIN_WIPE(t) ls_th_wipe(&t)  // chain values below a released position are secret
#else
#define CHAIN_STATE(t, pk_seed)
#define CHAIN(t, value, pk_seed, key_pair, chain, start, steps) ls_wots_chain(value, pk_seed, key_pair, chain, start, steps)
#define CHAIN_WIPE(t)
#endif

// True if every digit is a chain position.
static bool digits_in_range(const uint8_t digits[LS_V]) {
    for (uint32_t i = 0; i < LS_V; i++) {
        if (digits[i] >= LS_CHAIN_LEN) {
            return false;
        }
    }
    return true;
}

bool ls_wots_pk_from_sig(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint8_t digits[LS_V], const uint8_t *sig) {
    const ls_adrs_t pk_adrs = {LS_ADRS_WOTS_PK, key_pair, 0, 0};  // wots.rs:65: key.adrs(WOTS_PK)
    ls_keccak_t     c;
    uint8_t         value[LS_N];
    if (!digits_in_range(digits)) {
        return false;
    }
    CHAIN_STATE(t, pk_seed);
    ls_th_begin(&c, pk_seed, &pk_adrs);
    for (uint32_t i = 0; i < LS_V; i++) {
        // wots.rs:112-115: from position digits[i], the remaining steps to the chain's end.
        uint32_t start = digits[i];
        memcpy(value, sig + i * LS_N, LS_N);
        CHAIN(t, value, pk_seed, key_pair, i, start, LS_CHAIN_LEN - 1 - start);
        ls_keccak_update(&c, value, LS_N);
    }
    ls_th_end(&c, leaf);
    return true;
}

void ls_wots_pk_from_secret(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                            ls_wots_secret_fn secret, void *ctx) {
    const ls_adrs_t pk_adrs = {LS_ADRS_WOTS_PK, key_pair, 0, 0};
    ls_keccak_t     c;
    uint8_t         value[LS_N];
    CHAIN_STATE(t, pk_seed);
    ls_th_begin(&c, pk_seed, &pk_adrs);
    for (uint32_t i = 0; i < LS_V; i++) {
        // wots.rs:122-123: the secret, then all LS_CHAIN_LEN - 1 steps.
        secret(ctx, i, value);
        CHAIN(t, value, pk_seed, key_pair, i, 0, LS_CHAIN_LEN - 1);
        ls_keccak_update(&c, value, LS_N);
    }
    CHAIN_WIPE(t);
    ls_th_end(&c, leaf);
    ls_wipe(value, sizeof(value));
}

#if LS_HASH_FAST
void ls_wots_pk_from_secret_v(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                              ls_wots_secret_val_fn secret, void *ctx) {
    const ls_adrs_t pk_adrs = {LS_ADRS_WOTS_PK, key_pair, 0, 0};
    ls_adrs_t       adrs = {LS_ADRS_WOTS_HASH, key_pair, 0, 0};
    ls_th_t         t;
    ls_tl_t         c;
    ls_val_t        v;
    ls_th_init(&t, pk_seed);
    ls_tl_begin(&c, pk_seed, &pk_adrs);
    for (uint32_t i = 0; i < LS_V; i++) {
        secret(ctx, i, &v);
        adrs.word2 = i;
        ls_th_chain(&v, &t, &adrs, 0, LS_CHAIN_LEN - 1);
        ls_tl_add(&c, &v);
    }
    ls_tl_end(&c, leaf);
    ls_th_wipe(&t);
    ls_wipe(&v, sizeof(v));
}
#endif

bool ls_wots_sign_digits(uint8_t *sig, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t digits[LS_V],
                         ls_wots_secret_fn secret, void *ctx) {
    uint32_t walked = 0;
    bool     bad = false;
    if (!digits_in_range(digits)) {
        return false;
    }
    CHAIN_STATE(t, pk_seed);
    for (uint32_t i = 0; i < LS_V; i++) {
        // wots.rs:98: chain i from its secret, digits[i] steps.
        uint32_t steps = digits[i];
        uint8_t *value = sig + i * LS_N;
        uint32_t done;
        secret(ctx, i, value);
#if LS_HASH_FAST
        // The count comes from inside the chain loop (ls_th_chain): the steps executed.
        done = chain_on(&t, value, key_pair, i, 0, steps);
#else
        // The count comes from inside the chain loop: the steps executed, not the steps asked for.
        done = ls_wots_chain_walked(value, pk_seed, key_pair, i, 0, steps);
#endif
        if (done != steps) {
            bad = true;
        }
        walked += done;
    }
    CHAIN_WIPE(t);
    // The steps walked must be a codeword's: a digit changed after the search, or a chain that
    // stopped early (a fault), would otherwise release a chain value below the one the codeword
    // opens. Nothing is left in sig.
    if (bad || walked != LS_T) {
        ls_wipe(sig, LS_WOTS_SIG_BYTES);
        return false;
    }
    return true;
}

bool ls_wots_sign(uint8_t *sig, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N],
                  uint32_t counter, ls_wots_secret_fn secret, void *ctx) {
    uint8_t digits[LS_V];
    // wots.rs:96: only a codeword is ever signed.
    if (!ls_wots_encode(digits, pk_seed, key_pair, msg, counter)) {
        return false;
    }
    return ls_wots_sign_digits(sig, pk_seed, key_pair, digits, secret, ctx);
}

void ls_wots_search_init(ls_wots_search_t *s, const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint8_t msg[LS_N]) {
    ls_enc_init(&s->enc, pk_seed, key_pair, msg);
    s->next = 0;
    s->trials = 0;
    s->state = LS_SEARCH_MORE;
}

ls_search_result_t ls_wots_search(ls_wots_search_t *s, uint32_t max_trials, uint32_t *counter,
                                  uint8_t digits[LS_V]) {
    uint8_t enc_hash[LS_N];
    uint8_t trial_digits[LS_V];
    if (s->state == LS_SEARCH_EXHAUSTED) {
        return LS_SEARCH_EXHAUSTED;
    }
    if (s->state == LS_SEARCH_FOUND) {
        // Already found: give the same counter again, never a later one.
        ls_enc_hash(enc_hash, &s->enc, s->next);
        ls_wots_digits(digits, enc_hash);
        *counter = s->next;
        return LS_SEARCH_FOUND;
    }
    // wots.rs:96: counters in increasing order, the first admissible one wins.
#if LS_HASH_FAST
    // One input state for the whole call; a trial rewrites the counter and reads the digit
    // sum from the output lanes. Only an admissible trial is converted to bytes.
    ls_enc_fast_t fast;
    uint32_t      out_state[50];
    ls_enc_fast_init(&fast, &s->enc);
#endif
    for (uint32_t i = 0; i < max_trials; i++) {
#if LS_HASH_FAST
        bool hit = ls_enc_fast_trial(out_state, &fast, s->next) == LS_T;
        if (hit) {
            ls_enc_fast_hash(enc_hash, out_state);
            hit = ls_wots_digits(trial_digits, enc_hash) == LS_T;
        }
#else
        ls_enc_hash(enc_hash, &s->enc, s->next);
        bool hit = ls_wots_digits(trial_digits, enc_hash) == LS_T;
#endif
        s->trials++;
        if (hit) {
            memcpy(digits, trial_digits, LS_V);
            *counter = s->next;
            s->state = LS_SEARCH_FOUND;
            return LS_SEARCH_FOUND;
        }
        if (s->next == 0xFFFFFFFFu) {
            s->state = LS_SEARCH_EXHAUSTED;
            return LS_SEARCH_EXHAUSTED;
        }
        s->next++;
    }
    return LS_SEARCH_MORE;
}
