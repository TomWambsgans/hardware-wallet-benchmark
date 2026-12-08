#pragma once

// WOTS+C, the one-time signature: LS_V = 64 chains of LS_CHAIN_LEN = 4 positions (3 steps), a
// codeword of 64 two-bit digits that must sum to LS_T, and a 4-byte counter the signer searches
// so that the message encodes. Oracle: crates/signatures/src/lean_sphincs/wots.rs ("wots.rs:NN").
//
// key_pair is the leaf index of the one-time key in the XMSS tree (0 .. 2^LS_H - 1). The message
// a key signs is the 16-byte FORS public key. Nothing here knows which leaves a device keeps.

#include <stdbool.h>
#include <stdint.h>

#include "ls_hash.h"
#include "ls_hash_fast.h"
#include "ls_params.h"

// How a signer supplies the secret start of chain `chain` of the key being used: it writes
// LS_N bytes to out. ctx is passed through unchanged. The reference derivation is
// ls_prf(PK.seed, SK.seed, {LS_ADRS_WOTS_PRF, key_pair, chain, 0}) (wots.rs:48-51).
typedef void (*ls_wots_secret_fn)(void *ctx, uint32_t chain, uint8_t out[LS_N]);

// chain (wots.rs:55): walks `steps` steps of chain `chain` from position `start`, in place.
// The caller keeps start + steps <= LS_CHAIN_LEN - 1.
// The same; returns the number of steps actually executed (ls_th16_chain_walked).
uint32_t ls_wots_chain_walked(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t chain,
                              uint32_t start, uint32_t steps);
void ls_wots_chain(uint8_t value[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair, uint32_t chain,
                   uint32_t start, uint32_t steps);

// codeword (wots.rs:83): the 64 digits of an encoding hash, two bits each, most significant
// first. Returns their sum; the hash is a codeword if and only if the sum is LS_T.
uint32_t ls_wots_digits(uint8_t digits[LS_V], const uint8_t enc_hash[LS_N]);

// Enc (wots.rs:77): the digits of (key, message, counter). Returns true if they are a codeword
// (sum LS_T). The digits are written either way.
bool ls_wots_encode(uint8_t digits[LS_V], const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N],
                    uint32_t counter);

// wots_leaf (wots.rs:104), second half: the one-time public key (the XMSS leaf) that a signature
// reaches. sig is LS_WOTS_SIG_BYTES. Chain i is walked from digits[i] to the end, then T_v.
// Returns false, writing nothing, if a digit is not below LS_CHAIN_LEN.
// Costs (3 * 64 - sum of digits) + 8 permutations.
bool ls_wots_pk_from_sig(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint8_t digits[LS_V], const uint8_t *sig);

// wots_public_leaf (wots.rs:121): the one-time public key from the secrets: every chain walked
// end to end, then T_v. Costs 64 * 3 + 8 = 200 permutations plus the 64 secret callbacks.
void ls_wots_pk_from_secret(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                            ls_wots_secret_fn secret, void *ctx);

// The same with the secrets supplied in the hash state's representation (ls_hash_fast.h) and
// T_v absorbed as lanes: no byte conversion from the PRF to the leaf. Only with LS_HASH_FAST.
typedef void (*ls_wots_secret_val_fn)(void *ctx, uint32_t chain, ls_val_t *out);
void ls_wots_pk_from_secret_v(uint8_t leaf[LS_N], const uint8_t pk_seed[LS_N], uint32_t key_pair,
                              ls_wots_secret_val_fn secret, void *ctx);

// wots_sign (wots.rs:93), second half: chain i's secret walked digits[i] steps, written to
// sig (LS_WOTS_SIG_BYTES). Returns true only if every digit is below LS_CHAIN_LEN and the steps
// actually walked sum to LS_T (the fault check of PHASE3-LEDGER.md 3.8); on a wrong sum sig is
// zeroed. Costs LS_T permutations plus the 64 secret callbacks.
bool ls_wots_sign_digits(uint8_t *sig, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t digits[LS_V],
                         ls_wots_secret_fn secret, void *ctx);

// The same from the message and the counter the search found: the digits are computed again
// from (key, message, counter) (one permutation), so they cannot have changed since the search.
// Returns false, writing nothing, if the counter is not admissible for the message.
bool ls_wots_sign(uint8_t *sig, const uint8_t pk_seed[LS_N], uint32_t key_pair, const uint8_t msg[LS_N],
                  uint32_t counter, ls_wots_secret_fn secret, void *ctx);

// ---- The counter search, resumable ----
// wots_sign (wots.rs:93), first half: the LEAST counter c >= 0 whose digits sum to LS_T.
// The search is deterministic in (PK.seed, key, message): never start it anywhere but 0 and
// never randomize it, or one key could sign two codewords of the same message.
typedef struct {
    ls_enc_t enc;    // the prepared encoding block
    uint32_t next;   // the next counter to try; once found, the counter found
    uint32_t trials; // counters tried so far (statistics)
    uint8_t  state;  // LS_SEARCH_MORE, LS_SEARCH_FOUND or LS_SEARCH_EXHAUSTED
} ls_wots_search_t;

typedef enum {
    LS_SEARCH_MORE = 0,      // budget spent, call again
    LS_SEARCH_FOUND = 1,     // *counter and digits are set
    LS_SEARCH_EXHAUSTED = 2  // all 2^32 counters failed (mod.rs:66 MAX_ENCODING_ATTEMPTS)
} ls_search_result_t;

void ls_wots_search_init(ls_wots_search_t *s, const uint8_t pk_seed[LS_N], uint32_t key_pair,
                         const uint8_t msg[LS_N]);

// Tries at most max_trials further counters (one permutation each). On LS_SEARCH_FOUND, *counter
// and digits hold the result; calling again returns the same result. On LS_SEARCH_MORE nothing
// is written and the state is ready for the next call.
ls_search_result_t ls_wots_search(ls_wots_search_t *s, uint32_t max_trials, uint32_t *counter,
                                  uint8_t digits[LS_V]);
