#pragma once

// The device signer of leanSPHINCS P99r (ledger-poc/SPEC.md, profile version 1): the pruned key
// of 2^11 secret uniform leaves, surrogate nodes, seed', both secret layouts, the flash plan,
// key generation and signing as resumable state machines, the state bitmap with the acceptance
// coin, the fault checks, test mode and a permutation counter per phase.
//
// No SDK dependency: the platform gives three functions (storage read and write at an offset,
// random bytes); the device backs storage with NVM, the native tests with a byte array.
// No malloc, no recursion. One ls_dev_t holds everything (about 9 KB); the deepest stack is the
// verifier's (c-core.md) plus a few hundred bytes.
//
// "SPEC n.m" below is a section of ledger-poc/SPEC.md.

#include <stdbool.h>
#include <stdint.h>

#include "ls_fors.h"
#include "ls_hash.h"
#include "ls_params.h"
#include "ls_wots.h"

// ---- Build switches ----
#ifndef LS_DEV_LAYOUT
#define LS_DEV_LAYOUT 2  // secret derivation (SPEC 3.4): 2 = two secrets per PRF call, 1 = leanVM's,
                         // 3 = eight secrets per PRF call (PRF8: 128 bytes of one sponge output block).
                         // The APP builds default to 3 since 0.3.0 (ledger-app/Makefile, SPEC D20); this
                         // header's 2 is the default of the host test harnesses, which build each layout
                         // explicitly where it matters (tests/native/ls_dev_check.sh).
#endif
#ifndef LS_DEV_KEPT_FILTER
// 1 (default): the grind tests a 2 KB RAM bitmap (one bit per 1,024 consecutive leaves, set if one
// of them is kept) before it looks an index up in the kept table in flash: 7 of 8 attempts end
// there. The table lookup still decides, so the result is the same for any content. 0: every
// attempt does the lookup (the app as measured on 2026-11-11). See keccak-opt2.md for the timing
// remark (the host's view of a grind step, SPEC 4.7).
#define LS_DEV_KEPT_FILTER 1
#endif
#define LS_DEV_KFILTER_SHIFT 10u
#define LS_DEV_KFILTER_BYTES (1u << (LS_H - LS_DEV_KFILTER_SHIFT - 3u))  // 2,048
#ifndef LS_NEVER_REUSE
#define LS_NEVER_REUSE 0  // 1: a used leaf is never accepted (no coin), SPEC 4.3
#endif
#ifndef LS_TEST_MODE
#define LS_TEST_MODE 0  // 1: the host may give the randomness (SPEC 6.1) and preload the state. Not shippable.
#endif

// ---- The profile (SPEC 1) ----
#define LS_DEV_PROFILE     1
#define LS_DEV_B           11                   // log2 of the kept leaves
#define LS_DEV_KEPT        (1u << LS_DEV_B)     // 2,048
#define LS_DEV_CAP         1024u                // refuse to sign at this state count
#define LS_DEV_CACHE_LEVEL 12u                  // tree levels 12..23 are cached whole
#define LS_DEV_MAX_GRIND   (1u << 24)           // SPEC D12: grind and counter ceilings
#define LS_DEV_SLICE       11600u               // permutations per slice (about 2 s at 5.8 K/s, modelled)

// Signer-only address types (SPEC 2.1).
#define LS_ADRS_PRUNED_NODE 8u
#define LS_ADRS_KEPT_SET    9u
#define LS_ADRS_WOTS_PRF2   10u
#define LS_ADRS_FORS_PRF2   11u
#define LS_ADRS_WOTS_PRF8   12u  // layout 3: key pair, group g (0..7): secrets 8g .. 8g + 7
#define LS_ADRS_FORS_PRF8   13u  // layout 3: key pair, 0, (tree << 7) + g (g = 0..127): secrets 8g .. 8g + 7

// ---- Storage plan (SPEC 4.1), byte offsets from the start of the storage area ----
#define LS_DEV_PAGE       512u
#define LS_OFF_HEADER     0u                                   // 1 page
#define LS_OFF_CKPT       (LS_OFF_HEADER + LS_DEV_PAGE)        // 1 page
#define LS_OFF_STATE      (LS_OFF_CKPT + LS_DEV_PAGE)          // 1 page
#define LS_OFF_KEPT       (LS_OFF_STATE + LS_DEV_PAGE)         // 12 pages: 2,048 x 3 bytes, sorted
#define LS_KEPT_BYTES     (3u * LS_DEV_KEPT)
#define LS_OFF_LEAF       (LS_OFF_KEPT + LS_KEPT_BYTES)        // 64 pages: val(0, K[r]) by rank
#define LS_LEAF_BYTES     (LS_N * LS_DEV_KEPT)
#define LS_OFF_LEVELS     (LS_OFF_LEAF + LS_LEAF_BYTES)        // 256 pages: levels 12..23
#define LS_LEVELS_BYTES   (LS_N * ((1u << 12) * 2u - 2u))      // 131,040 used
#define LS_OFF_TAGS       (LS_OFF_LEVELS + 256u * LS_DEV_PAGE) // 32 pages: the leaf tags, 8 bytes by rank (SPEC 4.6)
#define LS_TAG_BYTES      8u
#define LS_TAGS_BYTES     (LS_TAG_BYTES * LS_DEV_KEPT)         // 16,384
#define LS_STORE_BYTES    (LS_OFF_TAGS + LS_TAGS_BYTES)        // 187,904 = 367 pages
#define LS_STORE_PAGES    (LS_STORE_BYTES / LS_DEV_PAGE)

// Header page: magic "LSP1" | profile | layout | status | epoch BE32 | seed (32) | PK (32) | mode.
// The mode is the build that made the key: a build loads only a key of its own mode.
#define LS_DEV_MODE_DEVICE 0x44u  // 'D'
#define LS_DEV_MODE_TEST   0x54u  // 'T'
#define LS_DEV_MODE        (LS_TEST_MODE ? LS_DEV_MODE_TEST : LS_DEV_MODE_DEVICE)
#define LS_HDR_OFF_MODE    75u
#define LS_HDR_OFF_PROFILE 4u
#define LS_HDR_OFF_LAYOUT  5u
#define LS_HDR_OFF_STATUS  6u
#define LS_HDR_OFF_EPOCH   7u
#define LS_HDR_OFF_SEED    11u
#define LS_HDR_OFF_PK      43u
#define LS_HDR_BYTES       76u
// State page (SPEC 4.1): bitmap (256, bit r = byte r >> 3, bit r & 7) | count BE16 | epoch BE32
// | magic "LSS1" | PK.root (16) | check word BE32 (FNV-1a of the 282 bytes before it). A page of
// zeros, an erased page and a torn page all fail the magic or the check word: signing is refused.
#define LS_DEV_BITMAP_BYTES (LS_DEV_KEPT / 8u)
#define LS_STATE_OFF_COUNT  LS_DEV_BITMAP_BYTES
#define LS_STATE_OFF_EPOCH  (LS_STATE_OFF_COUNT + 2u)
#define LS_STATE_OFF_MAGIC  (LS_STATE_OFF_EPOCH + 4u)
#define LS_STATE_OFF_ROOT   (LS_STATE_OFF_MAGIC + 4u)
#define LS_STATE_OFF_CHECK  (LS_STATE_OFF_ROOT + LS_N)
#define LS_STATE_BYTES      (LS_STATE_OFF_CHECK + 4u)   // 286
// Checkpoint page: next rank BE16 | depth | 24 x (z, j BE24, value 16) | write-back cursors (10)
// | check word BE32 (FNV-1a of the bytes before it: a torn write is not taken for a checkpoint).
#define LS_DEV_STREAMS      10u
#define LS_CKPT_OFF_STACK   3u
#define LS_CKPT_OFF_CURSORS (LS_CKPT_OFF_STACK + 20u * LS_H)
#define LS_CKPT_OFF_CHECK   (LS_CKPT_OFF_CURSORS + LS_DEV_STREAMS)
#define LS_CKPT_BYTES       (LS_CKPT_OFF_CHECK + 4u)

#define LS_DEV_KEY_EMPTY  0u
#define LS_DEV_KEY_KEYGEN 1u  // key generation running (resumable)
#define LS_DEV_KEY_READY  2u

// ---- What the platform provides ----
// Storage of LS_STORE_BYTES bytes. write with src == NULL writes zeros. A write may be cut by a
// power loss; the algorithms only rely on a completed write being durable.
void ls_store_read(uint32_t off, uint8_t *dst, uint32_t len);
void ls_store_write(uint32_t off, const uint8_t *src, uint32_t len);
// Device randomness (the TRNG).
void ls_platform_random(uint8_t *out, uint32_t len);

// ---- Results ----
typedef enum {
    LS_DEV_OK = 0,             // finished
    LS_DEV_MORE = 1,           // call the step function again
    LS_DEV_ERR_NO_KEY = 2,     // no key (or key generation not finished)
    LS_DEV_ERR_EXHAUSTED = 3,  // state count >= 1,024: rotate to the next epoch (SPEC 4.3 step 1)
    LS_DEV_ERR_STATE = 4,      // the stored state is inconsistent (count != popcount, or another epoch)
    LS_DEV_ERR_FAULT = 5,      // a fault check failed: nothing is released, the state stays written
    LS_DEV_ERR_CEILING = 6,    // 2^24 grind attempts or counters without success (SPEC D12)
    LS_DEV_ERR_SEQUENCE = 7,   // no such operation in progress
    LS_DEV_ERR_PARAM = 8,
    LS_DEV_ERR_EPOCH = 9       // the key is at the last epoch (2^32 - 1): no rotation (SPEC 3.1)
} ls_dev_result_t;

// Why ls_dev_init did not load the stored header (ls_dev_t.load_error).
#define LS_DEV_LOAD_OK     0u
#define LS_DEV_LOAD_MODE   1u  // the key was made by the other build mode (test / device)
#define LS_DEV_LOAD_HEADER 2u  // the stored public key fails its check (PK.seed, or the root over level 23)

// ---- Permutation counters, one per phase (the names of the reference's KC.counts) ----
enum {
    LS_PH_KG_SEED = 0,
    LS_PH_KG_KEPT,
    LS_PH_KG_LEAVES,
    LS_PH_KG_NODES,
    LS_PH_KG_SURROGATES,
    LS_PH_PRF_MSG,
    LS_PH_GRIND,
    LS_PH_FORS,
    LS_PH_WOTS_COUNTER,
    LS_PH_WOTS_SECRETS,
    LS_PH_WOTS_CHAINS,
    LS_PH_PATH,
    LS_PH_CHECK_DIGEST,
    LS_PH_CHECK_VERIFY,
    LS_PH_TEST_RNG,
    LS_PH_TAG,          // the leaf tag (SPEC 4.6): 1 per signature
    LS_PH_KG_RECHECK,   // the root again from the stored caches (SPEC 4.2 phase V)
    LS_PH_COUNT
};

// A pending node of the tree walk, in the checkpoint page's format.
typedef struct {
    uint8_t z;
    uint8_t j[3];  // big-endian
    uint8_t v[LS_N];
} ls_dev_node_t;

// Key generation (SPEC 4.2).
typedef struct {
    uint16_t      next_rank;                // r: the next kept leaf to build
    uint8_t       depth;                    // pending nodes
    ls_dev_node_t stack[LS_H];
    uint8_t       cursor[LS_DEV_STREAMS];   // per write-back stream: pages begun so far
    uint32_t      slices;                   // slices run since the last begin or load
    uint32_t      last_slice_perms;         // tree permutations of the last slice
    // Phase V (next_rank == 2,048): the tree again from the stored caches; RAM only.
    uint8_t       root[LS_N];               // val(24, 0) as phase B found it
    uint16_t      vrank;                    // the next kept leaf of the re-check
    uint8_t       mismatch;                 // a stored node differed
    uint32_t      recheck_slices;
    union {
        uint32_t kept[LS_DEV_KEPT];         // phase A: the kept set being built (8 KB)
        struct {                            // phase B: one write-back page per stream (5 KB)
            uint8_t page[LS_DEV_STREAMS][LS_DEV_PAGE];
            int16_t page_no[LS_DEV_STREAMS];
            uint8_t dirty[LS_DEV_STREAMS];
        } wb;
    } m;
} ls_dev_keygen_t;

// Signing (SPEC 4.3). The signature is built in place; it is released only after the checks.
typedef struct {
    uint8_t          stage;
    uint8_t          reused;        // the accepted leaf was a used one
    uint8_t          tree;          // FORS trees done
    uint8_t          rng_test;      // randomness from the test DRBG
    uint8_t          rng_have;      // unread bytes of rng_buf
    uint16_t         s;             // state count when the signature began
    uint16_t         rank;
    uint32_t         idx;
    uint32_t         attempts;      // never output outside test mode
    uint32_t         kept_hits, used_hits, coin_draws;
    uint32_t         tagless_skips; // used leaves the coin accepted but that have no tag: never reused
    uint32_t         rng_j, rng_used;
    uint32_t         counter;
    uint32_t         steps;         // step calls so far
    uint16_t         fors_leaves[LS_K];
    uint8_t          msg[LS_MSG_BYTES];
    uint8_t          r[LS_N];       // the randomizer of the next attempt: R0 + t
    uint8_t          rnd_seed[32];
    uint8_t          rng_buf[32];
    uint8_t          roots[LS_K][LS_N];
    uint8_t          digits[LS_V];
    ls_wots_search_t search;
    uint8_t          sig[LS_SIG_BYTES];
#if LS_DEV_KEPT_FILTER
    uint8_t          kfilter[LS_DEV_KFILTER_BYTES];  // bit (idx >> 10): some leaf of that 1,024 is kept
#endif
} ls_dev_sign_t;

#define LS_DEV_OP_NONE      0u
#define LS_DEV_OP_KEYGEN    1u
#define LS_DEV_OP_SIGN      2u
#define LS_DEV_OP_SIG_READY 3u  // a checked signature waits in u.sg.sig

// Signing stages (ls_dev_sign_t.stage), also the progress byte of test mode.
#define LS_SG_GRIND  1u
#define LS_SG_FORS   2u
#define LS_SG_SEARCH 3u
#define LS_SG_FINISH 4u
#define LS_SG_DONE   5u

typedef struct {
    uint8_t  key_status;  // LS_DEV_KEY_*
    uint8_t  state_ok;    // the state page matched the key when it was loaded
    uint8_t  op;          // LS_DEV_OP_*
    uint8_t  phase;       // the phase permutations are counted to
    uint8_t  load_error;  // LS_DEV_LOAD_*: why a stored header was not loaded
    uint32_t epoch;
    uint8_t  sk_seed[LS_SEED_BYTES];  // seed'
    uint8_t  sk_prf[LS_SEED_BYTES];
    uint8_t  pk[LS_PK_BYTES];         // PK.seed | PK.root
    uint8_t  bitmap[LS_DEV_BITMAP_BYTES];
    uint16_t count;
    uint32_t mark;                    // g_ls_permutations at the last accounting
    uint32_t perms[LS_PH_COUNT];      // of the last operation
    union {
        ls_dev_keygen_t kg;
        ls_dev_sign_t   sg;
    } u;
} ls_dev_t;

// ---- API ----
// Loads the key and the state from storage (3 permutations if there is a key). An interrupted
// key generation is picked up at its last checkpoint: op == LS_DEV_OP_KEYGEN, call ls_dev_keygen_step.
void ls_dev_init(ls_dev_t *d);

// Key generation. begin does phase A (seed', kept table: about 208 permutations, 15 page writes)
// and returns LS_DEV_MORE; each step does one slice of at most `budget` tree permutations (always
// at least one leaf) and ends with the checkpoint write. When the tree is done, further steps
// re-check it from the stored caches (phase V, about 51,600 permutations, not checkpointed: a
// restart begins the re-check again); LS_DEV_OK when the key is ready, LS_DEV_ERR_FAULT (and no
// key) if the stored caches do not give the root.
int ls_dev_keygen_begin(ls_dev_t *d, const uint8_t seed[32], uint32_t epoch);
int ls_dev_keygen_step(ls_dev_t *d, uint32_t budget);

// Signing. begin checks the cap and draws the randomizer; test_rnd_seed (32 bytes) selects the
// test DRBG and is refused unless LS_TEST_MODE; NULL uses ls_platform_random. Each step does
// about `budget` permutations (at least one unit of work); LS_DEV_OK when the signature has
// passed the fault checks. The state page is written inside the step that accepts the leaf.
int ls_dev_sign_begin(ls_dev_t *d, const uint8_t msg[LS_MSG_BYTES], const uint8_t *test_rnd_seed);
int ls_dev_sign_step(ls_dev_t *d, uint32_t budget);
// The checked signature (LS_SIG_BYTES), or NULL.
const uint8_t *ls_dev_signature(const ls_dev_t *d);

// Total permutations of the last operation (test DRBG excluded).
uint32_t ls_dev_perms_total(const ls_dev_t *d);
uint32_t ls_dev_popcount(const ls_dev_t *d);

// The stored seed and epoch of a ready key of this build's mode and layout. False if there is none.
bool ls_dev_stored_seed(uint8_t seed[32], uint32_t *epoch);
// Rotation: the stored seed and epoch + 1. LS_DEV_ERR_NO_KEY, or LS_DEV_ERR_EPOCH at the last
// epoch (epoch + 1 would wrap to the first key).
int ls_dev_next_epoch(uint8_t seed[32], uint32_t *epoch);

// Erases the key header, the checkpoint, the state and the kept table; forgets everything in RAM.
void ls_dev_reset(ls_dev_t *d);

#if LS_TEST_MODE
// Test mode: the state with s bits set at ranks (1021 r + 7) mod 2048, r < s (SPEC 6.2). The tag
// store is cleared: a preloaded leaf has no tag, so it is never reused.
int ls_dev_set_state_preload(ls_dev_t *d, uint32_t s);
#endif
