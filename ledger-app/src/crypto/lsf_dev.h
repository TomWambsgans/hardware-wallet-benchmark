#pragma once

// The hardware-wallet signer of leanSphincs (final set, lsf.h): key generation and signing as
// resumable state machines over a small flash store, a signature counter, fault checks.
//
// Profile (lean-sphincs parameters.tex, "Signers", standard users): the key keeps the first
// 2^9 leaves of the top layer; the 13 levels above them are surrogates; the two lower trees are
// rebuilt at every signature. The whole kept subtree (1,023 nodes) is cached in flash.
//
// Store (offsets in bytes; pages of 512):
//   0, 512       the key header, two slots written alternately (a sequence number picks the
//                newest valid one, so a torn header write leaves the previous one)
//   1,024        the kept subtree: 37 pages of 28 nodes (level by level, leaves first) and a check
//   19,968       the signature counter: a ring of 32 one-record pages; the newest valid record counts
//   36,352       the top-layer tags: 32 pages of 16 records of 32 bytes, one record per kept top leaf
//   52,736       end (LSF_STORE_BYTES)
//
// Fault countermeasures (each a compile-time flag, 1 by default; README.md, "Fault countermeasures").
// In this profile one-time keys sign more than once: a kept top key signs the root of its middle
// tree about 1,400 times over the lifetime, a middle key the root of its bottom tree about 22 times,
// a bottom key its FORS key whenever its leaf is drawn again. One transient fault in the value such a
// key signs, or in its least-counter search, would make it sign a second codeword in a signature
// that verifies, which verification before release cannot see. So:
//   LSF_CM_TOP_TAGS           trust on first use for the top layer. Every kept top leaf has a record
//                             in flash, written "empty" at key generation; the first signature under
//                             a leaf writes into it what the leaf's key signed (the middle root and
//                             the counter, both as the verifier recomputes them from the signature),
//                             read back before release. Later signatures under that leaf are released
//                             only if they sign the same. A record is never overwritten; a record
//                             that fails its check (damaged, torn, or erased: zeros are not "empty")
//                             refuses that leaf for good (fail closed).
//   LSF_CM_DOUBLE_MIDDLE      the middle tree is built twice when its top leaf has no tag yet (with
//                             LSF_CM_TOP_TAGS=0: at every signature), the roots compared. With tags
//                             this is for availability only: without it a fault at a leaf's first
//                             use is recorded and that leaf then refuses every honest signature.
//   LSF_CM_DOUBLE_BOTTOM      the bottom tree is built twice at every signature, the roots compared
//   LSF_CM_DOUBLE_FORS        the FORS key is computed twice at every signature, the two compared
//   LSF_CM_COUNTER_RECHECK    each layer's least-counter search is run a second time from 0: it must
//                             stop at the same counter with the same digits
// Every check that passes sets a bit; a signature is released only with all of them set, after it
// verified. The checks see ONE transient fault. They do not see the same fault twice (both
// computations wrong alike), a fault in a computation together with a skip of its comparison, or
// a rollback of the flash.
//
// The platform gives lsf_store_read / lsf_store_write (bounded to the store) and nothing else; the
// device backs them with NVM, the native tests with a byte array.

#include <stdbool.h>
#include <stdint.h>

#include "lsf.h"

#ifndef LSF_TEST_MODE
#define LSF_TEST_MODE 0
#endif

#define LSF_PAGE          512u
#define LSF_HDR_OFF       0u
#define LSF_TREE_OFF      (2u * LSF_PAGE)
#define LSF_NODES         (2u * LSF_KEPT - 1u)                 // 1,023
#define LSF_NODES_PER_PG  28u
#define LSF_TREE_PAGES    ((LSF_NODES + LSF_NODES_PER_PG - 1u) / LSF_NODES_PER_PG)  // 37
#define LSF_LEAF_PAGES    (LSF_KEPT / LSF_NODES_PER_PG)        // 18 pages of leaves only
#define LSF_RING_OFF      (LSF_TREE_OFF + LSF_TREE_PAGES * LSF_PAGE)
#define LSF_RING_SLOTS    32u
#define LSF_TAG_OFF       (LSF_RING_OFF + LSF_RING_SLOTS * LSF_PAGE)
#define LSF_TAG_SLOT      32u
#define LSF_TAGS_PER_PG   (LSF_PAGE / LSF_TAG_SLOT)            // 16
#define LSF_TAG_PAGES     (LSF_KEPT / LSF_TAGS_PER_PG)         // 32
#define LSF_STORE_BYTES   (LSF_TAG_OFF + LSF_TAG_PAGES * LSF_PAGE)
#define LSF_SURROGATES    (LSF_HTOP - LSF_KEPT_B)              // 13

LSF_STATIC_ASSERT(LSF_TAG_OFF == 36352u && LSF_STORE_BYTES == 52736u, store_layout);

#ifndef LSF_CM_TOP_TAGS
#define LSF_CM_TOP_TAGS 1
#endif
#ifndef LSF_CM_DOUBLE_MIDDLE
#define LSF_CM_DOUBLE_MIDDLE 1
#endif
#ifndef LSF_CM_DOUBLE_BOTTOM
#define LSF_CM_DOUBLE_BOTTOM 1
#endif
#ifndef LSF_CM_DOUBLE_FORS
#define LSF_CM_DOUBLE_FORS 1
#endif
#ifndef LSF_CM_COUNTER_RECHECK
#define LSF_CM_COUNTER_RECHECK 1
#endif

// A test-only fault injector (native tests, and an emulator-only build of the app that is never in
// dist/: scripts/build.sh fault). When the signer reaches point g_lsf_fault it injects one transient
// fault of the kind verification cannot see, then disarms. The tree points flip a bit in the leaf
// next to the opened one, so the tree, its root and the released path stay consistent with each
// other; the counter points skip the least counter once (a larger valid counter is used).
#ifndef LSF_FAULT_HOOK
#define LSF_FAULT_HOOK 0
#endif
enum {
    LSF_FP_NONE = 0,
    LSF_FP_FORS_KEY = 1,     // FORS tree 0, first computation: the FORS key changes
    LSF_FP_BOTTOM_ROOT = 2,  // the bottom tree, first computation: its root changes
    LSF_FP_MIDDLE_ROOT = 3,  // the middle tree, first computation: likewise
    LSF_FP_COUNTER0 = 4,     // the least counter of layer 0 (then 5: layer 1, 6: the top layer) is skipped
    LSF_FP_FORS_KEY2 = 7,    // FORS tree 0, second computation
    LSF_FP_BOTTOM_ROOT2 = 8, // the bottom tree, second computation
    LSF_FP_CUT_AFTER_TAG = 9,  // not a fault: signing stops right after the tag write (a power cut there)
    LSF_FP_N
};
#if LSF_FAULT_HOOK
extern uint32_t g_lsf_fault;
#endif

// Permutations of one step unless the caller asks for fewer: about 10 s at 5,800/s. A step stops
// before the unit that would pass the budget and always does one unit (the largest: 4,600
// permutations, the last pages of the kept subtree at key generation).
#define LSF_SLICE 60000u
#define LSF_MAX_GRIND (1u << 24)

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len);
void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len);

enum {
    LSF_OK = 0,
    LSF_MORE = 1,
    LSF_ERR_NO_KEY = -1,
    LSF_ERR_LIFETIME = -2,  // the counter is at LSF_LIFETIME
    LSF_ERR_STORE = -3,     // a stored page failed its check
    LSF_ERR_FAULT = -4,     // a fault check failed, nothing released
    LSF_ERR_CEILING = -5,
    LSF_ERR_SEQUENCE = -6,
};

enum { LSF_KEY_NONE = 0, LSF_KEY_KEYGEN = 1, LSF_KEY_READY = 2 };
enum { LSF_OP_NONE = 0, LSF_OP_KEYGEN = 1, LSF_OP_SIGN = 2, LSF_OP_SIG_READY = 3 };
enum { LSF_LOAD_OK = 0, LSF_LOAD_MODE = 1, LSF_LOAD_TREE = 2 };
// The phases of signing; the last three are the countermeasures' second computations.
enum {
    LSF_PH_GRIND,
    LSF_PH_FORS,
    LSF_PH_COUNTER,
    LSF_PH_TREE,
    LSF_PH_TOP,
    LSF_PH_VERIFY,
    LSF_PH_FORS2,
    LSF_PH_TREE2,
    LSF_PH_RECHECK,
    LSF_PH_N
};
enum { LSF_TAG_OFF_STATE = 0, LSF_TAG_EMPTY = 1, LSF_TAG_VALID = 2 };
// The checks a signature must have passed before it is released (lsf_dev_t.u.s.checks).
#define LSF_CK_FORS     0x01u  // the FORS key computed twice, equal
#define LSF_CK_BOTTOM   0x02u  // the bottom tree built twice, equal
#define LSF_CK_MIDDLE   0x04u  // the middle tree built twice, equal
#define LSF_CK_COUNTER0 0x08u  // the least counter of layer 0 found twice (0x10: layer 1, 0x20: the top layer)
#define LSF_CK_TOP_LEAF 0x40u  // the top one-time key equals the cached leaf
// The countermeasures compiled in, as INFO reports them.
#define LSF_CM_FLAGS                                                                                             \
    ((LSF_CM_TOP_TAGS ? 0x01u : 0u) | (LSF_CM_DOUBLE_MIDDLE ? 0x02u : 0u) | (LSF_CM_DOUBLE_BOTTOM ? 0x04u : 0u) \
     | (LSF_CM_DOUBLE_FORS ? 0x08u : 0u) | (LSF_CM_COUNTER_RECHECK ? 0x10u : 0u) | (LSF_FAULT_HOOK ? 0x80u : 0u))

typedef struct {
    // The key (from the header).
    lsf_key_t key;
    uint8_t   sur[LSF_SURROGATES][LSF_N];
    uint8_t   key_status;
    uint8_t   load_error;
    uint8_t   op;
    uint32_t  seq;
    uint32_t  kg_pages;  // pages of leaves done (0 .. 18) while the key is being made
    uint32_t  count;     // signatures released (the counter ring)
    uint32_t  perms_total;
    uint32_t  perms_phase[LSF_PH_N];
    union {
        uint8_t page[LSF_PAGE];  // key generation's page being filled
        struct {
            uint8_t        m[LSF_MSG_BYTES];
            uint8_t        R[LSF_N];
            uint8_t        step[LSF_N];
            uint8_t        msg[LSF_N];
            uint8_t        x[LSF_V];
            uint16_t       leaves[LSF_K];
            uint8_t        roots[LSF_K][LSF_N];
            uint8_t        roots2[LSF_K][LSF_N];        // the FORS roots computed again
            uint8_t        scratch[(LSF_A + 1u) * LSF_N];  // openings and paths of the second computations
            uint8_t        x2[LSF_V];                   // the digits of the counter search run again
            uint8_t        tag_root[LSF_N];             // the top leaf's tag: what its key signed first
            uint64_t       idx;
            uint32_t       attempts;
            uint32_t       phase, c, layer, counter, counter2;
            uint32_t       tag_state, tag_counter;      // the tag as read when the walk ended
            uint32_t       checks;                      // LSF_CK_*
            lsf_treehash_t th;
        } s;
    } u;
    uint8_t sig[LSF_SIG_BYTES];
} lsf_dev_t;

// Reads the key, checks it and the subtree, reads the counter. (The tags are checked when used.)
void lsf_dev_init(lsf_dev_t *d);

// Key generation from a 32-byte seed; then steps until LSF_OK. A key generation interrupted
// (a reset) resumes at its last page: lsf_dev_init finds it, lsf_dev_keygen_step continues.
int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget);

// Signing of a 36-byte message; then steps until LSF_OK, when the signature can be read.
int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t m[LSF_MSG_BYTES]);
int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget);
const uint8_t *lsf_dev_signature(const lsf_dev_t *d);

// Erases the key, the subtree, the counter and the tags.
void lsf_dev_reset(lsf_dev_t *d);
