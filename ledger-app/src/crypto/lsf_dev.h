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
//   36,352       end (LSF_STORE_BYTES)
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
#define LSF_STORE_BYTES   (LSF_RING_OFF + LSF_RING_SLOTS * LSF_PAGE)
#define LSF_SURROGATES    (LSF_HTOP - LSF_KEPT_B)              // 13

LSF_STATIC_ASSERT(LSF_STORE_BYTES == 36352u, store_layout);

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
enum { LSF_PH_GRIND, LSF_PH_FORS, LSF_PH_COUNTER, LSF_PH_TREE, LSF_PH_TOP, LSF_PH_VERIFY, LSF_PH_N };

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
            uint64_t       idx;
            uint32_t       attempts;
            uint32_t       phase, c, layer, counter;
            lsf_treehash_t th;
        } s;
    } u;
    uint8_t sig[LSF_SIG_BYTES];
} lsf_dev_t;

// Reads the key, checks it and the subtree, reads the counter.
void lsf_dev_init(lsf_dev_t *d);

// Key generation from a 32-byte seed; then steps until LSF_OK. A key generation interrupted
// (a reset) resumes at its last page: lsf_dev_init finds it, lsf_dev_keygen_step continues.
int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget);

// Signing of a 36-byte message; then steps until LSF_OK, when the signature can be read.
int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t m[LSF_MSG_BYTES]);
int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget);
const uint8_t *lsf_dev_signature(const lsf_dev_t *d);

// Erases the key, the subtree and the counter.
void lsf_dev_reset(lsf_dev_t *d);
