// leanSPHINCS PoC: the Ledger signer of leanSPHINCS P99r (ledger-poc/SPEC.md, profile 1) on a
// Nano S Plus: a hash-based signature with a pruned key (2^11 of 2^24 leaves) and device state.
//
// A research app for a test device: there is no on-screen confirmation, the app is unsigned,
// the seed and the caches are kept unencrypted in the app's flash, and the screen freezes
// during each slice of work.
//
// Two builds (ledger-app/Makefile). The default is DEVICE mode ("leanSPHINCS PoC"): seed and
// randomness from the device, no signing statistics, no host-chosen step budget. LS_TEST_MODE=1
// gives the TEST build, under another name ("leanSPHINCS TEST"): the host chooses the seed, the
// randomness and the state, and it never makes a key from the device's random generator, so a
// test key is always a known-seed key. Each build loads only keys of its own mode.
//
// APDUs (CLA 0xE0; integers big-endian), documented in ledger-poc/APDU.md:
//   01 INFO        -> version, parameters, key status, epoch, state count, flags, key-generation progress
//   02 KEYGEN      P1 = 0 begin (and first slice), 1 step, 2 status
//   03 GET_PUBKEY  -> PK.seed (16) | PK.root (16)
//   04 SIGN        P1 = 0 begin (message 32 [| test randomness 32]), 1 step
//   05 GET_SIG     P1 = chunk i -> signature bytes [240 i, 240 i + 240)
//   06 GET_STATS   -> permutation counters of the last operation (test build only)
//   07 BENCH       P1 = 0 permutations, 1 F, 2 a chain, 3 H, 4 NVM write (P2 = size), 5 the OS's Keccak-256,
//                  6 to 17 the permutations and hash paths one by one (bench_fast.c; P2 = 1 the generic path);
//                  test build only: 18 to 20 the secret layouts, 32 the permutation with its state on the
//                  stack or in a global, 33 a permutation by number (base, second, v3a, v3b), 34 the build's
//                  switches, 35 a timing probe (bench_perm.c). Every mode is plain computation on the app's data.
//   08 NOP         (USB round-trip baseline)
//   09 SET_STATE   test mode: preload the state bitmap with s used leaves
//   0A RESET       data "RESET": erase the key, the state and the kept table
//
// One APDU never works longer than about 45 s: a BENCH count (both builds) and a test build's step
// budget above the app's cap are refused with B008 before any work (the caps below; SAFETY.md).

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "os.h"
#include "cx.h"
#include "io.h"
#include "parser.h"
#include "nbgl_use_case.h"
#include "glyphs.h"

#include "bench_fast.h"
#include "bench_perm.h"
#include "crypto/keccak.h"
#include "crypto/ls_dev.h"
#include "crypto/ls_hash.h"
#include "crypto/ls_wots.h"

#ifdef LS_FAULT_INJECT
#error "LS_FAULT_INJECT is for the native tests only: never in an app"
#endif

#define CLA 0xE0

enum {
    INS_INFO = 0x01,
    INS_KEYGEN = 0x02,
    INS_GET_PUBKEY = 0x03,
    INS_SIGN = 0x04,
    INS_GET_SIG = 0x05,
    INS_GET_STATS = 0x06,
    INS_BENCH = 0x07,
    INS_NOP = 0x08,
    INS_SET_STATE = 0x09,
    INS_RESET = 0x0A,
};

#define SW_OK              0x9000
#define SW_WRONG_LENGTH    0x6700
#define SW_NO_KEY          0x6985
#define SW_WRONG_P1P2      0x6A86
#define SW_INS_UNSUPPORTED 0x6D00
#define SW_CLA_UNSUPPORTED 0x6E00
#define SW_CX_ERROR        0x6F03
// The signer's refusals (ls_dev_result_t).
#define SW_EXHAUSTED       0xB001  // 1,024 leaves used: rotate to the next epoch
#define SW_STATE           0xB002  // the stored state is inconsistent
#define SW_FAULT           0xB003  // a fault check failed, nothing released
#define SW_CEILING         0xB004  // 2^24 attempts without success
#define SW_SEQUENCE        0xB005  // no such operation in progress
#define SW_NOT_TEST_MODE   0xB006  // not in this build mode: host-chosen seed, randomness, state, budget or
                                   // statistics in a device build; a key from the device's RNG in a test build
#define SW_LAST_EPOCH      0xB007  // the key is at epoch 2^32 - 1: no rotation
#define SW_OVER_CAP        0xB008  // a step budget or a BENCH count above this app's cap: refused, nothing done

// BENCH modes of this build: a device-mode build has the reviewed app's modes 0 to 17 only.
#if LS_TEST_MODE
#define BENCH_LAST_MODE 20
#else
#define BENCH_LAST_MODE 17
#endif

#define SIG_CHUNK     240
#define SCRATCH_BYTES 16384

// ---- Caps on what the host may ask of ONE APDU (safety review of 2026-11-11, findings F1 and F2) ----
// The longest APDU that ever computed on a device took 64 s and was answered (M1, 2026-11-11).
// What a Nano S+ does with a longer silence is not known, and an app fault or an unexpected reset
// may wipe the device (SAFETY.md). So no host-chosen number makes one APDU work longer than about
// 45 s at the device's measured costs, and BENCH 4 cannot wear the flash. Above a cap the APDU is
// REFUSED with SW_OVER_CAP (B008) before any work; it is not clamped.
//
// A step of the test build: at most 250,000 permutations (40.6 s at the 162.5 us of a bare
// permutation, 43.5 s at the 174 us a permutation of a measured key-generation slice). A step
// ends before the unit that would pass its budget, and always does one unit (at most a FORS tree,
// 2,559 permutations): 250,000 is the bound on the work of one step, give or take that unit.
//
// A build whose signer runs the v3 permutation (KECCAK_PERM 3 or 4, keccak_v3_thumb2.S; never run
// on a device) prices every unit that runs the signer's permutation at 3/2 of the second
// version's measured cost (PERM_COST): the worst model of notes/ledger-poc/keccak-v3.md (every
// rotated operand one cycle more: 212.6 us a permutation, times 1.10 if the 1.24 KB loop drifts
// like the 2 KB cache probe: 234 us) is 1.44 times the 162.5 us measured. Its step budget is
// 166,000 permutations (43.3 s at 3/2 of 174 us).
#if KECCAK_PERM >= 3
#define PERM_COST(us)   (((us) * 3u + 1u) / 2u)
#define STEP_BUDGET_MAX 166000u
#else
#define PERM_COST(us)   (us)
#define STEP_BUDGET_MAX 250000u
#endif
// BENCH: count times the measured cost of one unit of the mode (bench_count_max) stays under
// 45 s, and the count never exceeds 250,000.
#define BENCH_MAX_US    45000000u
#define BENCH_MAX_COUNT 250000u
// BENCH 4 (the only mode that writes flash): at most 64 writes of one page (P2 = 0, 1: 2.5 ms
// each, 0.16 s) or 8 writes of 16 KB (P2 = 2: 75 ms each, 0.6 s): no page of the scratch area is
// rewritten more than 64 times by one APDU.
#define BENCH_MAX_WRITES     64u
#define BENCH_MAX_WRITES_16K 8u

#define FLAG_TEST_MODE   0x01
#define FLAG_NEVER_REUSE 0x02
#define FLAG_STATE_OK    0x04
#define FLAG_KEYGEN_RUNS 0x08
#define FLAG_SIGN_RUNS   0x10
#define FLAG_SIG_READY   0x20
#define FLAG_OTHER_MODE  0x40  // the stored key was made by the other build mode: not loaded
#define FLAG_BAD_HEADER  0x80  // the stored public key failed its check at load: not loaded

// The app's NVM data, one array: the signer's storage (SPEC 4.1: 367 pages), then the NVM
// benchmark's two scratch areas (32 pages written, 32 pages of a fixed pattern used as the
// source of the 16 KB write), then one page that is never written (Speculos 0.27.4 refuses a
// write that ends exactly at the end of the app's NVM data).
// Read through PIC(), written with nvm_write. BENCH never reads or writes the signer's storage.
const uint8_t N_nvm_real[LS_STORE_BYTES + 2 * SCRATCH_BYTES + LS_DEV_PAGE];
#define N_store   ((const uint8_t *) PIC(N_nvm_real))
#define N_scratch (N_store + LS_STORE_BYTES)
#define N_pattern (N_scratch + SCRATCH_BYTES)

static ls_dev_t G_dev;

// ---- What the library needs from the platform ----

// Both stay inside the signer's storage whatever the library asks: an offset bug must never become
// a read or an nvm_write at another flash address (SAFETY.md). A refused read gives zeros, a
// refused write does nothing; the signer's own checks (state page, tags, re-check, verification
// before release) then refuse to go on.
static bool store_range_ok(uint32_t off, uint32_t len) {
    return off <= LS_STORE_BYTES && len <= LS_STORE_BYTES - off;
}

// The longest read the library makes is one page (ls_dev.c: every length is a constant, the
// largest are the checkpoint and state pages). A longer request has no caller: it is refused
// whatever its offset and NOTHING is written through dst, so that the zero fill of a refused read
// can never be longer than a page (safety review 2026-11-11, finding F5).
#define STORE_READ_MAX LS_DEV_PAGE
LS_STATIC_ASSERT(LS_HDR_BYTES <= STORE_READ_MAX && LS_CKPT_BYTES <= STORE_READ_MAX && LS_STATE_BYTES <= STORE_READ_MAX,
                 store_read_max_covers_the_library);

void ls_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (len > STORE_READ_MAX) {
        return;
    }
    if (!store_range_ok(off, len)) {
        memset(dst, 0, len);  // len <= STORE_READ_MAX
        return;
    }
    memcpy(dst, N_store + off, len);
}

void ls_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (!store_range_ok(off, len)) {
        return;
    }
    nvm_write((void *) (N_store + off), (void *) src, len);  // src == NULL writes zeros
}

void ls_platform_random(uint8_t *out, uint32_t len) {
    cx_rng_no_throw(out, len);
}

// ----

static void app_quit(void) {
    os_sched_exit(-1);
}

static void put_be16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

static uint16_t sw_of(int result) {
    switch (result) {
        case LS_DEV_ERR_NO_KEY:
            return SW_NO_KEY;
        case LS_DEV_ERR_EXHAUSTED:
            return SW_EXHAUSTED;
        case LS_DEV_ERR_STATE:
            return SW_STATE;
        case LS_DEV_ERR_FAULT:
            return SW_FAULT;
        case LS_DEV_ERR_CEILING:
            return SW_CEILING;
        case LS_DEV_ERR_PARAM:
            return SW_NOT_TEST_MODE;
        case LS_DEV_ERR_EPOCH:
            return SW_LAST_EPOCH;
        default:
            return SW_SEQUENCE;
    }
}

// The budget of a step. Device build: always the app's own slice, a step takes no data (a
// host-chosen budget of 1 would show each grind attempt and each leaf's tree work, review R3).
// Test build: 4 bytes of data may set another budget, from 1 to STEP_BUDGET_MAX; a larger one is
// refused (SW_OVER_CAP), not clamped: one step never computes longer than what ran on a device.
// Returns SW_OK, or the status word to send (nothing has been done).
LS_STATIC_ASSERT(LS_DEV_SLICE <= STEP_BUDGET_MAX, the_apps_own_slice_is_under_the_cap);
static uint16_t step_budget(const command_t *cmd, uint32_t *budget) {
    *budget = LS_DEV_SLICE;
    if (cmd->lc == 0) {
        return SW_OK;
    }
#if LS_TEST_MODE
    if (cmd->lc == 4 && read_be32(cmd->data) != 0) {
        if (read_be32(cmd->data) > STEP_BUDGET_MAX) {
            return SW_OVER_CAP;
        }
        *budget = read_be32(cmd->data);
        return SW_OK;
    }
#endif
    return SW_WRONG_LENGTH;
}

// True if P1 and P2 are as given and there is no data; otherwise the status word is sent.
static bool plain_command(const command_t *cmd, uint8_t p1, uint8_t p2) {
    if (cmd->p1 != p1 || cmd->p2 != p2) {
        io_send_sw(SW_WRONG_P1P2);
        return false;
    }
    if (cmd->lc != 0) {
        io_send_sw(SW_WRONG_LENGTH);
        return false;
    }
    return true;
}

// KEYGEN's answer: running (1) or done (0), the next kept leaf, permutations of this APDU and of
// the key generation so far.
static void send_keygen_status(int result, uint32_t apdu_perms) {
    uint8_t  out[11];
    uint32_t next = (G_dev.op == LS_DEV_OP_KEYGEN) ? G_dev.u.kg.next_rank
                                                   : (G_dev.key_status == LS_DEV_KEY_READY ? LS_DEV_KEPT : 0);
    if (result != LS_DEV_OK && result != LS_DEV_MORE) {
        io_send_sw(sw_of(result));
        return;
    }
    out[0] = (uint8_t) result;
    put_be16(out + 1, next);
#if LS_TEST_MODE
    put_be32(out + 3, apdu_perms);
    put_be32(out + 7, ls_dev_perms_total(&G_dev));
    io_send_response_pointer(out, sizeof(out), SW_OK);
#else
    // No counts in a device build: the tree's permutation total depends on the kept set.
    (void) apdu_perms;
    io_send_response_pointer(out, 3, SW_OK);
#endif
}

static void handle_keygen(const command_t *cmd) {
    uint32_t before = g_ls_permutations;
    uint32_t budget = LS_DEV_SLICE;
    int      result;

    switch (cmd->p1) {
        case 0: {  // begin: phase A and the first slice
            uint8_t  seed[32];
            uint32_t epoch = 0;
            if (cmd->p2 > 1 || (cmd->p2 == 1 && cmd->lc != 0)) {
                io_send_sw(cmd->p2 > 1 ? SW_WRONG_P1P2 : SW_WRONG_LENGTH);
                return;
            }
            if (cmd->lc == 36) {
#if LS_TEST_MODE
                memcpy(seed, cmd->data, 32);
                epoch = read_be32(cmd->data + 32);
#else
                io_send_sw(SW_NOT_TEST_MODE);
                return;
#endif
            } else if (cmd->lc == 0 && cmd->p2 == 0) {
#if LS_TEST_MODE
                // A test build never makes a key from the device's random generator: every test
                // key is a known-seed key (review R4).
                io_send_sw(SW_NOT_TEST_MODE);
                return;
#else
                // Device mode: a fresh seed from the TRNG, epoch 0 (SPEC D14 leaves the source open).
                cx_rng_no_throw(seed, sizeof(seed));
#endif
            } else if (cmd->lc == 0) {
                // Rotation: the stored seed at the next epoch; refused at the last epoch.
                result = ls_dev_next_epoch(seed, &epoch);
                if (result != LS_DEV_OK) {
                    io_send_sw(sw_of(result));
                    return;
                }
            } else {
                io_send_sw(SW_WRONG_LENGTH);
                return;
            }
            result = ls_dev_keygen_begin(&G_dev, seed, epoch);
            explicit_bzero(seed, sizeof(seed));
            if (result == LS_DEV_MORE) {
                result = ls_dev_keygen_step(&G_dev, budget);
            }
            send_keygen_status(result, g_ls_permutations - before);
            return;
        }
        case 1:  // step: one slice, then the checkpoint
            if (cmd->p2 != 0) {
                io_send_sw(SW_WRONG_P1P2);
                return;
            }
            {
                uint16_t sw = step_budget(cmd, &budget);
                if (sw != SW_OK) {
                    io_send_sw(sw);
                    return;
                }
            }
            result = ls_dev_keygen_step(&G_dev, budget);
            send_keygen_status(result, g_ls_permutations - before);
            return;
        case 2:  // status
            if (!plain_command(cmd, 2, 0)) {
                return;
            }
            if (G_dev.op == LS_DEV_OP_KEYGEN) {
                send_keygen_status(LS_DEV_MORE, 0);
            } else if (G_dev.key_status == LS_DEV_KEY_READY) {
                send_keygen_status(LS_DEV_OK, 0);
            } else {
                io_send_sw(SW_NO_KEY);
            }
            return;
        default:
            io_send_sw(SW_WRONG_P1P2);
            return;
    }
}

static void handle_sign(const command_t *cmd) {
    uint8_t  out[10];
    uint32_t before = g_ls_permutations;
    // The test DRBG's permutations are not the signer's work: left out of the per-APDU count,
    // as they are out of the total (begin resets the counters).
    uint32_t rng_before = (cmd->p1 == 1) ? G_dev.perms[LS_PH_TEST_RNG] : 0;
    uint32_t budget;
    int      result;

    if (cmd->p1 > 1 || cmd->p2 != 0) {
        io_send_sw(SW_WRONG_P1P2);
        return;
    }
    if (cmd->p1 == 0) {  // begin: the cap, the randomizer
        const uint8_t *rnd = NULL;
        if (cmd->lc == 64) {
            rnd = cmd->data + 32;  // refused by the library outside test mode
        } else if (cmd->lc != 32) {
            io_send_sw(SW_WRONG_LENGTH);
            return;
        }
        result = ls_dev_sign_begin(&G_dev, cmd->data, rnd);
    } else {  // step
        uint16_t sw = step_budget(cmd, &budget);
        if (sw != SW_OK) {
            io_send_sw(sw);
            return;
        }
        result = ls_dev_sign_step(&G_dev, budget);
    }
    if (result != LS_DEV_OK && result != LS_DEV_MORE) {
        io_send_sw(sw_of(result));
        return;
    }
    // Progress: 1 = call step again, 0 = the signature is ready. The stage and the counts would
    // tell the attempt count: test mode only.
    out[0] = (uint8_t) result;
#if LS_TEST_MODE
    out[1] = G_dev.u.sg.stage;
    put_be32(out + 2, g_ls_permutations - before - (G_dev.perms[LS_PH_TEST_RNG] - rng_before));
    put_be32(out + 6, ls_dev_perms_total(&G_dev));
    io_send_response_pointer(out, 10, SW_OK);
#else
    (void) before;
    (void) rng_before;
    io_send_response_pointer(out, 1, SW_OK);
#endif
}

// Test build only. A device build returns no statistics: the permutation total of a signature
// is the attempt count plus known terms (review R3, F5).
static void handle_stats(void) {
#if LS_TEST_MODE
    uint8_t out[4 + 4 * 15 + 27 + 32 + 12];
    uint32_t    at = 4;
    ls_keccak_t c;
    put_be32(out, ls_dev_perms_total(&G_dev));
    for (unsigned i = 0; i < 15; i++, at += 4) {  // keygen_seed .. test_rng, as before the tag
        put_be32(out + at, G_dev.perms[i]);
    }
    memset(out + at, 0, 27);
    if (G_dev.op == LS_DEV_OP_SIGN || G_dev.op == LS_DEV_OP_SIG_READY) {
        const ls_dev_sign_t *sg = &G_dev.u.sg;
        put_be32(out + at, sg->attempts);
        put_be32(out + at + 4, sg->kept_hits);
        put_be32(out + at + 8, sg->used_hits);
        put_be32(out + at + 12, sg->coin_draws);
        out[at + 16] = sg->reused;
        put_be32(out + at + 17, sg->counter);
        put_be16(out + at + 21, sg->rank);
        put_be32(out + at + 23, sg->steps);
    }
    at += 27;
    // The state bitmap itself is never exported; test mode gives its Keccak-256.
    ls_keccak_init(&c);
    ls_keccak_update(&c, G_dev.bitmap, sizeof(G_dev.bitmap));
    ls_keccak_final(&c, out + at);
    at += 32;
    // Appended for the leaf tag and the key-generation re-check.
    put_be32(out + at, G_dev.perms[LS_PH_TAG]);
    put_be32(out + at + 4, G_dev.perms[LS_PH_KG_RECHECK]);
    put_be32(out + at + 8, (G_dev.op == LS_DEV_OP_SIGN || G_dev.op == LS_DEV_OP_SIG_READY) ? G_dev.u.sg.tagless_skips : 0);
    io_send_response_pointer(out, sizeof(out), SW_OK);
#else
    io_send_sw(SW_NOT_TEST_MODE);
#endif
}

// The largest count BENCH accepts for a mode (both build modes). Mode 4: writes. Every other
// mode: BENCH_MAX_US over the cost of one unit, at most BENCH_MAX_COUNT. The unit costs are the
// device's own figures (results/poc-nanosp.json, Nano S+, 2026-11-11) rounded up, in microseconds;
// modes 18 to 20 never ran on a device: their permutations at 215 us, the slowest hash measured.
static uint32_t bench_count_max(uint8_t p1, uint8_t p2) {
    uint32_t us, n;
    switch (p1) {
        case 4:
            return p2 == 2 ? BENCH_MAX_WRITES_16K : BENCH_MAX_WRITES;
        case 5:
            return BENCH_MAX_US / 1210u;  // the OS's Keccak-256 of 64 bytes: 1,208.2 (not this app's permutation)
        case 6:
        case 7:
            us = 163;  // the base's and the second version's permutation by name: 162.5 to 162.8
            break;
        case 33:
            us = 245;  // a permutation by number, v3a and v3b included in every build: 3/2 of 163
            break;
        case 35:
            us = 25;  // one probe pass: 192 register instructions, 3.1 us at one cycle each; 25 allows 8 cycles each
            break;
        case 0:
        case 32:
            us = PERM_COST(163u);  // one permutation of the signer's: 162.5 to 162.8 (second version)
            break;
        case 15:
        case 16:
            us = PERM_COST(165u);  // F, H on a prepared state: 164.9
            break;
        case 2:
        case 9:
            us = PERM_COST(180u);  // a chain step: 163.0, generic 177.6; PRF2 on a prepared state: 179.0
            break;
        case 12:
            us = PERM_COST(535u);  // a 3-step chain: 517.8, generic 532.9
            break;
        case 17:
            us = PERM_COST(495u);  // a 3-step chain on a prepared state: 494.0
            break;
        case 19:
            us = PERM_COST(3071u * 215u);  // a FORS tree: at most 3,071 permutations (layout 1); 0.66 s
            break;
        case 20:
            us = PERM_COST(264u * 215u);  // a WOTS+C key: at most 264 permutations (layout 1); 57 ms
            break;
        default:
            us = PERM_COST(215u);  // one hash (F, H, PRF, Enc, H_msg, an attempt, a trial, PRF8): at most 214.5; 34: no work
            break;
    }
    n = BENCH_MAX_US / us;
    return n < BENCH_MAX_COUNT ? n : BENCH_MAX_COUNT;
}

static void handle_bench(const command_t *cmd) {
    static const uint8_t pk_seed[LS_N] = {0};
    const ls_adrs_t      adrs = {LS_ADRS_WOTS_HASH, 1, 2, 0};
    uint8_t              out[32] = {0};
    uint32_t             count;

    // P1 = mode 0 to BENCH_LAST_MODE (and mode 32, below). P2: mode 4 a size class 0..2; modes 19
    // and 20 the secret layout minus 1 (0..2); modes 1 to 3, 8 and 10 to 14 the path (0 the build's,
    // 1 the generic one, bench_fast.c); every other mode 0. Then the count against the mode's cap
    // (bench_count_max). All checked before any work.
    uint8_t p2_max = 0;
    if (cmd->p1 >= BENCH_PERM_FIRST && cmd->p1 <= BENCH_PERM_LAST) {  // modes 32 to 35 of a test build (bench_perm.c)
        if (cmd->lc != 4) {
            io_send_sw(SW_WRONG_LENGTH);
        } else if (!bench_perm(cmd->p1, cmd->p2, 0, out)) {  // count 0: only "does this build have the mode"
            io_send_sw(SW_WRONG_P1P2);
        } else if (read_be32(cmd->data) > bench_count_max(cmd->p1, cmd->p2)) {
            io_send_sw(SW_OVER_CAP);
        } else {
            (void) bench_perm(cmd->p1, cmd->p2, read_be32(cmd->data), out);
            io_send_response_pointer(out, 16, SW_OK);
        }
        return;
    }
    if (cmd->p1 == 4 || cmd->p1 == 19 || cmd->p1 == 20) {
        p2_max = 2;
    } else if ((cmd->p1 >= 1 && cmd->p1 <= 3) || cmd->p1 == 8 || (cmd->p1 >= 10 && cmd->p1 <= 14)) {
        p2_max = 1;
    }
    if (cmd->p1 > BENCH_LAST_MODE || cmd->p2 > p2_max) {
        io_send_sw(SW_WRONG_P1P2);
        return;
    }
    if (cmd->lc != 4) {
        io_send_sw(SW_WRONG_LENGTH);
        return;
    }
    count = read_be32(cmd->data);
    if (count > bench_count_max(cmd->p1, cmd->p2)) {
        io_send_sw(SW_OVER_CAP);  // one APDU would compute too long, or write the flash too often
        return;
    }
    // Modes 6 to 20, and the generic path (P2 = 1) of modes 1 to 3: bench_fast.c.
    if (cmd->p1 >= 6 || (cmd->p1 >= 1 && cmd->p1 <= 3 && cmd->p2 != 0)) {
        if (bench_fast(cmd->p1, cmd->p2, count, out)) {
            io_send_response_pointer(out, 16, SW_OK);
        } else {
            io_send_sw(SW_WRONG_P1P2);
        }
        return;
    }
    switch (cmd->p1) {
        case 0: {  // bare Keccak-f[1600] permutations
            uint32_t s[50] = {0};
            for (uint32_t i = 0; i < count; i++) {
                keccak_permute(s);
            }
            memcpy(out, s, 16);
            break;
        }
        case 1:  // F: one tweaked hash of 64 bytes, the output fed back
            for (uint32_t i = 0; i < count; i++) {
                ls_th16(out, pk_seed, &adrs, out);
            }
            break;
        case 2:  // a chain of count steps (the hash address counts up)
            ls_th16_chain(out, pk_seed, &adrs, 0, count);
            break;
        case 3:  // H: one tweaked hash of 80 bytes (tree nodes, PRF)
            for (uint32_t i = 0; i < count; i++) {
                ls_th32(out, pk_seed, &adrs, out, out);
            }
            break;
        case 4: {  // count NVM writes of 1, 512 or 16,384 bytes (P2 = 0, 1, 2) into the scratch area
            uint8_t page[LS_DEV_PAGE];
            if (cmd->p2 == 2 && (N_pattern[0] != 0x5A || N_pattern[SCRATCH_BYTES - 1] != 0x5A)) {
                // The 16 KB source, made once: there is no RAM for it, and the signer's storage
                // must not be copied anywhere.
                memset(page, 0x5A, sizeof(page));
                for (uint32_t k = 0; k < SCRATCH_BYTES / LS_DEV_PAGE; k++) {
                    nvm_write((void *) (N_pattern + LS_DEV_PAGE * k), page, LS_DEV_PAGE);
                }
            }
            for (uint32_t i = 0; i < count; i++) {
                if (cmd->p2 == 2) {
                    // Zeros, then the pattern area (flash to flash), in turn.
                    nvm_write((void *) N_scratch, (i & 1u) ? (void *) N_pattern : NULL, SCRATCH_BYTES);
                } else {
                    memset(page, (int) (0x5Au + i), sizeof(page));
                    nvm_write((void *) N_scratch, page, cmd->p2 == 0 ? 1 : LS_DEV_PAGE);
                }
            }
            // No byte read from flash is returned: the count only.
            put_be32(out, count);
            break;
        }
        case 5: {  // the OS's Keccak-256 over 64 bytes, count times (the base app's BENCH_OS)
            uint8_t   in[64] = {0};
            cx_sha3_t ctx;
            for (uint32_t i = 0; i < count; i++) {
                in[0] = out[0];
                if (cx_keccak_init_no_throw(&ctx, 256) != CX_OK || cx_sha3_update(&ctx, in, sizeof(in)) != CX_OK
                    || cx_sha3_final(&ctx, out) != CX_OK) {
                    io_send_sw(SW_CX_ERROR);
                    return;
                }
            }
            io_send_response_pointer(out, 32, SW_OK);
            return;
        }
        default:
            io_send_sw(SW_WRONG_P1P2);
            return;
    }
    io_send_response_pointer(out, 16, SW_OK);
}

static void handle(const command_t *cmd) {
    uint8_t out[32];

    if (cmd->cla != CLA) {
        io_send_sw(SW_CLA_UNSUPPORTED);
        return;
    }
    switch (cmd->ins) {
        case INS_INFO: {
            if (!plain_command(cmd, 0, 0)) {
                return;
            }
            // The parameter set as the 16 key-shaping bytes of enc (SPEC 3.1), without the epoch.
            static const uint8_t params[16] = {LS_DEV_PROFILE, 0,    LS_N,      LS_H,  1, LS_K, LS_A, LS_V, LS_W_BITS,
                                               LS_T >> 8,      LS_T, LS_DIGEST_BYTES, 1, LS_DEV_B, 1, LS_DEV_LAYOUT};
            out[0] = MAJOR_VERSION;
            out[1] = MINOR_VERSION;
            out[2] = PATCH_VERSION;
            memcpy(out + 3, params, 16);
            out[19] = G_dev.key_status;
            put_be32(out + 20, G_dev.epoch);
            put_be16(out + 24, G_dev.key_status == LS_DEV_KEY_READY ? G_dev.count : 0);
            out[26] = (uint8_t) ((LS_TEST_MODE ? FLAG_TEST_MODE : 0) | (LS_NEVER_REUSE ? FLAG_NEVER_REUSE : 0)
                                 | (G_dev.state_ok ? FLAG_STATE_OK : 0)
                                 | (G_dev.op == LS_DEV_OP_KEYGEN ? FLAG_KEYGEN_RUNS : 0)
                                 | (G_dev.op == LS_DEV_OP_SIGN ? FLAG_SIGN_RUNS : 0)
                                 | (G_dev.op == LS_DEV_OP_SIG_READY ? FLAG_SIG_READY : 0)
                                 | (G_dev.load_error == LS_DEV_LOAD_MODE ? FLAG_OTHER_MODE : 0)
                                 | (G_dev.load_error == LS_DEV_LOAD_HEADER ? FLAG_BAD_HEADER : 0));
            put_be16(out + 27, G_dev.op == LS_DEV_OP_KEYGEN ? G_dev.u.kg.next_rank : 0);
            io_send_response_pointer(out, 29, SW_OK);
            return;
        }

        case INS_NOP:
            if (plain_command(cmd, 0, 0)) {
                io_send_sw(SW_OK);
            }
            return;

        case INS_KEYGEN:
            handle_keygen(cmd);
            return;

        case INS_GET_PUBKEY:
            if (!plain_command(cmd, 0, 0)) {
                return;
            }
            if (G_dev.key_status != LS_DEV_KEY_READY) {
                io_send_sw(SW_NO_KEY);
                return;
            }
            io_send_response_pointer(G_dev.pk, LS_PK_BYTES, SW_OK);
            return;

        case INS_SIGN:
            handle_sign(cmd);
            return;

        case INS_GET_SIG: {
            // Only a signature that passed the fault checks can be read.
            const uint8_t *sig = ls_dev_signature(&G_dev);
            uint32_t       off = (uint32_t) cmd->p1 * SIG_CHUNK;
            if (off >= LS_SIG_BYTES || cmd->p2 != 0) {
                io_send_sw(SW_WRONG_P1P2);
                return;
            }
            if (cmd->lc != 0) {
                io_send_sw(SW_WRONG_LENGTH);
                return;
            }
            if (sig == NULL) {
                io_send_sw(SW_SEQUENCE);
                return;
            }
            uint32_t len = LS_SIG_BYTES - off;
            io_send_response_pointer(sig + off, len > SIG_CHUNK ? SIG_CHUNK : len, SW_OK);
            return;
        }

        case INS_GET_STATS:
            if (plain_command(cmd, 0, 0)) {
                handle_stats();
            }
            return;

        case INS_BENCH:
            handle_bench(cmd);
            return;

        case INS_SET_STATE:
#if LS_TEST_MODE
            if (cmd->p1 != 0 || cmd->p2 != 0) {
                io_send_sw(SW_WRONG_P1P2);
                return;
            }
            if (cmd->lc != 2) {
                io_send_sw(SW_WRONG_LENGTH);
                return;
            }
            {
                int result = ls_dev_set_state_preload(&G_dev, ((uint32_t) cmd->data[0] << 8) | cmd->data[1]);
                io_send_sw(result == LS_DEV_OK ? SW_OK : (result == LS_DEV_ERR_NO_KEY ? SW_NO_KEY : SW_WRONG_LENGTH));
            }
#else
            io_send_sw(SW_NOT_TEST_MODE);
#endif
            return;

        case INS_RESET:
            if (cmd->p1 != 0 || cmd->p2 != 0) {
                io_send_sw(SW_WRONG_P1P2);
                return;
            }
            if (cmd->lc != 5 || memcmp(cmd->data, "RESET", 5) != 0) {
                io_send_sw(SW_WRONG_LENGTH);
                return;
            }
            ls_dev_reset(&G_dev);
            io_send_sw(SW_OK);
            return;

        default:
            io_send_sw(SW_INS_UNSUPPORTED);
            return;
    }
}

void app_main(void) {
    command_t cmd;

    keccak_setup();
    // The key and the state from flash; an interrupted key generation resumes at its checkpoint.
    ls_dev_init(&G_dev);

    io_init();
    nbgl_useCaseHomeAndSettings(APPNAME, &C_home_pqbench_14px,
                                LS_TEST_MODE ? "TEST MODE\nunsigned PoC" : "hash-based signer\nunsigned PoC",
                                INIT_HOME_PAGE, NULL, NULL, NULL, app_quit);

    for (;;) {
        int input_len = io_recv_command();
        if (input_len < 0) {
            return;
        }
        if (!apdu_parser(&cmd, G_io_apdu_buffer, input_len)) {
            io_send_sw(SW_WRONG_LENGTH);
            continue;
        }
        handle(&cmd);
    }
}
