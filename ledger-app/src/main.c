// leanSPHINCS final: the Ledger Nano S Plus signer of leanSphincs at its final parameter set
// (lean-sphincs 3219d4a: 3 layers 22 + 6 + 6, n = 18, FORS 18 x 9, WOTS+C 36 x 16, T = 340;
// signature 5,826 bytes, public key 36). The key keeps the first 2^9 leaves of the top layer
// (src/crypto/lsf_dev.h); a counter refuses to sign past the key's lifetime of 715,800 signatures.
// Fault countermeasures (lsf_dev.h, LSF_CM_*): the values the one-time keys sign are computed twice
// or compared with a record in flash, the counter searches are run twice, and the signature is
// verified, before anything can be read.
//
// A research app for a test device: no on-screen confirmation, unsigned, the seed and the cached
// subtree unencrypted in the app's flash, and the screen freezes during each step of work.
//
// Two builds (Makefile): DEVICE mode, the default ("leanSPHINCS final"): the seed from the
// device's random generator, no counts in the answers. LSF_TEST_MODE=1 ("leanSPHINCS final TEST"):
// the host gives the seed (known-answer tests, measurements), the answers carry permutation counts,
// and the host may choose a step budget up to the cap. Each build loads only keys of its own mode.
//
// APDUs (CLA 0xE0, integers big-endian):
//   01 INFO        -> version (3) | n, layers 22 6 6, k, a, v, chain, T (2), kept bits | key status |
//                     signatures made (4) | flags | key-generation pages done | countermeasures
//                     (bit 0 top tags, 1 double middle, 2 double bottom, 3 double FORS, 4 counter
//                     re-check; bit 7: a fault-injection build, never loaded on a device)
//   02 KEYGEN      P1 = 0 begin [test: seed (32)] and a first step; 1 step [test: budget (4)]
//                  -> 1 more / 0 done [test: | permutations of this APDU (4) | total (4)]
//   03 GET_PUBKEY  -> P (18) | root (18)
//   04 SIGN        P1 = 0 begin, message (36), and a first step; 1 step [test: budget (4)]
//                  -> 1 more / 0 ready [test: | permutations of this APDU (4) | total (4)]
//   05 GET_SIG     P1 = chunk i -> signature bytes [240 i, 240 i + 240)
//   06 GET_STATS   test build: permutations of the last operation, total and per phase (grinding,
//                  FORS, counters, lower trees, top key, verification, FORS again, trees again,
//                  counters again)
//   08 NOP
//   0A RESET       data "RESET": erase the key, the subtree, the counter and the tags
//   0B FAULT       only in the emulator's fault-injection build (LSF_FAULT_HOOK=1, scripts/build.sh
//                  fault; not in dist/): P1 = the point where the next signature is disturbed
//
// One APDU never works longer than about 45 s: a step stops before the unit that would pass its
// budget (the app's own: 60,000 permutations, about 10 s; a test build's: at most STEP_BUDGET_MAX),
// and a unit is at most 15,500 permutations (one page of 28 leaves at key generation).

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "os.h"
#include "cx.h"
#include "io.h"
#include "parser.h"
#include "nbgl_use_case.h"
#include "glyphs.h"

#include "crypto/keccak.h"
#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

#if LSF_FAULT_HOOK && !LSF_TEST_MODE
#error "the fault injector exists in test builds only"
#endif

#define CLA 0xE0

enum {
    INS_INFO = 0x01,
    INS_KEYGEN = 0x02,
    INS_GET_PUBKEY = 0x03,
    INS_SIGN = 0x04,
    INS_GET_SIG = 0x05,
    INS_GET_STATS = 0x06,
    INS_NOP = 0x08,
    INS_RESET = 0x0A,
#if LSF_FAULT_HOOK
    INS_FAULT = 0x0B,
#endif
};

#define SW_OK              0x9000
#define SW_WRONG_LENGTH    0x6700
#define SW_NO_KEY          0x6985
#define SW_WRONG_P1P2      0x6A86
#define SW_INS_UNSUPPORTED 0x6D00
#define SW_CLA_UNSUPPORTED 0x6E00
#define SW_LIFETIME        0xB001  // the key has made its 715,800 signatures
#define SW_STORE           0xB002  // a stored page failed its check
#define SW_FAULT           0xB003  // a fault check failed, nothing released
#define SW_CEILING         0xB004  // 2^24 attempts without success
#define SW_SEQUENCE        0xB005  // no such operation in progress
#define SW_NOT_TEST_MODE   0xB006  // a host seed, budget or statistics in a device build; no seed in a test build
#define SW_OVER_CAP        0xB008  // a step budget above the cap: refused, nothing done

#define SIG_CHUNK 240u

// A test build's step budget: at most 230,000 permutations, plus one unit of at most 15,500:
// 245,500 x 174 us (a permutation of a measured key-generation slice) = 42.7 s.
#define STEP_BUDGET_MAX 230000u
LSF_STATIC_ASSERT(LSF_SLICE <= STEP_BUDGET_MAX, the_apps_own_slice_is_under_the_cap);

#define FLAG_TEST_MODE   0x01
#define FLAG_KEYGEN_RUNS 0x08
#define FLAG_SIGN_RUNS   0x10
#define FLAG_SIG_READY   0x20
#define FLAG_OTHER_MODE  0x40  // the stored key was made by the other build mode: not loaded
#define FLAG_BAD_TREE    0x80  // the stored subtree failed its check at load: not loaded

// The app's NVM data: the signer's store, then one page that is never written (Speculos 0.27.4
// refuses a write that ends exactly at the end of the app's NVM data).
const uint8_t N_nvm_real[LSF_STORE_BYTES + LSF_PAGE];
#define N_store ((const uint8_t *) PIC(N_nvm_real))

static lsf_dev_t G_dev;

// ---- What the library needs from the platform ----

// Both stay inside the signer's store whatever the library asks: an offset bug never becomes a
// read or an nvm_write at another flash address. The longest read or write the library makes is
// one page; anything longer is refused whatever its offset (nothing written through dst).
static bool store_range_ok(uint32_t off, uint32_t len) {
    return len <= LSF_PAGE && off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off;
}

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (len > LSF_PAGE) {
        return;
    }
    if (!store_range_ok(off, len)) {
        memset(dst, 0, len);
        return;
    }
    memcpy(dst, N_store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (!store_range_ok(off, len)) {
        return;
    }
    nvm_write((void *) (N_store + off), (void *) src, len);  // src == NULL writes zeros
}

// ----

static void app_quit(void) {
    os_sched_exit(-1);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

#if LSF_TEST_MODE
static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}
#endif

static uint16_t sw_of(int result) {
    switch (result) {
        case LSF_ERR_NO_KEY:
            return SW_NO_KEY;
        case LSF_ERR_LIFETIME:
            return SW_LIFETIME;
        case LSF_ERR_STORE:
            return SW_STORE;
        case LSF_ERR_FAULT:
            return SW_FAULT;
        case LSF_ERR_CEILING:
            return SW_CEILING;
        default:
            return SW_SEQUENCE;
    }
}

// The budget of a step: the app's own slice, or in a test build 4 bytes of data, 1 to
// STEP_BUDGET_MAX (a larger one is refused, not clamped). Returns SW_OK or the status word to send.
static uint16_t step_budget(const command_t *cmd, uint32_t *budget) {
    *budget = LSF_SLICE;
    if (cmd->lc == 0) {
        return SW_OK;
    }
#if LSF_TEST_MODE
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

// 1 more / 0 done; a test build adds the permutations of this APDU and of the operation.
static void send_progress(int result, uint32_t apdu_perms) {
    uint8_t out[9];
    if (result != LSF_OK && result != LSF_MORE) {
        io_send_sw(sw_of(result));
        return;
    }
    out[0] = (uint8_t) result;
#if LSF_TEST_MODE
    put_be32(out + 1, apdu_perms);
    put_be32(out + 5, G_dev.perms_total);
    io_send_response_pointer(out, 9, SW_OK);
#else
    (void) apdu_perms;
    io_send_response_pointer(out, 1, SW_OK);
#endif
}

static void handle_keygen(const command_t *cmd) {
    uint32_t before = g_lsf_perms, budget;
    int      result;
    uint16_t sw;
    if (cmd->p2 != 0) {
        io_send_sw(SW_WRONG_P1P2);
        return;
    }
    if (cmd->p1 == 0) {
        uint8_t seed[LSF_SEED_BYTES];
#if LSF_TEST_MODE
        if (cmd->lc != LSF_SEED_BYTES) {
            // A test build never makes a key from the device's random generator.
            io_send_sw(cmd->lc == 0 ? SW_NOT_TEST_MODE : SW_WRONG_LENGTH);
            return;
        }
        memcpy(seed, cmd->data, LSF_SEED_BYTES);
#else
        if (cmd->lc != 0) {
            io_send_sw(cmd->lc == LSF_SEED_BYTES ? SW_NOT_TEST_MODE : SW_WRONG_LENGTH);
            return;
        }
        cx_rng_no_throw(seed, sizeof(seed));
#endif
        result = lsf_dev_keygen_begin(&G_dev, seed);
        explicit_bzero(seed, sizeof(seed));
        before = 0;  // begin restarts the count
        if (result == LSF_MORE) {
            result = lsf_dev_keygen_step(&G_dev, LSF_SLICE);
        }
        send_progress(result, g_lsf_perms - before);
        return;
    }
    if (cmd->p1 != 1) {
        io_send_sw(SW_WRONG_P1P2);
        return;
    }
    sw = step_budget(cmd, &budget);
    if (sw != SW_OK) {
        io_send_sw(sw);
        return;
    }
    result = lsf_dev_keygen_step(&G_dev, budget);
    send_progress(result, g_lsf_perms - before);
}

static void handle_sign(const command_t *cmd) {
    uint32_t before = g_lsf_perms, budget;
    int      result;
    if (cmd->p2 != 0 || cmd->p1 > 1) {
        io_send_sw(SW_WRONG_P1P2);
        return;
    }
    if (cmd->p1 == 0) {
        if (cmd->lc != LSF_MSG_BYTES) {
            io_send_sw(SW_WRONG_LENGTH);
            return;
        }
        result = lsf_dev_sign_begin(&G_dev, cmd->data);
        before = 0;  // begin restarts the count
        if (result == LSF_MORE) {
            result = lsf_dev_sign_step(&G_dev, LSF_SLICE);
        }
    } else {
        uint16_t sw = step_budget(cmd, &budget);
        if (sw != SW_OK) {
            io_send_sw(sw);
            return;
        }
        result = lsf_dev_sign_step(&G_dev, budget);
    }
    send_progress(result, g_lsf_perms - before);
}

static void handle_stats(void) {
#if LSF_TEST_MODE
    uint8_t out[4 + 4 * LSF_PH_N];
    put_be32(out, G_dev.perms_total);
    for (uint32_t i = 0; i < LSF_PH_N; i++) {
        put_be32(out + 4 + 4 * i, G_dev.perms_phase[i]);
    }
    io_send_response_pointer(out, sizeof(out), SW_OK);
#else
    io_send_sw(SW_NOT_TEST_MODE);
#endif
}

static void handle(const command_t *cmd) {
    if (cmd->cla != CLA) {
        io_send_sw(SW_CLA_UNSUPPORTED);
        return;
    }
    switch (cmd->ins) {
        case INS_INFO: {
            static const uint8_t params[11] = {LSF_N,   LSF_HTOP, LSF_H1,     LSF_H0,          LSF_K,     LSF_A,
                                               LSF_V,   LSF_CHAIN, LSF_T >> 8, LSF_T & 0xFF,    LSF_KEPT_B};
            uint8_t out[3 + 11 + 1 + 4 + 1 + 1 + 1];
            if (!plain_command(cmd, 0, 0)) {
                return;
            }
            out[0] = MAJOR_VERSION;
            out[1] = MINOR_VERSION;
            out[2] = PATCH_VERSION;
            memcpy(out + 3, params, sizeof(params));
            out[14] = G_dev.key_status;
            put_be32(out + 15, G_dev.key_status == LSF_KEY_READY ? G_dev.count : 0);
            out[19] = (uint8_t) ((LSF_TEST_MODE ? FLAG_TEST_MODE : 0) | (G_dev.op == LSF_OP_KEYGEN ? FLAG_KEYGEN_RUNS : 0)
                                 | (G_dev.op == LSF_OP_SIGN ? FLAG_SIGN_RUNS : 0)
                                 | (G_dev.op == LSF_OP_SIG_READY ? FLAG_SIG_READY : 0)
                                 | (G_dev.load_error == LSF_LOAD_MODE ? FLAG_OTHER_MODE : 0)
                                 | (G_dev.load_error == LSF_LOAD_TREE ? FLAG_BAD_TREE : 0));
            out[20] = (uint8_t) G_dev.kg_pages;
            out[21] = (uint8_t) LSF_CM_FLAGS;
            io_send_response_pointer(out, sizeof(out), SW_OK);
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
        case INS_GET_PUBKEY: {
            uint8_t pk[LSF_PK_BYTES];
            if (!plain_command(cmd, 0, 0)) {
                return;
            }
            if (G_dev.key_status != LSF_KEY_READY) {
                io_send_sw(SW_NO_KEY);
                return;
            }
            memcpy(pk, G_dev.key.P, LSF_N);
            memcpy(pk + LSF_N, G_dev.key.root, LSF_N);
            io_send_response_pointer(pk, sizeof(pk), SW_OK);
            return;
        }
        case INS_SIGN:
            handle_sign(cmd);
            return;
        case INS_GET_SIG: {
            // Only a signature that passed verification and the counter write can be read.
            const uint8_t *sig = lsf_dev_signature(&G_dev);
            uint32_t       off = (uint32_t) cmd->p1 * SIG_CHUNK;
            uint32_t       len;
            if (off >= LSF_SIG_BYTES || cmd->p2 != 0) {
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
            len = LSF_SIG_BYTES - off;
            io_send_response_pointer(sig + off, len > SIG_CHUNK ? SIG_CHUNK : len, SW_OK);
            return;
        }
        case INS_GET_STATS:
            if (plain_command(cmd, 0, 0)) {
                handle_stats();
            }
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
            lsf_dev_reset(&G_dev);
            io_send_sw(SW_OK);
            return;
#if LSF_FAULT_HOOK
        case INS_FAULT:
            // Emulator only: arms the test fault injector for the next signature (lsf_dev.h, LSF_FP_*).
            if (cmd->p2 != 0 || cmd->p1 >= LSF_FP_N) {
                io_send_sw(SW_WRONG_P1P2);
                return;
            }
            if (cmd->lc != 0) {
                io_send_sw(SW_WRONG_LENGTH);
                return;
            }
            g_lsf_fault = cmd->p1;
            io_send_sw(SW_OK);
            return;
#endif
        default:
            io_send_sw(SW_INS_UNSUPPORTED);
            return;
    }
}

void app_main(void) {
    command_t cmd;

    keccak_setup();
    // The key, the subtree and the counter from flash; an interrupted key generation resumes.
    // (A top leaf's tag is read from flash when a signature lands on it.)
    lsf_dev_init(&G_dev);

    io_init();
    nbgl_useCaseHomeAndSettings(APPNAME, &C_home_pqbench_14px,
                                LSF_FAULT_HOOK ? "FAULT INJECTION\nemulator only"
                                               : LSF_TEST_MODE ? "TEST MODE\nunsigned PoC" : "leanSphincs final\nunsigned PoC",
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
