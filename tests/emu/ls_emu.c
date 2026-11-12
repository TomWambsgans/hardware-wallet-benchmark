// The device signer library (ledger-app/src/crypto/ls_dev.c) for tests/emu/run_ls.py: storage in
// RAM, one global signer, entry points with plain arguments. Built by tests/emu/build.sh with the
// device's compiler and flags.
#include <string.h>

#include "keccak.h"
#include "ls_dev.h"

static uint8_t g_store[LS_STORE_BYTES];
static ls_dev_t g_dev;

void ls_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    memcpy(dst, g_store + off, len);
}

void ls_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (src != NULL) {
        memcpy(g_store + off, src, len);
    } else {
        memset(g_store + off, 0, len);
    }
}

void ls_platform_random(uint8_t *out, uint32_t len) {
    memset(out, 0x42, len);  // not used: the runs give the test DRBG's seed
}

void emu_init(void) {
    keccak_setup();
    ls_dev_init(&g_dev);
}
int emu_keygen_begin(const uint8_t *seed, uint32_t epoch) {
    return ls_dev_keygen_begin(&g_dev, seed, epoch);
}
int emu_keygen_step(uint32_t budget) {
    return ls_dev_keygen_step(&g_dev, budget);
}
int emu_preload(uint32_t s) {
    return ls_dev_set_state_preload(&g_dev, s);
}
int emu_sign_begin(const uint8_t *msg, const uint8_t *rnd) {
    return ls_dev_sign_begin(&g_dev, msg, rnd);
}
int emu_sign_step(uint32_t budget) {
    return ls_dev_sign_step(&g_dev, budget);
}
uint32_t emu_perms(void) {
    return g_ls_permutations;
}
uint32_t emu_stage(void) {
    return g_dev.op == LS_DEV_OP_SIGN ? g_dev.u.sg.stage : (g_dev.op == LS_DEV_OP_SIG_READY ? LS_SG_DONE : 0);
}
const uint8_t *emu_pk(void) {
    return g_dev.pk;
}
const uint8_t *emu_sig(void) {
    return ls_dev_signature(&g_dev);
}
// For tests/emu/profile_ls.py: where the signer keeps its current phase (LS_PH_*).
const uint8_t *emu_phase_addr(void) {
    return &g_dev.phase;
}
