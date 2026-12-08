#include <string.h>

#include "bench_perm.h"
#include "crypto/keccak.h"

// See bench_perm.h.

#if LS_BENCH_VARIANTS

static uint32_t g_state[50] __attribute__((aligned(32)));  // P2 = 1

bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    uint32_t  stack_state[50];
    uint32_t *s = (p2 == 0) ? stack_state : g_state;

    memset(out, 0, 16);
    if (p1 != 32 || p2 > 1) {
        return false;
    }
    memset(s, 0, 200);
    for (uint32_t i = 0; i < count; i++) {
        keccak_permute_from(s, s);  // the signer's permutation, the state onto itself
    }
    memcpy(out, s, 16);
    return true;
}

#else

bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    (void) p1, (void) p2, (void) count, (void) out;
    return false;
}

#endif
