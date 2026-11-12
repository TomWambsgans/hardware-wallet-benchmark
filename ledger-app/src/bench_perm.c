#include <string.h>

#include "bench_perm.h"
#include "crypto/keccak.h"

// See bench_perm.h.

#if LS_BENCH_VARIANTS

#include "crypto/keccak_v3_probes.h"

#ifndef LS_HASH_FAST
#define LS_HASH_FAST 1
#endif
#ifndef LS_DEV_LAYOUT
#define LS_DEV_LAYOUT 2
#endif
#ifndef LS_DEV_KEPT_FILTER
#define LS_DEV_KEPT_FILTER 1
#endif

static uint32_t g_state[50] __attribute__((aligned(32)));  // mode 32, P2 = 1
static uint32_t g_probe_buf[8];                            // mode 35: what the probes load

static void put_be32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t) (x >> 24);
    p[1] = (uint8_t) (x >> 16);
    p[2] = (uint8_t) (x >> 8);
    p[3] = (uint8_t) x;
}

bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    uint32_t  stack_state[50];
    uint32_t *s = stack_state;

    memset(out, 0, 16);
    switch (p1) {
        case 32:  // the signer's permutation, the state onto itself
            if (p2 > 1) {
                return false;
            }
            if (p2 == 1) {
                s = g_state;
            }
            memset(s, 0, 200);
            for (uint32_t i = 0; i < count; i++) {
                keccak_permute_from(s, s);
            }
            keccak_state_decode(s);  // nothing unless KECCAK_PERM is 3 or 4
            memcpy(out, s, 16);
            return true;
        case 33:  // one permutation by number
            if (p2 < 1 || p2 > 4) {
                return false;
            }
            memset(s, 0, 200);
            keccak_bench_permute(s, p2, count);
            keccak_bench_decode(s, p2);
            memcpy(out, s, 16);
            return true;
        case 34:  // the build
            if (p2 != 0) {
                return false;
            }
            out[0] = KECCAK_PERM;
            out[1] = LS_HASH_FAST;
            out[2] = LS_DEV_LAYOUT;
            out[3] = LS_DEV_KEPT_FILTER;
            out[4] = KECCAK_V3_PROBE_COUNT;
            out[5] = (uint8_t) (KECCAK_V3_PROBE_N >> 8);
            out[6] = (uint8_t) KECCAK_V3_PROBE_N;
            return true;
        case 35:  // a timing probe
            if (p2 >= KECCAK_V3_PROBE_COUNT) {
                return false;
            }
            for (uint32_t i = 0; i < 8; i++) {
                g_probe_buf[i] = 0x9E3779B9u * (i + 1);
            }
            if (count != 0) {  // a probe's loop counts down to zero: never entered with 0
                KECCAK_V3_PROBE_CALL(p2, count, g_probe_buf)
            }
            put_be32(out, KECCAK_V3_PROBE_N);
            put_be32(out + 4, count);
            return true;
        default:
            return false;
    }
}

#else

bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]) {
    (void) p1, (void) p2, (void) count, (void) out;
    return false;
}

#endif
