#pragma once

// BENCH mode 32 (APDU.md): the signer's own Keccak-f[1600], timed with the state in two places.
// Test build only (LS_BENCH_VARIANTS follows LS_TEST_MODE): a device-mode build refuses the mode.
//
//   32, P2 = 0   `count` permutations of the all-zero state, the state in this function's frame
//   32, P2 = 1   the same, the state in a global aligned to 32 bytes
//
// Response: the first 16 bytes of the final state in the device's representation
// (bit-interleaved), as modes 6 and 7; both rows return the same bytes for the same count.
//
// This is plain computation: the app's permutation (keccak_permute_from, a direct call into the
// app's flash code) on the app's own RAM. Nothing here copies code, calls through a pointer,
// moves the stack pointer or reads outside its 200-byte state.
//
// Modes 33 to 63 do not exist. The earlier variants (unrolled, aligned, XKCP, Adomnicai, round
// constants in flash, moved stack, execution from RAM = mode 48, the cycle-model probes 49 to 60)
// were removed on 2026-11-11 (SAFETY.md): mode 48 made a Nano S+ wipe itself.

#include <stdbool.h>
#include <stdint.h>

#ifndef LS_BENCH_VARIANTS
#ifdef LS_TEST_MODE
#define LS_BENCH_VARIANTS LS_TEST_MODE
#else
#define LS_BENCH_VARIANTS 0
#endif
#endif

// BENCH P1 values routed to bench_perm (all refused except mode 32 of a test build).
#define BENCH_PERM_FIRST 32
#define BENCH_PERM_LAST  63

// False if the mode or P2 is unknown, or the build has no such mode.
bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]);
