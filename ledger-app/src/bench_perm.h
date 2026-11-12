#pragma once

// BENCH modes 32 to 35 (APDU.md): the bare Keccak-f[1600] permutations and the timing probes.
// TEST builds only (LS_BENCH_VARIANTS follows LS_TEST_MODE): a device-mode build refuses every
// mode from 32 on and links none of this (bench_perm.c is a stub there; the permutation variant
// the signer does not use and the probes are dropped by the linker).
//
//   32, P2 = 0   `count` permutations of the all-zero state by the SIGNER's permutation
//                (keccak_permute_from, what KECCAK_PERM selects), the state in this function's frame
//   32, P2 = 1   the same, the state in a global aligned to 32 bytes
//   33, P2 = v   the same on the stack by permutation v: 1 the base's (keccak_thumb2.S), 2 the second
//                version (keccak_v2_thumb2.S, the reference of the device run of 2026-11-11), 3 v3a,
//                4 v3b (keccak_v3_thumb2.S: the rho rotations folded into operands)
//   34, P2 = 0   no computation: the build's switches, bytes KECCAK_PERM, LS_HASH_FAST, LS_DEV_LAYOUT,
//                LS_DEV_KEPT_FILTER, the number of probes, BE16(instructions a probe pass), zeros
//   35, P2 = p   timing probe p (0 .. KECCAK_V3_PROBE_COUNT - 1, crypto/keccak_v3_probes.h): `count`
//                passes over 192 register-only instructions of one pattern (eor / bic with a ror or
//                lsl operand written 1, 2 or 3 instructions earlier, or just loaded from an 8-word
//                global of the app). Response: BE32(instructions a pass), BE32(count), 8 zero bytes
//
// Modes 32 and 33 answer the first 16 bytes of the final state as plain bit-interleaved words
// (as modes 6 and 7): every row gives the same bytes for the same count.
//
// All of it is plain computation in the app's flash code on the app's own RAM: direct calls, no
// function pointer, no code copied anywhere, no stack pointer arithmetic, no write outside the
// 200-byte state, no read outside it and the probes' 32-byte global.
//
// Modes 36 to 63 do not exist. The variants of the first device run (unrolled, aligned, XKCP,
// Adomnicai, round constants in flash, moved stack, execution from RAM = mode 48, the probes 49 to
// 60) were removed on 2026-11-11 (SAFETY.md): mode 48 made a Nano S+ wipe itself. Mode numbers 33
// to 35 are reused here for different, register-and-RAM-only work.

#include <stdbool.h>
#include <stdint.h>

#ifndef LS_BENCH_VARIANTS
#ifdef LS_TEST_MODE
#define LS_BENCH_VARIANTS LS_TEST_MODE
#else
#define LS_BENCH_VARIANTS 0
#endif
#endif

// BENCH P1 values routed to bench_perm (all refused except modes 32 to 35 of a test build).
#define BENCH_PERM_FIRST 32
#define BENCH_PERM_LAST  63

// False if the mode or P2 is unknown, or the build has no such mode.
bool bench_perm(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]);
