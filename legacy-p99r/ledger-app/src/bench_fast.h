#pragma once

// BENCH modes 6 to 17 (APDU.md): the two permutations, each fixed-length hash on its fast and
// on its generic path, a 3-step chain, grind attempts and counter trials. Called from main.c's
// handle_bench for the modes it does not know.

#include <stdbool.h>
#include <stdint.h>

// Does `count` repetitions of mode p1 (p2 = 0: the fast path, 1: the generic path, where a mode
// has both) and writes the 16-byte response. False if the mode or p2 is unknown. Modes 1, 2
// and 3 (main.c's F, chain and H) are also taken here with p2 = 1, on the generic path.
bool bench_fast(uint8_t p1, uint8_t p2, uint32_t count, uint8_t out[16]);
