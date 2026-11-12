#!/usr/bin/env bash
# Build the device's hash code (ledger-app/src/crypto, Thumb-2 paths) for Unicorn, with
# the device's compiler flags. Output: tests/emu/build/emu.elf (Keccak, for run.py) and
# tests/emu/build/emu_ls.elf (Keccak and the leanSPHINCS signer, for run_ls.py)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${IMAGE:-ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder-lite:latest}"
# EMU_DEFS: extra defines, e.g. "-DLS_HASH_FAST=0" (generic hash paths) or "-DKECCAK_PERM=1" (the base
# permutation); EMU_BUILD: the output directory under tests/emu (default build).
docker run --rm -u "$(id -u):$(id -g)" -v "$ROOT:/w" -w /w -e "EMU_DEFS=${EMU_DEFS:-}" -e "EMU_BUILD=${EMU_BUILD:-build}" "$IMAGE" bash -c '
set -e
B=tests/emu/$EMU_BUILD; S=ledger-app/src/crypto; mkdir -p $B
F="--sysroot=/usr/lib/arm-none-eabi --target=arm-none-eabi -mcpu=cortex-m35p+nodsp -mthumb -msoft-float -fropi -frwpi -ffreestanding -fno-builtin -mno-unaligned-access -O3 -g -Wall -Wextra $EMU_DEFS"
for f in keccak; do clang $F -c $S/$f.c -o $B/$f.o; clang $F -c $S/${f}_thumb2.S -o $B/${f}_thumb2.o; done
clang $F -c $S/keccak_v2_thumb2.S -o $B/keccak_v2_thumb2.o
clang $F -c $S/keccak_v3_thumb2.S -o $B/keccak_v3_thumb2.o
clang $F -c tests/emu/shim.c -o $B/shim.o
clang $F -I $S -c $S/ls_hash_fast.c -o $B/ls_hash_fast.o
clang $F -I $S -c $S/ls_hash.c -o $B/ls_hash.o
ld.lld-21 -T tests/emu/emu.ld $B/*.o -o $B/emu.elf 2>&1 | grep -v "entry symbol" || true
# The leanSPHINCS signer (core and device library, test mode) for tests/emu/run_ls.py.
mkdir -p $B/ls
for f in ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify ls_dev; do clang $F -DLS_TEST_MODE=1 -c $S/$f.c -o $B/ls/$f.o; done
clang $F -DLS_TEST_MODE=1 -I $S -c tests/emu/ls_emu.c -o $B/ls/ls_emu.o
ld.lld-21 -T tests/emu/emu_ls.ld $B/keccak.o $B/keccak_thumb2.o $B/keccak_v2_thumb2.o $B/keccak_v3_thumb2.o $B/shim.o $B/ls/*.o -o $B/emu_ls.elf 2>&1 | grep -v "entry symbol" || true
'
