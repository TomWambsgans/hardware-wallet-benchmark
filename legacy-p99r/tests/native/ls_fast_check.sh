#!/bin/bash
# Differential test of the single-block fast paths (ledger-app/src/crypto/ls_hash_fast.c) against
# the generic hash code, natively and on the device's code path (Cortex-M33 Thumb-2, the assembly
# permutations, bit-interleaved state) under qemu-arm.
#
#   tests/native/ls_fast_check.sh            # 1,000,000 native cases, 10,000 under qemu-arm per build
#   LS_FAST_CASES=N LS_FAST_EMU_CASES=N ...  # other sizes
#   LS_THUMB2=0 ...                          # native only
#
# ls_hash.c is in each binary twice: as it is, and as ls_hash_generic.c (LS_HASH_FAST = 0 under
# the names ls_generic_*). The Thumb-2 build is run for both permutations
# (-DKECCAK_PERM=2, the default, and -DKECCAK_PERM=1, the base's).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
SRC=$ROOT/ledger-app/src/crypto
T=$ROOT/tests/native
OUT=${LS_BUILD_DIR:-$T/build-ls}
CC=${CC:-cc}
STRICT="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wmissing-prototypes -Werror"
mkdir -p "$OUT/fast"

echo "== native ($CC): fast paths against the generic code"
for san in "" "-g -fsanitize=address,undefined -fno-sanitize-recover=all"; do
    d=$OUT/fast; objs=()
    $CC -O2 -Wall -Wextra $san -I "$SRC" -c "$SRC/keccak.c" -o "$d/keccak.o"; objs+=("$d/keccak.o")
    for f in ls_hash ls_hash_fast ls_hash_generic ls_wots; do
        $CC $STRICT $san -I "$SRC" -c "$SRC/$f.c" -o "$d/$f.o"; objs+=("$d/$f.o")
    done
    $CC -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Werror $san -I "$SRC" "$T/ls_fast_diff.c" "${objs[@]}" -o "$d/ls_fast_diff"
    if [ -z "$san" ]; then
        "$d/ls_fast_diff" "${LS_FAST_CASES:-1000000}"
    elif [ "${LS_SANITIZE:-1}" = 1 ]; then
        echo "-- the same under AddressSanitizer and UBSan, 20,000 cases"
        "$d/ls_fast_diff" 20000 7
    fi
done

if [ "${LS_THUMB2:-1}" = 1 ]; then
    QEMU=${LS_QEMU_ARM:-${LEDGER_POC_ENV:-$TOP/env}/arch/root/usr/bin/qemu-arm-static}
    BUILDER=${LS_BUILDER_IMAGE:-${LEDGER_POC_ENV:-$TOP/env}/builder}
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
    else
        cat > "$OUT/fast/build.sh" <<SH
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/native
for perm in 2 1; do
    F="-mcpu=cortex-m33 -mthumb -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=\$perm -I \$S -I \$T"
    arm-none-eabi-gcc \$F \$T/ls_fast_diff.c \$S/keccak.c \$S/keccak_thumb2.S \$S/keccak_v2_thumb2.S \$S/ls_hash.c \$S/ls_hash_fast.c \$S/ls_hash_generic.c \$S/ls_wots.c -o /work/ls_fast_diff.perm\$perm.elf
done
SH
        "$TOP/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT/fast:/work" -- sh /work/build.sh
        for perm in 2 1; do
            echo "== Thumb-2 under qemu-arm, permutation $perm (KECCAK_PERM=$perm)"
            (cd "$OUT/fast" && "$QEMU" -cpu cortex-m33 ./ls_fast_diff.perm$perm.elf "${LS_FAST_EMU_CASES:-10000}")
        done
    fi
fi
echo "== ALL PASS (fast paths)"
