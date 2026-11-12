#!/bin/bash
# Differential test of keccak_v3_thumb2.S (v3a and v3b, every entry point) against a plain C
# Keccak-f on random states, under qemu-arm (user mode), and Keccak-256 known answers.
#
# The three assembly files are assembled by the DEVICE's compiler with the device's flags (clang,
# cortex-m35p, as tests/emu/build.sh and the app's Makefile) and linked with a newlib/semihosting
# harness built by arm-none-eabi-gcc; the test also prints the loop body sizes read from those
# objects. One binary per KECCAK_PERM (3 = v3a, 4 = v3b: what keccak.c's public functions call).
#
#   tests/native/keccak_v3_check.sh                 # 1,000,000 states per build, in 16 processes
#   V3_CASES=N V3_JOBS=J tests/native/keccak_v3_check.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$ROOT/tests/native
OUT=${LS_BUILD_DIR:-$T/build-ls}/v3
QEMU=${LS_QEMU_ARM:-${LEDGER_POC_ENV:-$ROOT/env}/arch/root/usr/bin/qemu-arm-static}
BUILDER=${LS_BUILDER_IMAGE:-${LEDGER_POC_ENV:-$ROOT/env}/builder}
CASES=${V3_CASES:-1000000}
JOBS=${V3_JOBS:-16}
if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
    echo "FAIL: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc (this test cannot be skipped)"
    exit 1
fi
mkdir -p "$OUT"
cat > "$OUT/build.sh" <<'SH'
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/native
DEV="--sysroot=/usr/lib/arm-none-eabi --target=arm-none-eabi -mcpu=cortex-m35p+nodsp -mthumb -msoft-float -fropi -frwpi -ffreestanding -fno-builtin -mno-unaligned-access -O3"
for f in keccak_thumb2 keccak_v2_thumb2 keccak_v3_thumb2; do clang $DEV -c $S/$f.S -o /work/$f.o; done
for perm in 3 4; do
    G="-mcpu=cortex-m33 -mthumb -std=gnu99 -O2 -DKECCAK_PERM=$perm -I $S"
    arm-none-eabi-gcc $G -w -c $S/keccak.c -o /work/keccak.perm$perm.o
    arm-none-eabi-gcc $G -Wall -Wextra --specs=rdimon.specs $T/keccak_v3_diff.c /work/keccak.perm$perm.o \
        /work/keccak_thumb2.o /work/keccak_v2_thumb2.o /work/keccak_v3_thumb2.o -o /work/keccak_v3_diff.perm$perm.elf
done
arm-none-eabi-objdump -d /work/keccak_v3_thumb2.o > /work/keccak_v3_thumb2.dis
arm-none-eabi-objdump -d /work/keccak_v2_thumb2.o > /work/keccak_v2_thumb2.dis
arm-none-eabi-nm -S --size-sort /work/keccak_v3_thumb2.o > /work/keccak_v3_thumb2.nm
SH
echo "== build (assembly: clang, the device's flags; harness: arm-none-eabi-gcc, newlib)"
"$ROOT/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT:/work" -- sh /work/build.sh
python3 -I "$T/keccak_v3_sizes.py" "$OUT/keccak_v2_thumb2.dis" "$OUT/keccak_v3_thumb2.dis"

per=$(( (CASES + JOBS - 1) / JOBS ))
for perm in 3 4; do
    echo "== qemu-arm, KECCAK_PERM=$perm: $JOBS processes of $per states"
    pids=()
    for j in $(seq 1 "$JOBS"); do
        (cd "$OUT" && "$QEMU" -cpu cortex-m33 ./keccak_v3_diff.perm$perm.elf "$per" "$j" > "run.perm$perm.$j.log" 2>&1) &
        pids+=($!)
    done
    fail=0
    for pid in "${pids[@]}"; do wait "$pid" || fail=1; done
    cat "$OUT"/run.perm$perm.*.log | sort | uniq -c
    n=$(cat "$OUT"/run.perm$perm.*.log | grep -c "ALL PASS" || true)
    if [ "$fail" != 0 ] || [ "$n" != "$JOBS" ]; then echo "FAIL: KECCAK_PERM=$perm"; exit 1; fi
    echo "KECCAK_PERM=$perm: $(( per * JOBS )) random states in all, every process passed"
done
echo "== ALL PASS (keccak v3)"
