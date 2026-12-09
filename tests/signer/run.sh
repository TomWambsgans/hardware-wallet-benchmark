#!/usr/bin/env bash
# The final-set signer (ledger-app/src/crypto: lsf.c, lsf_dev.c) against the reference vectors
# (tests/signer/vectors.json, from tests/signer/ref.py = lean-sphincs evm/gen.py at 3219d4a):
#   native, -O2 with every warning an error            all keys, signatures, steps and resets, the store checks
#   native, AddressSanitizer + UBSan                   the same
#   native, LSF_LIFETIME=3                             the counter refuses the 4th signature, also after a reset
#   native, fault injection (tests/signer/faults.py)   with the test-only injector (-DLSF_FAULT_HOOK=1): every
#                                                      injected fault refused; the tag records (empty at key
#                                                      generation, a power cut after a tag write, damaged and
#                                                      erased records, a key generation only begun). Then the
#                                                      variants: every LSF_CM_* = 0 (the same faults released as
#                                                      signatures that verify: the threat), no double middle
#                                                      (a first-use fault recorded: that leaf refuses from then
#                                                      on), no tags (the middle tree twice at every signature).
#                                                      Each variant also reproduces the vectors.
#   Cortex-M33 Thumb-2 with the assembly Keccak, under qemu-arm (needs env/builder and env/arch, as
#   legacy-p99r/tests/native/ls_dev_check.sh; skipped loudly without them)
#   LSF_THUMB2=0 tests/signer/run.sh                    skip the qemu part
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
S="$ROOT/ledger-app/src/crypto"
T="$ROOT/tests/signer"
OUT="${LSF_BUILD_DIR:-$T/build}"
PY="${PY:-$ENVDIR/venv/bin/python}"
CC="${CC:-gcc}"
mkdir -p "$OUT"
SRC="$T/lsf_cli.c $S/lsf.c $S/lsf_dev.c $S/keccak.c"
WARN="-std=c99 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"

echo "== native, -O2"
$CC $WARN -O2 -I "$S" $SRC -o "$OUT/lsf_cli"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli"
echo "== native, AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -I "$S" $SRC -o "$OUT/lsf_cli_san"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_san" --quick
echo "== native, LSF_LIFETIME=3"
$CC $WARN -O2 -DLSF_LIFETIME=3u -I "$S" $SRC -o "$OUT/lsf_cli_life3"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_life3" --lifetime 3
echo "== native, fault injection (every countermeasure)"
$CC $WARN -O2 -DLSF_FAULT_HOOK=1 -I "$S" $SRC -o "$OUT/lsf_cli_fault"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault"
echo "== native, fault injection under AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -DLSF_FAULT_HOOK=1 -I "$S" $SRC -o "$OUT/lsf_cli_fault_san"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault_san"
variant() {  # variant <name> <faults.py option> <defines...>: the vectors, then the faults
    local name="$1" opt="$2"
    shift 2
    echo "== native, variant: $name"
    $CC $WARN -O2 -DLSF_FAULT_HOOK=1 "$@" -I "$S" $SRC -o "$OUT/lsf_cli_$opt"
    $PY -I "$T/check.py" --cli "$OUT/lsf_cli_$opt" --quick >/dev/null || { echo "FAIL  the vectors differ in this variant"; exit 1; }
    echo "PASS  the vectors are the same (honest signatures do not change)"
    $PY -I "$T/faults.py" --cli "$OUT/lsf_cli_$opt" "--$opt"
}
variant "every countermeasure compiled out" off -DLSF_CM_TOP_TAGS=0 -DLSF_CM_DOUBLE_MIDDLE=0 -DLSF_CM_DOUBLE_BOTTOM=0 -DLSF_CM_DOUBLE_FORS=0 -DLSF_CM_COUNTER_RECHECK=0
variant "no double middle (tags only)" no-middle -DLSF_CM_DOUBLE_MIDDLE=0
variant "no tags (double middle at every signature)" no-tags -DLSF_CM_TOP_TAGS=0

if [ "${LSF_THUMB2:-1}" = 1 ]; then
    QEMU=${LS_QEMU_ARM:-$ENVDIR/arch/root/usr/bin/qemu-arm-static}
    BUILDER=${LS_BUILDER_IMAGE:-$ENVDIR/builder}
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
    else
        echo "== the device's code path: Cortex-M33 Thumb-2, assembly Keccak (KECCAK_PERM=2), under qemu-arm"
        mkdir -p "$OUT/thumb2"
        cat > "$OUT/thumb2/build.sh" <<'SH'
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/signer
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
for f in lsf lsf_dev; do
    arm-none-eabi-gcc $ARCH -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -I $S -c $S/$f.c -o /tmp/o/$f.o
done
echo "code size, arm-none-eabi-gcc -Os (text data bss):"
arm-none-eabi-size /tmp/o/lsf.o /tmp/o/lsf_dev.o | awk 'NR > 1 {printf "  %-12s %5d %3d %3d\n", $6, $1, $2, $3}' | sed 's|/tmp/o/||'
echo "largest stack frames, bytes (arm-none-eabi-gcc -Os):"
cat /tmp/o/lsf*.su | awk -F'\t' '{print "  " $2, $1}' | sort -k1,1 -rn | head -8
CORE="$S/keccak.c $S/keccak_thumb2.S $S/keccak_v2_thumb2.S $S/lsf.c $S/lsf_dev.c"
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -I $S $T/lsf_cli.c $CORE -o /work/lsf_cli
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -DLSF_FAULT_HOOK=1 -I $S $T/lsf_cli.c $CORE -o /work/lsf_cli_fault
SH
        "$ROOT/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT/thumb2:/work" -- sh /work/build.sh
        $PY -I "$T/check.py" --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33" --quick
        $PY -I "$T/faults.py" --cli "$OUT/thumb2/lsf_cli_fault" --run "$QEMU -cpu cortex-m33"
    fi
fi
echo "== ALL PASS (final set)"
