#!/usr/bin/env bash
# The final-set signer (ledger-app-final/src/crypto: lsf.c, lsf_dev.c) against the reference vectors
# (tests/final/vectors.json, from tests/final/ref.py = lean-sphincs evm/gen.py at 3219d4a):
#   native, -O2 with every warning an error            all keys, signatures, steps and resets, the store checks
#   native, AddressSanitizer + UBSan                   the same
#   native, LSF_LIFETIME=3                             the counter refuses the 4th signature, also after a reset
#   Cortex-M33 Thumb-2 with the assembly Keccak, under qemu-arm (needs env/builder and env/arch, as
#   tests/native/ls_dev_check.sh; skipped loudly without them)
#   LSF_THUMB2=0 tests/final/run.sh                    skip the qemu part
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
S="$ROOT/ledger-app-final/src/crypto"
T="$ROOT/tests/final"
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
S=/app/ledger-app-final/src/crypto; T=/app/tests/final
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
SH
        "$ROOT/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT/thumb2:/work" -- sh /work/build.sh
        $PY -I "$T/check.py" --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33" --quick
    fi
fi
echo "== ALL PASS (final set)"
