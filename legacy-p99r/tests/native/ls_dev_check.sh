#!/bin/bash
# Native build and tests of the device signer library (ledger-app/src/crypto/ls_dev.c) against
# vectors/leansphincs-p99r/vectors.json and host/leansphincs_ref.py.
#
#   tests/native/ls_dev_check.sh             # every variant, about 1 min
#   LS_SANITIZE=0 ...                        # skip the AddressSanitizer / UBSan variant
#   LS_THUMB2=0 ...                          # skip the Cortex-M33 Thumb-2 build under qemu-arm
#   CC=clang ...                             # another compiler
#
# Variants (one ls_dev_cli each): main (layout 2, test mode), san (the same under ASan + UBSan),
# layout1 (-DLS_DEV_LAYOUT=1), never_reuse (-DLS_NEVER_REUSE=1), notest (LS_TEST_MODE off),
# thumb2 (the device's code path: Cortex-M33 Thumb-2 with keccak_thumb2.S, under qemu-arm; needs
# env/builder and env/arch as tests/native/ls_check_thumb2.sh does, skipped loudly without them).
# The reference needs pycryptodome (or runs its slow pure-Python Keccak).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
SRC=$ROOT/ledger-app/src/crypto
T=$ROOT/tests/native
OUT=${LS_BUILD_DIR:-$T/build-ls}
CC=${CC:-cc}
PY=${PYTHON:-python3}
STRICT="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wmissing-prototypes -Werror"
CORE="ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify ls_dev"
mkdir -p "$OUT"

# build NAME "DEFINES" "EXTRA FLAGS"  ->  $OUT/dev-NAME/ls_dev_cli
build() {
    local name=$1 defs="$2 ${LS_EXTRA_DEFS:-}" extra=$3 objs=()
    local dir=$OUT/dev-$name
    mkdir -p "$dir"
    $CC -O2 -Wall -Wextra $extra -I "$SRC" -c "$SRC/keccak.c" -o "$dir/keccak.o"
    objs+=("$dir/keccak.o")
    for f in $CORE; do
        $CC $STRICT $extra $defs -I "$SRC" -c "$SRC/$f.c" -o "$dir/$f.o"
        objs+=("$dir/$f.o")
    done
    $CC -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Werror $extra $defs -I "$SRC" "$T/ls_dev_cli.c" "${objs[@]}" -o "$dir/ls_dev_cli"
}

echo "== build ($CC)"
build main "-DLS_TEST_MODE=1 -DLS_FAULT_INJECT" ""
build layout1 "-DLS_TEST_MODE=1 -DLS_DEV_LAYOUT=1" ""
build layout3 "-DLS_TEST_MODE=1 -DLS_FAULT_INJECT -DLS_DEV_LAYOUT=3" ""
build never_reuse "-DLS_TEST_MODE=1 -DLS_NEVER_REUSE=1" ""
build notest "" ""

echo "== main: layout 2, test mode"
$PY "$T/ls_dev_check.py" --cli "$OUT/dev-main/ls_dev_cli" --variant main
echo "== layout 1 (one PRF per secret)"
$PY "$T/ls_dev_check.py" --cli "$OUT/dev-layout1/ls_dev_cli" --variant layout1
echo "== layout 3 (eight secrets per PRF call): the main tests on vectors_layout3.json"
$PY "$T/ls_dev_check.py" --cli "$OUT/dev-layout3/ls_dev_cli" --variant main --vectors "$ROOT/vectors/leansphincs-p99r/vectors_layout3.json"
echo "== never-reuse build"
$PY "$T/ls_dev_check.py" --cli "$OUT/dev-never_reuse/ls_dev_cli" --variant never_reuse
echo "== device-mode build (LS_TEST_MODE off)"
$PY "$T/ls_dev_check.py" --cli "$OUT/dev-notest/ls_dev_cli" --variant notest

if [ "${LS_SANITIZE:-1}" = 1 ]; then
    echo "== the main tests under AddressSanitizer and UBSan"
    build san "-DLS_TEST_MODE=1 -DLS_FAULT_INJECT" "-g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
    $PY "$T/ls_dev_check.py" --cli "$OUT/dev-san/ls_dev_cli" --variant san
    echo "== layout 3 under AddressSanitizer and UBSan"
    build san3 "-DLS_TEST_MODE=1 -DLS_FAULT_INJECT -DLS_DEV_LAYOUT=3" "-g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
    $PY "$T/ls_dev_check.py" --cli "$OUT/dev-san3/ls_dev_cli" --variant san --vectors "$ROOT/vectors/leansphincs-p99r/vectors_layout3.json"
fi

if [ "${LS_THUMB2:-1}" = 1 ]; then
    QEMU=${LS_QEMU_ARM:-${LEDGER_POC_ENV:-$TOP/env}/arch/root/usr/bin/qemu-arm-static}
    BUILDER=${LS_BUILDER_IMAGE:-${LEDGER_POC_ENV:-$TOP/env}/builder}
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
    else
        echo "== the device's code path: Cortex-M33 Thumb-2, assembly Keccak, under qemu-arm"
        mkdir -p "$OUT/dev-thumb2"
        cat > "$OUT/dev-thumb2/build.sh" <<'SH'
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/native
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
# The library as the device build sees it: no warning allowed; frame sizes for the notes.
for f in ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify ls_dev; do
    arm-none-eabi-gcc $ARCH $LS_EXTRA_DEFS -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -DLS_TEST_MODE=1 -DLS_FAULT_INJECT -I $S -c $S/$f.c -o /tmp/o/$f.o
done
echo "ls_dev.o, arm-none-eabi-gcc -Os (text data bss): $(arm-none-eabi-size /tmp/o/ls_dev.o | awk 'NR == 2 {print $1, $2, $3}')"
echo "largest stack frames of ls_dev.c, bytes (arm-none-eabi-gcc -Os):"
awk -F'\t' '{print "  " $2, $1}' /tmp/o/ls_dev.su | sort -k1,1 -rn | head -8
cp /tmp/o/*.su /work/ 2>/dev/null || true
CORE="$S/keccak.c $S/keccak_thumb2.S $S/keccak_v2_thumb2.S $S/ls_hash.c $S/ls_hash_fast.c $S/ls_wots.c $S/ls_fors.c $S/ls_merkle.c $S/ls_verify.c $S/ls_dev.c"
arm-none-eabi-gcc $ARCH $LS_EXTRA_DEFS -std=gnu99 -O2 -w --specs=rdimon.specs -DLS_TEST_MODE=1 -DLS_FAULT_INJECT -I $S -I $T $T/ls_dev_cli.c $CORE -o /work/ls_dev_cli
arm-none-eabi-gcc $ARCH $LS_EXTRA_DEFS -std=gnu99 -O2 -w --specs=rdimon.specs -DLS_TEST_MODE=1 -DLS_FAULT_INJECT -DLS_DEV_LAYOUT=3 -I $S -I $T $T/ls_dev_cli.c $CORE -o /work/ls_dev_cli_layout3
SH
        "$TOP/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT/dev-thumb2:/work" -e "LS_EXTRA_DEFS=${LS_EXTRA_DEFS:-}" -- sh /work/build.sh
        $PY "$T/ls_dev_check.py" --cli "$OUT/dev-thumb2/ls_dev_cli" --variant thumb2 --run "$QEMU -cpu cortex-m33"
        echo "== layout 3 on the device's code path (qemu-arm)"
        $PY "$T/ls_dev_check.py" --cli "$OUT/dev-thumb2/ls_dev_cli_layout3" --variant thumb2 --run "$QEMU -cpu cortex-m33" --vectors "$ROOT/vectors/leansphincs-p99r/vectors_layout3.json"
    fi
fi
echo "== ALL PASS (ls_dev)"
