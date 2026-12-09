#!/bin/bash
# The same tests on the DEVICE's code path: the core and the tests compiled for Cortex-M33
# Thumb-2 with the hand-written assembly Keccak (keccak_thumb2.S, bit-interleaved state), linked
# against newlib with semihosting and run under qemu-arm (user mode). Optional: it needs the
# toolchain agent's environment,
#   env/builder/rootfs   Ledger's builder image unpacked (arm-none-eabi-gcc, clang), run through
#                        scripts/in-rootfs.sh (user namespace, no Docker)
#   env/arch/root/usr/bin/qemu-arm-static
# and is skipped, loudly, without them. It writes only to $LS_BUILD_DIR (default
# tests/native/build-ls). This is an emulated CPU: it proves the code path, it times nothing.
#
#   tests/native/ls_check_thumb2.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
T=$ROOT/tests/native
OUT=${LS_BUILD_DIR:-$T/build-ls}
ORACLE=${LS_ORACLE_DIR:-/projects/leanSPHINCS/data/phase3/c-core-oracle}
QEMU=${LS_QEMU_ARM:-${LEDGER_POC_ENV:-$TOP/env}/arch/root/usr/bin/qemu-arm-static}
BUILDER=${LS_BUILDER_IMAGE:-${LEDGER_POC_ENV:-$TOP/env}/builder}
if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
    echo "SKIPPED: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
    exit 0
fi
mkdir -p "$OUT"

# Inside the image: the repository at /app (read), the build directory at /work.
cat > "$OUT/thumb2_build.sh" <<'SH'
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/native
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
# The core as the device build sees it: C99, no warning allowed; frame sizes for the notes.
for f in ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify; do
    arm-none-eabi-gcc $ARCH $LS_EXTRA_DEFS -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -I $S -c $S/$f.c -o /tmp/o/$f.o
    clang --target=armv8m.main-none-eabi -mcpu=cortex-m35p -mthumb $LS_EXTRA_DEFS -std=gnu99 -Oz -Wall -Wextra -Werror -fropi -frwpi \
        -isystem /usr/include/newlib -I $S -c $S/$f.c -o /tmp/o/$f.clang.o
done
echo "code size, arm-none-eabi-gcc -Os (text data bss):"
arm-none-eabi-size /tmp/o/ls_hash.o /tmp/o/ls_wots.o /tmp/o/ls_fors.o /tmp/o/ls_merkle.o /tmp/o/ls_verify.o | awk 'NR > 1 {printf "  %-12s %5d %3d %3d\n", $6, $1, $2, $3}' | sed 's|/tmp/o/||'
echo "largest stack frames, bytes (arm-none-eabi-gcc -Os):"
cat /tmp/o/ls_*.su | awk -F'\t' '{print "  " $2, $1}' | sort -k1,1 -rn | head -6
echo "libc symbols the core needs: $(arm-none-eabi-nm -u /tmp/o/ls_hash.o /tmp/o/ls_wots.o /tmp/o/ls_fors.o /tmp/o/ls_merkle.o /tmp/o/ls_verify.o | awk '$1 == "U" {print $2}' | sort -u | grep -v '^ls_\|^keccak\|^g_ls' | tr '\n' ' ')"
echo "clang, SDK-like target (armv8m.main, cortex-m35p, -Oz, -fropi -frwpi): compiled, no warning; needs: $(arm-none-eabi-nm -u /tmp/o/*.clang.o | awk '$1 == "U" {print $2}' | sort -u | grep -v '^ls_\|^keccak\|^g_ls' | tr '\n' ' ')"
# The tests, with the assembly Keccak.
CORE="$S/keccak.c $S/keccak_thumb2.S $S/keccak_v2_thumb2.S $S/ls_hash.c $S/ls_hash_fast.c $S/ls_wots.c $S/ls_fors.c $S/ls_merkle.c $S/ls_verify.c"
FLAGS="$ARCH $LS_EXTRA_DEFS -std=gnu99 -O2 -w --specs=rdimon.specs -I $S -I $T"
arm-none-eabi-gcc $FLAGS $T/ls_test_vectors.c $CORE -o /work/ls_test_p99r.thumb2.elf
arm-none-eabi-gcc $FLAGS -DLS_H=8 $T/ls_test_sign.c $CORE -o /work/ls_sign_h8.thumb2.elf
SH
echo "== build for Cortex-M33 Thumb-2 (assembly Keccak)"
"$TOP/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT:/work" -e "LS_EXTRA_DEFS=${LS_EXTRA_DEFS:-}" -- sh /work/thumb2_build.sh

run() { "$QEMU" -cpu cortex-m33 "$@"; }
echo "== (a) (b) (c) at P99r, Thumb-2 under qemu-arm"
cp "$T/ls_vectors/p99r.txt" "$OUT/p99r.txt"
(cd "$OUT" && run ./ls_test_p99r.thumb2.elf p99r.txt)
echo "== (d) sign at h = 8, Thumb-2 under qemu-arm, verify in Rust"
# newlib's semihosting start-up reads the command line into a short buffer: short relative names.
cp "$T/ls_vectors/h8.txt" "$OUT/h8.txt"
(cd "$OUT" && run ./ls_sign_h8.thumb2.elf h8.txt h8_thumb2_signatures.txt h8_thumb2_tampered.txt)
if [ -x "$ORACLE/bin/ls_oracle_h8" ]; then
    n=$(wc -l < "$OUT/h8_thumb2_signatures.txt")
    ok=$("$ORACLE/bin/ls_oracle_h8" verify < "$OUT/h8_thumb2_signatures.txt" | grep -c '^ok$' || true)
    bad=$("$ORACLE/bin/ls_oracle_h8" verify < "$OUT/h8_thumb2_tampered.txt" | grep -c '^err: ' || true)
    echo "(d) Rust verifier: $ok of $n Thumb-2 signatures accepted, $bad of $n tampered ones refused"
    [ "$ok" = "$n" ] && [ "$bad" = "$n" ] || { echo "FAIL: (d) Rust verifier"; exit 1; }
else
    echo "SKIPPED: (d) Rust side: no $ORACLE/bin/ls_oracle_h8"
fi
if [ -f "$OUT/h8_c_signatures.txt" ]; then
    cmp "$OUT/h8_c_signatures.txt" "$OUT/h8_thumb2_signatures.txt" && echo "(d) the Thumb-2 signatures are the native build's, byte for byte"
fi
echo "== ALL PASS (Thumb-2)"
