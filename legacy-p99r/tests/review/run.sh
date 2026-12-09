#!/bin/bash
# Regression tests from the two reviews (notes/ledger-poc/review-crypto.md, review-test.md;
# fixes in notes/ledger-poc/fixes.md). Each part prints PASS or FAIL; exit status 0 only if every
# attack is refused and every leak is gone.
#
#   tests/review/run.sh
#
# 1. review_attacks.c: the library in DEVICE mode (LS_TEST_MODE=0; secret layout REVIEW_LAYOUT, default 3,
#    the app builds' default since 0.3.0; REVIEW_LAYOUT=2 for layout 2) with the test-only
#    fault hooks: parts A (library), B0, B, C, D, E, F, G; then a control build with the wipes
#    compiled out (part G must then FAIL to find a clean stack, i.e. the test can see a secret).
# 2. review_a.py: part A against the device-mode APP under Speculos (dist/leansphincs-poc-device-layout3.elf):
#    the original host attack (step budget 1, GET_STATS). Skipped, loudly, without the ELF or env/.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
SRC=$ROOT/ledger-app/src/crypto
OUT=${REVIEW_BUILD_DIR:-/tmp/review-crypto}
CC=${CC:-cc}
LAYOUT=${REVIEW_LAYOUT:-3}
build() {  # build NAME EXTRA_DEFINES
    local dir=$OUT/$1 objs=()
    mkdir -p "$dir"
    $CC -O2 -I "$SRC" -c "$SRC/keccak.c" -o "$dir/keccak.o"; objs+=("$dir/keccak.o")
    for f in ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify; do
        $CC -std=c99 -O2 -Wall -Wextra -I "$SRC" -DLS_TEST_MODE=0 -DLS_FAULT_INJECT -DLS_DEV_LAYOUT=$LAYOUT $2 -c "$SRC/$f.c" -o "$dir/$f.o"; objs+=("$dir/$f.o")
    done
    $CC -std=c99 -O2 -Wall -Wextra -Wno-unused-function -I "$SRC" -DLS_TEST_MODE=0 -DLS_FAULT_INJECT -DLS_DEV_LAYOUT=$LAYOUT $2 \
        "$ROOT/tests/review/review_attacks.c" "${objs[@]}" -o "$dir/review_attacks"
}
build main ""
"$OUT/main/review_attacks"
echo "-- control: the same with ls_wipe and ls_stack_scrub compiled out"
build nowipe "-DLS_REVIEW_NO_WIPE"
("$OUT/nowipe/review_attacks" || true) | grep '^G' | tee "$OUT/nowipe/g.txt"
grep -q '^G(control) PASS' "$OUT/nowipe/g.txt" || { echo "FAIL: the control build did not see a secret on the dead stack"; exit 1; }
ELF=${REVIEW_DEVICE_ELF:-$ROOT/dist/leansphincs-poc-device-layout3.elf}
if [ -f "$ELF" ] && [ -x "${LEDGER_POC_ENV:-$TOP/env}/venv-speculos/bin/python" ]; then
    echo "-- part A against the device-mode app under Speculos ($ELF)"
    mkdir -p "$OUT/speculos" && cd "$OUT/speculos"
    SPECULOS_LOG="$OUT/speculos/review_a.log" "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$ROOT/tests/review/review_a.py"
else
    echo "SKIPPED: part A against the app: no $ELF or no Speculos environment (scripts/build-dist.sh, scripts/speculos-rootless.sh setup)"
fi
echo "== ALL PASS (tests/review)"
