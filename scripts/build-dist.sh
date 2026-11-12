#!/usr/bin/env bash
# Builds the two apps into dist/ under distinct names, with a SHA-256 list:
#
#   dist/leansphincs-poc-device.{apdu,elf}   DEVICE mode (the default build), app name "leanSPHINCS PoC"
#   dist/leansphincs-poc-test.{apdu,elf}     TEST build (LS_TEST_MODE=1), app name "leanSPHINCS TEST"
#   dist/SHA256SUMS                          sha256sum -c dist/SHA256SUMS (from dist/)
#   dist/budget-{device,test}.txt            flash, NVM pages, globals, stack estimate of each
#
# scripts/load.sh device|test installs one of them by name. Nothing else should be loaded: the
# files under ledger-app/build are whatever was built last (after this script: the device build).
# Needs the environment of scripts/build-rootless.sh (first run downloads; see its header).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
OUT="$ROOT/dist"
BIN="$ROOT/ledger-app/build/nanos2/bin"
mkdir -p "$OUT"
# Secret layout 3 (SPEC 3.4: eight secrets per PRF call, another key for the same seed) is built
# beside the default layout 2 under the names leansphincs-poc-{test,device}-layout3.{apdu,elf}.
for layout in 3 2; do   # the default layout last
    if [ "$layout" = 2 ]; then sfx=""; else sfx="-layout$layout"; fi
    for mode in test device; do   # device last
        if [ "$mode" = test ]; then t=1; else t=0; fi
        LS_TEST_MODE=$t LS_NEVER_REUSE=0 LS_DEV_LAYOUT=$layout "$ROOT/scripts/build-rootless.sh"
        cp "$BIN/app.elf" "$OUT/leansphincs-poc-$mode$sfx.elf"
        cp "$BIN/app.apdu" "$OUT/leansphincs-poc-$mode$sfx.apdu"
        if [ -x "$ENVDIR/venv/bin/python" ]; then
            { "$ENVDIR/venv/bin/python" "$ROOT/scripts/elf-budget.py" "$OUT/leansphincs-poc-$mode$sfx.elf"
              "$ENVDIR/venv/bin/python" "$ROOT/scripts/stack-estimate.py"; } > "$OUT/budget-$mode$sfx.txt" 2>&1 || true
        fi
    done
done
(cd "$OUT" && sha256sum leansphincs-poc-device.apdu leansphincs-poc-device.elf leansphincs-poc-test.apdu \
    leansphincs-poc-test.elf leansphincs-poc-device-layout3.apdu leansphincs-poc-device-layout3.elf \
    leansphincs-poc-test-layout3.apdu leansphincs-poc-test-layout3.elf > SHA256SUMS && cat SHA256SUMS)
