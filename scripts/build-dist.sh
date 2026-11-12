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
for mode in test device; do   # device last
    if [ "$mode" = test ]; then t=1; else t=0; fi
    LS_TEST_MODE=$t LS_NEVER_REUSE=0 LS_DEV_LAYOUT=2 "$ROOT/scripts/build-rootless.sh"
    cp "$BIN/app.elf" "$OUT/leansphincs-poc-$mode.elf"
    cp "$BIN/app.apdu" "$OUT/leansphincs-poc-$mode.apdu"
    if [ -x "$ENVDIR/venv/bin/python" ]; then
        { "$ENVDIR/venv/bin/python" "$ROOT/scripts/elf-budget.py" "$OUT/leansphincs-poc-$mode.elf"
          "$ENVDIR/venv/bin/python" "$ROOT/scripts/stack-estimate.py"; } > "$OUT/budget-$mode.txt" 2>&1 || true
    fi
done
(cd "$OUT" && sha256sum leansphincs-poc-device.apdu leansphincs-poc-device.elf leansphincs-poc-test.apdu \
    leansphincs-poc-test.elf > SHA256SUMS && cat SHA256SUMS)
