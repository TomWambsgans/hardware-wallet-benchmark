#!/usr/bin/env bash
# Builds the final-set app (ledger-app, app 0.5.0: with the fault countermeasures) into dist/, the way legacy-p99r/scripts/build-dist.sh
# builds the P99r app into legacy-p99r/dist/, with Ledger's pinned builder image and SDK (the same pins
# as legacy-p99r/scripts/build-rootless.sh; this script fetches them on first use):
#
#   dist/leansphincs-final-test.{apdu,elf}     TEST build, "leanSPHINCS final TEST": the measurements
#   dist/leansphincs-final-device.{apdu,elf}   DEVICE mode, "leanSPHINCS final"
#   dist/SHA256SUMS, dist/budget-*.txt, dist/BUILD-INFO.txt
#
#   scripts/build.sh fault   builds instead the emulator's fault-injection build (the test build plus
#                            APDU 0B, app name "leanSPHINCS final FAULT") into tests/emu/build/, for
#                            tests/emu/speculos_faults.sh. It is never put in dist/, and this script
#                            fails if a build of dist/ contains the injector.
#
# NOT approved for loading: scripts/load.sh loads a build only once its hashes are listed in
# scripts/APPROVED-SHA256, which the user fills after review (legacy-p99r/SAFETY.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
IMAGE_REPO="ledgerhq/ledger-app-builder/ledger-app-builder-lite"
IMAGE_DIGEST="sha256:442b6fa0407e243333a1be723f6d817c775ac78db198b56f63b833acf0930160"
SDK_COMMIT="d56084c98523794c7920ca5c5b55a703381ba680"  # ledger-secure-sdk, branch API_LEVEL_26
SDK_DIR="$ROOT/.sdk"
APP="$ROOT/ledger-app"
OUT="$ROOT/dist"
BIN="$APP/build/nanos2/bin"

"$ROOT/scripts/oci-pull.sh" "$IMAGE_REPO" "$IMAGE_DIGEST" "$ENVDIR/builder"
if [ "$(git -C "$SDK_DIR" rev-parse HEAD 2>/dev/null)" != "$SDK_COMMIT" ]; then
    rm -rf "$SDK_DIR"
    git init -q "$SDK_DIR"
    git -C "$SDK_DIR" fetch -q --depth 1 https://github.com/LedgerHQ/ledger-secure-sdk.git "$SDK_COMMIT"
    git -C "$SDK_DIR" checkout -q FETCH_HEAD
fi
# One build of the app: build_one <LSF_TEST_MODE> <LSF_FAULT_HOOK>, into $BIN.
build_one() {
    rm -rf "$APP/glyphs" && mkdir -p "$APP/glyphs"
    "$ROOT/scripts/in-rootfs.sh" "$ENVDIR/builder" -b "$ROOT:/work" -b "$(readlink -f "$SDK_DIR"):/sdk" -w /work/ledger-app \
        -e BOLOS_SDK=/sdk -e TARGET=nanos2 -e LSF_TEST_MODE="$1" -e LSF_FAULT_HOOK="$2" -- \
        bash -c "set -o pipefail; make APP_DIR=/work clean >/dev/null 2>&1 && make APP_DIR=/work -j 2>&1 | grep -v 'No names found'"
}

if [ "${1:-}" = fault ]; then
    FOUT="$ROOT/tests/emu/build"
    mkdir -p "$FOUT"
    build_one 1 1
    cp "$BIN/app.elf" "$FOUT/leansphincs-final-fault.elf"
    grep -qa g_lsf_fault "$FOUT/leansphincs-final-fault.elf" || { echo "the fault build has no injector?" >&2; exit 1; }
    echo "fault-injection build (emulator only, not for a device): $FOUT/leansphincs-final-fault.elf"
    echo "ledger-app/build now holds that build: run scripts/build.sh again before anything reads it."
    exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [fault]" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/leansphincs-final-*.apdu "$OUT"/leansphincs-final-*.elf "$OUT"/budget-*.txt
for mode in test device; do   # device last
    if [ "$mode" = test ]; then t=1; else t=0; fi
    build_one "$t" 0
    name="leansphincs-final-$mode"
    cp "$BIN/app.elf" "$OUT/$name.elf"
    cp "$BIN/app.apdu" "$OUT/$name.apdu"
    # The fault injector of the countermeasure tests must not be in a build of dist/.
    if grep -qa g_lsf_fault "$OUT/$name.elf"; then
        echo "FAIL: $OUT/$name.elf contains the test fault injector (g_lsf_fault)" >&2; exit 1
    fi
    if [ -x "$ENVDIR/venv/bin/python" ]; then
        # Relative paths, so that the budget files do not depend on where the repository is.
        (cd "$ROOT" && { "$ENVDIR/venv/bin/python" scripts/elf-budget.py "dist/$name.elf"
          "$ENVDIR/venv/bin/python" scripts/stack-estimate.py ledger-app; }) > "$OUT/budget-$mode.txt" 2>&1 || true
    fi
done
{ echo "app version $(sed -n 's/^APPVERSION_[MNP] = //p' "$APP/Makefile" | paste -sd.), built by scripts/build.sh"
  echo "leanSphincs final set (lean-sphincs 3219d4a), KECCAK_PERM=2; no BENCH command"
  echo "fault countermeasures (src/crypto/lsf_dev.h): top tags, double middle, double bottom, double FORS, counter re-check: all on; no fault injector"
  echo "NOT approved for loading until listed in scripts/APPROVED-SHA256 (scripts/load.sh); see legacy-p99r/SAFETY.md."; } > "$OUT/BUILD-INFO.txt"
(cd "$OUT" && sha256sum leansphincs-final-test.apdu leansphincs-final-test.elf \
    leansphincs-final-device.apdu leansphincs-final-device.elf > SHA256SUMS && cat SHA256SUMS)
