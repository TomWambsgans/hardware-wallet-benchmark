#!/usr/bin/env bash
# Builds the final-set app (ledger-app, app 0.4.0) into dist/, the way legacy-p99r/scripts/build-dist.sh
# builds the P99r app into legacy-p99r/dist/, with Ledger's pinned builder image and SDK (the same pins
# as legacy-p99r/scripts/build-rootless.sh; this script fetches them on first use):
#
#   dist/leansphincs-final-test.{apdu,elf}     TEST build, "leanSPHINCS final TEST": the measurements
#   dist/leansphincs-final-device.{apdu,elf}   DEVICE mode, "leanSPHINCS final"
#   dist/SHA256SUMS, dist/budget-*.txt, dist/BUILD-INFO.txt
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
mkdir -p "$OUT"
rm -f "$OUT"/leansphincs-final-*.apdu "$OUT"/leansphincs-final-*.elf "$OUT"/budget-*.txt
for mode in test device; do   # device last
    if [ "$mode" = test ]; then t=1; else t=0; fi
    rm -rf "$APP/glyphs" && mkdir -p "$APP/glyphs"
    "$ROOT/scripts/in-rootfs.sh" "$ENVDIR/builder" -b "$ROOT:/work" -b "$(readlink -f "$SDK_DIR"):/sdk" -w /work/ledger-app \
        -e BOLOS_SDK=/sdk -e TARGET=nanos2 -e LSF_TEST_MODE=$t -- \
        bash -c "set -o pipefail; make APP_DIR=/work clean >/dev/null 2>&1 && make APP_DIR=/work -j 2>&1 | grep -v 'No names found'"
    name="leansphincs-final-$mode"
    cp "$BIN/app.elf" "$OUT/$name.elf"
    cp "$BIN/app.apdu" "$OUT/$name.apdu"
    if [ -x "$ENVDIR/venv/bin/python" ]; then
        { "$ENVDIR/venv/bin/python" "$ROOT/scripts/elf-budget.py" "$OUT/$name.elf"
          "$ENVDIR/venv/bin/python" "$ROOT/scripts/stack-estimate.py" "$APP"; } > "$OUT/budget-$mode.txt" 2>&1 || true
    fi
done
{ echo "app version $(sed -n 's/^APPVERSION_[MNP] = //p' "$APP/Makefile" | paste -sd.), built by scripts/build.sh"
  echo "leanSphincs final set (lean-sphincs 3219d4a), KECCAK_PERM=2; no BENCH command"
  echo "NOT approved for loading until listed in scripts/APPROVED-SHA256 (scripts/load.sh); see legacy-p99r/SAFETY.md."; } > "$OUT/BUILD-INFO.txt"
(cd "$OUT" && sha256sum leansphincs-final-test.apdu leansphincs-final-test.elf \
    leansphincs-final-device.apdu leansphincs-final-device.elf > SHA256SUMS && cat SHA256SUMS)
