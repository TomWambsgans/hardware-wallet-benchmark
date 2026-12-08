#!/usr/bin/env bash
# Builds the apps (app 0.3.0) into dist/ under distinct names, with a SHA-256 list:
#
#   dist/leansphincs-poc-test-layout3.{apdu,elf}     TEST build, secret layout 3 (the default since 0.3.0),
#                                                    app name "leanSPHINCS TEST": the measurements
#   dist/leansphincs-poc-device-layout3.{apdu,elf}   DEVICE mode, secret layout 3, app name "leanSPHINCS PoC"
#   dist/leansphincs-poc-{test,device}-layout2.*     the same with secret layout 2 (the default of 0.1 to
#                                                    0.2.x; still built and tested, NOT approved for loading)
#   dist/SHA256SUMS                                  sha256sum -c dist/SHA256SUMS (from dist/)
#   dist/budget-{test,device}-layout{3,2}.txt        flash, NVM pages, globals, stack estimate of each
#   dist/BUILD-INFO.txt                              version and switches of the builds
#
# Every build uses the second version of the permutation (KECCAK_PERM=2, keccak_v2_thumb2.S), the
# only optimized one since 0.3.0. scripts/load.sh device|test [layout2] installs one of them by
# name, and only if scripts/APPROVED-APDU-SHA256 lists both of its files (SAFETY.md). The files
# under ledger-app/build are whatever was built last (after this script: device, layout 3).
# Needs the environment of scripts/build-rootless.sh (first run downloads; see its header).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ENVDIR="${LEDGER_POC_ENV:-$TOP/env}"
OUT="$ROOT/dist"
BIN="$ROOT/ledger-app/build/nanos2/bin"
mkdir -p "$OUT"
# Builds of other versions or names left in dist/ would be mistaken for these: remove them.
rm -f "$OUT"/leansphincs-poc-*.apdu "$OUT"/leansphincs-poc-*.elf "$OUT"/budget-*.txt
for layout in 2 3; do   # the default layout last
    for mode in test device; do   # device last
        if [ "$mode" = test ]; then t=1; else t=0; fi
        KECCAK_PERM=2 LS_TEST_MODE=$t LS_NEVER_REUSE=0 LS_DEV_LAYOUT=$layout "$ROOT/scripts/build-rootless.sh"
        name="leansphincs-poc-$mode-layout$layout"
        cp "$BIN/app.elf" "$OUT/$name.elf"
        cp "$BIN/app.apdu" "$OUT/$name.apdu"
        if [ -x "$ENVDIR/venv/bin/python" ]; then
            { "$ENVDIR/venv/bin/python" "$TOP/scripts/elf-budget.py" "$OUT/$name.elf"
              "$ENVDIR/venv/bin/python" "$TOP/scripts/stack-estimate.py" "$ROOT/ledger-app"; } > "$OUT/budget-$mode-layout$layout.txt" 2>&1 || true
        fi
    done
done
{ echo "app version $(sed -n 's/^APPVERSION_[MNP] = //p' "$ROOT/ledger-app/Makefile" | paste -sd.), built by scripts/build-dist.sh"
  echo "leansphincs-poc-{test,device}-layout3: secret layout 3 (the default), KECCAK_PERM=2 (the second version, device-proven)"
  echo "leansphincs-poc-{test,device}-layout2: secret layout 2, KECCAK_PERM=2; built and tested, not approved for loading"
  echo "test builds: BENCH 0 to 20 and 32 (bench_perm.h); device-mode builds: BENCH 0 to 17; every count capped (APDU.md)"
  echo "Loaded only once listed in scripts/APPROVED-APDU-SHA256 (scripts/load.sh); see SAFETY.md."; } > "$OUT/BUILD-INFO.txt"
(cd "$OUT" && sha256sum leansphincs-poc-test-layout3.apdu leansphincs-poc-test-layout3.elf \
    leansphincs-poc-device-layout3.apdu leansphincs-poc-device-layout3.elf \
    leansphincs-poc-test-layout2.apdu leansphincs-poc-test-layout2.elf \
    leansphincs-poc-device-layout2.apdu leansphincs-poc-device-layout2.elf > SHA256SUMS && cat SHA256SUMS)
