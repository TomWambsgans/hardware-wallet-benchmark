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
# The permutation (ledger-app/Makefile KECCAK_PERM): the default builds use 2, the second version
# (keccak_v2_thumb2.S), the one that ran on the device. Beside them, layout 3 with v3a
# (KECCAK_PERM=3, keccak_v3_thumb2.S: the rho rotations folded into operands; never run on a
# device) under the names leansphincs-poc-{test,device}-layout3-v3a.{apdu,elf}, for the device
# session that compares the two (DEVICE-SESSION.md). dist/BUILD-INFO.txt records the switches.
# None of these builds is loaded before scripts/APPROVED-APDU-SHA256 lists it (scripts/load.sh);
# builds awaiting the independent safety review are listed in scripts/APPROVED-PENDING-REVIEW.
# Secret layout 3 (SPEC 3.4: eight secrets per PRF call, another key for the same seed) is built
# beside the default layout 2 under the names leansphincs-poc-{test,device}-layout3.{apdu,elf}.
# The order: the v3a builds first, the default layout (2, second version) last.
for variant in 3-v3a 3 2; do
    layout="${variant%%-*}"
    case "$variant" in
        3-v3a) perm=3; sfx="-layout3-v3a" ;;
        3)     perm=2; sfx="-layout3" ;;
        2)     perm=2; sfx="" ;;
    esac
    for mode in test device; do   # device last
        if [ "$mode" = test ]; then t=1; else t=0; fi
        KECCAK_PERM=$perm LS_TEST_MODE=$t LS_NEVER_REUSE=0 LS_DEV_LAYOUT=$layout "$ROOT/scripts/build-rootless.sh"
        cp "$BIN/app.elf" "$OUT/leansphincs-poc-$mode$sfx.elf"
        cp "$BIN/app.apdu" "$OUT/leansphincs-poc-$mode$sfx.apdu"
        if [ -x "$ENVDIR/venv/bin/python" ]; then
            { "$ENVDIR/venv/bin/python" "$ROOT/scripts/elf-budget.py" "$OUT/leansphincs-poc-$mode$sfx.elf"
              "$ENVDIR/venv/bin/python" "$ROOT/scripts/stack-estimate.py"; } > "$OUT/budget-$mode$sfx.txt" 2>&1 || true
        fi
    done
done
{ echo "built $(date -u +%Y-%m-%dT%H:%MZ) by scripts/build-dist.sh, app version $(sed -n 's/^APPVERSION_[MNP] = //p' "$ROOT/ledger-app/Makefile" | paste -sd.)"
  echo "leansphincs-poc-{test,device}[-layout3]: KECCAK_PERM=2 (the second version, the device-proven permutation)"
  echo "leansphincs-poc-{test,device}-layout3-v3a: KECCAK_PERM=3 (v3a; never run on a device)"
  echo "test builds: BENCH 0 to 20, 32 to 35 (bench_perm.h); device-mode builds: BENCH 0 to 17; every count capped (APDU.md)"
  echo "Loaded only once listed in scripts/APPROVED-APDU-SHA256 (scripts/load.sh); see SAFETY.md."; } > "$OUT/BUILD-INFO.txt"
(cd "$OUT" && sha256sum leansphincs-poc-device.apdu leansphincs-poc-device.elf leansphincs-poc-test.apdu \
    leansphincs-poc-test.elf leansphincs-poc-device-layout3.apdu leansphincs-poc-device-layout3.elf \
    leansphincs-poc-test-layout3.apdu leansphincs-poc-test-layout3.elf \
    leansphincs-poc-device-layout3-v3a.apdu leansphincs-poc-device-layout3-v3a.elf \
    leansphincs-poc-test-layout3-v3a.apdu leansphincs-poc-test-layout3-v3a.elf > SHA256SUMS && cat SHA256SUMS)
