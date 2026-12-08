#!/usr/bin/env bash
# The final-set app under Speculos (tests/emu/speculos_final.py): the test build over three emulator
# runs that share one NVM image (key generation interrupted by a restart; the key and the counter
# surviving a restart), the device build on that image (key refused), then the device build alone
# (a key from its random generator, signatures verified by tests/final/ref.py).
#
#   tests/emu/speculos_final.sh [test.elf [device.elf]]    # default: dist-final/leansphincs-final-{test,device}.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist-final/leansphincs-final-test.elf}")"
DEV_ELF="$(realpath "${2:-$ROOT/dist-final/leansphincs-final-device.elf}")"
RUN="${FINAL_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/final-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin speculos_final.json
T="$ROOT/tests/emu/speculos_final.py"
J="$RUN/speculos_final.json"
echo "test   $(sha256sum "$ELF" | cut -c1-16)...  device $(sha256sum "$DEV_ELF" | cut -c1-16)...  run directory $RUN"
SPECULOS_ARGS="--save-nvram" SPECULOS_LOG="$RUN/speculos-1.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 1 --json "$J"
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-2.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 2 --json "$J"
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-3.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 3 --json "$J"
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-4.log" "$ROOT/scripts/speculos-rootless.sh" run "$DEV_ELF" -- python "$T" --phase 4 --json "$J"
rm -f main_nvram.bin
SPECULOS_ARGS="" SPECULOS_LOG="$RUN/speculos-5.log" "$ROOT/scripts/speculos-rootless.sh" run "$DEV_ELF" -- python "$T" --device --json "$J"
echo "== ALL PASS (speculos_final); record: $J"
