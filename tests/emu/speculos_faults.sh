#!/usr/bin/env bash
# The fault countermeasures of the final-set app under Speculos (tests/emu/speculos_faults.py): the
# emulator's fault-injection build over two runs that share one NVM image (injected faults refused;
# the tags across a restart and across a power cut after a tag write), then the TEST build of dist/
# on that image with one tag record damaged (that top leaf refuses, others sign).
#
#   scripts/build.sh fault && scripts/build.sh     # the fault build (tests/emu/build/), then dist/ again
#   tests/emu/speculos_faults.sh [fault.elf [test.elf]]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FAULT_ELF="$(realpath "${1:-$ROOT/tests/emu/build/leansphincs-final-fault.elf}")"
ELF="$(realpath "${2:-$ROOT/dist/leansphincs-final-test.elf}")"
[ -f "$FAULT_ELF" ] || { echo "no $FAULT_ELF: run scripts/build.sh fault (then scripts/build.sh again)" >&2; exit 1; }
RUN="${FINAL_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/faults-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin speculos_faults.json
T="$ROOT/tests/emu/speculos_faults.py"
J="$RUN/speculos_faults.json"
echo "fault build $(sha256sum "$FAULT_ELF" | cut -c1-16)...  test build $(sha256sum "$ELF" | cut -c1-16)...  run directory $RUN"
SPECULOS_ARGS="--save-nvram" SPECULOS_LOG="$RUN/speculos-1.log" "$ROOT/scripts/speculos-rootless.sh" run "$FAULT_ELF" -- python "$T" --phase 1 --json "$J"
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-2.log" "$ROOT/scripts/speculos-rootless.sh" run "$FAULT_ELF" -- python "$T" --phase 2 --json "$J"
PYTHONPATH="$ROOT/tests/emu" "${LEDGER_POC_ENV:-$ROOT/env}/venv-speculos/bin/python" "$T" --damage "$RUN/main_nvram.bin" --json "$J"
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-3.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 3 --json "$J"
echo "== ALL PASS (speculos_faults); record: $J"
