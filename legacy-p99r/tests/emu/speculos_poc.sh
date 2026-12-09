#!/usr/bin/env bash
# The PoC app under Speculos against the known-answer vectors: three emulator runs that share
# one NVM image (key generation interrupted by a restart, then the key and the state surviving
# a restart). See tests/emu/speculos_poc.py.
#
#   tests/emu/speculos_poc.sh [test.elf [device.elf]]   # default: dist/leansphincs-poc-{test,device}-layout3.elf (scripts/build-dist.sh)
#
# Then a fourth run on the image with its state page overwritten with zeros (signing must be
# refused), and the device-mode build started on the test build's image (the key must not load).
#
# Output: PASS lines; the record (APDU and permutation counts per operation) in
# $POC_RUN_DIR/speculos_poc.json (default: env/run/poc-<pid>/). Speculos picks a free port.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test-layout3.elf}")"
DEV_ELF="${2:-$ROOT/dist/leansphincs-poc-device-layout3.elf}"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$TOP/env}/run/poc-$$}"
mkdir -p "$RUN"
cd "$RUN"   # Speculos writes main_nvram.bin to the current directory
rm -f main_nvram.bin speculos_poc.json
echo "app.elf $(sha256sum "$ELF" | cut -d' ' -f1); run directory $RUN"
T="$ROOT/tests/emu/speculos_poc.py"
SPECULOS_ARGS="--save-nvram" SPECULOS_LOG="$RUN/speculos-1.log" \
    "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 1 --json "$RUN/speculos_poc.json"
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
echo "      NVM image: $(stat -c %s main_nvram.bin) bytes, SHA-256 $(sha256sum main_nvram.bin | cut -c1-16)..."
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-2.log" \
    "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 2 --json "$RUN/speculos_poc.json"
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-3.log" \
    "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 3 --json "$RUN/speculos_poc.json"
cp main_nvram.bin main_nvram.good
# The state page (bytes 1,024..1,535 of the image) as zeros: what review R5 / F1 found accepted.
dd if=/dev/zero of=main_nvram.bin bs=1 seek=1024 count=512 conv=notrunc status=none
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-4.log" \
    "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 4 --json "$RUN/speculos_poc.json"
cp main_nvram.good main_nvram.bin
if [ -f "$DEV_ELF" ]; then
    SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-5.log" \
        "$TOP/scripts/speculos-rootless.sh" run "$(realpath "$DEV_ELF")" -- python "$ROOT/tests/emu/speculos_device.py" --foreign-key
else
    echo "SKIPPED: the device-mode build on the test build's NVM image: no $DEV_ELF"
fi
echo "== ALL PASS (speculos_poc); record: $RUN/speculos_poc.json"
