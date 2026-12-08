#!/usr/bin/env bash
# BENCH mode 32 (the signer's permutation, state on the stack or in an aligned global; bench_perm.h)
# against the test build under Speculos, through host/poc_bench_perm.py: both rows run and are
# checked against Keccak-f^count(0). Then the refusals: every removed mode (33 to 63, mode 48 among
# them: each must answer 6A86 and leave the app running), a bad P2, a bad length; and the
# device-mode build, which must refuse mode 32 and modes 18 to 20 as well (it has modes 0 to 17).
# The times in the JSON are emulator times: this tests the mode and the script, it measures nothing.
#
#   tests/emu/speculos_perm.sh [test app.elf] [device app.elf]     # record: $POC_RUN_DIR/poc_perm_speculos.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test-layout3.elf}")"
DEV_ELF="${2:-$ROOT/dist/leansphincs-poc-device-layout3.elf}"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$TOP/env}/run/perm-$$}"
mkdir -p "$RUN"
cd "$RUN"
OUT="$RUN/poc_perm_speculos.json"; rm -f "$OUT"
S="$TOP/scripts/speculos-rootless.sh"
SPECULOS_LOG="$RUN/perm-1.log" "$S" run "$ELF" -- sh -c 'exec python "$0" --speculos "$SPECULOS_APDU_PORT" --out "$1" --count "${PERM_COUNT:-25}"' "$ROOT/host/poc_bench_perm.py" "$OUT"
python3 -I - "$OUT" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["perm_variants"]
assert "absent" not in r, r
perm = [k for k, v in r.items() if isinstance(v, dict) and "us_each" in v]
assert sorted(perm) == ["state_global_0_mod_32", "v2_reference"], perm
assert all(r[k]["result_checked"] and r[k]["mode"] == 32 and r[k]["p2"] in (0, 1) for k in perm)
assert not any("ram" in k or "probe" in k for k in r), list(r)
print(f"PASS  {len(perm)} permutation rows (mode 32, state on the stack and in a global) equal to Keccak-f^count(0); no other row exists")
PY
refusals() {  # refusals <elf> <label> <expect the modes: 1 present, 0 absent>
    SPECULOS_LOG="$RUN/perm-$2.log" "$S" run "$1" -- python - "$3" <<'PY'
import os, sys
from speculos_apdu import Speculos, ApduError
dev = Speculos(int(os.environ["SPECULOS_APDU_PORT"]))
present = sys.argv[1] == "1"
def sw(p1, p2, data=(1).to_bytes(4, "big")):
    try:
        dev.apdu(0xE0, 0x07, p1, p2, data, timeout_s=60)
        return 0x9000
    except ApduError as e:
        return e.sw
cases = [(32, 0, None), (32, 1, None)]
cases += [(m, p2, 0x6A86) for m in range(33, 64) for p2 in (0, 1)]          # the removed modes, 48 among them
cases += [(32, p2, 0x6A86) for p2 in range(2, 9)] + [(48, 7, 0x6A86), (50, 3, 0x6A86)]
for p1, p2, want in cases:
    want = (0x9000 if present else 0x6A86) if want is None else want
    got = sw(p1, p2)
    assert got == want, f"BENCH mode {p1} P2 {p2}: SW {got:04X}, expected {want:04X}"
assert sw(32, 0, b"\x00\x00\x01") == 0x6700
assert sw(1, 0) == 0x9000 and sw(17, 0) == 0x9000 and sw(21, 0) == 0x6A86 and sw(31, 0) == 0x6A86
for m, p2 in ((18, 0), (19, 0), (19, 2), (20, 0), (20, 2)):                # the layout rows: test build only
    assert sw(m, p2) == (0x9000 if present else 0x6A86), (m, p2)
assert sw(0, 0) == 0x9000                                                   # the app is still there
print(f"PASS  {len(cases)} mode / P2 cases: " + ("mode 32 with P2 0 and 1 answered, every other one 6A86 (modes 33 to 63: removed)" if present else "all refused (6A86): no mode 32 in a device-mode build") + "; a 3-byte count 6700; modes 1 and 17 answer, 21 and 31 are refused; modes 18 to 20 " + ("answer" if present else "are refused (a device-mode build has modes 0 to 17)"))
PY
}
refusals "$ELF" test 1
if [ -f "$DEV_ELF" ]; then
    refusals "$(realpath "$DEV_ELF")" device 0
else
    echo "SKIPPED: the device-mode build: no $DEV_ELF"
fi
echo "== ALL PASS (speculos_perm); record: $OUT (emulator times, not device times)"
