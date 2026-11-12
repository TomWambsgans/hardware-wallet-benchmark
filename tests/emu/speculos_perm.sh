#!/usr/bin/env bash
# BENCH modes 32 to 35 (bench_perm.h) against the test build under Speculos, through
# host/poc_bench_perm.py: the six permutation rows (the signer's on the stack and in a global; the
# base's, the second version, v3a, v3b by number) run and are checked against Keccak-f^count(0); the
# build row; the 15 probe rows answer. Then the refusals: every mode that does not exist (36 to 63,
# the number 48 among them: each must answer 6A86 and leave the app running), a bad P2, a bad
# length; and the device-mode build, which must refuse modes 32 to 35 and 18 to 20 as well (it has
# modes 0 to 17). The times in the JSON are emulator times: this tests the modes and the script,
# it measures nothing.
#
#   tests/emu/speculos_perm.sh [test app.elf] [device app.elf]     # record: $POC_RUN_DIR/poc_perm_speculos.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test.elf}")"
DEV_ELF="${2:-$ROOT/dist/leansphincs-poc-device.elf}"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/perm-$$}"
mkdir -p "$RUN"
cd "$RUN"
OUT="$RUN/poc_perm_speculos.json"; rm -f "$OUT"
S="$ROOT/scripts/speculos-rootless.sh"
SPECULOS_LOG="$RUN/perm-1.log" "$S" run "$ELF" -- sh -c 'exec python "$0" --speculos "$SPECULOS_APDU_PORT" --out "$1" --count "${PERM_COUNT:-25}" --passes "${PROBE_PASSES:-2000}"' "$ROOT/host/poc_bench_perm.py" "$OUT"
python3 -I - "$OUT" <<'PY'
import json, sys
rec = json.load(open(sys.argv[1]))
r = rec["perm_variants"]
assert r["refused"] == [], r["refused"]
perm = [k for k, v in r.items() if isinstance(v, dict) and "us_each" in v]
assert sorted(perm) == ["base_v1", "signer_global_0_mod_32", "signer_stack", "v2_reference", "v3a", "v3b"], perm
assert all(r[k]["result_checked"] and r[k]["mode"] in (32, 33) for k in perm)
assert {(r[k]["mode"], r[k]["p2"]) for k in perm} == {(32, 0), (32, 1), (33, 1), (33, 2), (33, 3), (33, 4)}
b = r["build"]
assert b["keccak_perm"] in (1, 2, 3, 4) and b["probes"] == 15 and b["probe_instructions_per_pass"] == 192, b
p = rec["probes"]
rows = [k for k, v in p.items() if isinstance(v, dict) and "ns_per_instruction" in v]
assert p["refused"] == [] and len(rows) == 15 and all(p[k]["result_checked"] and p[k]["mode"] == 35 for k in rows), p
assert sorted(p[k]["p2"] for k in rows) == list(range(15))
assert not any("ram" in k for k in list(r) + list(p)), (list(r), list(p))
print(f"PASS  {len(perm)} permutation rows (modes 32 and 33) equal to Keccak-f^count(0); the build row "
      f"(KECCAK_PERM={b['keccak_perm']}, the signer runs on {b['signer_permutation']}); {len(rows)} probe rows answered; no row refused")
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
cases = [(32, 0, None), (32, 1, None)] + [(33, v, None) for v in (1, 2, 3, 4)] + [(34, 0, None)]
cases += [(35, p, None) for p in range(15)]                                 # the probes
cases += [(m, p2, 0x6A86) for m in range(36, 64) for p2 in (0, 1)]          # modes that do not exist, 48 among them
cases += [(32, p2, 0x6A86) for p2 in range(2, 9)] + [(48, 7, 0x6A86), (50, 3, 0x6A86)]
cases += [(33, 0, 0x6A86), (33, 5, 0x6A86), (33, 255, 0x6A86), (34, 1, 0x6A86), (35, 15, 0x6A86), (35, 255, 0x6A86)]
for p1, p2, want in cases:
    want = (0x9000 if present else 0x6A86) if want is None else want
    got = sw(p1, p2)
    assert got == want, f"BENCH mode {p1} P2 {p2}: SW {got:04X}, expected {want:04X}"
assert sw(32, 0, b"\x00\x00\x01") == 0x6700
if present:
    assert sw(35, 3, bytes(4)) == 0x9000                                    # zero passes: answered, the probe not entered
assert sw(1, 0) == 0x9000 and sw(17, 0) == 0x9000 and sw(21, 0) == 0x6A86 and sw(31, 0) == 0x6A86
for m, p2 in ((18, 0), (19, 0), (19, 2), (20, 0), (20, 2)):                # the layout rows: test build only
    assert sw(m, p2) == (0x9000 if present else 0x6A86), (m, p2)
assert sw(0, 0) == 0x9000                                                   # the app is still there
print(f"PASS  {len(cases)} mode / P2 cases: " + ("modes 32 (P2 0, 1), 33 (P2 1 to 4), 34 and 35 (P2 0 to 14) answered, every other one 6A86 (modes 36 to 63 do not exist)" if present else "all refused (6A86): no mode 32 to 35 in a device-mode build") + "; a 3-byte count 6700; modes 1 and 17 answer, 21 and 31 are refused; modes 18 to 20 " + ("answer" if present else "are refused (a device-mode build has modes 0 to 17)"))
PY
}
refusals "$ELF" test 1
if [ -f "$DEV_ELF" ]; then
    refusals "$(realpath "$DEV_ELF")" device 0
else
    echo "SKIPPED: the device-mode build: no $DEV_ELF"
fi
echo "== ALL PASS (speculos_perm); record: $OUT (emulator times, not device times)"
