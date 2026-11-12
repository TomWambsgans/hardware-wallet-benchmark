#!/usr/bin/env bash
# Rehearsal of scripts/device-session.sh under Speculos (no device): part A on the layout-3 v3a
# test build, part B on the layout-3 v2 test build, each in its own emulator (part B replaces the
# app on a device, which erases its storage: a fresh emulator is the same), every question
# answered "ok", load.sh skipped. Checks that every step ran and the summary printed.
#   tests/emu/device_session_rehearsal.sh [v3a test elf] [v2 test elf]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
A="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test-layout3-v3a.elf}")"
B="$(realpath "${2:-$ROOT/dist/leansphincs-poc-test-layout3.elf}")"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/session-$$}"
mkdir -p "$RUN"; cd "$RUN"; rm -f "$RUN"/*.json
S="$ROOT/scripts/speculos-rootless.sh"
export DEVICE_SESSION_YES=1 DEVICE_SESSION_OUT="$RUN" DEVICE_SESSION_PY="${DEVICE_SESSION_PY:-${LEDGER_POC_ENV:-$ROOT/env}/venv/bin/python}"
SPECULOS_LOG="$RUN/speculos-a.log" "$S" run "$A" -- sh -c 'DEVICE_SESSION_SPECULOS=$SPECULOS_APDU_PORT exec "$0" v3a' "$ROOT/scripts/device-session.sh" > "$RUN/part-a.log" 2>&1 || { tail -30 "$RUN/part-a.log"; echo "FAIL: part A"; exit 1; }
SPECULOS_LOG="$RUN/speculos-b.log" "$S" run "$B" -- sh -c 'DEVICE_SESSION_SPECULOS=$SPECULOS_APDU_PORT exec "$0" v2' "$ROOT/scripts/device-session.sh" > "$RUN/part-b.log" 2>&1 || { tail -30 "$RUN/part-b.log"; echo "FAIL: part B"; exit 1; }
python3 -I - "$RUN/v3a-layout3.json" "$RUN/v2-layout3.json" <<'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:])
assert a["meta"]["keccak_perm"] == 3 and b["meta"]["keccak_perm"] == 2, (a["meta"]["keccak_perm"], b["meta"]["keccak_perm"])
assert set(a) >= {"M0", "M2", "M4", "M3", "M1"} and set(b) >= {"M4", "M3"} and "M0" not in b, (sorted(a), sorted(b))
pv = a["M0"]["perm_variants"]
assert pv["refused"] == [] and all(pv[k]["result_checked"] for k in ("v2_reference", "v3a", "v3b")), pv["refused"]
assert a["M0"]["probes"]["refused"] == [] and len([k for k in a["M0"]["probes"] if k != "refused"]) == 15
for r in (a, b):
    assert r["M4"]["public_key_equals_vector"] and r["M4"]["power_cut"].startswith("none") and r["M4"]["n_apdus"] == 47, r["M4"]
    assert r["M3"]["seconds"]["n"] == 50, r["M3"]["seconds"]
m1 = a["M1"]
assert m1["app_cap_permutations"] == 183673 and all(p["ok"] and p["permutations"] <= 183673 for p in m1["probes"]), m1
print(f"PASS  rehearsal: part A (v3a) M0 with {len(pv) - 3} permutation rows and 15 probes, M2, M4 (47 APDUs, the vector's key, "
      f"no cut), M3 (50 signatures), M1 ({len(m1['probes'])} probes, none above 183,673); part B (v2) M4, M3 (50)")
PY
grep -q "== summary" "$RUN/part-a.log" && grep -q "M0 permutations" "$RUN/part-a.log" || { echo "FAIL: no summary"; exit 1; }
echo "== ALL PASS (device_session_rehearsal)"
