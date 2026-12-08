#!/usr/bin/env bash
# Rehearsal of scripts/device-session.sh under Speculos (no device): the full session on the
# layout-3 test build (app 0.3.0), every question answered "ok", load.sh skipped. Checks that every
# step ran, the result file is complete and the summary printed.
#   tests/emu/device_session_rehearsal.sh [test elf]     # default dist/leansphincs-poc-test-layout3.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
A="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test-layout3.elf}")"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$TOP/env}/run/session-$$}"
mkdir -p "$RUN"; cd "$RUN"; rm -f "$RUN"/*.json "$RUN"/SESSION-STOPPED
S="$TOP/scripts/speculos-rootless.sh"
export DEVICE_SESSION_YES=1 DEVICE_SESSION_OUT="$RUN" DEVICE_SESSION_PY="${DEVICE_SESSION_PY:-${LEDGER_POC_ENV:-$TOP/env}/venv/bin/python}"
SPECULOS_LOG="$RUN/speculos-a.log" "$S" run "$A" -- sh -c 'DEVICE_SESSION_SPECULOS=$SPECULOS_APDU_PORT exec "$0" all' "$ROOT/scripts/device-session.sh" > "$RUN/session.log" 2>&1 || { tail -30 "$RUN/session.log"; echo "FAIL: session"; exit 1; }
python3 -I - "$RUN/test-layout3.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["meta"]["app_version"] == "0.3.0" and r["meta"]["info"]["params"]["secret_layout"] == 3, r["meta"]
assert set(r) >= {"M0", "M2", "M4", "M3", "M1"} and "stopped" not in r, sorted(r)
pv = r["M0"]["perm_variants"]
assert pv["refused"] == [] and all(pv[k]["result_checked"] for k in ("v2_reference", "state_global_0_mod_32")), pv
assert "probes" not in r["M0"] and r["M0"]["rows_refused"] == [], sorted(r["M0"])
assert r["M4"]["public_key_equals_vector"] and r["M4"]["power_cut"].startswith("none") and r["M4"]["n_apdus"] == 47, r["M4"]
assert r["M3"]["seconds"]["n"] == 50, r["M3"]["seconds"]
m1 = r["M1"]
assert m1["app_cap_permutations"] == 250000 and m1["probes"] and all(p["ok"] and p["permutations"] <= 250000 for p in m1["probes"]), m1
print(f"PASS  rehearsal: M0 (2 permutation rows, no refusal), M2, M4 (47 APDUs, the vector's key, no cut), "
      f"M3 (50 signatures), M1 ({len(m1['probes'])} probes, none above 250,000)")
PY
grep -q "== summary" "$RUN/session.log" && grep -q "M0 permutations" "$RUN/session.log" || { echo "FAIL: no summary"; exit 1; }
echo "== ALL PASS (device_session_rehearsal)"
