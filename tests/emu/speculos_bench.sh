#!/usr/bin/env bash
# The LOGIC of host/poc_bench.py (the device measurement script) against the app under Speculos:
# M0, M2, M4 begun, a restart of the emulator standing for the unplug, M4 resumed, M3 with a few
# signatures replayed by the reference, M5 before / after over a restart (verdict SURVIVED) and
# over a fresh NVM (verdict ERASED), M1 with two short probes.
# Every time in the JSON it writes is an emulator time on a host CPU: it tests the script, it
# measures nothing.
#
#   tests/emu/speculos_bench.sh [app.elf]     # record: $POC_RUN_DIR/poc_bench_speculos.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test.elf}")"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/bench-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin poc_bench_speculos.json
OUT="$RUN/poc_bench_speculos.json"
S="$ROOT/scripts/speculos-rootless.sh"
bench() { "$S" run "$ELF" -- sh -c 'exec python "$0" --speculos "$SPECULOS_APDU_PORT" --out "$1" "${@:2}"' "$ROOT/host/poc_bench.py" "$OUT" "$@"; }
SPECULOS_ARGS="--save-nvram" SPECULOS_LOG="$RUN/bench-1.log" bench --only M0,M2,M4 --m4-phase begin --m4-cut 12 --m4-idle-stop
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/bench-2.log" bench --only M4,M3,M5,M1 --m4-phase resume --sigs "${POC_BENCH_SIGS:-4}" --m5 before --m1-max-s 2
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/bench-3.log" bench --only M5 --m5 after
python3 -I - "$OUT" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
layout = r["meta"]["info"]["params"]["secret_layout"]
n_kg = {2: 51, 3: 47}[layout]   # key-generation APDUs: 46 + 5 (layout 2), 42 + 5 (layout 3; SPEC 5.4)
assert r["M4"]["resume"]["resumed_at_checkpoint"] and r["M4"]["public_key_equals_vector"] and r["M4"]["n_apdus"] == n_kg
assert r["M5"].get("unchanged_by_M1") is True, r["M5"]
# M0's per-path rows (BENCH 6 to 17, P2 = 1 the generic path): present, every response checked
# against the reference by poc_bench.py (an app that refuses those modes gives "absent").
p = r["M0"]["paths"]
assert "absent" not in p, p
assert sum(1 for v in p.values() if isinstance(v, dict) and "mode" in v) == 22 and p["ratios"], p
print("PASS  M0 paths: 22 BENCH rows (modes 6 to 17, fast and generic), responses equal to the reference")
L = r["M0"]["layouts"]   # BENCH 18 to 20: PRF8, FORS trees and WOTS+C keys with the secrets of layouts 1, 2, 3
assert "absent" not in L and sum(1 for x in L.values() if isinstance(x, dict) and x.get("result_checked")) == 7, L
print("PASS  M0 layouts: 7 BENCH rows (PRF8; a FORS tree and a WOTS+C key per secret layout), responses equal to the reference")
v = r["M0"]["perm_variants"]   # BENCH 32 to 34 (bench_perm.c): present in a test build, every answer checked
rows = sorted(k for k, row in v.items() if isinstance(row, dict) and "us_each" in row)
assert v["refused"] == [] and rows == ["base_v1", "signer_global_0_mod_32", "signer_stack", "v2_reference", "v3a", "v3b"] and all(v[k]["result_checked"] and v[k]["mode"] in (32, 33) for k in rows), v
pr = r["M0"]["probes"]         # BENCH 35: the timing probes
prow = [k for k, row in pr.items() if isinstance(row, dict) and "ns_per_instruction" in row]
assert pr["refused"] == [] and len(prow) == 15 and r["M0"]["rows_refused"] == [], pr
print(f"PASS  M0 perm_variants: 6 BENCH rows (modes 32 and 33), answers checked, the signer on {v['build']['signer_permutation']}; 15 probe rows (mode 35); no row refused")
assert all(s["verified"] and s["equals_reference"] and s["state_count_after"] in (1023, 1024) for s in r["M3"]["signatures"])
assert r["M5"]["verdict"].startswith("SURVIVED"), r["M5"]["verdict"]
assert not r["meta"]["measured"]
print(f"PASS  secret layout {layout}: M4 resumed at its checkpoint ({n_kg} APDUs: {n_kg - 5} tree slices, 5 of the re-check), M3 signatures verified and equal to the reference, M5 verdict SURVIVED")
PY
rm -f main_nvram.bin   # a fresh NVM: what a reinstall that erases the app's data would look like
SPECULOS_LOG="$RUN/bench-4.log" bench --only M5 --m5 after
python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1]))["M5"]["verdict"]; assert v.startswith("ERASED"), v; print("PASS  M5 verdict on a fresh NVM:", v)' "$OUT"
# M4 with the "power" cut DURING a slice (review-test F2): the emulator is SIGKILLed while
# poc_bench.py is stepping; the script must save what was answered and exit cleanly; after a
# restart on the same NVM image, --m4-phase resume must finish with the vector's key.
rm -f main_nvram.bin
OUT2="$RUN/poc_bench_midslice.json"; rm -f "$OUT2"
PORT=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
VPY="${LEDGER_POC_ENV:-$ROOT/env}/venv-speculos/bin/python"
QEMU="${LEDGER_POC_ENV:-$ROOT/env}/arch/root/usr/bin/qemu-arm-static"
start_emu() {  # start_emu ARGS...: a private Speculos on $PORT, pid in $EPID
    PATH="$(dirname "$QEMU"):$(dirname "$VPY"):$PATH" setsid "$(dirname "$VPY")/speculos" --model nanosp --display headless \
        --apdu-port "$PORT" --api-port 0 "$@" "$ELF" > "$RUN/bench-mid-$1.log" 2>&1 &
    EPID=$!
    for _ in $(seq 100); do python3 -I -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1',$PORT)))" && return 0; sleep 0.1; done
    echo "FAIL: Speculos did not start (see $RUN/bench-mid-$1.log)"; exit 1
}
start_emu --save-nvram
PYTHONPATH="$ROOT/tests/emu" "$VPY" "$ROOT/host/poc_bench.py" --speculos "$PORT" --out "$OUT2" --only M4 --power-cut --m4-phase begin --m4-cut 3 > "$RUN/bench-mid-begin.log" 2>&1 &
BPID=$!
# Wait until at least 5 slices are answered, then kill the emulator while the next one runs.
for _ in $(seq 600); do [ "$(grep -c '  M4 slice' "$RUN/bench-mid-begin.log" || true)" -ge 5 ] && break; sleep 0.05; done
kill -KILL -- "-$EPID" 2>/dev/null || kill -KILL "$EPID"
brc=0; wait "$BPID" || brc=$?
grep -q 'CUT POWER NOW' "$RUN/bench-mid-begin.log" || { echo "FAIL: no CUT POWER NOW banner"; exit 1; }
[ "$brc" = 0 ] || { echo "FAIL: poc_bench.py died on the cut (rc $brc; $RUN/bench-mid-begin.log)"; tail -5 "$RUN/bench-mid-begin.log"; exit 1; }
start_emu --load-nvram --save-nvram
PYTHONPATH="$ROOT/tests/emu" "$VPY" "$ROOT/host/poc_bench.py" --speculos "$PORT" --out "$OUT2" --only M4 --m4-phase resume > "$RUN/bench-mid-resume.log" 2>&1 || { echo "FAIL: resume after a mid-slice cut"; tail -5 "$RUN/bench-mid-resume.log"; kill -KILL -- "-$EPID" 2>/dev/null; exit 1; }
kill -KILL -- "-$EPID" 2>/dev/null || true
python3 -I - "$OUT2" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
m = doc["M4"]
c, r = m["cut"], m["resume"]
n_kg = {2: 51, 3: 47}[doc["meta"]["info"]["params"]["secret_layout"]]
# The kill may fall between a slice's checkpoint write and its answer: that slice is done, the
# resume starts one slice further and it is never answered: one answered APDU fewer.
past = r["checkpoint_is"].startswith("one slice past")
assert m["power_cut"] == "during work" and c["answered_apdus_before"] >= 5 and "KEYGEN step" in c["during"], c
assert r["key_status_after_replug"] == 1 and r["cut_during_work"] and r["resumed_at_checkpoint"], r
assert r["checkpoint_next_rank"] >= c["last_answered_next_rank"] and m["public_key_equals_vector"] and not m["running"]
assert m["n_apdus"] == n_kg - past, (m["n_apdus"], n_kg, r["checkpoint_is"])
print(f"PASS  M4 with the emulator killed DURING slice {c['answered_apdus_before'] + 1}: {c['answered_apdus_before']} answered "
      f"slices were saved, the script exited cleanly, the app's checkpoint was {r['checkpoint_is']} "
      f"(kept leaf {r['checkpoint_next_rank']}), resume ended with the vector's key ({m['n_apdus']} answered APDUs)")
PY
# The safety review's rules for the measurement script (2026-11-11): by default M4 asks for NO
# power cut and runs the key generation to its end; a cut is opt-in (--power-cut); M1's longest
# probe is 32 s and never above the app's cap (250,000 permutations; 183,673 in a v3 build); 64 s is refused.
rm -f main_nvram.bin
start_emu --save-nvram   # a fresh NVM
OUT3="$RUN/poc_bench_default.json"; rm -f "$OUT3"
PYTHONPATH="$ROOT/tests/emu" "$VPY" "$ROOT/host/poc_bench.py" --speculos "$PORT" --out "$OUT3" --only M4,M1 > "$RUN/bench-default.log" 2>&1 || { echo "FAIL: poc_bench.py --only M4,M1 (defaults)"; tail -5 "$RUN/bench-default.log"; kill -KILL -- "-$EPID" 2>/dev/null; exit 1; }
kill -KILL -- "-$EPID" 2>/dev/null || true
if grep -q 'CUT POWER NOW\|WITH A POWER CUT' "$RUN/bench-default.log"; then echo "FAIL: M4 asked for a power cut without --power-cut"; exit 1; fi
grep -q 'NO power cut is asked for' "$RUN/bench-default.log" || { echo "FAIL: M4 did not say that no cut is asked for"; exit 1; }
grep -q 'proven once' "$RUN/bench-default.log" || { echo "FAIL: M1 did not say that 64 s was proven once and is no longer probed"; exit 1; }
python3 -I - "$OUT3" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
n_kg = {2: 51, 3: 47}[r["meta"]["info"]["params"]["secret_layout"]]
m4, m1 = r["M4"], r["M1"]
assert m4["power_cut"].startswith("none") and m4["public_key_equals_vector"] and m4["n_apdus"] == n_kg and "cut" not in m4, m4
cap = 183673 if r["meta"]["keccak_perm"] >= 3 else 250000   # a v3 build prices its permutation at 3/2 (main.c PERM_COST)
assert m1["max_probe_s"] == 32 and m1["app_cap_permutations"] == cap and "2026-11-11" in m1["proven_once"], m1
assert all(p["ok"] and p["permutations"] <= cap and p["target_s"] <= 32 for p in m1["probes"]) and m1["probes"], m1
print(f"PASS  defaults: M4 ran the key generation to its end ({n_kg} APDUs, the vector's key) and asked for no power cut; "
      f"M1: {len(m1['probes'])} probes, the longest {max(p['target_s'] for p in m1['probes']):g} s of device time "
      f"({max(p['permutations'] for p in m1['probes']):,} permutations), none above the app's cap; 64 s: proven once, not probed")
PY
for bad in "--only M4 --m4-phase both" "--only M4 --m4-phase begin" "--only M1 --m1-max-s 64" "--only M1 --m1-max-s 33"; do
    # shellcheck disable=SC2086
    if PYTHONPATH="$ROOT/tests/emu" "$VPY" "$ROOT/host/poc_bench.py" --speculos 1 $bad > "$RUN/bench-refused.log" 2>&1; then
        echo "FAIL: poc_bench.py $bad was not refused"; exit 1
    fi
    grep -q 'opt-in\|proven once' "$RUN/bench-refused.log" || { echo "FAIL: poc_bench.py $bad: no explanation"; cat "$RUN/bench-refused.log"; exit 1; }
done
echo "PASS  poc_bench.py refuses, before it connects: --m4-phase both / begin without --power-cut, --m1-max-s above 32"
echo "== ALL PASS (speculos_bench: the logic of host/poc_bench.py); record: $OUT (emulator times, not device times)"
