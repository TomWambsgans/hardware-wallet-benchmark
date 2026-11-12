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
assert r["M4"]["resume"]["resumed_at_checkpoint"] and r["M4"]["public_key_equals_vector"] and r["M4"]["n_apdus"] == 51
assert r["M5"].get("unchanged_by_M1") is True, r["M5"]
# M0's per-path rows (BENCH 6 to 17, P2 = 1 the generic path): present, every response checked
# against the reference by poc_bench.py (an app that refuses those modes gives "absent").
p = r["M0"]["paths"]
assert "absent" not in p, p
assert sum(1 for v in p.values() if isinstance(v, dict) and "mode" in v) == 22 and p["ratios"], p
print("PASS  M0 paths: 22 BENCH rows (modes 6 to 17, fast and generic), responses equal to the reference")
assert all(s["verified"] and s["equals_reference"] and s["state_count_after"] in (1023, 1024) for s in r["M3"]["signatures"])
assert r["M5"]["verdict"].startswith("SURVIVED"), r["M5"]["verdict"]
assert not r["meta"]["measured"]
print("PASS  M4 resumed at its checkpoint (51 APDUs: 46 tree slices, 5 of the re-check), M3 signatures verified and equal to the reference, M5 verdict SURVIVED")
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
PYTHONPATH="$ROOT/tests/emu" "$VPY" "$ROOT/host/poc_bench.py" --speculos "$PORT" --out "$OUT2" --only M4 --m4-phase begin --m4-cut 3 > "$RUN/bench-mid-begin.log" 2>&1 &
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
m = json.load(open(sys.argv[1]))["M4"]
c, r = m["cut"], m["resume"]
assert m["power_cut"] == "during work" and c["answered_apdus_before"] >= 5 and "KEYGEN step" in c["during"], c
assert r["key_status_after_replug"] == 1 and r["cut_during_work"] and r["resumed_at_checkpoint"], r
assert r["checkpoint_next_rank"] >= c["last_answered_next_rank"] and m["public_key_equals_vector"] and not m["running"]
assert m["n_apdus"] >= 51, m["n_apdus"]
print(f"PASS  M4 with the emulator killed DURING slice {c['answered_apdus_before'] + 1}: {c['answered_apdus_before']} answered "
      f"slices were saved, the script exited cleanly, the app's checkpoint was {r['checkpoint_is']} "
      f"(kept leaf {r['checkpoint_next_rank']}), resume ended with the vector's key ({m['n_apdus']} answered APDUs)")
PY
echo "== ALL PASS (speculos_bench: the logic of host/poc_bench.py); record: $OUT (emulator times, not device times)"
