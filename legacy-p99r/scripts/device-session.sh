#!/usr/bin/env bash
# A measurement session of app 0.3.0 (DEVICE-SESSION.md): the layout-3 TEST build
# (dist/leansphincs-poc-test-layout3.apdu: secret layout 3, the second version of the permutation,
# the configuration measured on 2026-11-12 as app 0.2.2). One Nano S+ on a THROWAWAY recovery
# phrase, plugged in directly, unlocked, auto-lock off. NOTHING here cuts the power.
#
#   scripts/device-session.sh          load, first contact, M0, M2, M4 (key generation, no cut), M3 (50), M1 (up to 32 s)
#   scripts/device-session.sh short    load, first contact, M4, M3 (50): the numbers of 2026-11-12 again
#   scripts/device-session.sh summary  print the summary of the result file
#
# STOP AT THE FIRST ERROR (device-safety review of 2026-11-12). set -Eeuo pipefail and an ERR trap;
# every command's exit is checked; host/poc_bench.py exits non-zero on any timeout (60 s), USB
# error or unexpected status word (only 6A86 "no such mode" is a recorded refusal in M0), and after
# each step this script also reads the result file (M0: no refused row, the bare permutation at or
# under 180 us, the speed the caps assume; M1: every probe answered; M2 / M3 / M4 complete). On
# any failure it prints "STOP at <step>: <why>", the instruction "do not retry; unplug, check the
# device screen, and report", writes $OUTD/SESSION-STOPPED, exits 1, and sends, loads and asks
# nothing more; it refuses to start again while SESSION-STOPPED exists.
#
# QUESTIONS. Before each step it asks a question about what the device shows. The answer that goes
# on is the word ok (yes is accepted too; upper or lower case, spaces ignored). Anything else stops
# the session: answer anything else if you see something abnormal (a USB error, a timeout, the
# Ledger logo, "Booting", a PIN prompt you did not expect, a frozen screen past the expected time)
# and follow DEVICE-SESSION.md, "At the first abnormal sign". scripts/load.sh asks its own
# question first ("ONLY a throwaway recovery phrase?": the word yes, or ok); if you do not answer
# yes there, nothing is sent and the session ends WITHOUT the SESSION-STOPPED mark: start again
# when ready. Results: results/session-0.3.0/test-layout3.json and a log.
#
# scripts/load.sh loads only builds listed in scripts/APPROVED-APDU-SHA256 (the two 0.3.0 layout-3
# builds; SAFETY.md).
#
# Rehearsal without a device (tests/emu/device_session_rehearsal.sh): DEVICE_SESSION_SPECULOS=<port>
# talks to Speculos instead of USB and skips scripts/load.sh; DEVICE_SESSION_YES=1 answers every
# question "ok". Neither is for a device session.
set -Eeuo pipefail
STEP="start-up"
trap 'stop "command failed (exit $?) at scripts/device-session.sh line $LINENO: $BASH_COMMAND"' ERR
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
cd "$ROOT"
PY="${DEVICE_SESSION_PY:-$TOP/.venv/bin/python}"   # DEVICE_SESSION_PY: the rehearsal only
OUTD="${DEVICE_SESSION_OUT:-$ROOT/results/session-0.3.0}"
mkdir -p "$OUTD"
if [ "${1:-all}" != summary ] && [ -e "$OUTD/SESSION-STOPPED" ]; then
    echo "REFUSED: an earlier session stopped ($OUTD/SESSION-STOPPED):"; cat "$OUTD/SESSION-STOPPED"
    echo "do not retry; unplug, check the device screen, and report (DEVICE-SESSION.md, 'At the first abnormal sign')."
    exit 1
fi
LOG="$OUTD/session-$(date +%Y%m%dT%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
PART="${1:-all}"
EMU="${DEVICE_SESSION_SPECULOS:-}"
SPEC_ARGS=()
[ -n "$EMU" ] && SPEC_ARGS=(--speculos "$EMU") && echo "!! REHEARSAL on Speculos port $EMU: no device, times are NOT device times"

stop() {
    trap - ERR
    set +e
    echo
    echo "################################################################################################"
    echo "STOP at $STEP: $*"
    echo "do not retry; unplug, check the device screen, and report"
    echo "Nothing more was sent to the device and nothing more will be loaded. Do not rerun this script."
    echo "DEVICE-SESSION.md, 'At the first abnormal sign'. Log: ${LOG:-none}"
    echo "################################################################################################"
    [ -n "${OUTD:-}" ] && [ -d "$OUTD" ] && printf '%s\nSTOP at %s: %s\nlog %s\n' "$(date)" "$STEP" "$*" "${LOG:-none}" >> "$OUTD/SESSION-STOPPED"
    exit 1
}
ask() {
    local a
    printf '\n>>> %s\n>>> Type the word ok and press Enter to continue (yes also works); anything else stops the session: ' "$1"
    if [ "${DEVICE_SESSION_YES:-}" = 1 ]; then echo "ok (DEVICE_SESSION_YES)"; return 0; fi
    read -r a || a=""
    a="$(printf '%s' "$a" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    case "$a" in
        ok|yes) ;;
        *) stop "stopped by the operator (answer \"$a\", not ok) before: $2" ;;
    esac
}
first_contact() {  # the cheapest APDUs first, each checked
    STEP="first contact"
    PYTHONPATH="$ROOT/host:$TOP/host:$ROOT/tests/emu:$TOP/tests/emu" "$PY" - "$EMU" <<'PY' || stop "first contact failed (the error is printed just above)"
import sys
from poc_app import APP_VERSION, PocApp
if sys.argv[1]:
    from speculos_apdu import Speculos
    app = PocApp(Speculos(int(sys.argv[1])))
else:
    from ledger_hid import Ledger
    app = PocApp(Ledger())
info = app.info()
print(f"  INFO {info}")
assert info["version"] == APP_VERSION, f"version {info['version']}: this is not the {APP_VERSION} build. Stop."
assert info["test_mode"], "not a test build. Stop."
assert info["params"]["secret_layout"] == 3, f"secret layout {info['params']['secret_layout']}, expected 3: wrong build. Stop."
assert info["key_status"] == 0, "a key is already there: the app was not freshly installed. Stop."
t = [app.nop() for _ in range(10)]
print(f"  10 NOPs, the slowest {max(t) * 1e3:.1f} ms")
for mode, n, p2 in ((0, 100, 0), (32, 100, 0), (32, 100, 1)):
    _, dt = app.bench(mode, n, p2)
    print(f"  BENCH {mode} P2 {p2}, {n} permutations: {dt:.3f} s")
    assert dt < 2 or sys.argv[1], "far slower than expected. Stop."
print("  first contact normal")
PY
}
bench() {  # bench <result name> <M list>: runs one step, then checks its result file
    local rc=0
    STEP="$2 ($1)"
    echo "== $(date +%H:%M:%S) host/poc_bench.py --only $2 --out $OUTD/$1.json"
    PYTHONPATH="$ROOT/tests/emu:$TOP/tests/emu" "$PY" host/poc_bench.py --only "$2" --out "$OUTD/$1.json" ${SPEC_ARGS[@]+"${SPEC_ARGS[@]}"} || rc=$?
    [ "$rc" = 0 ] || stop "host/poc_bench.py --only $2 exited with $rc (the error is printed just above)"
    check "$1" "$2"
}
check() {  # check <result name> <M>: the result file must show the step complete and normal
    local rc=0
    PYTHONPATH="$ROOT/host" "$PY" - "$OUTD/$1.json" "$2" <<'PY' || rc=$?
import json, sys
r, m = json.load(open(sys.argv[1])), sys.argv[2]
def bad(why):
    print(f"  CHECK {m}: {why}"); sys.exit(1)
if "stopped" in r: bad(f"the result file records a stop: {r['stopped']}")
if m not in r: bad("no result recorded")
x = r[m]
if m == "M0":
    from poc_bench_perm import CAP_LIMIT_US
    pv = x.get("perm_variants", {})
    if pv.get("refused") != []: bad(f"rows refused: {pv.get('refused')}")
    for k in ("v2_reference", "state_global_0_mod_32"):
        us = pv.get(k, {}).get("us_each")
        if us is None or not pv[k].get("result_checked"): bad(f"{k}: not measured or not checked")
        if us > CAP_LIMIT_US:
            bad(f"{k} measured {us:.1f} us a permutation, above the {CAP_LIMIT_US:g} us at which the app's caps stay under "
                f"45 s: an APDU at the cap would compute longer, towards the 64 s proven only once. Nothing more may be sent")
    print(f"  CHECK M0: every row answered and checked; the permutation {pv['v2_reference']['us_each']:.1f} us "
          f"(162.5 on 2026-11-12; the caps allow at most {CAP_LIMIT_US:g})")
elif m == "M1":
    p = x.get("probes", [])
    if not p or not all(q.get("ok") for q in p) or x.get("first_failure_target_s") is not None: bad(f"a probe failed: {p}")
    if any(q["permutations"] > x["app_cap_permutations"] for q in p): bad("a probe above the cap")
    print(f"  CHECK M1: {len(p)} probes, all answered, longest {x['longest_ok_s']:.1f} s")
elif m == "M2":
    if len([k for k in x if k.startswith("write_")]) != 3: bad(f"not 3 rows: {sorted(x)}")
    print("  CHECK M2: 3 rows")
elif m == "M4":
    if not (x.get("public_key_equals_vector") and str(x.get("power_cut", "")).startswith("none") and not x.get("running")):
        bad(f"key generation not complete or not the vector's key: running={x.get('running')} power_cut={x.get('power_cut')}")
    print(f"  CHECK M4: {x['n_apdus']} APDUs, the vector's public key, no cut")
elif m == "M3":
    if x.get("seconds", {}).get("n") != len(x.get("signatures", [])) or not x["signatures"]: bad("signatures missing")
    print(f"  CHECK M3: {x['seconds']['n']} signatures, each verified")
PY
    [ "$rc" = 0 ] || stop "the result of $2 in $OUTD/$1.json is not normal (CHECK line above)"
}
summary() {  # summary <files...>: prints only; a failure still stops (a broken result file is abnormal)
    "$PY" host/session_summary.py "$@" || stop "host/session_summary.py failed on $*"
}

preflight() {
    STEP="preflight"
    echo "== $(date) device session 0.3.0; log $LOG"
    (cd dist && sha256sum -c SHA256SUMS) || stop "dist/ does not match dist/SHA256SUMS"
    grep -q '^app version 0.3.0' dist/BUILD-INFO.txt || stop "dist/ is not the 0.3.0 build"
    ask "Device: THROWAWAY recovery phrase only, plugged in directly (no hub), unlocked, auto-lock off, Ledger Live closed, no old 'leanSPHINCS TEST' / 'leanSPHINCS PoC' app installed?" "loading anything"
}

load() {
    STEP="scripts/load.sh test"
    if [ -n "$EMU" ]; then echo "(rehearsal: scripts/load.sh test skipped)"; return 0; fi
    local rc=0
    scripts/load.sh test || rc=$?
    if [ "$rc" = 3 ]; then   # the operator did not answer yes: nothing was sent to the device
        trap - ERR
        echo "== not loaded: scripts/load.sh was not answered yes (the word it wants is yes, or ok). Nothing was sent to"
        echo "   the device; no SESSION-STOPPED mark. Start again when the device holds only a throwaway phrase."
        exit 3
    fi
    [ "$rc" = 0 ] || stop "scripts/load.sh refused or failed (exit $rc)"
}

run_full() {
    echo "== layout 3, the second version (dist/leansphincs-poc-test-layout3.apdu)"
    load
    ask "Does the device show 'leanSPHINCS TEST' open, 'TEST MODE / unsigned PoC', nothing else unusual?" "the first APDU"
    first_contact
    ask "First contact normal (above)? Next: M0, about 2 minutes of short APDUs." "M0"
    bench test-layout3 M0
    ask "M0 normal, device responsive? Next: M2 (86 NVM writes, a few seconds)." "M2"
    bench test-layout3 M2
    ask "Next: M4, the key generation to its end, about 47 APDUs of about 2 s (90.8 s on 2026-11-12), NO power cut." "M4"
    bench test-layout3 M4
    ask "M4 ended with the vector's public key? Next: M3, 50 signatures (11.3 s each on average on 2026-11-12)." "M3"
    bench test-layout3 M3
    ask "M3 normal? Next: M1, single APDUs of 1, 2, 4, 8, 16 s, then 32 s (about 197,000 permutations; the app's cap is 250,000)." "M1"
    bench test-layout3 M1
}

run_short() {
    echo "== layout 3, the second version (dist/leansphincs-poc-test-layout3.apdu): M4 and M3 only"
    load
    ask "Does the device show 'leanSPHINCS TEST' open, nothing unusual?" "the first APDU"
    first_contact
    ask "Next: M4, the key generation to its end, NO power cut." "M4"
    bench test-layout3 M4
    ask "M4 ended with the vector's public key? Next: M3, 50 signatures." "M3"
    bench test-layout3 M3
}

case "$PART" in
    all)     preflight; run_full ;;
    short)   preflight; run_short ;;
    summary) ;;
    *) echo "usage: $0 [all|short|summary]" >&2; exit 2 ;;
esac
STEP="summary"
echo "== summary"
if [ -f "$OUTD/test-layout3.json" ]; then summary "$OUTD/test-layout3.json"; else echo "no result file in $OUTD"; fi
echo "== done $(date). Afterwards: delete the app (DEVICE-SESSION.md, last step), then restore the real phrase."
