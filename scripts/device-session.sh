#!/usr/bin/env bash
# The 0.2.2 device session (DEVICE-SESSION.md): first the layout-3 TEST build with v3a, then the
# layout-3 TEST build with the second version (v2) for comparison. One Nano S+ on a THROWAWAY
# recovery phrase, plugged in directly, unlocked, auto-lock off. NOTHING here cuts the power.
#
#   scripts/device-session.sh          both parts, v3a first
#   scripts/device-session.sh v3a      part A only: load, first contact, M0, M2, M4, M3 (50), M1 (up to 32 s)
#   scripts/device-session.sh v2       part B only: load, first contact, M4, M3 (50)
#   scripts/device-session.sh summary  print the side-by-side summary of the result files
#
# STOP AT THE FIRST ERROR (device-safety review of 2026-11-12). set -Eeuo pipefail and an ERR trap;
# every command's exit is checked; host/poc_bench.py exits non-zero on any timeout (60 s), USB
# error or unexpected status word (only 6A86 "no such mode" is a recorded refusal in M0), and after
# each step this script also reads the result file (M0: no refused row, every permutation the caps
# price at 245 us measured at or under 245 us; M1: every probe answered; M2 / M3 / M4 complete).
# On any failure it prints "STOP at <step>: <why>", the instruction "do not retry; unplug, check
# the device screen, and report", writes $OUTD/SESSION-STOPPED, exits 1, and sends, loads and asks
# nothing more: part B (the second load) is never reached after a failure, and the script refuses
# to start again while SESSION-STOPPED exists. Between steps it asks for a typed "ok" after you
# have looked at the device. Anything abnormal (a USB error, a timeout, the Ledger logo, "Booting",
# a PIN prompt you did not expect, a frozen screen past the expected time): answer anything but
# "ok" and follow DEVICE-SESSION.md, "At the first abnormal sign". Results:
# results/session-0.2.2/{v3a-layout3,v2-layout3}.json and a log.
#
# scripts/load.sh loads only builds listed in scripts/APPROVED-APDU-SHA256: until the independent
# review has moved the 0.2.2 hashes there from scripts/APPROVED-PENDING-REVIEW, step 1 refuses.
#
# Rehearsal without a device (tests/emu/device_session_rehearsal.sh): DEVICE_SESSION_SPECULOS=<port>
# talks to Speculos instead of USB and skips scripts/load.sh; DEVICE_SESSION_YES=1 answers every
# question "ok". Neither is for a device session.
set -Eeuo pipefail
STEP="start-up"
trap 'stop "command failed (exit $?) at scripts/device-session.sh line $LINENO: $BASH_COMMAND"' ERR
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="${DEVICE_SESSION_PY:-$ROOT/.venv/bin/python}"   # DEVICE_SESSION_PY: the rehearsal only
OUTD="${DEVICE_SESSION_OUT:-$ROOT/results/session-0.2.2}"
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
    printf '\n>>> %s\n>>> Type ok to continue (anything else stops): ' "$1"
    if [ "${DEVICE_SESSION_YES:-}" = 1 ]; then echo "ok (DEVICE_SESSION_YES)"; return 0; fi
    read -r a || a=""
    [ "$a" = ok ] || stop "stopped by the operator before: $2"
}
first_contact() {  # first_contact <expected KECCAK_PERM>: the cheapest APDUs first, each checked
    STEP="first contact (KECCAK_PERM $1)"
    PYTHONPATH="$ROOT/host:$ROOT/tests/emu" "$PY" - "$1" "$EMU" <<'PY' || stop "first contact failed (the error is printed just above)"
import sys, time
from poc_app import PocApp
want = int(sys.argv[1])
if sys.argv[2]:
    from speculos_apdu import Speculos
    app = PocApp(Speculos(int(sys.argv[2])))
else:
    from ledger_hid import Ledger
    app = PocApp(Ledger())
info = app.info()
print(f"  INFO {info}")
assert info["version"] == "0.2.2", f"version {info['version']}: this is not the 0.2.2 build. Stop."
assert info["test_mode"], "not a test build. Stop."
assert info["key_status"] == 0, "a key is already there: the app was not freshly installed. Stop."
t = [app.nop() for _ in range(10)]
print(f"  10 NOPs, the slowest {max(t) * 1e3:.1f} ms")
perm = app.detect_perm()
print(f"  BENCH 34: KECCAK_PERM {perm} (2 second version, 3 v3a)")
assert perm == want, f"KECCAK_PERM {perm}, expected {want}: wrong build. Stop."
for mode, n, p2 in ((0, 100, 0), (32, 100, 0), (33, 100, 2), (33, 100, 3)):
    _, dt = app.bench(mode, n, p2)
    print(f"  BENCH {mode} P2 {p2}, {n} permutations: {dt:.3f} s")
    assert dt < 2 or sys.argv[2], "far slower than expected. Stop."
print("  first contact normal")
PY
}
bench() {  # bench <result name> <M list>: runs one step, then checks its result file
    local rc=0
    STEP="$2 ($1)"
    echo "== $(date +%H:%M:%S) host/poc_bench.py --only $2 --out $OUTD/$1.json"
    PYTHONPATH="$ROOT/tests/emu" "$PY" host/poc_bench.py --only "$2" --out "$OUTD/$1.json" ${SPEC_ARGS[@]+"${SPEC_ARGS[@]}"} || rc=$?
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
    from poc_bench_perm import CAP_PRICED_US
    pv, pr = x.get("perm_variants", {}), x.get("probes", {})
    if pv.get("refused") != [] or pr.get("refused") != []: bad(f"rows refused: {pv.get('refused')} {pr.get('refused')}")
    if len([k for k in pr if k != "refused"]) != 15: bad("not 15 probe rows")
    kp = r["meta"]["keccak_perm"]
    rows = [k for k, v in pv.items() if isinstance(v, dict) and (v.get("mode") == 33 or (v.get("mode") == 32 and kp >= 3))]
    if "v3a" not in rows: bad("no v3a row")
    for k in rows:
        us = pv[k].get("us_each")
        if us is None or not pv[k].get("result_checked"): bad(f"{k}: not measured or not checked")
        if us > CAP_PRICED_US:
            bad(f"{k} measured {us:.1f} us a permutation, above the {CAP_PRICED_US:g} us the app's caps assume: an APDU at the "
                f"cap would compute longer than 45 s, towards the 64 s proven only once. Nothing more may be sent")
    print(f"  CHECK M0: every row answered and checked; v3a {pv['v3a']['us_each']:.1f} us a permutation "
          f"(the caps assume at most {CAP_PRICED_US:g})")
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
    echo "== $(date) device session 0.2.2; log $LOG"
    (cd dist && sha256sum -c SHA256SUMS) || stop "dist/ does not match dist/SHA256SUMS"
    grep -q '^version: 0.2.2\|app version 0.2.2' dist/BUILD-INFO.txt || stop "dist/ is not the 0.2.2 build"
    ask "Device: THROWAWAY recovery phrase only, plugged in directly (no hub), unlocked, auto-lock off, Ledger Live closed, no old 'leanSPHINCS TEST' / 'leanSPHINCS PoC' app installed?" "loading anything"
}

part_v3a() {
    echo "== PART A: layout 3, v3a (dist/leansphincs-poc-test-layout3-v3a.apdu)"
    STEP="part A: scripts/load.sh test layout3-v3a"
    if [ -n "$EMU" ]; then echo "(rehearsal: scripts/load.sh test layout3-v3a skipped)"; else
    scripts/load.sh test layout3-v3a || stop "scripts/load.sh refused or failed"; fi
    ask "Does the device show 'leanSPHINCS TEST' open, 'TEST MODE / unsigned PoC', nothing else unusual?" "the first APDU"
    first_contact 3
    ask "First contact normal (above)? Next: M0, about 2 to 3 minutes of short APDUs." "M0"
    bench v3a-layout3 M0
    summary "$OUTD/v3a-layout3.json"
    ask "M0 normal, device responsive? Next: M2 (86 NVM writes, a few seconds)." "M2"
    bench v3a-layout3 M2
    ask "Next: M4, the key generation to its end, about 47 APDUs of about 2 s, NO power cut." "M4"
    bench v3a-layout3 M4
    ask "M4 ended with the vector's public key? Next: M3, 50 signatures (about 10 s each)." "M3"
    bench v3a-layout3 M3
    ask "M3 normal? Next: M1, single APDUs of 1, 2, 4, 8, 16 s, then the app's cap (about 26 s if v3a is as fast as modelled; at most 43 s)." "M1"
    bench v3a-layout3 M1
    summary "$OUTD/v3a-layout3.json"
}

part_v2() {
    echo "== PART B: layout 3, the second version (dist/leansphincs-poc-test-layout3.apdu); it replaces the v3a TEST app"
    STEP="part B: scripts/load.sh test layout3"
    if [ -n "$EMU" ]; then echo "(rehearsal: scripts/load.sh test layout3 skipped)"; else
    scripts/load.sh test layout3 || stop "scripts/load.sh refused or failed"; fi
    ask "Does the device show 'leanSPHINCS TEST' open, nothing unusual?" "the first APDU"
    first_contact 2
    ask "Next: M4, the key generation to its end, NO power cut." "M4"
    bench v2-layout3 M4
    ask "M4 ended with the vector's public key? Next: M3, 50 signatures." "M3"
    bench v2-layout3 M3
}

case "$PART" in
    all)     preflight; part_v3a; ask "Part A done. Go on with part B (the v2 build)?" "part B"; part_v2 ;;
    v3a)     preflight; part_v3a ;;
    v2)      preflight; part_v2 ;;
    summary) ;;
    *) echo "usage: $0 [all|v3a|v2|summary]" >&2; exit 2 ;;
esac
STEP="summary"
echo "== summary"
FILES=()
for f in "$OUTD"/v3a-layout3.json "$OUTD"/v2-layout3.json; do [ -f "$f" ] && FILES+=("$f"); done
if [ ${#FILES[@]} -gt 0 ]; then summary "${FILES[@]}"; else echo "no result file in $OUTD"; fi
echo "== done $(date). Afterwards: delete the app (DEVICE-SESSION.md, step 14), then restore the real phrase."
