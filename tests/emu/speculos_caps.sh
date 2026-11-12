#!/usr/bin/env bash
# The app's caps on one APDU (ledger-app/src/main.c; safety review of 2026-11-11, findings F1 and
# F2), on the built apps under Speculos:
#
#   - test build: a KEYGEN or SIGN step with a budget above 250,000 permutations (166,000 in a
#     build whose signer runs v3, KECCAK_PERM 3 or 4) is refused with B008 and does nothing (the
#     operation stays where it was); the cap itself is accepted;
#   - both builds: for EVERY BENCH mode and P2 of the build, a count above the mode's cap is refused
#     with B008 (cap + 1, 2^31, 2^32 - 1) and the cap itself is answered; mode 4 (NVM writes):
#     64 / 64 / 8 writes answered, 65 / 65 / 9 refused;
#   - the host's table (host/poc_app.py bench_count_max) equals the firmware's at every boundary;
#   - device-mode build: a step takes no budget at all (6700), modes 18 to 20 and 32 to 35 stay
#     6A86 whatever the count.
# The build's KECCAK_PERM is read from the test build (BENCH 34) and used for both builds: the
# device-mode build must be of the same permutation (its boundaries are checked exactly).
# Times here are emulator times; the caps are computed from the device's measured costs.
#
#   tests/emu/speculos_caps.sh [test app.elf] [device app.elf]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-test.elf}")"
DEV_ELF="$(realpath "${2:-$ROOT/dist/leansphincs-poc-device.elf}")"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/caps-$$}"
mkdir -p "$RUN"
cd "$RUN"
S="$ROOT/scripts/speculos-rootless.sh"
caps() {  # caps <elf> <test|device>
    SPECULOS_LOG="$RUN/caps-$2.log" "$S" run "$1" -- python - "$2" "$ROOT" "$RUN/perm" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[2], "host"))
from speculos_apdu import Speculos, ApduError
import poc_app
from poc_app import bench_count_max as _bcm, step_budget_max, SW_OVER_CAP
TEST = sys.argv[1] == "test"
dev = Speculos(int(os.environ["SPECULOS_APDU_PORT"]))
if TEST:   # the build's permutation: BENCH 34 (no computation), byte 0
    PERM = dev.apdu(0xE0, 7, 34, 0, bytes(4))[0]
    open(sys.argv[3], "w").write(str(PERM))
else:      # the test build's, read just before
    PERM = int(open(sys.argv[3]).read())
STEP_BUDGET_MAX = step_budget_max(PERM)
def bench_count_max(m, p2=0): return _bcm(m, p2, PERM)
print(f"KECCAK_PERM {PERM}: step budget cap {STEP_BUDGET_MAX:,}, mode 0 cap {bench_count_max(0):,}")
def ap(ins, p1=0, p2=0, data=b"", t=600):
    try:
        return 0x9000, dev.apdu(0xE0, ins, p1, p2, data, timeout_s=t)
    except ApduError as e:
        return e.sw, e.data
def u32(n): return n.to_bytes(4, "big")
def info():
    sw, b = ap(1); assert sw == 0x9000
    return {"key_status": b[19], "flags": b[26], "next_rank": int.from_bytes(b[27:29], "big")}
n = 0
def ok(what, cond, detail=""):
    global n
    n += 1
    if not cond:
        print(f"FAIL  {what} {detail}"); sys.exit(1)

# ---- BENCH: every mode and P2 of this build ----
p2s = {4: range(3), 19: range(3), 20: range(3), 1: range(2), 2: range(2), 3: range(2), 8: range(2), 10: range(2),
       11: range(2), 12: range(2), 13: range(2), 14: range(2), 32: range(2), 33: range(1, 5), 35: range(15)}
modes = list(range(0, 21 if TEST else 18)) + ([32, 33, 34, 35] if TEST else [])
rows, slowest = 0, (0, None)
for m in modes:
    for p2 in p2s.get(m, range(1)):
        cap = bench_count_max(m, p2)
        for over in (cap + 1, cap + 1000, 0x80000000, 0xFFFFFFFF):
            t0 = time.time()
            sw, d = ap(7, m, p2, u32(over))
            ok(f"BENCH mode {m} P2 {p2} count {over}", sw == SW_OVER_CAP and d == b"" and time.time() - t0 < 5, f"SW {sw:04X}")
        t0 = time.time()
        sw, d = ap(7, m, p2, u32(cap))
        dt = time.time() - t0
        ok(f"BENCH mode {m} P2 {p2} at its cap {cap}", sw == 0x9000 and len(d) == (32 if m == 5 else 16), f"SW {sw:04X}")
        if m == 4:
            ok("mode 4 returns the count", int.from_bytes(d[:4], "big") == cap)
        if dt > slowest[0]:
            slowest = (dt, (m, p2, cap))
        rows += 1
ok("mode 4 caps", (bench_count_max(4, 0), bench_count_max(4, 1), bench_count_max(4, 2)) == (64, 64, 8))
if PERM >= 3:   # the signer's permutation priced at 3/2 of 163 us: 45 s / 245 us
    ok("the bare permutation's cap (v3 build)", bench_count_max(0) == 183673 and bench_count_max(32) == 183673 and bench_count_max(5) == 37190)
else:
    ok("the bare permutation's cap", bench_count_max(0) == 250000 and bench_count_max(32) == 250000 and bench_count_max(5) == 37190)
ok("modes 33 / 35 caps (any build)", _bcm(33, 1, 2) == _bcm(33, 1, 3) == 183673 and _bcm(35, 0, 2) == _bcm(35, 0, 3) == 250000)
absent = ([18, 19, 20, 32, 33, 34, 35] if not TEST else []) + [21, 31, 36, 48, 63]
for m in absent:                      # no such mode: 6A86 whatever the count, not B008
    for c in (1, 0xFFFFFFFF):
        sw, _ = ap(7, m, 0, u32(c))
        ok(f"BENCH mode {m} (absent) count {c}", sw == 0x6A86, f"SW {sw:04X}")
ok("NOP after the BENCH refusals", ap(8)[0] == 0x9000)
print(f"PASS  BENCH: {rows} mode / P2 rows of the {sys.argv[1]} build: cap + 1, cap + 1000, 2^31 and 2^32 - 1 refused with B008 "
      f"in under 5 s each, the cap itself answered (slowest: mode {slowest[1][0]} P2 {slowest[1][1]} count {slowest[1][2]:,}, "
      f"{slowest[0]:.1f} s of emulator time); mode 4: 64 / 64 / 8 writes answered, one more refused; "
      f"{len(absent)} absent modes stay 6A86 with any count")

# ---- step budgets ----
if TEST:
    seed = bytes(range(32))
    sw, b = ap(2, 0, 0, seed + u32(0)); ok("KEYGEN begin", sw == 0x9000 and b[0] == 1, f"SW {sw:04X}")
    before = info()
    for bud in (STEP_BUDGET_MAX + 1, 420000, 0x7FFFFFFF, 0xFFFFFFFF):
        sw, d = ap(2, 1, 0, u32(bud))
        ok(f"KEYGEN step with budget {bud}", sw == SW_OVER_CAP and d == b"", f"SW {sw:04X}")
    ok("the refused KEYGEN steps did nothing", info() == before, str(info()))
    sw, b = ap(2, 1, 0, u32(STEP_BUDGET_MAX))
    perms = int.from_bytes(b[3:7], "big")
    ok("KEYGEN step at the cap", sw == 0x9000 and 0 < perms <= STEP_BUDGET_MAX + 3071, f"SW {sw:04X} perms {perms}")
    steps = 1
    while b[0] == 1:
        sw, b = ap(2, 1, 0, u32(STEP_BUDGET_MAX)); steps += 1
        ok("KEYGEN step", sw == 0x9000 and int.from_bytes(b[3:7], "big") <= STEP_BUDGET_MAX + 3071)
    ok("key ready", info()["key_status"] == 2)
    sw, b = ap(4, 0, 0, bytes(32) + bytes(range(32))); ok("SIGN begin", sw == 0x9000 and b[0] == 1, f"SW {sw:04X}")
    before = info()
    for bud in (STEP_BUDGET_MAX + 1, 420000, 0x7FFFFFFF, 0xFFFFFFFF):
        sw, d = ap(4, 1, 0, u32(bud))
        ok(f"SIGN step with budget {bud}", sw == SW_OVER_CAP and d == b"", f"SW {sw:04X}")
    ok("the refused SIGN steps did nothing (the signature is still in progress)", info() == before and before["flags"] & 0x10)
    ssteps = 0
    while b[0] == 1:
        sw, b = ap(4, 1, 0, u32(STEP_BUDGET_MAX)); ssteps += 1
        ok("SIGN step at the cap", sw == 0x9000 and int.from_bytes(b[2:6], "big") <= STEP_BUDGET_MAX + 3071, f"SW {sw:04X}")
    ok("signature ready", info()["flags"] & 0x20 and ap(5, 0)[0] == 0x9000)
    ok("a zero budget is 6700 as before", ap(4, 1, 0, u32(0))[0] in (0x6700,) and ap(2, 1, 0, u32(0))[0] == 0x6700)
    try:
        a = poc_app.PocApp(dev); a.keccak_perm = PERM
        a.keygen_step(STEP_BUDGET_MAX + 1); ok("host refuses to send", False)
    except ValueError:
        ok("host/poc_app.py refuses to send a budget above the cap", True)
    try:
        a = poc_app.PocApp(dev); ok("PocApp.detect_perm", a.detect_perm() == PERM)
        a.bench(0, bench_count_max(0) + 1); ok("host refuses to send", False)
    except ValueError:
        ok("host/poc_app.py refuses to send a count above the cap", True)
    print(f"PASS  step budget (test build): {STEP_BUDGET_MAX + 1:,}, 420,000, 2^31 - 1 and 2^32 - 1 refused with B008 for KEYGEN and "
          f"SIGN, nothing done (INFO unchanged); {STEP_BUDGET_MAX:,} accepted: key generation in {steps} steps of at most "
          f"{STEP_BUDGET_MAX:,} + one unit, the signature in {ssteps}; host/poc_app.py does not send either")
else:
    sw, b = ap(2, 0, 0); ok("KEYGEN begin (device RNG)", sw == 0x9000 and b[0] == 1, f"SW {sw:04X}")
    for bud in (1, 11600, STEP_BUDGET_MAX, STEP_BUDGET_MAX + 1, 0xFFFFFFFF):
        ok(f"device build: KEYGEN step with budget {bud}", ap(2, 1, 0, u32(bud))[0] == 0x6700)
        ok(f"device build: SIGN step with budget {bud}", ap(4, 1, 0, u32(bud))[0] == 0x6700)
    ok("RESET", ap(0x0A, 0, 0, b"RESET")[0] == 0x9000)
    print(f"PASS  device-mode build: a step takes no budget at all (6700 for 1, 11,600, {STEP_BUDGET_MAX:,}, {STEP_BUDGET_MAX + 1:,}, 2^32 - 1)")
ok("NOP at the end", ap(8)[0] == 0x9000)
print(f"PASS  {n} checks ({sys.argv[1]} build, KECCAK_PERM {PERM})")
PY
}
caps "$ELF" test
caps "$DEV_ELF" device
echo "== ALL PASS (speculos_caps)"
