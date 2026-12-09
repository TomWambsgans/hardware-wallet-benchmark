#!/usr/bin/env python3
"""BENCH mode 32 of the TEST build (ledger-app/src/bench_perm.h, APDU.md): the signer's bare
Keccak-f[1600] (the second version, KECCAK_PERM 2) with its state on the stack (P2 = 0) or in an
aligned global (P2 = 1).

As a module (host/poc_bench.py, M0):

    rows = m0_perm_variants(app, rtt, count=2000)            # -> M0["perm_variants"]

By itself, on a device with the TEST app open (or --speculos PORT):

    .venv/bin/python host/poc_bench_perm.py [--count 2000] [--out results/poc-perm-nanosp-3.json]

Both rows are checked: each must answer the first 16 bytes of Keccak-f^count(0) in the device's
(bit-interleaved) representation. A row the app refuses with 6A86 ("no such mode": a device-mode
build) is NOT skipped silently: it says "refused" with the status word, and "refused" lists it.
ANY OTHER exception (a timeout, a USB / HID error, another status word) is re-raised: the script
stops there and sends nothing more (device-safety review of 2026-11-12, change 1). A row that
measures above CAP_LIMIT_US (180 us: 250,000 permutations, the app's cap, in 45 s) stops the
script too (change 5): the caps' 45 s bound on one APDU would not hold.

History (SAFETY.md, notes/ledger-poc/safety-rebuild.md, notes/ledger-poc/fold-0.3.0.md): the
builds of 2026-11-11 15:28 had other modes under the numbers 33 to 60 (mode 48 = the permutation
copied to RAM and run there made a Nano S+ wipe itself); app 0.2.2 had modes 33 to 35 for the
keccak-v3 comparison (v3 measured slower than the second version on 2026-11-12, then removed in
0.3.0). None of them exists in 0.3.0; this script sends nothing but mode 32 with P2 0 or 1.
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import statistics
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "host"))
TOP = REPO.parent  # the repository root: the shared host/ledger_hid.py and tests/emu/speculos_apdu.py
sys.path.append(str(TOP / "host"))
sys.path.append(str(TOP / "tests" / "emu"))

from poc_app import is_refusal  # noqa: E402

# name: (mode, P2, what the row says)
PERM_ROWS = {
    "v2_reference": (32, 0, "the signer's permutation (the second version), the state in the caller's stack frame "
                            "(device: 162.5 to 162.7 us on 2026-11-11, 162.5 us on 2026-11-12)"),
    "state_global_0_mod_32": (32, 1, "the same, the state in a global at 0 mod 32 (device, 2026-11-11: 159.5 us)"),
}
DECIDES = {name: row[-1] for name, row in PERM_ROWS.items()}
REFERENCE = "v2_reference"

_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
_M64 = (1 << 64) - 1


def _rc() -> list:
    out, lfsr = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if lfsr & 1:
                rc |= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ 0x71) & 0xFF if lfsr & 0x80 else lfsr << 1
        out.append(rc)
    return out


_RC = _rc()


def keccak_f(a: list) -> list:
    """Keccak-f[1600] on 25 lanes (lane x + 5 y)."""
    rot = lambda x, n: ((x << n) | (x >> (64 - n))) & _M64 if n else x  # noqa: E731
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(a[x + 5 * y], _RHO[x + 5 * y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + i - i % 5] & b[(i % 5 + 2) % 5 + i - i % 5]) for i in range(25)]
        a[0] ^= rc
    return a


_expected: dict = {}


def perm_expected(count: int) -> bytes:
    """First 16 bytes of Keccak-f^count(0) as the device holds it: each lane as the word of its even
    bits, then the word of its odd bits, little-endian words."""
    if count not in _expected:
        a = [0] * 25
        for _ in range(count):
            a = keccak_f(a)
        out = b""
        for lane in a[:2]:
            even = sum(((lane >> (2 * i)) & 1) << i for i in range(32))
            odd = sum(((lane >> (2 * i + 1)) & 1) << i for i in range(32))
            out += even.to_bytes(4, "little") + odd.to_bytes(4, "little")
        _expected[count] = out
    return _expected[count]


def _refusal(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"


# The app's caps price one permutation at 163 us (ledger-app/src/main.c bench_count_max; the step
# budget of 250,000 at 174 us). Every cap keeps one APDU under 45 s as long as one permutation takes
# at most 45 s / 250,000 = 180 us; the device measured 162.5 us.
CAP_LIMIT_US = 180.0


class CapAssumptionBroken(RuntimeError):
    """A permutation measured slower than the caps allow: stop, send nothing more."""


def check_cap_price(name: str, mode: int, us: float, limit_us: float = CAP_LIMIT_US):
    """Raises CapAssumptionBroken if a permutation row measured above `limit_us`."""
    if mode == 32 and us > limit_us:
        raise CapAssumptionBroken(
            f"M0 row {name} (BENCH {mode}) measured {us:.1f} us a permutation, above the {limit_us:g} us at which "
            f"the app's caps (250,000 permutations in one APDU) stay under 45 s. At this speed an APDU at the cap "
            f"would compute longer, towards the 64 s proven only once: STOP, send nothing more "
            f"(device-safety review of 2026-11-12, change 5)")


def m0_perm_variants(app, rtt: float, count: int = 2000, out: dict | None = None,
                     stop_above_us: float | None = None) -> dict:
    """Times both rows; returns {name: row, ..., "ratios": {...}, "refused": [...]}.
    A row the app refuses with 6A86 is recorded as {"mode", "p2", "refused": reason} and listed in
    "refused"; any other exception is re-raised (the rows measured so far are in `out` if given).
    stop_above_us (the session: CAP_LIMIT_US): raise CapAssumptionBroken as soon as a row measures
    above it, before the next row is sent."""
    out = {} if out is None else out
    refused = []
    want = perm_expected(count)
    for name, (mode, p2, what) in PERM_ROWS.items():
        try:
            app.bench(mode, 1, p2)                 # the mode exists (and the code is in the cache)
            resp, dt = app.bench(mode, count, p2)
        except Exception as e:
            if not is_refusal(e):                  # a timeout, a USB error, another SW: stop here
                print(f"  M0 perm {name:24s} FAILED ({_refusal(e)}): STOP", flush=True)
                raise
            out[name] = {"mode": mode, "p2": p2, "refused": _refusal(e), "decides": what}
            refused.append(name)
            print(f"  M0 perm {name:24s} REFUSED by the app ({_refusal(e)})")
            continue
        assert resp == want, f"BENCH {name} (mode {mode}, P2 {p2}): the device's result differs from the reference"
        us = (dt - rtt) / count * 1e6
        out[name] = {"mode": mode, "p2": p2, "count": count, "us_each": us, "result_checked": True, "decides": what}
        print(f"  M0 perm {name:24s} {us:8.2f} us", flush=True)
        if stop_above_us is not None:
            check_cap_price(name, mode, us, stop_above_us)
    ref = out.get(REFERENCE, {}).get("us_each")
    out["ratios"] = {name + "_over_reference": (row["us_each"] / ref if ref else None)
                     for name, row in out.items() if isinstance(row, dict) and "us_each" in row and name != REFERENCE}
    out["refused"] = refused
    if refused:
        print(f"  M0 perm: {len(refused)} row(s) REFUSED, not measured: {', '.join(refused)}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=None)
    ap.add_argument("--count", type=int, default=2000, help="permutations per row (default 2000)")
    ap.add_argument("--speculos", type=int, default=None, metavar="PORT", help="talk to Speculos (testing only)")
    args = ap.parse_args(argv)
    from poc_app import PocApp
    if args.speculos is not None:
        sys.path.insert(0, str(REPO / "tests" / "emu"))
        from speculos_apdu import Speculos
        dev, transport = Speculos(args.speculos), "speculos (emulator on a host CPU: the times are NOT device times)"
    else:
        from ledger_hid import Ledger
        dev, transport = Ledger(), "usb"
    app = PocApp(dev)
    rtt = statistics.median(app.nop() for _ in range(30))
    rows = m0_perm_variants(app, rtt, args.count, stop_above_us=CAP_LIMIT_US)
    record = {"meta": {"date": datetime.datetime.now().isoformat(timespec="seconds"), "transport": transport,
                       "round_trip_ms": rtt * 1e3, "measured": args.speculos is None},
              "perm_variants": rows}
    missing = rows["refused"]
    print("every row answered" if not missing else "NOT MEASURED (refused by the app): " + ", ".join(missing))
    if args.out:
        pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.out).write_text(json.dumps(record, indent=2) + "\n")
        print("wrote", args.out)
    return record


if __name__ == "__main__":
    main()
