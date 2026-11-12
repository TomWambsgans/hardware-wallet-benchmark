#!/usr/bin/env python3
"""BENCH modes 32 to 35 of the TEST build (ledger-app/src/bench_perm.h, APDU.md): the bare
Keccak-f[1600] permutations and the timing probes of the v3 work (notes/ledger-poc/keccak-v3.md).

    mode 32, P2 0 / 1   the SIGNER's permutation (what the build's KECCAK_PERM selects), the state on
                        the stack / in an aligned global
    mode 33, P2 1..4    one permutation by number: 1 the base's, 2 the second version (the reference
                        of the device run of 2026-11-11: 162.5 us), 3 v3a, 4 v3b
    mode 34             the build's switches (which permutation the signer's paths run on)
    mode 35, P2 0..14   timing probes: 192 register-only instructions a pass (PROBE_ROWS)

As a module (host/poc_bench.py, M0):

    rows = m0_perm_variants(app, rtt, count=2000)            # -> M0["perm_variants"]
    rows = m0_probes(app, rtt)                               # -> M0["probes"]

By itself, on a device with the TEST app open (or --speculos PORT):

    .venv/bin/python host/poc_bench_perm.py [--count 2000] [--out results/poc-perm-v3-nanosp.json]

Every permutation row is checked: it must answer the first 16 bytes of Keccak-f^count(0) as plain
bit-interleaved words. A mode the app refuses with 6A86 ("no such mode": an older test build has
mode 32 only; a device-mode build none) is NOT skipped silently: its row says "refused" with the
status word, and the summary at the end lists every refused row. ANY OTHER exception (a timeout,
a USB / HID error, another status word) is re-raised: the script stops there and sends nothing
more (device-safety review of 2026-11-12, change 1). A row priced by the app's caps at 245 us a
permutation (mode 33, and mode 32 in a v3 build) that measures above 245 us stops the script too
(change 5): the caps' 45 s bound on one APDU would not hold.

History (SAFETY.md, notes/ledger-poc/safety-rebuild.md): the builds of 2026-11-11 15:28 had other
modes under the numbers 33 to 60 (other permutation codes, moved stacks, cycle-model probes, and
mode 48 = the permutation copied to RAM and run there). Mode 48 made a Nano S+ (firmware 1.6.1)
wipe itself. All of them are gone; numbers 33 to 35 now mean what is written above, and this
script sends nothing else. Do not run it against one of the withdrawn builds.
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

from poc_app import is_refusal  # noqa: E402

# name: (mode, P2, what the row says)
PERM_ROWS = {
    "signer_stack": (32, 0, "the signer's permutation (the build's KECCAK_PERM, see `build`), the state in the "
                            "caller's stack frame: what every prepared hash path pays per permutation"),
    "signer_global_0_mod_32": (32, 1, "the same, the state in a global at 0 mod 32 (first run, second version: 159.5 "
                                      "against 162.5 us on the stack)"),
    "base_v1": (33, 1, "the base app's permutation (keccak_thumb2.S, 416 instructions a round)"),
    "v2_reference": (33, 2, "the second version (keccak_v2_thumb2.S, 414 instructions a round, 47 standalone ror): "
                            "THE REFERENCE, 162.5 to 162.7 us in the first run"),
    "v3a": (33, 3, "v3a: 363 instructions a round, no standalone ror, 181 rotated operands of which 32 rotate the "
                   "register the previous instruction wrote and 11 one written two earlier. Model: 143.3 us if "
                   "rotated operands are free, 155.5 if +1 cycle after a producer one instruction earlier, 212.6 if +1 always"),
    "v3b": (33, 4, "v3b: 367 instructions a round, no rotated operand written by an ALU instruction less than 3 "
                   "instructions earlier (the only case the first run measured). Model: 144.8 us unless every rotated "
                   "operand costs a cycle (214.5). v3b < v3a => a penalty for close producers exists; v3a < v3b by 1 % => none"),
}
DECIDES = {name: row[-1] for name, row in PERM_ROWS.items()}
REFERENCE = "v2_reference"

# name: (P2, what the row decides). The order is the firmware's (crypto/keccak_v3_probes.h).
PROBE_N = 192
PROBE_ROWS = {
    "eor_plain": (0, "the unit: a plain 32-bit eor whose operand the previous instruction wrote"),
    "eor_ror_d1": (1, "eor, ror operand written by the previous instruction (v3a: 32 a round, v3b: none). Over the unit = that penalty"),
    "eor_ror_d2": (2, "eor, ror operand written 2 instructions earlier (v3a: 10 a round, v3b: none)"),
    "eor_ror_d3": (3, "eor, ror operand written 3 instructions earlier: must repeat the first run's probe 51 (1.00)"),
    "bic_ror_d1": (4, "bic, ror operand written by the previous instruction (neither variant has one)"),
    "bic_ror_d2": (5, "bic, ror operand written 2 instructions earlier (v3a: 1 a round)"),
    "bic_ror_d3": (6, "bic, ror operand written 3 instructions earlier (both variants: 2 a round, 43 at 4 or more)"),
    "eor_lsl_d1": (7, "eor, lsl operand written by the previous instruction: against eor_ror_d1, lsl versus ror"),
    "ldr_eor_ror_d1": (8, "a load used at once as a ror operand: over ldr_eor_d1 = what the rotation adds to the load-use stall (neither variant has one)"),
    "ldr_eor_d1": (9, "the unit of the row above: loads used at once by plain eors (first run: 1.47)"),
    "ldr_eor_ror_d2": (10, "loads used as ror operands 2 instructions later (v3a: 35 a round, v3b: 2)"),
    "ldr_eor_d2": (11, "the unit of the row above and below: the same loads, plain eors (first run: 1.00)"),
    "ldr_eor_ror_d3": (12, "loads used as ror operands 3 instructions later (theta's parities; v3a: 35 a round, v3b: 72)"),
    "chi_a": (13, "v3a's chi pair in isolation: bic with a ror operand, then eor rotating the bic's result"),
    "chi_b": (14, "v3b's chi pair: bic with a ror operand, then eor rotating a register written 8 instructions earlier"),
}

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


# The caps of every test build price BENCH 33 (each P2) at 245 us a permutation, and a v3 build
# (KECCAK_PERM 3, 4) prices its signer's permutation (BENCH 0, 32, the step budget) at 3/2 of the
# second version's 163 us = 245 us (ledger-app/src/main.c PERM_COST; poc_app.bench_count_max). The
# caps bound one APDU to 45 s ONLY if the permutation is not slower than that.
CAP_PRICED_US = 245.0


class CapAssumptionBroken(RuntimeError):
    """A permutation measured slower than the caps assume: stop, send nothing more."""


def check_cap_price(name: str, mode: int, us: float, keccak_perm: int, limit_us: float = CAP_PRICED_US):
    """Raises CapAssumptionBroken if a row the caps price at `limit_us` measured above it."""
    priced = mode == 33 or (mode == 32 and keccak_perm >= 3)
    if priced and us > limit_us:
        raise CapAssumptionBroken(
            f"M0 row {name} (BENCH {mode}) measured {us:.1f} us a permutation, above the {limit_us:g} us the app's "
            f"caps assume (3/2 of the second version's 163 us). At this speed an APDU at the cap would compute "
            f"longer than the 45 s bound, towards the 64 s proven only once: STOP, send nothing more "
            f"(device-safety review of 2026-11-12, change 5)")


def m0_build(app) -> dict:
    """BENCH 34: which permutation and switches the app was built with."""
    try:
        resp, _ = app.bench(34, 0)
    except Exception as e:
        if not is_refusal(e):   # only 6A86 (no such mode) is a refusal; anything else stops the script
            raise
        return {"mode": 34, "refused": _refusal(e)}
    return {"mode": 34, "keccak_perm": resp[0], "hash_fast": resp[1], "secret_layout": resp[2], "kept_filter": resp[3],
            "probes": resp[4], "probe_instructions_per_pass": int.from_bytes(resp[5:7], "big"),
            "signer_permutation": {1: "base_v1", 2: "v2_reference", 3: "v3a", 4: "v3b"}.get(resp[0], "?")}


def m0_perm_variants(app, rtt: float, count: int = 2000, out: dict | None = None,
                     stop_above_us: float | None = None) -> dict:
    """Times every permutation row; returns {"build": ..., name: row, ..., "ratios": {...}, "refused": [...]}.
    A row the app refuses with 6A86 is recorded as {"mode", "p2", "refused": reason} and listed in
    "refused"; any other exception is re-raised (the rows measured so far are in `out` if given).
    stop_above_us (the session: CAP_PRICED_US): raise CapAssumptionBroken as soon as a row the caps
    price at 245 us measures above it, before the next row is sent."""
    out = {} if out is None else out
    out["build"] = m0_build(app)
    refused = ["build"] if "refused" in out["build"] else []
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
            check_cap_price(name, mode, us, getattr(app, "keccak_perm", 2), stop_above_us)
    ref = out.get(REFERENCE, {}).get("us_each")
    out["ratios"] = {name + "_over_reference": (row["us_each"] / ref if ref else None)
                     for name, row in out.items() if isinstance(row, dict) and "us_each" in row and name != REFERENCE}
    out["refused"] = refused
    if refused:
        print(f"  M0 perm: {len(refused)} row(s) REFUSED, not measured: {', '.join(refused)}")
    return out


def m0_probes(app, rtt: float, passes: int = 50000, out: dict | None = None) -> dict:
    """BENCH 35: every probe, `passes` passes of 192 instructions. Per row: ns per instruction (the
    pass's own subs and taken bne included in the time, not in the count) and the ratio to the unit
    row eor_plain; "extra_cycles_per_instruction" = ratio - 1 scaled by the pass (195 cycles if
    every instruction costs one). A row refused with 6A86 is recorded and listed; any other
    exception is re-raised."""
    out = {} if out is None else out
    refused = []
    for name, (p2, what) in PROBE_ROWS.items():
        try:
            app.bench(35, 1, p2)
            resp, dt = app.bench(35, passes, p2)
        except Exception as e:
            if not is_refusal(e):
                print(f"  M0 probe {name:16s} FAILED ({_refusal(e)}): STOP", flush=True)
                raise
            out[name] = {"mode": 35, "p2": p2, "refused": _refusal(e), "decides": what}
            refused.append(name)
            print(f"  M0 probe {name:16s} REFUSED by the app ({_refusal(e)})")
            continue
        assert resp[:8] == PROBE_N.to_bytes(4, "big") + passes.to_bytes(4, "big") and resp[8:] == bytes(8), \
            f"BENCH probe {name}: unexpected answer {resp.hex()}"
        ns = (dt - rtt) / (passes * PROBE_N) * 1e9
        out[name] = {"mode": 35, "p2": p2, "count": passes, "instructions_per_pass": PROBE_N, "ns_per_instruction": ns,
                     "result_checked": True, "decides": what}
        print(f"  M0 probe {name:16s} {ns:7.3f} ns per instruction", flush=True)
    unit = out.get("eor_plain", {}).get("ns_per_instruction")
    for name, row in out.items():
        if "ns_per_instruction" in row and unit:
            row["over_eor_plain"] = row["ns_per_instruction"] / unit
            row["extra_cycles_per_instruction"] = (row["over_eor_plain"] - 1) * (PROBE_N + 3) / PROBE_N
    out["refused"] = refused
    if refused:
        print(f"  M0 probes: {len(refused)} row(s) REFUSED, not measured: {', '.join(refused)}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=None)
    ap.add_argument("--count", type=int, default=2000, help="permutations per row (default 2000)")
    ap.add_argument("--passes", type=int, default=50000, help="passes per probe row (default 50000: about 0.15 s each)")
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
    app.detect_perm()   # the caps of this build (BENCH 34)
    rtt = statistics.median(app.nop() for _ in range(30))
    rows = m0_perm_variants(app, rtt, args.count, stop_above_us=CAP_PRICED_US)
    probes = m0_probes(app, rtt, args.passes)
    record = {"meta": {"date": datetime.datetime.now().isoformat(timespec="seconds"), "transport": transport,
                       "round_trip_ms": rtt * 1e3, "measured": args.speculos is None},
              "perm_variants": rows, "probes": probes}
    missing = rows["refused"] + ["probe " + n for n in probes["refused"]]
    print("every row answered" if not missing else "NOT MEASURED (refused by the app): " + ", ".join(missing))
    if args.out:
        pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.out).write_text(json.dumps(record, indent=2) + "\n")
        print("wrote", args.out)
    return record


if __name__ == "__main__":
    main()
