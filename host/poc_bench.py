#!/usr/bin/env python3
"""Measurements M0 to M5 of the leanSPHINCS PoC app on a Nano S Plus over USB. The app must be
the TEST build ("leanSPHINCS TEST", dist/leansphincs-poc-test.apdu, installed and opened by
`scripts/load.sh test`): M3 preloads the state and M4 needs the vector seed, which only the test
build accepts. Never put a real key in that build. Writes ONE JSON file; a later run with --only
merges into it.

    .venv/bin/python host/poc_bench.py                         # M0 M2 M4 M3 M5(before) M1 -> results/poc-nanosp.json
    .venv/bin/python host/poc_bench.py --only M3 --sigs 200    # more signatures, merged into the file
    .venv/bin/python host/poc_bench.py --only M4 --m4-phase resume   # after a cut that ended the script
    .venv/bin/python host/poc_bench.py --only M5 --m5 after    # after the reinstall (see M5 below)

  M0  permutation rate: bare Keccak-f, F (64 bytes), a chain, H (80 bytes), the OS's Keccak-256; then
      ("paths") the base's and the second Keccak-f, and F, H, PRF, Enc, H_msg, a 3-step chain, 1,000 grind
      attempts and 1,000 counter trials on the fast and on the generic path (BENCH modes 6 to 17)
      (BENCH, minus the round trip of a NOP); and, from M3, the rate inside real signing per stage.
  M1  how long one APDU may compute: BENCH of 1, 2, 4, ... seconds of permutations until one fails
      or --m1-max-s is reached. Run last: a failure may leave the app or the link dead.
  M2  NVM write latency: 1 byte, 512 bytes (a page), 16,384 bytes.
  M3  --sigs signatures (default 50), each with the state preloaded to 1,023 used leaves (the
      worst state that signs), each verified with the Python reference; time per signature and
      per stage (grind, FORS, counter search, final part), permutations per phase, the
      distribution against the 32 s (p99) and 35 s budgets.
  M4  key generation of the vector key with a power cut DURING the work. After --m4-cut slices
      the script prints "CUT POWER NOW" and keeps the device working: pull the cable while the
      slice lines are still printing, not while the device is idle. The result file is saved
      after every answered slice, so the cut loses nothing; the script sees the dead link, waits
      for the replug, reads the checkpoint the app kept, resumes and checks the public key. If
      the script itself dies, run `--only M4 --m4-phase resume`. If no cut comes, the key
      generation simply ends and the file says that no cut was made.
  M5  does the state survive an app reinstall? `--m5 before` (default) records the key and the
      state as the LAST thing the script does (after M1) and then prints what to do: reinstall
      the test build (scripts/load.sh test) WITHOUT running anything else, reopen it, and run
      `--only M5 --m5 after`, which reads them again and writes the verdict.

Times are host wall-clock around each APDU; "minus the round trip" means minus the median of 30
NOP APDUs. Against Speculos (--speculos PORT, for testing this script) every time is the
emulator's on a host CPU and means nothing for a device: the file says so ("measured": false).

Needs: hidapi (USB), pycryptodome; host/leansphincs_ref.py and vectors/leansphincs-p99r/.
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import statistics
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "host"))

import leansphincs_ref as ref  # noqa: E402
from poc_app import (BENCH_CHAIN3, BENCH_CHAIN3_CTX, BENCH_COUNTER, BENCH_ENC, BENCH_F_CTX, BENCH_GRIND,  # noqa: E402
                     BENCH_H_CTX, BENCH_HMSG, BENCH_PERM_BASE, BENCH_PERM_V2, BENCH_PRF, BENCH_PRF2)
from poc_app import (APP_NAME, BENCH_CHAIN, BENCH_F, BENCH_H, BENCH_NVM, BENCH_OS_KECCAK, BENCH_PERM,  # noqa: E402
                     NVM_SIZES, PHASES, PocApp)

VECTORS = REPO / "vectors" / "leansphincs-p99r" / "vectors.json"
BUDGET_P99_S, BUDGET_HARD_S, BUDGET_KEYGEN_S = 32.0, 35.0, 180.0
# SPEC 5.2, s = 1,023, layout 2: quantiles of the permutations of one signature (modelled law).
LAW_S1023 = {"mean": 70_103, "p50": 65_592, "p95": 107_118, "p99": 133_953, "p99.9": 171_827}
ALL = ("M0", "M2", "M4", "M3", "M5", "M1")


def keccak(b: bytes) -> bytes:
    return ref.keccak256(b)


def connect(args):
    """Returns (transport, description). USB by default; --speculos PORT for the emulator."""
    if args.speculos is not None:
        sys.path.insert(0, str(REPO / "tests" / "emu"))
        from speculos_apdu import Speculos
        return Speculos(args.speculos), "speculos (emulator on a host CPU: the times are NOT device times)"
    from ledger_hid import Ledger  # needs hidapi; imported here so that this module imports without it
    return Ledger(), "usb"


def quantile(sorted_xs: list, q: float):
    """Nearest-rank quantile of a sorted list."""
    return sorted_xs[min(len(sorted_xs) - 1, max(0, int(-(-q * len(sorted_xs) // 1)) - 1))]


def distribution(xs: list) -> dict:
    s = sorted(xs)
    return {"n": len(s), "mean": statistics.fmean(s), "min": s[0], "p50": quantile(s, 0.5), "p90": quantile(s, 0.9),
            "p95": quantile(s, 0.95), "p99": quantile(s, 0.99), "max": s[-1]}


# ---- M0 ----

def bench_expected(mode: int, count: int) -> bytes | None:
    """What BENCH F / chain / H must answer (the reference's hashes), so that a rate is only
    reported for the right computation."""
    pk_seed, v = bytes(16), bytes(16)
    for i in range(count):
        a = ref.adrs(ref.WOTS_HASH, 1, 2, i if mode == BENCH_CHAIN else 0)
        v = keccak(pk_seed + a + (v + v if mode == BENCH_H else v))[:16]
    return v


def bench_expected_fast(mode: int, count: int) -> bytes:
    """The responses of BENCH modes 8 to 17 (ledger-app/src/bench_fast.c), from the reference."""
    z16, z32, v, acc = bytes(16), bytes(32), bytes(16), 0
    a = ref.adrs(ref.WOTS_HASH, 1, 2, 0)
    if mode == BENCH_PRF:
        for _ in range(count):
            v = keccak(z16 + a + v + z16)[:16]
    elif mode == BENCH_PRF2:
        if count:
            d = keccak(z16 + ref.adrs(ref.WOTS_HASH, 1, 2, count - 1) + z32)
            v = bytes(x ^ y for x, y in zip(d[:16], d[16:]))
    elif mode == BENCH_ENC:
        if count:
            v = keccak(z16 + ref.adrs(7, 1, 0, 0) + z16 + (count - 1).to_bytes(4, "big"))[:16]
    elif mode == BENCH_HMSG:
        for _ in range(count):
            v = keccak(v + z16 + z16 + z32 + bytes(4))[:16]
    elif mode in (BENCH_CHAIN3, BENCH_CHAIN3_CTX):
        for _ in range(count):
            for k in range(3):
                v = keccak(z16 + ref.adrs(ref.WOTS_HASH, 1, 2, k) + v)[:16]
    elif mode == BENCH_GRIND:
        for r in range(count):
            d = keccak(r.to_bytes(16, "big") + z16 + z16 + z32 + bytes(4))
            acc = (31 * acc + int.from_bytes(d[22:25], "big")) & 0xFFFFFFFF
        v = acc.to_bytes(4, "big") + (count % (1 << 128)).to_bytes(16, "big")[4:]
    elif mode == BENCH_COUNTER:
        for c in range(count):
            d = keccak(z16 + ref.adrs(7, 1, 0, 0) + z16 + c.to_bytes(4, "big"))[:16]
            acc = (31 * acc + sum((x >> s) & 3 for x in d for s in (6, 4, 2, 0))) & 0xFFFFFFFF
        v = acc.to_bytes(4, "big") + bytes(12)
    elif mode == BENCH_F_CTX:
        v = bench_expected(BENCH_F, count)
    elif mode == BENCH_H_CTX:
        v = bench_expected(BENCH_H, count)
    else:
        raise ValueError(mode)
    return v


def m0_fast(app: PocApp, rtt: float, count: int) -> dict:
    """Each permutation and each hash path by itself: the base's Keccak-f and the second version; F,
    H, PRF, Enc, H_msg and a 3-step chain on the fast path (P2 = 0) and on the generic one (P2 =
    1); PRF2, F, H and the chain on a prepared input state; 1,000 grind attempts and counter
    trials both ways. An old app (no mode 6) is reported as such."""
    out = {}
    try:
        app.bench(BENCH_PERM_BASE, 1)
    except Exception as e:  # SW 6B00: an app without bench_fast.c
        return {"absent": f"{type(e).__name__}: {e}"}
    rows = [("keccak_f_base", BENCH_PERM_BASE, 0, count, None), ("keccak_f_v2", BENCH_PERM_V2, 0, count, None)]
    for name, mode, both in (("F_64_bytes", BENCH_F, True), ("H_80_bytes", BENCH_H, True), ("PRF_80_bytes", BENCH_PRF, True),
                             ("Enc_68_bytes", BENCH_ENC, True), ("H_msg_84_bytes", BENCH_HMSG, True),
                             ("chain_3_steps", BENCH_CHAIN3, True), ("PRF2_prepared", BENCH_PRF2, False),
                             ("F_prepared", BENCH_F_CTX, False), ("H_prepared", BENCH_H_CTX, False),
                             ("chain_3_steps_prepared", BENCH_CHAIN3_CTX, False)):
        n = max(1, count // 3) if mode in (BENCH_CHAIN3, BENCH_CHAIN3_CTX) else count
        want = bench_expected(mode, n) if mode in (BENCH_F, BENCH_H) else bench_expected_fast(mode, n)
        rows.append((name + ("_fast" if both else ""), mode, 0, n, want))
        if both:
            rows.append((name + "_generic", mode, 1, n, want))
    for name, mode in (("grind_1000_attempts", BENCH_GRIND), ("counter_1000_trials", BENCH_COUNTER)):
        want = bench_expected_fast(mode, 1000)
        rows += [(name + "_fast", mode, 0, 1000, want), (name + "_generic", mode, 1, 1000, want)]
    for name, mode, p2, n, want in rows:
        resp, dt = app.bench(mode, n, p2)
        assert want is None or resp == want, f"BENCH {name}: the device's result differs from the reference"
        unit = 3 if mode in (BENCH_CHAIN3, BENCH_CHAIN3_CTX) else 1   # permutations per repetition
        us = (dt - rtt) / n * 1e6
        out[name] = {"mode": mode, "p2": p2, "count": n, "us_each": us, "us_per_permutation": us / unit,
                     "per_second": 1e6 / us if us > 0 else None, "result_checked": want is not None}
        print(f"  M0 {name:30s} {us:8.1f} us each ({us / unit:7.1f} us a permutation)")
    f = out
    out["ratios"] = {
        "v2_over_base_permutation": f["keccak_f_v2"]["us_each"] / f["keccak_f_base"]["us_each"] if f["keccak_f_base"]["us_each"] > 0 else None,
        **{k + "_fast_over_generic": (f[k + "_fast"]["us_each"] / f[k + "_generic"]["us_each"] if f[k + "_generic"]["us_each"] > 0 else None)
           for k in ("F_64_bytes", "H_80_bytes", "PRF_80_bytes", "Enc_68_bytes", "H_msg_84_bytes", "chain_3_steps",
                     "grind_1000_attempts", "counter_1000_trials")}}
    return out


def m0(app: PocApp, rtt: float, count: int = 2000) -> dict:
    out = {}
    for name, mode in (("keccak_f", BENCH_PERM), ("F_64_bytes", BENCH_F), ("chain_step", BENCH_CHAIN),
                       ("H_80_bytes", BENCH_H)):
        resp, dt = app.bench(mode, count)
        if mode != BENCH_PERM:
            assert resp == bench_expected(mode, count), f"BENCH {name}: the device's result differs from the reference"
        us = (dt - rtt) / count * 1e6
        out[name] = {"count": count, "us_each": us, "per_second": 1e6 / us if us > 0 else None,
                     "result_checked": mode != BENCH_PERM}
        print(f"  M0 {name:12s} {us:8.1f} us each ({1e6 / us:,.0f}/s)" if us > 0 else f"  M0 {name}: too fast to time")
    n_os = max(1, count // 4)
    digest, dt = app.bench(BENCH_OS_KECCAK, n_os)
    expect = bytes(32)
    for _ in range(n_os):
        expect = keccak(expect[:1] + bytes(63))
    assert digest == expect, "the OS's Keccak-256 differs from the host's"
    us = (dt - rtt) / n_os * 1e6
    out["os_keccak256_64_bytes"] = {"count": n_os, "us_each": us, "per_second": 1e6 / us if us > 0 else None,
                                    "result_checked": True}
    out["reference_rate_per_second"] = 5800  # the base app author's device measurement (PHASE3-LEDGER.md 4)
    out["paths"] = m0_fast(app, rtt, count)
    return out


# ---- M1 ----

def m1(app: PocApp, rtt: float, perms_per_s: float, max_s: float) -> dict:
    probes, t = [], 1.0
    while t <= max_s:
        count = max(1, int(perms_per_s * t))
        old, app.timeout_s = app.timeout_s, 3 * t + 15
        try:
            _, dt = app.bench(BENCH_PERM, count)
            probes.append({"target_s": t, "permutations": count, "ok": True, "s": dt - rtt})
            print(f"  M1 one APDU of {count:,} permutations: answered after {dt - rtt:.1f} s")
        except Exception as e:  # timeout, disconnect, status word: the limit
            probes.append({"target_s": t, "permutations": count, "ok": False, "error": f"{type(e).__name__}: {e}"})
            print(f"  M1 one APDU of {count:,} permutations: FAILED ({type(e).__name__}: {e})")
            break
        finally:
            app.timeout_s = old
        t *= 2
    ok = [p for p in probes if p["ok"]]
    return {"probes": probes, "longest_ok_s": max((p["s"] for p in ok), default=None),
            "first_failure_target_s": next((p["target_s"] for p in probes if not p["ok"]), None),
            "note": "longest_ok_s is a lower bound of what one APDU may compute when no probe failed"}


# ---- M2 ----

def m2(app: PocApp, rtt: float, counts=(40, 40, 6)) -> dict:
    out = {}
    for p2, (size, count) in enumerate(zip(NVM_SIZES, counts)):
        _, dt = app.bench(BENCH_NVM, count, p2)
        ms = (dt - rtt) / count * 1e3
        out[f"write_{size}_bytes"] = {"count": count, "ms_each": ms, "pages": -(-size // 512)}
        print(f"  M2 NVM write of {size:6,} bytes: {ms:8.2f} ms each")
    return out


# ---- M3 ----

def m3(app: PocApp, rtt: float, n: int, pk: bytes, replay_key=None, s: int = 1023) -> dict:
    """n signatures at state count s. replay_key: the reference's key (test seed known): each
    signature is also recomputed by the reference and compared byte for byte, counts included."""
    sigs, pure = [], {}
    for i in range(n):
        msg = keccak(b"poc-bench-m3-msg" + ref.be32(i))
        rnd = keccak(b"poc-bench-m3-rnd" + ref.be32(i))
        app.set_state(s)
        r = app.sign(msg, rnd)
        st = app.stats()
        sig = r["signature"]
        assert ref.verify(pk, msg, sig), f"signature {i} does not verify under the reference"
        rec = {"i": i, "message": msg.hex(), "apdus": len(r["apdus"]),
               "sign_s": r["sign_s"] - rtt * len(r["apdus"]), "get_sig_s": r["get_sig_s"],
               "permutations": st["perms_total"], "perms": {p: c for p, c in st["perms"].items() if c},
               "verified": True, "state_count_after": app.info()["state_count"]}
        if replay_key is not None:
            state, tr = ref.preload(s), {}
            want = ref.sign(replay_key, msg, state, ref.Rng(rnd), trace=tr)
            rec["equals_reference"] = (want == sig and tr["perms"] == rec["perms"])
            assert rec["equals_reference"], f"signature {i} differs from the reference's"
        # Time per stage: a step that stayed inside one stage counts for it (and for that stage's
        # rate); a step that went on into later stages is listed as "first..last".
        prev, stage_s = "grind", {}
        for a in r["apdus"][1:]:
            now = a.get("stage", prev)
            end = "finish" if now == "done" else now
            name = prev if end == prev else f"{prev}..{end}"
            stage_s[name] = stage_s.get(name, 0.0) + a["s"] - rtt
            if end == prev and a["perms"] > 0:
                p = pure.setdefault(prev, [0, 0.0])
                p[0] += a["perms"]
                p[1] += a["s"] - rtt
            prev = now
        rec["stage_seconds"] = stage_s
        rec["apdu_log"] = [[a.get("stage", "?"), a.get("perms", 0), round(a["s"], 4)] for a in r["apdus"]]
        sigs.append(rec)
        print(f"  M3 {i + 1:3d}/{n}: {rec['sign_s']:6.2f} s, {rec['permutations']:,} permutations, "
              f"{rec['apdus']} APDUs, verified{' = reference' if replay_key is not None else ''}")
    times = [x["sign_s"] for x in sigs]
    perms = [x["permutations"] for x in sigs]
    rate = sum(perms) / sum(times) if sum(times) > 0 else None
    rates = {k: (v[0] / v[1] if v[1] > 0 else None) for k, v in pure.items()}
    phase_s = {}
    for p in PHASES:
        tot = sum(x["perms"].get(p, 0) for x in sigs)
        if tot and rate:
            phase_s[p] = tot / rate / len(sigs)
    out = {"state_count": s, "signatures": sigs, "seconds": distribution(times), "permutations": distribution(perms),
           "rate_in_signing_per_second": rate, "rate_per_stage_per_second": rates,
           "mean_seconds_per_phase_at_the_mean_rate": phase_s,
           "over_32_s": sum(t > BUDGET_P99_S for t in times), "over_35_s": sum(t > BUDGET_HARD_S for t in times),
           "budget": {"p99_le_32_s": distribution(times)["p99"] <= BUDGET_P99_S,
                      "note": f"{n} samples cannot show P(T > 35 s) <= 1e-3; see extrapolation"}}
    if rate:
        out["extrapolation"] = {
            "what": "the modelled law of SPEC 5.2 (permutations at s = 1,023) divided by the rate measured here",
            "seconds": {k: v / rate for k, v in LAW_S1023.items()},
            "permutations_in_35_s": rate * BUDGET_HARD_S}
    return out


# ---- M4 ----

M4_BANNER = """
>>> M4: CUT POWER NOW: pull the USB cable while the slice lines below keep printing.          <<<
>>> The device is WORKING (a slice of about 2 s is in flight); do not wait for it to be idle. <<<
>>> Every answered slice is already saved. After the cut: replug, unlock, open the app.       <<<"""


def _slice(x: dict, rtt: float) -> dict:
    return {"perms": x.get("perms", 0), "s": x["s"] - rtt, "next_rank": x["next_rank"]}


def m4_steps(app: PocApp, rtt: float, part: dict, save, announce_after: int | None = None,
             idle_stop: bool = False) -> bool:
    """Steps the key generation until it ends, saving `part` after EVERY answered APDU. A lost
    link (the power cut) is recorded in part["cut"] and ends the loop: returns True. An APDU
    answered with an error status word is a real failure and is raised."""
    while part["running"]:
        if announce_after is not None and len(part["apdus"]) >= announce_after and not part.get("announced"):
            part["announced"] = True
            if idle_stop:   # tests only: stop with the app idle at a checkpoint (no cut during work)
                part["idle_stop"] = True
                save()
                return False
            print(M4_BANNER, flush=True)
        try:
            x = app.keygen_step()
        except Exception as e:
            if hasattr(e, "sw"):
                raise
            part["cut"] = {"during": "a KEYGEN step (the slice in flight got no answer)",
                           "answered_apdus_before": len(part["apdus"]), "last_answered_next_rank": part["next_rank"],
                           "error": f"{type(e).__name__}: {e}"}
            save()
            print(f"  M4 the link died during slice {len(part['apdus']) + 1} ({type(e).__name__}): taken as the power cut; "
                  f"{len(part['apdus'])} answered slices are saved")
            return True
        part["apdus"].append(_slice(x, rtt))
        part["running"], part["next_rank"] = x["more"], x["next_rank"]
        save()
        print(f"  M4 slice {len(part['apdus']):3d}: next kept leaf {x['next_rank']:4d}, {x['s'] - rtt:6.2f} s", flush=True)
    return False


def m4_begin(app: PocApp, rtt: float, seed: bytes, epoch: int, part: dict, save) -> bool:
    """KEYGEN begin (phase A and the first slice) into `part`. True if the link died in it."""
    part.clear()
    part.update({"apdus": [], "running": True, "next_rank": 0})
    save()
    try:
        first = app.keygen_begin(seed, epoch)
    except Exception as e:
        if hasattr(e, "sw"):
            raise
        part["cut"] = {"during": "KEYGEN begin (phase A or the first slice)", "answered_apdus_before": 0,
                       "last_answered_next_rank": 0, "error": f"{type(e).__name__}: {e}"}
        save()
        return True
    part["apdus"].append(_slice(first, rtt))
    part["running"], part["next_rank"] = first["more"], first["next_rank"]
    save()
    return False


def m4_resume(app: PocApp, rtt: float, part: dict, expect_pk: bytes | None, save, seed: bytes, epoch: int) -> dict:
    """After the replug (or straight on): what the app kept, the rest of the key generation,
    the public key. Works on whatever an interrupted run saved."""
    info = app.info()
    part.setdefault("apdus", [])
    was_cut = "cut" in part or part.get("idle_stop", False)
    if part.get("running") or info["key_status"] != 2:
        last = part.get("next_rank", 0)
        r = {"key_status_after_replug": info["key_status"], "checkpoint_next_rank": info["keygen_next_rank"],
             "last_answered_next_rank": last, "cut_during_work": "cut" in part}
        if info["key_status"] == 1:
            c = info["keygen_next_rank"]
            # The checkpoint is written at the end of a slice, before its answer: after a cut it
            # is the last answered slice's (the slice in flight is lost and done again) or one
            # slice further (the cut fell between the checkpoint write and the answer).
            r["resumed_at_checkpoint"] = c >= last
            r["checkpoint_is"] = ("the last answered slice's" if c == last else
                                  "one slice past the last answer" if c > last else
                                  "BEFORE the last answered slice (unexpected)")
            assert c >= last, f"the app's checkpoint ({c}) is before the last answered slice ({last})"
            part["next_rank"], part["running"] = c, True
            part["resume"] = r
            save()
            m4_steps(app, rtt, part, save)
        elif info["key_status"] == 0:
            # The cut fell before the first checkpoint (inside KEYGEN begin): there is no key and
            # nothing to resume; the key generation starts again.
            r["resumed_at_checkpoint"] = False
            r["restarted_from_scratch"] = True
            before = part.get("cut")
            assert not m4_begin(app, rtt, seed, epoch, part, save), "the link died again"
            if before:
                part["cut"] = before
            part["resume"] = r
            m4_steps(app, rtt, part, save)
        else:
            r["resumed_at_checkpoint"] = True
            r["checkpoint_is"] = "none needed: the key was complete"
            part["resume"] = r
        assert not part["running"], "the key generation did not finish"
    pk = app.pubkey()
    out = part
    secs = [a["s"] for a in out["apdus"]]
    perms = sum(a["perms"] for a in out["apdus"])
    out.update({"running": False, "public_key": pk.hex(), "n_apdus": len(secs), "permutations": perms,
                "power_cut": ("during work" if "cut" in part else "while idle at a checkpoint (tests only)"
                              if part.get("idle_stop") else "none: the key generation ran to its end"),
                "seconds_total": sum(secs), "seconds_largest_apdu": max(secs),
                "rate_per_second": perms / sum(secs) if sum(secs) > 0 else None,
                "under_180_s": sum(secs) < BUDGET_KEYGEN_S,
                "note": "apdus, permutations and seconds are the ANSWERED slices; a slice lost to the cut was done "
                        "again and is counted once" if was_cut else "no interruption"})
    if expect_pk is not None:
        out["public_key_equals_vector"] = pk == expect_pk
        assert pk == expect_pk, "the public key differs from the vector's"
    save()
    return out


# ---- M5 ----

M5_INSTRUCTIONS = """
M5, the state across an app reinstall. Everything else is finished; do these in this order:
  1. (done just now) the key and the state are recorded in the result file under M5.before.
  2. Do NOT send the app anything else. Reinstall the SAME build now:  scripts/load.sh test
     (it replaces the app "leanSPHINCS TEST" and opens it again).
  3. Then run:  .venv/bin/python host/poc_bench.py --only M5 --m5 after --out <the same file>
     It writes the verdict: the key and the state survived, both were erased, or (dangerous)
     the key survived with another state.
  Variants worth one before / after pair each: delete then install; an OS update; a device reset
  and seed restore."""


def m5_snapshot(app: PocApp) -> dict:
    info = app.info()
    snap = {"key_status": info["key_status"], "epoch": info["epoch"], "state_count": info["state_count"],
            "state_ok": info["state_ok"], "flags": info["flags"]}
    if info["key_status"] == 2:
        snap["public_key"] = app.pubkey().hex()
    st = app.stats()
    if "state_keccak" in st:
        snap["state_keccak"] = st["state_keccak"]
    return snap


def m5_verdict(before: dict, after: dict) -> str:
    if before.get("key_status") != 2:
        return "no verdict: there was no key before the reinstall"
    if after.get("key_status") != 2:
        return "ERASED: the reinstall removed the key and the state (no leaf can be reused, the key is gone)"
    if after.get("public_key") != before.get("public_key"):
        return "REPLACED: another key is present after the reinstall"
    same = (after.get("state_count") == before.get("state_count")
            and after.get("state_keccak") == before.get("state_keccak"))
    if same and after.get("state_ok"):
        return "SURVIVED: the same key with the same state"
    return "DANGER: the same key with ANOTHER state (used leaves forgotten or changed)"


# ---- main ----

def wait_for_replug(args):
    """M4: the power was cut during the work; returns a new transport once the app answers again."""
    print(f"\n>>> M4: the link is gone. Replug the device, unlock it, open '{APP_NAME}', then press Enter. <<<")
    input()
    deadline = time.monotonic() + 300
    while True:
        try:
            t, _ = connect(args)
            if t.running_app()[0] == APP_NAME:
                return t
            t.close()
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise SystemExit("the app did not come back within 5 minutes")
        time.sleep(1.5)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="results/poc-nanosp.json")
    ap.add_argument("--only", default=",".join(ALL), help="comma-separated subset of M0,M1,M2,M3,M4,M5")
    ap.add_argument("--sigs", type=int, default=50, help="M3 signatures (default 50)")
    ap.add_argument("--no-replay", action="store_true", help="M3: verify only, do not recompute with the reference")
    ap.add_argument("--m1-max-s", type=float, default=64.0, help="M1: the longest APDU to try, seconds")
    ap.add_argument("--m4-cut", type=int, default=12,
                    help="M4: answered slices before the CUT POWER NOW banner (the device keeps working)")
    ap.add_argument("--m4-phase", choices=["both", "begin", "resume", "straight"], default="both",
                    help="both: run, expect a power cut during the work, wait for the replug, resume; begin: stop "
                         "when the link dies (or the key is done); resume: continue what a saved run left; "
                         "straight: no banner, no cut expected")
    ap.add_argument("--m4-idle-stop", action="store_true",
                    help="tests only: stop after --m4-cut slices with the app idle (does NOT exercise a cut during work)")
    ap.add_argument("--m5", choices=["before", "after"], default="before")
    ap.add_argument("--speculos", type=int, default=None, metavar="PORT", help="talk to Speculos (testing only)")
    args = ap.parse_args(argv)
    todo = [m.strip().upper() for m in args.only.split(",") if m.strip()]
    assert all(m in ALL for m in todo), f"--only takes {ALL}"

    vec = json.loads(VECTORS.read_text())["key"]
    seed, epoch, vec_pk = bytes.fromhex(vec["seed"]), vec["epoch"], bytes.fromhex(vec["public_key"])
    out_path = REPO / args.out if not pathlib.Path(args.out).is_absolute() else pathlib.Path(args.out)
    res = json.loads(out_path.read_text()) if out_path.exists() else {}

    transport, kind = connect(args)
    name, version = transport.running_app()
    if name != APP_NAME:
        raise SystemExit(f"open '{APP_NAME}' on the device first (running: {name}). The measurements need the TEST "
                         "build: scripts/load.sh test installs and opens it (dist/leansphincs-poc-test.apdu)")
    app = PocApp(transport)
    info = app.info()
    if not info["test_mode"]:
        raise SystemExit("this app is not a test build: load dist/leansphincs-poc-test.apdu (scripts/load.sh test)")
    rtt = statistics.median(app.nop() for _ in range(30))
    if "meta" in res:   # earlier invocations (an M4 resume, M5 after) keep their own record
        res.setdefault("meta_earlier_runs", []).append(res["meta"])
    res["meta"] = {}
    res["meta"].update({
        "date": datetime.datetime.now().isoformat(timespec="seconds"), "transport": kind, "app": name,
        "app_version": version, "info": info, "round_trip_ms": rtt * 1e3,
        "budgets": {"sign_p99_s": BUDGET_P99_S, "sign_hard_s": BUDGET_HARD_S, "keygen_s": BUDGET_KEYGEN_S},
        "measured": kind == "usb"})
    print(f"{name} {version} over {kind}; round trip {rtt * 1e3:.2f} ms; INFO {info}")

    def save():
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res, indent=1) + "\n")

    for m in [x for x in ALL if x in todo]:
        print(f"== {m}")
        if m == "M0":
            res["M0"] = m0(app, rtt)
        elif m == "M2":
            res["M2"] = m2(app, rtt)
        elif m == "M4":
            part = res.setdefault("M4", {})
            cut = False
            if args.m4_phase != "resume":
                straight = args.m4_phase == "straight"
                if not straight and not args.m4_idle_stop:
                    print(f"  M4 after {args.m4_cut} slices the script prints CUT POWER NOW; cut while the device works")
                cut = m4_begin(app, rtt, seed, epoch, part, save)
                if not cut:
                    cut = m4_steps(app, rtt, part, save, None if straight else args.m4_cut, args.m4_idle_stop)
                print(f"  M4 {len(part['apdus'])} slices answered, next kept leaf {part['next_rank']}"
                      f"{' (the link died: power cut)' if cut else ''}")
            if args.m4_phase == "both" and cut:
                try:
                    transport.close()
                except Exception:
                    pass
                transport = wait_for_replug(args)
                app = PocApp(transport)
            if args.m4_phase == "begin" and (cut or part.get("idle_stop")):
                print(f"  M4 saved in {out_path}; after the replug run: --only M4 --m4-phase resume")
                if cut:
                    print(f"wrote {out_path}")
                    return res
            else:
                r4 = m4_resume(app, rtt, part, vec_pk, save, seed, epoch)
                print(f"  M4 key generation: {r4['n_apdus']} answered APDUs, {r4['permutations']:,} permutations, "
                      f"{r4['seconds_total']:.1f} s, public key = the vector's; power cut: {r4['power_cut']}; "
                      f"resumed at the checkpoint: {r4.get('resume', {}).get('resumed_at_checkpoint', 'no cut')}")
        elif m == "M3":
            if app.info()["key_status"] != 2 or app.pubkey() != vec_pk:
                print("  M3 needs the vector key: generating it (no cut)")
                tmp = {}
                m4_begin(app, rtt, seed, epoch, tmp, lambda: None)
                m4_steps(app, rtt, tmp, lambda: None)
                assert app.pubkey() == vec_pk
            key = None
            if not args.no_replay:
                print("  M3 the reference generates the same key (a few seconds) ...")
                key, _ = ref.make_key(seed, epoch)
                assert key.pk_bytes() == vec_pk
            res["M3"] = m3(app, rtt, args.sigs, vec_pk, key)
            d = res["M3"]["seconds"]
            print(f"  M3 {d['n']} signatures at s = 1,023: mean {d['mean']:.2f} s, p50 {d['p50']:.2f}, p95 {d['p95']:.2f}, "
                  f"p99 {d['p99']:.2f}, max {d['max']:.2f}; over 32 s: {res['M3']['over_32_s']}, over 35 s: "
                  f"{res['M3']['over_35_s']}; rate in signing {res['M3']['rate_in_signing_per_second']:,.0f}/s")
            if "M0" in res:
                res["M0"]["rate_in_signing_per_second"] = res["M3"]["rate_in_signing_per_second"]
                res["M0"]["rate_per_stage_per_second"] = res["M3"]["rate_per_stage_per_second"]
        elif m == "M5":
            m5 = res.setdefault("M5", {})
            m5[args.m5] = m5_snapshot(app)
            if args.m5 == "before":
                m5.pop("after", None)
                m5.pop("verdict", None)
                print("  M5 the key and the state are recorded; the instructions come at the very end")
            else:
                m5["verdict"] = m5_verdict(m5.get("before", {}), m5["after"])
                print(f"  M5 verdict: {m5['verdict']}")
        elif m == "M1":
            rate = (res.get("M0", {}).get("keccak_f", {}) or {}).get("per_second") or 5800.0
            res["M1"] = m1(app, rtt, rate, args.m1_max_s)
            if "M5" in todo and args.m5 == "before":
                # M1 ran after the M5 snapshot: take it again (BENCH does not touch the signer's
                # storage, so it must be the same) so that nothing lies between it and the reinstall.
                try:
                    again = m5_snapshot(app)
                    res["M5"]["unchanged_by_M1"] = again == res["M5"]["before"]
                    res["M5"]["before"] = again
                except Exception as e:  # a failed M1 probe may have killed the link
                    res["M5"]["unchanged_by_M1"] = f"not read again: {type(e).__name__}"
        save()
    try:
        transport.close()
    except Exception:  # after a failed M1 probe the link may be gone
        pass
    print(f"wrote {out_path}")
    if "M5" in todo and args.m5 == "before":
        print(M5_INSTRUCTIONS)   # last, so that nothing else runs between the snapshot and the reinstall
    return res


if __name__ == "__main__":
    main()
