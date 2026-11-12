"""Side-by-side summary of the 0.2.2 device session (DEVICE-SESSION.md, scripts/device-session.sh).

    .venv/bin/python host/session_summary.py results/session-0.2.2/v3a-layout3.json [results/session-0.2.2/v2-layout3.json]

Reads the result files of host/poc_bench.py and prints: the permutation rows of M0 (the second
version, v3a and v3b measured in the same app, side by side, with the model's expectations), the
probe rows, M2, the key generation (M4), the signatures (M3: mean, p99, rate against Tom
Wambsgans' 5,774 permutations/s) and M1. Prints only; writes nothing; talks to no device.
"""
from __future__ import annotations

import json
import sys

TOM = 5774
MODEL_US = {"v2_reference": (162.8, 163.2, 164.7), "v3a": (143.3, 155.5, 212.6), "v3b": (144.8, 144.8, 214.5)}


def fmt(x, f="{:.2f}"):
    return "-" if x is None else f.format(x)


def one(path: str) -> dict:
    r = json.load(open(path))
    meta = r.get("meta", {})
    print(f"== {path}: app {meta.get('app_version')} KECCAK_PERM {meta.get('keccak_perm')} "
          f"layout {meta.get('info', {}).get('params', {}).get('secret_layout')}, {meta.get('date')}, measured={meta.get('measured')}")
    m0 = r.get("M0", {})
    pv = m0.get("perm_variants", {})
    if pv:
        print("  M0 permutations (us each; model H1 / H2 / H3 of notes/ledger-poc/keccak-v3.md):")
        for k in ("v2_reference", "v3a", "v3b", "base_v1", "signer_stack", "signer_global_0_mod_32"):
            row = pv.get(k, {})
            us = row.get("us_each")
            model = MODEL_US.get(k)
            print(f"    {k:24s} {fmt(us):>8s}" + (f"   model {model[0]} / {model[1]} / {model[2]}" if model else "")
                  + (f"   REFUSED {row['refused']}" if "refused" in row else ""))
        ref = pv.get("v2_reference", {}).get("us_each")
        for k in ("v3a", "v3b"):
            us = pv.get(k, {}).get("us_each")
            if us and ref:
                print(f"    {k} / v2_reference = {us / ref:.4f}  ({100 * (us / ref - 1):+.1f} %)")
    pr = m0.get("probes", {})
    if pr:
        print("  M0 probes (cycles an instruction over eor_plain - 1; 0 = free):")
        print("    " + ", ".join(f"{k} {fmt(v.get('extra_cycles_per_instruction'), '{:+.3f}')}"
                                for k, v in pr.items() if isinstance(v, dict)))
    if "M2" in r:
        print("  M2 " + ", ".join(f"{k} {v['ms_each']:.2f} ms" for k, v in r["M2"].items() if isinstance(v, dict) and "ms_each" in v))
    if "M4" in r:
        m4 = r["M4"]
        print(f"  M4 key generation: {m4.get('n_apdus')} APDUs, {m4.get('permutations')} permutations, "
              f"{fmt(m4.get('seconds_total'), '{:.1f}')} s, public key = vector: {m4.get('public_key_equals_vector')}, power cut: {m4.get('power_cut')}")
    if "M3" in r:
        m3 = r["M3"]
        sec, rate = m3.get("seconds", {}), m3.get("rate_in_signing_per_second")
        print(f"  M3 {sec.get('n')} signatures: mean {fmt(sec.get('mean'))} s, p99 {fmt(sec.get('p99'))} s, max {fmt(sec.get('max'))} s; "
              f"rate {fmt(rate, '{:,.0f}')}/s = {fmt(rate / TOM if rate else None, '{:.3f}')} x Tom's {TOM:,}/s")
        ex = m3.get("extrapolation", {}).get("seconds")
        if ex:
            print("     law of SPEC 5.2 at this rate: " + ", ".join(f"{k} {v:.2f} s" for k, v in ex.items()))
    if "M1" in r:
        m1 = r["M1"]
        print(f"  M1 longest answered APDU {fmt(m1.get('longest_ok_s'), '{:.1f}')} s; app cap {m1.get('app_cap_permutations')} permutations; "
              f"first failure at {m1.get('first_failure_target_s')}")
    return r


def main(argv):
    rs = [one(p) for p in argv[1:]]
    if len(rs) == 2:
        a, b = (x.get("M3", {}).get("rate_in_signing_per_second") for x in rs)
        if a and b:
            print(f"== signing rate, first file over second: {a / b:.4f} ({100 * (a / b - 1):+.1f} %)")


if __name__ == "__main__":
    main(sys.argv)
