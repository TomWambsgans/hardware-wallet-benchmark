"""bench_perm() INSIDE THE BUILT TEST APP under Unicorn, the flash image loaded at another address
than its link address (tests/emu/run_app.py's loader): BENCH modes 32 (P2 0, 1) and 33 (P2 1 to 4),
answers checked as host/poc_bench_perm.py does; mode 34 (the build); mode 35 (the 15 probes: the
instructions executed per pass are counted); every other mode 32..63 and P2 refused with a zero
answer. Instruction counts per permutation of each variant are printed (and written with --json).

    env/venv/bin/python tests/emu/run_app_perm.py [--elf dist/leansphincs-poc-test.elf] [--json out.json]
"""

from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from poc_bench_perm import PERM_ROWS, PROBE_N, PROBE_ROWS, perm_expected  # noqa: E402
from run_app import App  # noqa: E402

OUT = 0x20000100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", default=str(ROOT / "ledger-app" / "build" / "nanos2" / "bin" / "app.elf"))
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    app = App(pathlib.Path(args.elf))
    assert "bench_perm" in app.sym, "no bench_perm symbol: not a test build?"
    for removed in ("g_ram_code", "keccakf_var_ram", "keccakf_var_u2", "keccakf_var_xkcp", "keccakf_var_adom_bal",
                    "keccak_probe_alu16", "g_rc_ram", "run"):
        assert removed not in app.sym, f"{removed} is still in the app"

    app.call("keccak_setup")  # as app_main does first: the round constants' RAM copy

    def bench(mode, p2, n):
        app.uc.mem_write(OUT, b"\xEE" * 16)
        ok, instr = app.call("bench_perm", mode, p2, n, OUT)
        return ok & 0xFF, bytes(app.uc.mem_read(OUT, 16)), instr

    assert set(PERM_ROWS) == {"signer_stack", "signer_global_0_mod_32", "base_v1", "v2_reference", "v3a", "v3b"}
    per_perm = {}
    for count in (1, 3):
        want = perm_expected(count)
        for name, (mode, p2, _) in PERM_ROWS.items():
            ok, out, instr = bench(mode, p2, count)
            assert ok == 1 and out == want, f"{name} (mode {mode}, P2 {p2}): {ok} {out.hex()} != {want.hex()}"
            per_perm.setdefault(name, []).append(instr)
    per_perm = {name: (b - a) // 2 for name, (a, b) in per_perm.items()}   # instructions per permutation
    ok, out, _ = bench(34, 0, 1)
    assert ok == 1 and out[0] in (1, 2, 3, 4) and out[4] == len(PROBE_ROWS) and int.from_bytes(out[5:7], "big") == PROBE_N, out.hex()
    perm = out[0]
    probe_instr = {}
    for name, (p2, _) in PROBE_ROWS.items():
        counts = []
        for passes in (1, 5):
            ok, out, instr = bench(35, p2, passes)
            assert ok == 1 and out == PROBE_N.to_bytes(4, "big") + passes.to_bytes(4, "big") + bytes(8), (name, out.hex())
            counts.append(instr)
        probe_instr[name] = (counts[1] - counts[0]) // 4
        assert probe_instr[name] == PROBE_N + 2, (name, probe_instr[name])   # the body, subs, bne
        ok, out, instr = bench(35, p2, 0)                                    # zero passes: the probe is not entered
        assert ok == 1 and instr < 200, (name, instr)
    refused = 0
    for mode in range(32, 64):
        for p2 in range(16):
            if (mode == 32 and p2 < 2) or (mode == 33 and 1 <= p2 <= 4) or (mode == 34 and p2 == 0) or (
                    mode == 35 and p2 < len(PROBE_ROWS)):
                continue
            ok, out, instr = bench(mode, p2, 1)
            assert ok == 0 and out == bytes(16) and instr < 200, (mode, p2, instr)
            refused += 1
    print(f"bench_perm in the built app (relocated, KECCAK_PERM={perm}): modes 32 (P2 0, 1) and 33 (P2 1 to 4) equal to "
          f"Keccak-f^n(0) for n = 1, 3; mode 34 answers; the {len(PROBE_ROWS)} probes of mode 35 execute {PROBE_N} + 2 "
          f"instructions a pass and nothing for 0 passes; {refused} other mode / P2 pairs (modes 32 to 63, P2 0 to 15; "
          f"the number 48 among them) refused in under 200 instructions; no symbol of the removed variants in the ELF")
    print("instructions per permutation, in the app: " + ", ".join(f"{k} {v}" for k, v in per_perm.items()))
    if args.json:
        import json
        pathlib.Path(args.json).write_text(json.dumps({"keccak_perm": perm, "instructions_per_permutation": per_perm,
                                                       "probe_instructions_per_pass": probe_instr}, indent=2) + "\n")


if __name__ == "__main__":
    main()
