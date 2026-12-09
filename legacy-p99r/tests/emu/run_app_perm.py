"""bench_perm() INSIDE THE BUILT TEST APP under Unicorn, the flash image loaded at another address
than its link address (tests/emu/run_app.py's loader): BENCH mode 32 with P2 0 and 1, answers
checked as host/poc_bench_perm.py does; every other mode 32..63 and P2 refused with a zero answer.

    env/venv/bin/python tests/emu/run_app_perm.py [--elf dist/leansphincs-poc-test-layout3.elf]
"""

from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from poc_bench_perm import PERM_ROWS, perm_expected  # noqa: E402
from run_app import App  # noqa: E402

OUT = 0x20000100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", default=str(ROOT / "ledger-app" / "build" / "nanos2" / "bin" / "app.elf"))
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

    assert set(PERM_ROWS) == {"v2_reference", "state_global_0_mod_32"}
    for count in (1, 3):
        want = perm_expected(count)
        for name, (mode, p2, _) in PERM_ROWS.items():
            ok, out, _ = bench(mode, p2, count)
            assert ok == 1 and out == want, f"{name} (mode {mode}, P2 {p2}): {ok} {out.hex()} != {want.hex()}"
    refused = 0
    for mode in range(32, 64):
        for p2 in range(8):
            if mode == 32 and p2 < 2:
                continue
            ok, out, instr = bench(mode, p2, 1)
            assert ok == 0 and out == bytes(16) and instr < 200, (mode, p2, instr)
            refused += 1
    print(f"bench_perm in the built app (relocated): mode 32 with P2 0 and 1 equal to Keccak-f^n(0) for n = 1, 3; "
          f"{refused} other mode / P2 pairs (modes 32 to 63, P2 0 to 7; mode 48 among them) refused in under 200 "
          f"instructions; no symbol of the removed variants in the ELF")


if __name__ == "__main__":
    main()
