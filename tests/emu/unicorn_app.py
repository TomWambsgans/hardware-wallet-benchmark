"""The final-set signer INSIDE THE BUILT APP (dist/leansphincs-final-test.elf: the SDK's clang, flags,
byte-wise memcpy and PIC) under Unicorn, as legacy-p99r/tests/emu/run_app.py does for the P99r app: a whole key generation
and the signatures of one vector key (each the first under its top leaf: every second computation of the fault
countermeasures runs), checked against tests/signer/vectors.json, with the instructions executed per Keccak-f
permutation. The flash image is loaded at another address than its link address (position
independence is exercised). nvm_write is replaced by a copy into the mapped flash (zero instructions).

    env/venv/bin/python tests/emu/unicorn_app.py [--elf ELF] [--json FILE]

Instruction counts are exact for this binary; seconds derived from them use the P99r app's device calibration
(16.31 to 16.69 ns per instruction, legacy-p99r/tests/emu/run_ls.py) and are a MODEL, not a measurement.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "legacy-p99r" / "tests" / "emu"))   # the Unicorn harness of the P99r app

from run_app import App, LINK, LOAD  # noqa: E402,F401
from run_ls import DEVICE_NS_PER_INSTRUCTION  # noqa: E402
# Expected permutations of a signature (tests/signer/costs.py: the fixed parts are exact, the walk and
# the three counter searches at their expectations).
EXPECTED = {"under a top leaf that has signed": 165574, "the first under a top leaf": 200968,
            "without the fault countermeasures": 105275}
BUF = 0x20000000
OFF_P, OFF_ROOT = 32, 82  # lsf_key_t at the start of lsf_dev_t: seed (32), P (18), prf (32), root (18)


class FinalApp(App):
    def __init__(self, elf):
        # App.__init__ hooks ls_platform_random, which this app has not: give it a harmless address.
        import run_app
        orig = run_app.App.__init__

        def init(self2, path):
            from elftools.elf.elffile import ELFFile
            with open(path, "rb") as fh:
                names = {s.name for s in ELFFile(fh).get_section_by_name(".symtab").iter_symbols()}
            assert "ls_platform_random" not in names
            orig_sym = None  # noqa: F841
        self._elf = elf
        # Reuse App's mapping by temporarily aliasing the missing symbol to nvm_write's neighbour.
        App_init_patch(self, elf)

    def perms(self):
        return self.u32(self.sym["g_lsf_perms"])


def App_init_patch(self, elf):
    from elftools.elf.elffile import ELFFile
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn import arm_const as R
    self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_M33)
    with open(elf, "rb") as fh:
        e = ELFFile(fh)
        self.sym = {s.name: s["st_value"] - LINK + LOAD if LINK <= s["st_value"] < LINK + 0x80000 else s["st_value"]
                    for s in e.get_section_by_name(".symtab").iter_symbols() if s.name}
        uc.mem_map(LOAD, 0x80000)
        uc.mem_map(0xDA7A0000, 0xA000)
        uc.mem_map(0x20000000, 0x10000)
        uc.mem_map(0x1FFF0000, 0x1000)
        for seg in e.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                assert seg["p_vaddr"] == LINK
                uc.mem_write(LOAD, seg.data())
    self.count, self.blocks, self.hook, self.counting = 0, {}, None, "none"
    self.nvm_writes = self.nvm_pages = 0
    a = self.sym["nvm_write"] & ~1
    uc.hook_add(UC_HOOK_CODE, self._nvm_write, begin=a, end=a)
    self.dev = self.sym["G_dev"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", default=str(ROOT / "dist/leansphincs-final-test.elf"))
    ap.add_argument("--json", default=None)
    ap.add_argument("--sigs", type=int, default=2)
    args = ap.parse_args()
    v = json.loads((ROOT / "tests/signer/vectors.json").read_text())["keys"][0]
    app = FinalApp(pathlib.Path(args.elf))
    out = {"elf": args.elf, "note": "exact instruction counts of this binary under Unicorn; seconds are MODELLED"}
    app.call("keccak_setup", counting="none")
    app.call("lsf_dev_init", app.dev, counting="none")
    app.uc.mem_write(BUF, bytes.fromhex(v["seed"]))
    t0 = time.time()
    r, _ = app.call("lsf_dev_keygen_begin", app.dev, BUF, counting="none")
    kg_n = kg_p = 0
    while r == 1:
        p = app.perms()
        r, n = app.call("lsf_dev_keygen_step", app.dev, 60000)
        kg_n += n
        kg_p += app.perms() - p
    pk = bytes(app.uc.mem_read(app.dev + OFF_P, 18) + app.uc.mem_read(app.dev + OFF_ROOT, 18))
    assert r == 0 and pk.hex() == v["pk"], "public key differs"
    print(f"key generation: public key = vector's; {kg_n:,} instructions, {kg_p:,} permutations "
          f"({kg_n / kg_p:,.1f} per permutation; {time.time() - t0:.0f} s of emulation)")
    out["keygen"] = dict(instructions=kg_n, permutations=kg_p, ipp=kg_n / kg_p)
    out["signatures"] = []
    tot_n = tot_p = 0
    for sv in v["sigs"][:args.sigs]:
        app.uc.mem_write(BUF, bytes.fromhex(sv["m"]))
        p = app.perms()
        r, n0 = app.call("lsf_dev_sign_begin", app.dev, BUF)
        n_all = n0
        while r == 1:
            r, n = app.call("lsf_dev_sign_step", app.dev, 60000)
            n_all += n
        dp = app.perms()  # sign_begin resets the counter
        ptr, _ = app.call("lsf_dev_signature", app.dev, counting="none")
        sig = bytes(app.uc.mem_read(ptr, 5826))
        assert r == 0 and sig.hex() == sv["sig"], "signature differs"
        print(f"signature (walk {sv['walk']}): vector's bytes; {n_all:,} instructions, {dp:,} permutations ({n_all / dp:,.1f} per permutation)")
        out["signatures"].append(dict(walk=sv["walk"], instructions=n_all, permutations=dp, ipp=n_all / dp))
        tot_n += n_all
        tot_p += dp
    ipp = tot_n / tot_p
    out["sign_ipp"] = ipp
    print(f"MODELLED (not measured), {ipp:,.0f} instructions per permutation in signing, {kg_n / kg_p:,.0f} in key generation "
          f"(P99r app 0.3.0: 10,089 in signing, measured on the device at 5,957/s).")
    print("Expected signatures (tests/signer/costs.py): " + ", ".join(f"{n:,} permutations {what}" for what, n in EXPECTED.items()))
    out["expected_permutations"] = EXPECTED
    out["model"] = {}
    for name, ns in DEVICE_NS_PER_INSTRUCTION.items():
        rate = 1e9 / (ns * ipp)
        row = dict(ns=ns, rate=rate, keygen_s=kg_n * ns / 1e9, **{"sign_s " + what: n / rate for what, n in EXPECTED.items()})
        out["model"][name] = row
        print(f"  at {ns:5.2f} ns per instruction [{name}]: {rate:,.0f} permutations/s in signing; a signature "
              + ", ".join(f"{n / rate:.1f} s {what}" for what, n in EXPECTED.items()) + f"; key generation {row['keygen_s']:.0f} s")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
