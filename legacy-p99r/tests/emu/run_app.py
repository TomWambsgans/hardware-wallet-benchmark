"""The signer INSIDE THE BUILT APP (ledger-app/build/nanos2/bin/app.elf, the SDK's own build:
clang, the app's flags, the SDK's byte-wise memcpy, pic()) under Unicorn: key generation of the
vector key and one vector signature, checked against vectors/leansphincs-p99r/vectors_layout3.json (--vectors), with
the instructions executed per Keccak-f permutation in each stage and the stack actually written.

    scripts/build-rootless.sh                         # a test-mode build (the default)
    env/venv/bin/python tests/emu/run_app.py [--json FILE] [--elf app.elf] [--signature s512]

The app's flash image is loaded at ANOTHER address than its link address (0x00200000 instead of
0xc0de0000), as a device does: every flash access of the signer then has to be position
independent (PC-relative code, PIC() for the storage), or the run fails. Speculos loads the app at
its link address and cannot show that. (It is also needed here: an ARMv8-M core does not execute
from 0xc0de0000 without an MPU setup.)

The library's entry points (ls_dev_*) are called directly on the app's own global signer; the
app's main loop, USB and screen are not run. Two OS calls are replaced: nvm_write (a copy into
the mapped flash, counted as zero instructions) and the random generator. Flash reads go through
the app's real ls_store_read (pic() and the SDK's memcpy).

The instruction counts are exact for this binary. Seconds derived from them use the base author's
device measurement of three Keccak routines (16.3 to 16.7 ns per instruction, results/nanosp.json
against tests/emu/run.py's counts): that is a MODEL, not a measurement, and NVM write time and USB
are not in it.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import time

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn import arm_const as R

from run_ls import DEVICE_NS_PER_INSTRUCTION, LAW_MEAN, LAW_P99_TOTAL, STAGES, VEC

ROOT = pathlib.Path(__file__).resolve().parents[2]
RET = 0x1FFF0000
LINK, LOAD = 0xC0DE0000, 0x00200000  # the flash window: where the app is linked, where it is loaded here
# Offsets inside ls_dev_t (ls_dev.h; checked below against the public key and the signature).
OFF_OP, OFF_PK, OFF_STAGE, OFF_SIG = 2, 76, 440, 440 + 616  # offsets in ls_dev_t (ls_dev.h)


class App:
    def __init__(self, elf_path: pathlib.Path):
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_M33)
        with open(elf_path, "rb") as fh:
            elf = ELFFile(fh)
            # Symbols in the flash window move with it; RAM symbols stay.
            self.sym = {s.name: s["st_value"] - LINK + LOAD if LINK <= s["st_value"] < LINK + 0x80000 else s["st_value"]
                        for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name}
            uc.mem_map(LOAD, 0x80000)         # the 400 KB flash window, relocated
            uc.mem_map(0xDA7A0000, 0xA000)    # the 40 KB of RAM
            uc.mem_map(0x20000000, 0x10000)   # scratch for arguments (not the app's)
            uc.mem_map(RET, 0x1000)
            for seg in elf.iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                    assert seg["p_vaddr"] == LINK
                    uc.mem_write(LOAD, seg.data())
        self.count, self.blocks, self.hook, self.counting = 0, {}, None, "none"
        self.nvm_writes = self.nvm_pages = 0
        for name, fn in (("nvm_write", self._nvm_write), ("ls_platform_random", self._random)):
            a = self.sym[name] & ~1
            uc.hook_add(UC_HOOK_CODE, fn, begin=a, end=a)
        self.dev = self.sym["G_dev"]

    # -- the two OS calls --
    def _ret(self, uc):
        uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR) | 1)

    def _nvm_write(self, uc, addr, size, user):
        dst, src, n = (uc.reg_read(r) for r in (R.UC_ARM_REG_R0, R.UC_ARM_REG_R1, R.UC_ARM_REG_R2))
        lo, hi = self.sym["_nvram_data"], self.sym["_envram_data"]
        assert lo <= dst and dst + n <= hi, f"nvm_write outside the app's (relocated) NVM data: {dst:#x} + {n}"
        assert not src or not (LINK <= src < LINK + 0x80000), f"nvm_write from a link-time flash address {src:#x}"
        uc.mem_write(dst, bytes(uc.mem_read(src, n)) if src else bytes(n))
        self.nvm_writes += 1
        self.nvm_pages += (dst + n - 1) // 512 - dst // 512 + 1 if n else 0
        self._ret(uc)

    def _random(self, uc, addr, size, user):
        uc.mem_write(uc.reg_read(R.UC_ARM_REG_R0), bytes([0x42]) * uc.reg_read(R.UC_ARM_REG_R1))
        self._ret(uc)

    # -- counting, as tests/emu/run_ls.py --
    def _block(self, uc, addr, size, user):
        n = self.blocks.get(addr)
        if n is None:
            code, i, n = bytes(uc.mem_read(addr, size)), 0, 0
            while i < size:
                i += 4 if (code[i + 1] >> 3) in (0b11101, 0b11110, 0b11111) else 2
                n += 1
            self.blocks[addr] = n
        self.count += n

    def call(self, name: str, *args, counting: str = "block") -> tuple[int, int]:
        uc = self.uc
        if counting != self.counting:
            if self.hook is not None:
                uc.hook_del(self.hook)
                self.hook = None
            if counting == "block":
                self.hook = uc.hook_add(UC_HOOK_BLOCK, self._block)
            uc.ctl_flush_tb()
            self.counting = counting
        for reg, val in zip((R.UC_ARM_REG_R0, R.UC_ARM_REG_R1, R.UC_ARM_REG_R2, R.UC_ARM_REG_R3), args):
            uc.reg_write(reg, val & 0xFFFFFFFF)
        uc.reg_write(R.UC_ARM_REG_SP, self.sym["_estack"])
        uc.reg_write(R.UC_ARM_REG_R9, self.sym["_ram"])  # -frwpi static base
        uc.reg_write(R.UC_ARM_REG_LR, RET | 1)
        self.count = 0
        uc.emu_start(self.sym[name] | 1, RET)
        return uc.reg_read(R.UC_ARM_REG_R0), self.count

    def u32(self, addr: int) -> int:
        return int.from_bytes(self.uc.mem_read(addr, 4), "little")

    def perms(self) -> int:
        return self.u32(self.sym["g_ls_permutations"])

    def stage(self) -> str:
        op = self.uc.mem_read(self.dev + OFF_OP, 1)[0]
        return "done" if op == 3 else STAGES[self.uc.mem_read(self.dev + OFF_STAGE, 1)[0]] if op == 2 else "none"

    def stack_written(self) -> int:
        lo, hi = self.sym["_stack"], self.sym["_estack"]
        mem = bytes(self.uc.mem_read(lo, hi - lo))
        return len(mem) - next((i for i, b in enumerate(mem) if b), len(mem))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", default=str(ROOT / "dist/leansphincs-poc-test-layout3.elf"), help="a TEST build")
    ap.add_argument("--json", default=None)
    ap.add_argument("--counted-slices", type=int, default=2)
    ap.add_argument("--signature", default="s512", help="a preloaded vector: s512, s1023b, s1022")
    ap.add_argument("--vectors", default=str(ROOT / "vectors/leansphincs-p99r/vectors_layout3.json"),
                    help="the vector file of the ELF's secret layout (default: layout 3, the app builds' default "
                         "since 0.3.0; vectors.json for a layout-2 build)")
    args = ap.parse_args()
    vec = json.loads(pathlib.Path(args.vectors).read_text())
    key = vec["key"]
    v = {x["name"]: x for x in vec["signatures"]}[args.signature]
    app = App(pathlib.Path(args.elf))
    BUF = 0x20000000
    out = {"elf": args.elf, "note": "exact instruction counts of this binary under Unicorn; seconds are MODELLED"}

    app.call("keccak_setup", counting="none")
    app.call("ls_dev_init", app.dev, counting="none")
    app.uc.mem_write(BUF, bytes.fromhex(key["seed"]))
    t0 = time.time()
    p0 = app.perms()
    r, n_a = app.call("ls_dev_keygen_begin", app.dev, BUF, key["epoch"])
    p_a = app.perms() - p0
    print(f"key generation, phase A: {n_a:,} instructions for {p_a} permutations (the sorted insertion of the kept set "
          f"with the SDK's byte-wise memmove is most of it: about {n_a / 9992:,.0f} permutations' worth)")
    slices, i = [], 0
    while r == 1:
        before = app.perms()
        r, n = app.call("ls_dev_keygen_step", app.dev, 11600, counting="block" if i < args.counted_slices else "none")
        if i < args.counted_slices:
            slices.append((n, app.perms() - before))
            print(f"key generation, slice {i + 1}: {n:,} instructions, {slices[-1][1]:,} permutations "
                  f"({n / slices[-1][1]:,.1f} per permutation)")
        i += 1
    pk = bytes(app.uc.mem_read(app.dev + OFF_PK, 32))
    assert r == 0 and pk.hex() == key["public_key"], "the public key differs from the vector's"
    kg_ipp = sum(a for a, _ in slices) / sum(b for _, b in slices)
    kg_writes, kg_pages = app.nvm_writes, app.nvm_pages
    print(f"key generation: {i} slices, public key = the vector's ({time.time() - t0:.0f} s of emulation); "
          f"{kg_ipp:,.1f} instructions per permutation; {kg_writes} nvm_write calls, {kg_pages} page writes")
    out["keygen"] = {"slices": i, "phase_a_instructions": n_a, "phase_a_permutations": p_a,
                     "counted": [{"instructions": a, "permutations": b} for a, b in slices],
                     "instructions_per_permutation": kg_ipp, "nvm_write_calls": kg_writes, "nvm_page_writes": kg_pages,
                     "public_key_equals_vector": True}
    out["stack_bytes_written_keygen"] = app.stack_written()

    t = v["trace"]
    assert app.call("ls_dev_set_state_preload", app.dev, t["state_count_before"], counting="none")[0] == 0
    app.uc.mem_write(BUF, bytes.fromhex(v["message"]) + bytes.fromhex(v["test_rnd_seed"]))
    p_begin = app.perms()
    assert app.call("ls_dev_sign_begin", app.dev, BUF, BUF + 32, counting="none")[0] == 1
    p_begin = app.perms() - p_begin
    per, r, total, t0, w0 = {}, 1, [0, 0], time.time(), app.nvm_pages
    while r == 1:
        st, before = app.stage(), app.perms()
        budget = {"grind": 400, "fors": 2559, "wots_counter": 400, "finish": 100000}[st]
        r, n = app.call("ls_dev_sign_step", app.dev, budget)
        dp = app.perms() - before
        total[0] += n
        total[1] += dp
        after = app.stage()
        kind = st if after in (st, "done") or (st, after) == ("fors", "wots_counter") else f"{st}+{after}"
        a = per.setdefault(kind, [0, 0, 0])
        a[0] += n
        a[1] += dp
        a[2] += 1
    sig = bytes(app.uc.mem_read(app.dev + OFF_SIG, 4420))
    assert r == 0 and sig.hex() == v["signature"], "the signature differs from the vector's"
    assert total[1] + p_begin == sum(t["perms"].values()), (total, p_begin)
    print(f"signature {v['name']}: the vector's bytes; {total[0]:,} instructions, {total[1]:,} permutations "
          f"({total[0] / total[1]:,.1f} per permutation), {app.nvm_pages - w0} NVM page write, {time.time() - t0:.0f} s of emulation")
    for kind, (n, dp, steps) in per.items():
        print(f"  {kind:22s} {n:13,} instructions {dp:7,} permutations {n / dp:9,.1f} per permutation ({steps} steps)")
    ipp = {k: n / dp for k, (n, dp, _) in per.items()}
    out["signature"] = {"name": v["name"], "instructions": total[0], "permutations": total[1],
                        "instructions_per_permutation": total[0] / total[1], "equals_vector": True,
                        "stages": {k: {"instructions": n, "permutations": dp, "steps": s} for k, (n, dp, s) in per.items()}}
    out["stack_bytes_written"] = app.stack_written()
    print(f"stack written by the library's entry points (key generation and signing, entered at the top of the "
          f"stack): {out['stack_bytes_written']:,} bytes; the app's main loop and handler frames come on top")

    stage_ipp = {s: ipp.get(s) or next(x for k, x in ipp.items() if k.startswith(s)) for s in LAW_MEAN}
    mean_instr = sum(LAW_MEAN[s] * stage_ipp[s] for s in LAW_MEAN)
    mean_perms = sum(LAW_MEAN.values())
    mean_ipp = mean_instr / mean_perms
    kg_instr = kg_ipp * (key["keygen_perms_total"] - p_a) + n_a
    out["model"] = {"instructions_per_permutation_mean_signature_s1023": mean_ipp, "keygen_instructions": kg_instr,
                    "device_ns_per_instruction": {}}
    print(f"MODELLED (not measured): the mean signature at s = 1,023 ({mean_perms:,} permutations, SPEC 5.2) is "
          f"{mean_instr / 1e6:,.0f} M instructions, {mean_ipp:,.0f} per permutation (bare Keccak-f: 9,992); "
          f"key generation {kg_instr / 1e9:.2f} G instructions")
    for name, ns in DEVICE_NS_PER_INSTRUCTION.items():
        row = {"ns": ns, "rate_in_signing_per_second": 1e9 / (ns * mean_ipp), "sign_mean_s": mean_instr * ns / 1e9,
               "sign_p99_s": LAW_P99_TOTAL * mean_ipp * ns / 1e9, "keygen_s": kg_instr * ns / 1e9}
        out["model"]["device_ns_per_instruction"][name] = row
        print(f"  at {ns:5.2f} ns per instruction [{name}]: {row['rate_in_signing_per_second']:,.0f} permutations/s in "
              f"signing, mean {row['sign_mean_s']:.1f} s, p99 {row['sign_p99_s']:.1f} s, key generation "
              f"{row['keygen_s']:.0f} s (NVM writes and USB not included)")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
