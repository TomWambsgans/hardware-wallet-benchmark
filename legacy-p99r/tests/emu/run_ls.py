"""The leanSPHINCS signer on the device's code path under Unicorn (ARMv8-M, the device's compiler
and flags, the assembly Keccak): key generation of the vector key and one vector signature,
checked against vectors/leansphincs-p99r/vectors.json, with INSTRUCTION COUNTS per permutation
for each stage.

    scripts/emu-rootless.sh          # builds tests/emu/build/emu_ls.elf (and runs run.py)
    env/venv/bin/python tests/emu/run_ls.py [--json FILE] [--counted-slices N] [--signature NAME]

What it gives: executed instructions per Keccak-f permutation in key generation, in the grind,
in FORS, in the counter search and in the final part, i.e. how much the code around the
permutation costs. With the base author's device measurement of the three Keccak routines
(results/nanosp.json: 163.1 us for 9,992 instructions, 174.0 us for one block, 165.0 us per chain
step: 16.3 to 17.0 ns per instruction) this MODELS a device time; it is not a measurement, and
flash reads through PIC(), NVM writes and USB are not in it.

Counting every instruction of a whole key generation in Python would take very long: the first
--counted-slices slices are counted, the rest run uncounted (only to finish the key).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import struct
import time

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn import arm_const as R

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ELF = HERE / "build" / "emu_ls.elf"
VEC = json.loads((ROOT / "vectors/leansphincs-p99r/vectors.json").read_text())
RET = 0x7FFF0000
STACK_TOP = 0x2007E000
BUF = 0x2007F000
STAGES = {0: "none", 1: "grind", 2: "fors", 3: "wots_counter", 4: "finish", 5: "done"}
# The base author's device run (results/nanosp.json, Keccak-256): microseconds, and the
# instruction counts of the same three routines under Unicorn (tests/emu/run.py).
DEVICE_NS_PER_INSTRUCTION = {"keccakf1600 (163.06 us / 9,992)": 163.06e3 / 9992,
                             "one-block hash (174.00 us / 10,427)": 174.00e3 / 10427,
                             "chain step (165.01 us / 10,115)": 165.01e3 / 10115}
# SPEC 5.2, s = 1,023, layout 2: mean permutations per stage (the final part: 32 + 127 + 21 + 290).
LAW_MEAN = {"grind": 16367, "fors": 43506, "wots_counter": 9758, "finish": 470}
LAW_P99_TOTAL = 133952


class Emu:
    def __init__(self):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_M33)
        self.uc.mem_map(0x00010000, 0x40000)
        self.uc.mem_map(0x20000000, 0x80000)
        self.uc.mem_map(RET, 0x1000)
        with open(ELF, "rb") as fh:
            elf = ELFFile(fh)
            for seg in elf.iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                    self.uc.mem_write(seg["p_vaddr"], seg.data())
            self.sym = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name}
        self.count = 0
        self.blocks: dict[int, int] = {}
        self.hook = None
        self.counting = "none"

    def _block(self, uc, addr, size, user):
        n = self.blocks.get(addr)
        if n is None:  # instructions of this block: a Thumb instruction is 4 bytes iff its first half-word starts 0b111xx, xx != 00
            code, i, n = bytes(uc.mem_read(addr, size)), 0, 0
            while i < size:
                i += 4 if (code[i + 1] >> 3) in (0b11101, 0b11110, 0b11111) else 2
                n += 1
            self.blocks[addr] = n
        self.count += n

    def _code(self, uc, addr, size, user):
        self.count += 1

    def call(self, name: str, *args, counting: str = "block") -> tuple[int, int]:
        """AAPCS call; returns (r0, instructions executed). counting: "block" (fast), "code"
        (one callback per instruction) or "none"."""
        uc = self.uc
        if counting != self.counting:
            if self.hook is not None:
                uc.hook_del(self.hook)
                self.hook = None
            if counting == "block":
                self.hook = uc.hook_add(UC_HOOK_BLOCK, self._block)
            elif counting == "code":
                self.hook = uc.hook_add(UC_HOOK_CODE, self._code)
            # Translated blocks carry the hooks they were translated with: translate again.
            uc.ctl_flush_tb()
            self.counting = counting
        for reg, val in zip((R.UC_ARM_REG_R0, R.UC_ARM_REG_R1, R.UC_ARM_REG_R2, R.UC_ARM_REG_R3), args):
            uc.reg_write(reg, val & 0xFFFFFFFF)
        uc.reg_write(R.UC_ARM_REG_SP, STACK_TOP)
        uc.reg_write(R.UC_ARM_REG_R9, self.sym["_sb"])  # -frwpi static base
        uc.reg_write(R.UC_ARM_REG_LR, RET | 1)
        self.count = 0
        uc.emu_start(self.sym[name] | 1, RET)
        assert uc.reg_read(R.UC_ARM_REG_SP) == STACK_TOP, f"{name}: sp not restored"
        return uc.reg_read(R.UC_ARM_REG_R0), self.count

    def put(self, addr, data: bytes):
        self.uc.mem_write(addr, data)

    def get(self, addr, n) -> bytes:
        return bytes(self.uc.mem_read(addr, n))

    def lowest_stack(self) -> int:
        """Bytes of stack the calls so far have written (the stack area starts as zeros)."""
        lo = STACK_TOP - 0x8000
        mem = self.get(lo, 0x8000)
        first = next((i for i, b in enumerate(mem) if b), len(mem))
        return len(mem) - first


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    ap.add_argument("--counted-slices", type=int, default=2)
    ap.add_argument("--signature", default="s512", help="the vector to sign (a preloaded one: s512, s1023b, s1022)")
    args = ap.parse_args()
    key = VEC["key"]
    v = {x["name"]: x for x in VEC["signatures"]}[args.signature]
    emu = Emu()
    out = {"note": "instruction counts under Unicorn; seconds derived from them are MODELLED, not measured"}

    emu.call("emu_init")
    perms = lambda: emu.call("emu_perms", counting=emu.counting)[0]  # noqa: E731  (no hook change: no flush)
    emu.put(BUF, bytes.fromhex(key["seed"]))
    t0 = time.time()
    # The two ways of counting, on one kept leaf (budget 1). A callback per block also counts the
    # conditional instructions of an IT block that are skipped (one cycle each on the core); a
    # callback per instruction (tests/emu/run.py's way) does not: they must agree within 0.5 %.
    emu.call("emu_keygen_begin", BUF, key["epoch"], counting="none")
    _, n_code = emu.call("emu_keygen_step", 1, counting="code")
    emu.call("emu_keygen_begin", BUF, key["epoch"], counting="none")
    _, n_block = emu.call("emu_keygen_step", 1, counting="block")
    assert 0 <= n_block - n_code <= n_code // 200, (n_code, n_block)
    print(f"one kept leaf: {n_code:,} instructions counted one by one, {n_block:,} counted by blocks "
          f"(+{100 * (n_block - n_code) / n_code:.2f} %: skipped conditional instructions); blocks are used below")
    out["counting"] = {"one_leaf_per_instruction": n_code, "one_leaf_per_block": n_block}
    p0 = perms()
    _, n_block = emu.call("emu_keygen_begin", BUF, key["epoch"], counting="block")
    p_a = perms() - p0
    print(f"key generation, phase A: {n_block:,} instructions for {p_a} permutations: the sorted insertion of the "
          f"kept set (byte-wise memmove) is most of it, about {n_block / 9992:,.0f} permutations' worth")
    out["keygen_phase_a"] = {"instructions": n_block, "permutations": p_a}

    # Key generation: the first slices counted, the rest uncounted.
    slices, r, i = [], 1, 0
    while r == 1:
        before = perms()
        r, n = emu.call("emu_keygen_step", 11600, counting="block" if i < args.counted_slices else "none")
        if i < args.counted_slices:
            slices.append((n, perms() - before))
            print(f"key generation, slice {i + 1}: {n:,} instructions, {slices[-1][1]:,} permutations "
                  f"({n / slices[-1][1]:,.1f} per permutation)")
        i += 1
    pk = emu.get(emu.call("emu_pk", counting="none")[0], 32)
    assert r == 0 and pk.hex() == key["public_key"], "the public key differs from the vector's"
    kg_ipp = sum(a for a, _ in slices) / sum(b for _, b in slices)
    print(f"key generation: {i} slices, public key = the vector's ({time.time() - t0:.0f} s of emulation); "
          f"{kg_ipp:,.1f} instructions per permutation over the {len(slices)} counted slices")
    out["keygen"] = {"slices": i, "counted": [{"instructions": a, "permutations": b} for a, b in slices],
                     "instructions_per_permutation": kg_ipp, "public_key_equals_vector": True}

    # One signature, stage by stage: steps small enough to stay inside one stage.
    t = v["trace"]
    assert emu.call("emu_preload", t["state_count_before"], counting="none")[0] == 0
    emu.put(BUF, bytes.fromhex(v["message"]) + bytes.fromhex(v["test_rnd_seed"]))
    p_begin = perms()
    assert emu.call("emu_sign_begin", BUF, BUF + 32, counting="none")[0] == 1
    p_begin = perms() - p_begin  # PRF_msg and one DRBG block
    stage = lambda: STAGES[emu.call("emu_stage", counting=emu.counting)[0]]  # noqa: E731
    per, r, total, t0 = {}, 1, [0, 0], time.time()
    while r == 1:
        st, before = stage(), perms()
        budget = {"grind": 400, "fors": 2559, "wots_counter": 400, "finish": 100000}[st]
        r, n = emu.call("emu_sign_step", budget)
        dp = perms() - before
        total[0] += n
        total[1] += dp
        after = stage()
        kind = st if after in (st, "done") or (st, after) in (("fors", "wots_counter"),) else f"{st}+{after}"
        a = per.setdefault(kind, [0, 0, 0])
        a[0] += n
        a[1] += dp
        a[2] += 1
    sig = emu.get(emu.call("emu_sig", counting="none")[0], 4420)
    assert r == 0 and sig.hex() == v["signature"], "the signature differs from the vector's"
    want = sum(c for p, c in t["perms"].items())  # the DRBG block included: the counter here counts it too
    assert total[1] + p_begin == want, (total[1], p_begin, want)
    print(f"signature {v['name']}: the vector's bytes; {total[0]:,} instructions, {total[1]:,} permutations "
          f"({total[0] / total[1]:,.1f} per permutation), {time.time() - t0:.0f} s of emulation")
    for kind, (n, dp, steps) in per.items():
        print(f"  {kind:22s} {n:13,} instructions {dp:7,} permutations {n / dp:9,.1f} per permutation ({steps} steps)")
    ipp = {k: n / dp for k, (n, dp, _) in per.items()}
    out["signature"] = {"name": v["name"], "instructions": total[0], "permutations": total[1],
                        "instructions_per_permutation": total[0] / total[1],
                        "stages": {k: {"instructions": n, "permutations": dp, "steps": s} for k, (n, dp, s) in per.items()},
                        "equals_vector": True}
    out["stack_bytes_written"] = emu.lowest_stack()
    print(f"stack written below the entry points during all of the above: {out['stack_bytes_written']:,} bytes "
          "(without the app's main loop and handler frames)")

    # The model: instructions of the mean signature at s = 1,023 (SPEC 5.2) at the device's time per instruction.
    stage_ipp = {s: ipp.get(s) or next(x for k, x in ipp.items() if k.startswith(s)) for s in LAW_MEAN}
    mean_instr = sum(LAW_MEAN[s] * stage_ipp[s] for s in LAW_MEAN)
    mean_perms = sum(LAW_MEAN.values())
    mean_ipp = mean_instr / mean_perms
    out["model"] = {"instructions_per_permutation_mean_signature_s1023": mean_ipp, "device_ns_per_instruction": {},
                    "keygen_instructions": kg_ipp * (key["keygen_perms_total"] - p_a) + n_block}
    print(f"MODELLED (not measured): the mean signature at s = 1,023 ({mean_perms:,} permutations, SPEC 5.2) is "
          f"{mean_instr / 1e6:,.0f} M instructions, {mean_ipp:,.0f} per permutation (bare Keccak-f: 9,992)")
    for name, ns in DEVICE_NS_PER_INSTRUCTION.items():
        rate = 1e9 / (ns * mean_ipp)
        row = {"ns": ns, "rate_in_signing_per_second": rate, "sign_mean_s": mean_instr * ns / 1e9,
               "sign_p99_s": LAW_P99_TOTAL * mean_ipp * ns / 1e9,
               "keygen_s": out["model"]["keygen_instructions"] * ns / 1e9}
        out["model"]["device_ns_per_instruction"][name] = row
        print(f"  at {ns:5.2f} ns per instruction [{name}]: {rate:,.0f} permutations/s in signing, mean "
              f"{row['sign_mean_s']:.1f} s, p99 {row['sign_p99_s']:.1f} s, key generation {row['keygen_s']:.0f} s")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
