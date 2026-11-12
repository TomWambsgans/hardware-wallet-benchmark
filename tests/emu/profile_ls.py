"""Where the instructions of a signature go (Unicorn, the device's compiler and flags).

    EMU_DEFS=... EMU_BUILD=<dir> tests/emu/build.sh         # through scripts/emu-rootless.sh
    env/venv/bin/python tests/emu/profile_ls.py [--build build] [--signature s1023b] [--json FILE]

Every executed instruction of one vector signature (and of two key-generation slices) is
attributed to
  - a phase: the signer's own phase variable (LS_PH_*), refined inside FORS by the hash that
    was entered last (leaf F, node H, secret PRF2);
  - a kind of work, from the DWARF line table (so inlined helpers are seen) and the symbols:
    perm (Keccak-f), interleave (bit interleaving and byte <-> lane conversion), glue
    (absorb, pad, squeeze, block and state set-up, wipes, call wrappers), mem (memcpy,
    memset, memmove, memcmp: byte loops, as in the SDK), adrs (address building), other
    (the scheme's control flow, storage access, digit extraction).
Three costs per bucket:
  instr     executed instructions (blocks' instructions: an IT block's skipped ones count);
  model     the base author's cycle model (scripts/gen_asm.py): 1 cycle per instruction, +1
            for a shifted or rotated operand, +1 when an instruction uses the register the
            previous load wrote; plus, as an extension the docstring does not state, N cycles
            for a load or store of N registers (ldm, stm, push, pop, ldrd, strd);
  fetch     the same, but code outside the permutation costs at least 0.6 cycle per byte (the
            author's figure for code that is not in the ~2 KB instruction cache).
The per-phase rates are then applied to the mean signature of SPEC 5.2 (s = 1,023).
Everything here is a count or a model, never a device time.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import json
import os
import pathlib
import re
import subprocess

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE

import run_ls

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ENV = pathlib.Path(os.environ.get("LEDGER_POC_ENV", ROOT / "env"))
PHASES = ["KG_SEED", "KG_KEPT", "KG_LEAVES", "KG_NODES", "KG_SURROGATES", "PRF_MSG", "GRIND", "FORS", "WOTS_COUNTER",
          "WOTS_SECRETS", "WOTS_CHAINS", "PATH", "CHECK_DIGEST", "CHECK_VERIFY", "TEST_RNG",
          "TAG", "KG_RECHECK"]  # ls_dev.h's ls_dev_phase_t, in order (TAG and KG_RECHECK: the review fixes)
KINDS = ["perm", "interleave", "glue", "mem", "adrs", "other"]
# Functions whose entry marks the hash being computed (refines the FORS phase).
ENTRY_KIND = {"ls_th16": "F", "ls_th_f": "F", "ls_fast_th16": "F", "ls_th32": "H", "ls_th_h": "H", "ls_fast_th32": "H",
              "fors_secret": "PRF", "wots_secret": "PRF", "ls_prf_out": "PRF", "ls_prf": "PRF", "ls_prf_vals": "PRF",
              "fors_secret_v": "PRF", "wots_secret_v": "PRF", "ls_tl_begin": "T", "ls_tl_add": "T", "ls_tl_end": "T",
              "ls_keccak_update": "T", "ls_th_begin": "T", "ls_th_end": "T"}
PERM_SYMS = {"keccakf1600_asm", "keccakf1600_v2_asm", "keccakf1600_v2_from_asm",
             "keccakf1600_v3a_from_asm", "keccakf1600_v3b_from_asm"}  # v3: the loop's function (KECCAK_PERM 3, 4)
# (file, function) -> kind; a file's default under (file, None).
CLASS = {
    ("keccak.c", "unzip"): "interleave", ("keccak.c", "zip"): "interleave", ("keccak.c", None): "glue",
    ("keccak.h", None): "interleave",
    ("ls_hash.c", "store_be32"): "adrs", ("ls_hash.c", "ls_adrs_bytes"): "adrs", ("ls_hash.c", "th_prefix"): "adrs",
    ("ls_hash.c", None): "glue",
    ("ls_hash_fast.c", "th_adrs"): "adrs", ("ls_hash_fast.c", "be32"): "adrs",
    ("ls_hash_fast.c", "load_le32"): "interleave", ("ls_hash_fast.c", "store_le32"): "interleave",
    ("ls_hash_fast.c", "lanes_from_bytes"): "interleave", ("ls_hash_fast.c", "bytes_from_lanes"): "interleave",
    ("ls_hash_fast.c", "ls_val_from_bytes"): "interleave", ("ls_hash_fast.c", "ls_val_to_bytes"): "interleave",
    ("ls_hash_fast.c", None): "glue",
    ("shim.c", None): "mem",
    ("ls_fors.c", "fors_node_adrs"): "adrs",
    ("keccak_v2_thumb2.S", None): "glue",
    ("keccak_v3_thumb2.S", None): "interleave",  # outside the loop's function: the state conversions, the wrappers
}
# The mean signature at s = 1,023 (SPEC 5.2; run_ls.LAW_MEAN), by the rows reported here.
MEAN_ROWS = {"grind": 16367, "counter search": 9758, "FORS leaves (F)": 17 * 1024, "FORS nodes (H)": 17 * 1023,
             "FORS secrets (PRF2)": 17 * 512, "FORS roots (T_k)": 3, "chains and their secrets": 32 + 127,
             "path": 21, "verify before release": 290, "leaf tag": 1}
LAW_P99_TOTAL = run_ls.LAW_P99_TOTAL


def row_of(phase: str, kind: str) -> str:
    if phase == "GRIND":
        return "grind"
    if phase == "WOTS_COUNTER":
        return "counter search"
    if phase == "FORS":
        return {"F": "FORS leaves (F)", "H": "FORS nodes (H)", "PRF": "FORS secrets (PRF2)"}.get(kind, "FORS roots (T_k)")
    if phase in ("WOTS_SECRETS", "WOTS_CHAINS"):
        return "chains and their secrets"
    if phase == "PATH":
        return "path"
    if phase in ("CHECK_DIGEST", "CHECK_VERIFY"):
        return "verify before release"
    if phase == "TAG":
        return "leaf tag"
    if phase.startswith("KG_"):
        return "keygen: " + phase[3:].lower()
    return "other (PRF_msg, test DRBG)"


def c_functions(path: pathlib.Path) -> list[tuple[int, int, str]]:
    """(first line, last line, name) of each function defined at column 0 of a C file."""
    out, lines, i = [], path.read_text().splitlines(), 0
    while i < len(lines):
        m = re.match(r"^[A-Za-z_][\w \*]*?\b(\w+)\(", lines[i])
        if m and not lines[i].startswith(("typedef", "#", "extern", "LS_STATIC_ASSERT")):
            j = i
            while j < len(lines) and not lines[j].rstrip().endswith(("{", ";")):
                j += 1
            if j < len(lines) and lines[j].rstrip().endswith("{"):
                k = j
                while k < len(lines) and lines[k] != "}":
                    k += 1
                out.append((i + 1, k + 1, m.group(1)))
                i = k
        i += 1
    return out


class Static:
    """Per-address facts of the ELF: kind of work, model cycles, size."""

    def __init__(self, elf_path: pathlib.Path, src: pathlib.Path):
        with open(elf_path, "rb") as fh:
            elf = ELFFile(fh)
            syms = [(s["st_value"] & ~1, s.name) for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if s.name and s["st_info"]["type"] == "STT_FUNC"]
            self.sym = {n: a for a, n in syms}
            syms.sort()
            self.sym_addr = [a for a, _ in syms]
            self.sym_name = [n for _, n in syms]
            # Line table: address -> (file name, line).
            rows = []
            for cu in elf.get_dwarf_info().iter_CUs():
                lp = elf.get_dwarf_info().line_program_for_CU(cu)
                if lp is None:
                    continue
                files = lp.header["file_entry"]
                v5 = lp.header["version"] >= 5
                for e in lp.get_entries():
                    st = e.state
                    if st is None or st.end_sequence:
                        continue
                    f = files[st.file if v5 else st.file - 1].name.decode()
                    rows.append((st.address, pathlib.Path(f).name, st.line))
            rows.sort()
            self.line_addr = [r[0] for r in rows]
            self.line_info = [(r[1], r[2]) for r in rows]
        self.funcs = {}
        for f in list(src.glob("ledger-app/src/crypto/*.[ch]")) + list(src.glob("tests/emu/*.c")):
            self.funcs[f.name] = c_functions(f)
        # keccak256_oneblock16_asm: its two conversion loops are interleaving, the rest glue.
        self.asm_loops = []
        asm = (src / "ledger-app/src/crypto/keccak_thumb2.S").read_text().splitlines()
        start = asm.index("keccak256_oneblock16_asm:")
        for lab in ("1", "4"):
            a = next(i for i in range(start, len(asm)) if asm[i] == lab + ":")
            b = next(i for i in range(a, len(asm)) if asm[i].strip() == f"bne {lab}b")
            self.asm_loops.append((a + 1, b + 1))
        # Disassembly (the builder image's objdump) for the cycle model.
        text = subprocess.run([str(ROOT / "scripts/in-rootfs.sh"), str(ENV / "builder"), "-b", f"{elf_path.parent}:/e", "--",
                               "arm-none-eabi-objdump", "-d", f"/e/{elf_path.name}"], capture_output=True, text=True, check=True).stdout
        self.ins = {}
        prev = None
        for line in text.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f]{4}(?: [0-9a-f]{4})?)\s*\t(\S+)(?:\t(.*))?$", line)
            if not m:
                prev = None if line.strip() == "" or line.endswith(":") else prev
                continue
            addr, raw, mn, ops = int(m.group(1), 16), m.group(2), m.group(3), (m.group(4) or "").split(";")[0].split("@")[0].strip()
            size = 2 if len(raw) == 4 else 4
            base = re.sub(r"\.[wn]$", "", mn)
            cyc = 1
            outside = re.sub(r"\[[^\]]*\]", "", ops)
            if re.search(r",\s*(lsl|lsr|asr|ror)\s+#|rrx", outside) and not re.match(r"(lsl|lsr|asr|ror|mov)s?$", base):
                cyc += 1
            regs = re.findall(r"\b(r\d+|sp|lr|pc|ip|sl|sb|fp)\b", ops)
            if re.match(r"(str|cmp|cmn|tst|teq|push|stm|b|bl|bx|blx|cb)", base) or len(ops.split(",")) < 3 and not re.match(r"(mov|mvn|ldr|rev|clz|rbit|uxt|sxt)", base):
                uses = set(regs)
            else:
                uses = set(regs[1:])
            if prev is not None and prev[0] and (prev[0] & uses):
                cyc += 1
            multi = 0
            if re.match(r"(ldm|stm|push|pop)", base):
                multi = max(0, len(re.findall(r"\b(r\d+|sp|lr|pc|ip|sl|sb|fp)\b", ops[ops.index("{"):])) - 1)
            elif re.match(r"(ldrd|strd)", base):
                multi = 1
            dest = set()
            if re.match(r"ldr(b|h|sb|sh)?$", base):
                dest = {regs[0]}
            elif base == "ldrd":
                dest = set(regs[:2])
            self.ins[addr] = (size, cyc, cyc + multi, self.kind(addr))
            prev = (dest,)
            if re.match(r"(b|bl|bx|blx|cbz|cbnz|pop)", base) and base not in ("bic", "bics", "bfi", "bfc"):
                prev = None

    def symbol(self, addr: int) -> str:
        i = bisect.bisect_right(self.sym_addr, addr) - 1
        return self.sym_name[i] if i >= 0 else "?"

    def kind(self, addr: int) -> str:
        sym = self.symbol(addr)
        if sym in PERM_SYMS:
            return "perm"
        i = bisect.bisect_right(self.line_addr, addr) - 1
        if i < 0:
            return "other"
        f, line = self.line_info[i]
        if f == "keccak_thumb2.S":
            return "interleave" if any(a <= line <= b for a, b in self.asm_loops) else "glue"
        fn = next((n for a, b, n in self.funcs.get(f, []) if a <= line <= b), None)
        return CLASS.get((f, fn), CLASS.get((f, None), "other"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build", help="directory under tests/emu holding emu_ls.elf")
    ap.add_argument("--signature", default="s1023b")
    ap.add_argument("--json", default=None)
    ap.add_argument("--keygen-slices", type=int, default=2)
    args = ap.parse_args()
    run_ls.ELF = HERE / args.build / "emu_ls.elf"
    st = Static(run_ls.ELF, ROOT)
    emu = run_ls.Emu()
    uc = emu.uc
    key = run_ls.VEC["key"]
    v = {x["name"]: x for x in run_ls.VEC["signatures"]}[args.signature]

    emu.call("emu_init", counting="none")
    phase_addr = emu.call("emu_phase_addr", counting="none")[0]
    entries = {st.sym[n]: k for n, k in ENTRY_KIND.items() if n in st.sym}
    perm_entry = {st.sym[n] for n in PERM_SYMS if n in st.sym}
    buckets: dict[tuple[int, str], collections.Counter] = collections.defaultdict(collections.Counter)
    perms: collections.Counter = collections.Counter()
    state = {"phase": 0, "kind": "-", "cur": None, "on": False}
    state["cur"] = buckets[(0, "-")]

    def on_block(uc_, addr, size, user):
        if not state["on"]:
            return
        k = entries.get(addr)
        if k is not None and k != state["kind"]:
            state["kind"] = k
            state["cur"] = buckets[(state["phase"], k)]
        if addr in perm_entry:
            perms[(state["phase"], state["kind"])] += 1
        state["cur"][(addr, size)] += 1

    def on_phase(uc_, access, addr, size, value, user):
        state["phase"] = value & 0xFF
        state["cur"] = buckets[(state["phase"], state["kind"])]

    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_phase, begin=phase_addr, end=phase_addr)
    uc.ctl_flush_tb()

    # Key generation: the first slices profiled, the rest only run.
    emu.put(run_ls.BUF, bytes.fromhex(key["seed"]))
    emu.call("emu_keygen_begin", run_ls.BUF, key["epoch"], counting="none")
    r, i = 1, 0
    while r == 1:
        state["on"] = i < args.keygen_slices
        r, _ = emu.call("emu_keygen_step", 11600, counting="none")
        i += 1
    assert emu.get(emu.call("emu_pk", counting="none")[0], 32).hex() == key["public_key"]
    t = v["trace"]
    assert emu.call("emu_preload", t["state_count_before"], counting="none")[0] == 0
    emu.put(run_ls.BUF, bytes.fromhex(v["message"]) + bytes.fromhex(v["test_rnd_seed"]))
    state["on"] = True
    assert emu.call("emu_sign_begin", run_ls.BUF, run_ls.BUF + 32, counting="none")[0] == 1
    r = 1
    while r == 1:
        r, _ = emu.call("emu_sign_step", 11600, counting="none")
    state["on"] = False
    sig = emu.get(emu.call("emu_sig", counting="none")[0], 4420)
    assert r == 0 and sig.hex() == v["signature"], "the signature differs from the vector's"

    # Rows: instructions, model cycles, fetch-bound cycles per kind of work.
    rows: dict[str, dict] = {}
    for (ph, kind), blocks in buckets.items():
        row = rows.setdefault(row_of(PHASES[ph], kind), {"perms": 0, "instr": collections.Counter(),
                                                        "model": collections.Counter(), "multi": collections.Counter(),
                                                        "fetch": collections.Counter()})
        row["perms"] += perms[(ph, kind)]
        for (addr, size), n in blocks.items():
            a = addr
            while a < addr + size:
                isz, cyc, cyc_multi, k = st.ins[a]
                row["instr"][k] += n
                row["model"][k] += n * cyc
                row["multi"][k] += n * cyc_multi
                row["fetch"][k] += n * (cyc_multi if k == "perm" else max(cyc_multi, 0.6 * isz))
                a += isz
    out = {"elf": str(run_ls.ELF), "signature": v["name"], "rows": {}, "note": "counts and models, not device times"}
    hdr = f"{'phase':28s} {'perms':>7s} " + " ".join(f"{k:>10s}" for k in KINDS) + f" {'instr/perm':>10s} {'model/perm':>10s} {'+multi':>8s} {'fetch':>8s}"
    print(f"signature {v['name']}: the vector's bytes ({run_ls.ELF})")
    print("instructions per permutation by kind of work; then all instructions, the author's model, the model with multi-register loads and stores, and with code outside the permutation fetch-bound")
    print(hdr)
    order = list(MEAN_ROWS) + sorted(r for r in rows if r not in MEAN_ROWS)
    for name in order:
        row = rows.get(name)
        if row is None or row["perms"] == 0:
            continue
        p = row["perms"]
        tot = {m: sum(row[m].values()) / p for m in ("instr", "model", "multi", "fetch")}
        print(f"{name:28s} {p:7d} " + " ".join(f"{row['instr'][k] / p:10.1f}" for k in KINDS)
              + f" {tot['instr']:10.1f} {tot['model']:10.1f} {tot['multi']:8.1f} {tot['fetch']:8.1f}")
        out["rows"][name] = {"permutations": p, "per_permutation": tot,
                             "instr_by_kind": {k: row["instr"][k] / p for k in KINDS},
                             "model_by_kind": {k: row["multi"][k] / p for k in KINDS}}
    # The mean signature of SPEC 5.2.
    mean = {m: 0.0 for m in ("instr", "model", "multi", "fetch")}
    by_kind = collections.Counter()
    for name, n in MEAN_ROWS.items():
        row = rows.get(name)
        if row is None or row["perms"] == 0:
            continue
        for m in mean:
            mean[m] += n * sum(row[m].values()) / row["perms"]
        for k in KINDS:
            by_kind[k] += n * row["instr"][k] / row["perms"]
    n_mean = sum(MEAN_ROWS.values())
    print(f"mean signature at s = 1,023 ({n_mean:,} permutations): " + ", ".join(f"{m} {x / 1e6:,.1f} M ({x / n_mean:,.1f} per permutation)" for m, x in mean.items()))
    print("  instructions by kind: " + ", ".join(f"{k} {by_kind[k] / 1e6:,.1f} M ({100 * by_kind[k] / mean['instr']:.2f} %)" for k in KINDS))
    out["mean_signature"] = {"permutations": n_mean, "totals": mean, "per_permutation": {m: x / n_mean for m, x in mean.items()},
                             "instr_by_kind": dict(by_kind), "p99_permutations": LAW_P99_TOTAL}
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
