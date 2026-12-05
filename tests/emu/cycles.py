"""Static cycle model of a branch-free loop in the generated Thumb-2 (Cortex-M33 / M35P).

    .venv/bin/python tests/emu/cycles.py [file.S function]

Rules, from the Nano S Plus probes (README "Compression functions") and checked on the
Trezor Safe 3 against measured Keccak-f[1600] cycles:
  - 1 cycle per instruction;
  - +1 for a data-processing instruction with a shifted register operand (`, ror #n`);
  - ldm/stm/push/pop: one per register, +1; ldrd/strd: 2;
  - +1 when an instruction reads the register a load wrote just before it;
  - +2 for a taken branch (the loop's bne, the return).
A function is: straight code up to label `1:`, a body run `iterations` times (ending in
`bne 1b`), then straight code to the return.
"""

from __future__ import annotations

import pathlib
import re
import sys

REGS = re.compile(r"\b(r1[0-2]|r[0-9]|lr|sp)\b")
SHIFTED = re.compile(r",\s*(ror|lsl|lsr|asr)\s*#")


def reglist(text: str) -> list[str]:
    out = []
    for part in text.split(","):
        part = part.strip()
        m = re.fullmatch(r"r(\d+)-r(\d+)", part)
        if m:
            out += [f"r{i}" for i in range(int(m[1]), int(m[2]) + 1)]
        elif part:
            out.append(part)
    return out


def parse(line: str):
    """(mnemonic, defs, uses, cycles, is_load)."""
    line = line.split("@")[0].strip()
    mnem, _, ops = line.partition(" ")
    base = mnem.rstrip("s") if mnem not in ("bics",) else "bic"
    if mnem in ("bics", "eors", "ands", "orrs", "movs", "adds", "subs", "lsls", "lsrs", "rors"):
        base = mnem[:-1]
    if base in ("ldm", "stm", "push", "pop"):
        regs = reglist(ops[ops.index("{") + 1:ops.index("}")])
        addr = [] if base in ("push", "pop") else REGS.findall(ops.split("{")[0])
        load = base in ("ldm", "pop")
        wb = ["sp"] if base in ("push", "pop") else (addr if "!" in ops else [])
        defs = (regs if load else []) + wb
        uses = addr + ([] if load else regs) + (["sp"] if base in ("push", "pop") else [])
        return mnem, set(defs), set(uses), len(regs) + 1, load
    regs = REGS.findall(ops)
    if base.startswith("ldr") or base.startswith("str"):
        load = base.startswith("ldr")
        n = 2 if base in ("ldrd", "strd") else 1
        data = regs[:n]
        addr = regs[n:]
        wb = addr[:1] if ("!" in ops or re.search(r"\],\s*#", ops)) else []
        defs = (data if load else []) + wb
        uses = addr + ([] if load else data)
        return mnem, set(defs), set(uses), 2 if n == 2 else 1, load
    if base in ("cmp", "tst", "teq", "cmn"):
        return mnem, set(), set(regs), 1 + bool(SHIFTED.search(ops)), False
    if base in ("b", "bne", "beq", "bl", "bx"):
        return mnem, set(), set(regs), 3, False
    if not regs:
        return mnem, set(), set(), 1, False
    d, uses = regs[0], regs[1:]
    if base in ("bfi", "movt"):
        uses = regs
    cyc = 1 + (bool(SHIFTED.search(ops)) and base not in ("mov", "ror", "lsl", "lsr", "asr"))
    return mnem, {d}, set(uses), cyc, False


def block_cycles(lines: list[str], prev_load_defs: set[str] = frozenset()) -> tuple[int, set[str]]:
    total, last = 0, set(prev_load_defs)
    for line in lines:
        mnem, defs, uses, cyc, load = parse(line)
        if uses & last:
            cyc += 1
        total += cyc
        last = defs if load else set()
    return total, last


def function_lines(path: pathlib.Path, name: str) -> list[str]:
    text = path.read_text().splitlines()
    start = text.index(f"{name}:")
    out = []
    for line in text[start + 1:]:
        if line.strip().startswith(f".size {name}"):
            break
        s = line.strip()
        if s and not s.startswith(".") and not s.startswith("@"):
            out.append(s)
    return out


def model(path: pathlib.Path, name: str, iterations: int) -> dict:
    lines = function_lines(path, name)
    i1 = lines.index("1:")
    iend = next(i for i, s in enumerate(lines) if s.startswith("bne 1b"))
    pro, body, epi = lines[:i1], lines[i1 + 1:iend + 1], lines[iend + 1:]
    cp, last = block_cycles(pro)
    cb1, last1 = block_cycles(body, last)
    cb, lastb = block_cycles(body, last1)  # steady state (the loop's back edge)
    ce, _ = block_cycles(epi, lastb)
    return {"prologue": cp, "body": cb, "epilogue": ce, "instructions_body": len(body) - sum(s.endswith(":") for s in body),
            "total": cp + cb1 + cb * (iterations - 1) + ce}


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parents[2]
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / "ledger-app/src/crypto/keccak_thumb2.S"
    name = sys.argv[2] if len(sys.argv) > 2 else "keccakf1600_asm"
    iters = int(sys.argv[3]) if len(sys.argv) > 3 else 24
    print(name, model(path, name, iters))
