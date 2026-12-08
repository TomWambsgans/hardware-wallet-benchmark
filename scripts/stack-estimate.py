"""Deepest stack of the built app, estimated from frame sizes and the static call graph.

    env/venv/bin/python scripts/stack-estimate.py [ledger-app]

Inputs, all written by the SDK build (scripts/build.sh, legacy-p99r/scripts/build-rootless.sh; the app Makefile adds -fstack-usage):
  ledger-app/build/nanos2/obj/**/*.su   clang's frame size of every compiled C function
  ledger-app/debug/app.asm              the disassembly: who calls whom (bl / b to a function symbol)
A function without a .su entry (the hand-written assembly) gets the bytes its prologue pushes
(push, vpush, sub sp). Indirect calls (blx through a register) cannot be followed: the signer's
three callbacks are added by hand below, the others (the SDK's event handlers) are counted and
listed. So this is an ESTIMATE of the paths that start at the APDU handler, not a measured
high-water mark; a syscall continues on the OS's own stack.
"""

from __future__ import annotations

import pathlib
import re
import sys

APP = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / "ledger-app")
ASM = APP / "debug" / "app.asm"
# Function pointers of the signer: who calls back whom (ls_wots.h, ls_fors.h callbacks).
# The fast paths (ls_hash_fast.h) add the value-form callbacks; ls_fors.c's static treehash
# may stay a function of its own.
CALLBACKS = {"ls_wots_pk_from_secret": ["wots_secret"], "ls_wots_sign_digits": ["wots_secret"],
             "ls_fors_treehash": ["fors_secret"], "ls_fors_sign_tree": ["fors_secret"],
             "ls_wots_pk_from_secret_v": ["wots_secret_v"], "ls_fors_sign_tree_v": ["fors_secret_v"],
             "treehash": ["fors_secret", "fors_secret_v"]}

frames: dict[str, int] = {}
for su in (APP / "build").rglob("*.su"):
    for line in su.read_text().splitlines():
        loc, size, _ = line.split("\t")
        name = loc.split(":")[-1]
        frames[name] = max(frames.get(name, 0), int(size))

calls: dict[str, set[str]] = {}
prologue: dict[str, int] = {}
indirect: dict[str, int] = {}
cur, in_prologue = None, False
head = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
target = re.compile(r"\t(bl|b|b\.w|blx|bx|beq|bne|cbz|cbnz)\s.*<([^>+]+)>")
for line in ASM.read_text().splitlines():
    m = head.match(line)
    if m:
        cur, in_prologue = m.group(1), True
        calls[cur], prologue[cur] = set(), 0
        continue
    if cur is None or "\t" not in line:
        continue
    ins = line.split("\t", 1)[1].strip() if ":" in line else ""
    if in_prologue:
        mp = re.match(r"(push|vpush)(?:\.w)?\s+\{([^}]*)\}", ins)
        ms = re.match(r"sub(?:\.w|s)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", ins)
        if mp:
            regs = 0
            for part in mp.group(2).split(","):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-")
                    regs += int(b.strip()[1:]) - int(a.strip()[1:]) + 1
                else:
                    regs += 1
            prologue[cur] += regs * (8 if mp.group(1) == "vpush" else 4)
        elif ms:
            prologue[cur] += int(ms.group(1), 0)
        elif not ins.startswith(("mov", "ldr", "add", "str", "cmp", "it", "lsl", "movs", "movw", "movt")):
            in_prologue = False
    m = target.search(line)
    if m and m.group(2) != cur:
        calls[cur].add(m.group(2))
    if re.search(r"\tblx\s+r\d+", line):
        indirect[cur] = indirect.get(cur, 0) + 1

for f, extra in CALLBACKS.items():
    if f in calls:
        calls[f].update(extra)


def frame(f: str) -> int:
    return frames[f] if f in frames else prologue.get(f, 0)


memo: dict[str, tuple[int, list[str]]] = {}


def deepest(f: str, path: tuple[str, ...] = ()) -> tuple[int, list[str]]:
    if f in memo:
        return memo[f]
    if f in path:  # recursion: not followed (the signer has none; reported below if met)
        recursion.add(f)
        return 0, []
    best, chain = 0, []
    for g in calls.get(f, ()):
        if g in calls:
            d, c = deepest(g, path + (f,))
            if d > best:
                best, chain = d, c
    memo[f] = (frame(f) + best, [f] + chain)
    return memo[f]


recursion: set[str] = set()
print(f"{ASM}: {len(calls)} functions, {len(frames)} with a clang frame size, "
      f"{sum(1 for f in calls if f not in frames)} from their prologue")
# The entry points of the app at hand: the final-set app's (lsf_*) or the P99r app's (ls_*).
PREFIX = "lsf_" if any(f.startswith("lsf_dev_") for f in calls) else "ls_"
VERIFY = "lsf_verify_top" if PREFIX == "lsf_" else "ls_verify"
for entry in ("main", "app_main", PREFIX + "dev_keygen_begin", PREFIX + "dev_keygen_step", PREFIX + "dev_sign_begin",
              PREFIX + "dev_sign_step", PREFIX + "dev_init", VERIFY, "io_recv_command"):
    if entry not in calls:
        print(f"{entry:22s} (inlined or absent)")
        continue
    d, chain = deepest(entry)
    print(f"{entry:22s} {d:6,} bytes: " + " > ".join(f"{g}({frame(g)})" for g in chain))
reach, todo = set(), ["main"]
while todo:
    f = todo.pop()
    if f in reach or f not in calls:
        continue
    reach.add(f)
    todo.extend(calls[f])
ind = {f: n for f, n in indirect.items() if f in reach}
print(f"indirect calls not followed, in functions reachable from main: {sum(ind.values())} in {len(ind)} functions "
      f"({', '.join(sorted(ind)[:12])}{', ...' if len(ind) > 12 else ''})")
if recursion:
    print(f"recursion met (not followed) at: {', '.join(sorted(recursion))}")
