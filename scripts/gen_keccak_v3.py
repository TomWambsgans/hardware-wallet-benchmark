"""Generate Keccak-f[1600] "v3" for the Nano S Plus: the rho rotations folded into the
operands of the following instructions (no standalone `ror` in the round), in a loop of
ONE round, out of place, as scripts/gen_asm.py's second version.

    python3 scripts/gen_keccak_v3.py            # writes ledger-app/src/crypto/keccak_v3_thumb2.S
                                                #        ledger-app/src/crypto/keccak_v3_rot.h
    python3 scripts/gen_keccak_v3.py --report   # the same, and prints counts, sizes, the tables

The representation ("v3"; one table P per variant, in keccak_v3_rot.h)
----------------------------------------------------------------------
The bit-interleaved state of gen_asm.py is 50 words A[w], w = 2 (x + 5 y) + h (h = 0 the
lane's even bits, 1 its odd bits). The v3 state stores, in the SAME slot,

    S[w] = ror32(A[w], P[w])          (A[w] = rol32(S[w], P[w]))

with a constant P[w] in 0..31 per slot: a "pending left rotation". The slots keep their
identity (no half is swapped in storage), so a conversion is one rotation per word, and a
value that is rotation-invariant per word (the digit sum of the counter search) needs none.

Why a single out-of-place round can keep P fixed
------------------------------------------------
Every value of the round is held as a register V with a pending rotation p, meaning the
logical word rol32(V, p). An instruction `op d, a, b, ror #k` computes, for logical words,
L_d = L_a op rol32(L_b, r) when k = (p_a - p_b - r) mod 32, and then p_d = p_a: the result
inherits the pending rotation of the operand that is NOT rotated. So:

  theta parity   C[x].h = xor of the column:    eor C, C, S, ror #(p_C - P[w])      p_C = P of row 0's word
  theta D        D[x].e = C[x-1].e ^ rol(C[x+1].o, 1), D[x].o = C[x-1].o ^ C[x+1].e
                 form 0: eor D, Ca, Cb, ror #(p_Ca - p_Cb - r)     p_D = p_Ca
                 form 1: eor D, Cb, Ca, ror #(p_Cb + r - p_Ca)     p_D = p_Cb + r
  theta apply    E = S ^ D:  mode D: eor E, D, S, ror #(p_D - P[w])    p_E = p_D
                             mode S: eor E, S, D, ror #(P[w] - p_D)    p_E = P[w]
  rho, pi, chi   out(X, Y, h) = B0 ^ (~B1 & B2), B_j = rol32(E_j, rot_j) with E_j the source
                 word of (X + j, Y, h) (odd rho offsets take the other half: keccak_source),
                 so p_Bj = p_Ej + rot_j without touching the register:
                     bic T, E2, E1, ror #(p_B2 - p_B1)                 p_T = p_B2
                 A:  eor T, E0, T, ror #(p_B0 - p_B2)                  P[out] = p_B0
                 B:  eor T, T, E0, ror #(p_B2 - p_B0)                  P[out] = p_B2
  iota           eor T, T, rc with rc = ror32(RC half, P[h]); P[0] = P[1] = 0 here, so the
                 round-constant table is gen_asm.py's (keccak_rc), unchanged.

P[out] is thus "P of one parent + a constant" (through E, D and C the parent is a row-0
word; in mode S it is the source word itself). The parents form a functional graph on the
50 words; the scheme is consistent iff every cycle's constants sum to 0 mod 32. Lane 0 is
the root: its rho offset is 0 and pi fixes it, so with mode S and form A, P[0] = P[0] + 0
and P[1] = P[1] + 0 hold for any value; 0 is chosen. Every D word is then rooted in lane 0
through its form (searched below), every other word hangs off a D word: no cycle but the two
trivial ones, no fix-up rotation anywhere. The generator solves P from the choices and the
round is checked in Python (a small interpreter of the emitted text) before the file is
written; tests/emu and tests/native check the assembled code.

Variants
--------
  v3a  as few instructions as found: 363 a round. A row half lives in FIVE registers with no
       chi temporary (each output goes into a register that is free or dies there), which
       leaves seven registers for D words (5 reloads and 4 stores a round instead of 7 and 6).
       Chi's eor is in form A or B, whichever leaves fewer rotated operands; 32 instructions a
       round rotate the register the previous instruction wrote, 10 one written two earlier.
  v3b  367 a round, the second version's register plan (five words, a temporary, six D
       registers). No rotated operand is a register that an ALU instruction wrote fewer than
       three instructions earlier -- the only case the device has measured (probe 51 of
       2026-11-11 rotated a register written three instructions earlier). Chi's eor is in form
       B (it rotates E0, not the bic's result); lane 0's two outputs keep form A with iota's
       loads scheduled between the bic and the eor; the scheduler keeps the distance.
They differ in what they assume of the core; the device decides (BENCH 33 and 35).

Entry points (X = a or b)
-------------------------
  void keccakf1600_v3X_from_asm(uint32_t dst[50], const uint32_t rc[48], const uint32_t src[50])
        dst = Keccak-f(src), both in the v3 representation; src only read (dst may be src).
  void keccak_v3X_enc_asm(uint32_t dst[50], const uint32_t src[50])   interleaved -> v3 (dst may be src)
  void keccak_v3X_dec_asm(uint32_t dst[50], const uint32_t src[50])   v3 -> interleaved (dst may be src)
  void keccakf1600_v3X_asm(uint32_t s[50], const uint32_t rc[48])     in place, interleaved in and out
  void keccak256_oneblock16_v3X_asm(uint32_t out[4], const uint32_t block[16], uint32_t len, const uint32_t rc[48])
  void keccak256_chain16_v3X_asm(uint32_t val[4], const uint32_t head[8], uint32_t p, uint32_t steps,
                                 const uint32_t rc[48])
        val and head[2..7] in the v3 representation of state words 8..11 and 2..7 (keccak.c converts).
All are position independent, preserve r4-r11 and sp, read no data from flash, and use the
frame of the second version (252 bytes + 36 of saved registers): keccak_stack_wipe covers it.
"""

import importlib.util
import pathlib
import random
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("gen_asm", HERE / "gen_asm.py")
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)

ROOT = HERE.parent
OUT = ROOT / "ledger-app" / "src" / "crypto"
M32 = 0xFFFFFFFF
LOW = G.LOW
ROW_ORDER = G.KECCAK_ROW_ORDER_V2
# The row order of the 5-register rows (v3a): the first of the orders with (0, 1) last that
# cost least with SEVEN D registers (5 reloads and 4 stores a round; exhaustive search over
# the 9! orders, data/phase3/keccak-v3/work/dsearch.py; six registers cannot do better than
# the second version's 7 + 6, with or without a one-use load of a D word into a temporary).
ROW_ORDER5 = [(0, 0), (1, 1), (3, 0), (4, 1), (2, 0), (3, 1), (4, 0), (2, 1), (1, 0), (0, 1)]
APOOL = ["r2", "r3", "r4", "r5", "r6"]                    # a row half's five words
DPOOL5 = ["r7", "r8", "r9", "r10", "r11", "r12", "lr"]    # D words, 5-register rows
src_word = G.keccak_source


def ror32(x, k):
    k %= 32
    return ((x >> k) | (x << (32 - k))) & M32 if k else x & M32


def rol32(x, k):
    return ror32(x, (32 - k) % 32)


# ---------------------------------------------------------------------------
# Reference (Python): Keccak-f on 25 lanes, and the interleaved view.

def keccak_f(lanes):
    a = list(lanes)
    M = (1 << 64) - 1
    rl = lambda x, n: ((x << n) | (x >> (64 - n))) & M if n else x
    for rc in G.keccak_rc64():
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rl(a[x + 5 * y], G.KECCAK_RHO[x + 5 * y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & M & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        a[0] ^= rc
    return a


def to_words(lanes):
    out = []
    for lane in lanes:
        out += list(G.interleave(lane))
    return out


def from_words(words):
    lanes = []
    for i in range(25):
        e, o = words[2 * i], words[2 * i + 1]
        lanes.append(sum(((e >> j) & 1) << (2 * j) | ((o >> j) & 1) << (2 * j + 1) for j in range(32)))
    return lanes


# ---------------------------------------------------------------------------
# The pending rotations.

def d_operands(item):
    """C words (a, b) of D word item = 2 x + h, and the left rotation r of b."""
    x, h = divmod(item, 2)
    if h == 0:
        return 2 * ((x + 4) % 5), 2 * ((x + 1) % 5) + 1, 1
    return 2 * ((x + 4) % 5) + 1, 2 * ((x + 1) % 5), 0


class Choices:
    def __init__(self, dform, emode, ovar):
        self.dform, self.emode, self.ovar = dform, emode, ovar  # [10] of 0/1, [50] of 'D'/'S', [50] of 'A'/'B'


def solve(ch):
    """P[50], pend of C (= P of row 0), D, E; None if a cycle is inconsistent."""
    parent, const = [None] * 50, [0] * 50
    for Y in range(5):
        for h in range(2):
            for X in range(5):
                wo = 2 * (X + 5 * Y) + h
                j = 0 if ch.ovar[wo] == "A" else 2
                i, sh, rot = src_word((X + j) % 5, Y, h)
                ws = 2 * i + sh
                if ch.emode[ws] == "S":
                    parent[wo], const[wo] = ws, rot
                else:
                    item = 2 * (i % 5) + sh
                    a, b, r = d_operands(item)
                    if ch.dform[item] == 0:
                        parent[wo], const[wo] = a, rot           # C word a = row-0 word a
                    else:
                        parent[wo], const[wo] = b, rot + r
    P = [None] * 50
    for w in range(50):
        if P[w] is not None:
            continue
        path, seen, v = [], {}, w
        while P[v] is None and v not in seen:
            seen[v] = len(path)
            path.append(v)
            v = parent[v]
        if P[v] is None:  # a new cycle, starting at v
            cyc = path[seen[v]:]
            if sum(const[u] for u in cyc) % 32:
                return None
            P[v] = 0      # the cycle's free constant
            for u in reversed(cyc[1:]):
                P[u] = (P[parent[u]] + const[u]) % 32
            path = path[:seen[v]]
        for u in reversed(path):
            P[u] = (P[parent[u]] + const[u]) % 32
    for w in range(50):
        assert P[w] == (P[parent[w]] + const[w]) % 32
    pC = P[:10]
    pD = []
    for item in range(10):
        a, b, r = d_operands(item)
        pD.append(pC[a] if ch.dform[item] == 0 else (pC[b] + r) % 32)
    pE = [P[w] if ch.emode[w] == "S" else pD[2 * ((w // 2) % 5) + w % 2] for w in range(50)]
    return P, pC, pD, pE


def count_rotations(ch, sol):
    """Rotated operands a round (instructions whose second operand has ror #k, k != 0)."""
    P, pC, pD, pE = sol
    n = sum((pC[w] - P[10 * y + w]) % 32 != 0 for y in range(1, 5) for w in range(10))
    for item in range(10):
        a, b, r = d_operands(item)
        n += ((pC[a] - pC[b] - r) % 32 != 0)
    for w in range(50):
        n += (pE[w] - P[w]) % 32 != 0 if ch.emode[w] == "D" else (P[w] - pD[2 * ((w // 2) % 5) + w % 2]) % 32 != 0
    for Y in range(5):
        for h in range(2):
            pb = []
            for X in range(5):
                i, sh, rot = src_word(X, Y, h)
                pb.append((pE[2 * i + sh] + rot) % 32)
            for X in range(5):
                n += (pb[(X + 2) % 5] - pb[(X + 1) % 5]) % 32 != 0
                n += (pb[X] - pb[(X + 2) % 5]) % 32 != 0
    return n


# C-visible words: outputs 0..3 (a value), inputs 8..21 (address, value, second value, padding).
C_WORDS_OUT, C_WORDS_IN = range(0, 4), range(8, 22)


def choose(variant, seed=1, tries=4000):
    """The choices of a variant: lane 0 is the root (mode S, form A), every other word is in
    mode D; v3a has form A everywhere, v3b form B everywhere but on lane 0. The 10 D forms
    are searched exhaustively, then single words are moved to mode S or to the other form
    when that is consistent and scores better: P = 0 on the words C code reads and writes,
    then as few rotated operands as possible."""
    base_var = "A" if variant == "a" else "B"

    def make(dbits, emode=None, ovar=None):
        e = emode or ["S", "S"] + ["D"] * 48
        o = ovar or ["A", "A"] + [base_var] * 48
        return Choices([(dbits >> i) & 1 for i in range(10)], list(e), list(o))

    def score(ch):
        sol = solve(ch)
        if sol is None or sol[0][0] or sol[0][1]:
            return None
        P = sol[0]
        return (sum(P[w] != 0 for w in C_WORDS_OUT) * 4 + sum(P[w] != 0 for w in C_WORDS_IN), count_rotations(ch, sol))

    best = min(((score(make(d)), d) for d in range(1024) if score(make(d)) is not None), default=None)
    assert best is not None, "no consistent D forms"
    ch, sc = make(best[1]), best[0]
    rng = random.Random(seed)
    for _ in range(tries):
        c2 = Choices(list(ch.dform), list(ch.emode), list(ch.ovar))
        w = rng.randrange(2, 50)
        k = rng.randrange(3)
        if k == 0:
            c2.emode[w] = "S" if c2.emode[w] == "D" else "D"
        elif k == 1 and variant == "a":
            c2.ovar[w] = "B" if c2.ovar[w] == "A" else "A"
        else:
            i = rng.randrange(10)
            c2.dform[i] ^= 1
        s2 = score(c2)
        if s2 is not None and s2 < sc:
            ch, sc = c2, s2
    return ch, solve(ch), sc


# ---------------------------------------------------------------------------
# Emission.

class Op(G.Op):
    def __init__(self, text, defs=(), uses=(), mem=None, load=False, rot=None):
        super().__init__(text, defs, uses, mem, load)
        self.rot = rot  # the register used as a rotated operand, if any


def schedule(ops, min_dist):
    """gen_asm.py's list scheduling (program order; an instruction using the register a load
    just wrote waits one slot when anything else is ready). With min_dist > 1, an instruction
    whose rotated operand was written fewer than min_dist instructions earlier waits as well,
    when something else is ready; a load-use stall (a measured cycle) is avoided first."""
    deps = []
    for i, a in enumerate(ops):
        d = set()
        for j in range(i):
            b = ops[j]
            if (a.uses & b.defs) or (a.defs & b.uses) or (a.defs & b.defs) or (
                    a.mem == b.mem == "sp" and not (a.load and b.load)):
                d.add(j)
        deps.append(d)
    done, out, hist = set(), [], []

    def cost(i):
        c = 0
        if hist and ops[hist[-1]].load and ops[i].uses & ops[hist[-1]].defs:
            c += 100
        if ops[i].rot is not None:
            for back in range(1, min_dist):
                if len(hist) >= back and ops[i].rot in ops[hist[-back]].defs:
                    c += 10 if back == 1 else 1
        return c

    while len(done) < len(ops):
        ready = [i for i in range(len(ops)) if i not in done and deps[i] <= done]
        pick = min(ready, key=lambda i: (cost(i), i))
        done.add(pick)
        out.append(ops[pick].text)
        hist.append(pick)
    return out


def alu3(op, d, n, m, k):
    """d = n op (m ror k)."""
    if k % 32 == 0:
        if d == n:
            return G.alu(op, d, n, m)
        if d == m and op == "eor":
            return G.alu(op, d, m, n)
        return f"    {op} {d}, {n}, {m}"
    return f"    {op} {d}, {n}, {m}, ror #{k % 32}"


def gen_from(name, variant, ch, sol, rows5=False):
    """rows5: a row half in FIVE registers and no chi temporary (each output is computed into
    a register that is free or dies there: out0 and out1 into the register of the word loaded
    last, before it is loaded; then out4 into E1's, out2 into the same, out3 into E0's), which
    leaves seven registers for D words instead of six."""
    P, pC, pD, pE = sol
    row_order = ROW_ORDER5 if rows5 else ROW_ORDER
    n_res = 7 if rows5 else 6
    assert P[0] == 0 and P[1] == 0
    RS, RD = "r0", "r1"
    DT, RCP, RCEND, BUF, XOR, FRAME = 0, 40, 44, 48, 248, 252
    out = G.function(name)
    e = out.append
    e("    push {r4-r11, lr}")
    e(f"    sub sp, sp, #{FRAME}")
    e(f"    str r1, [sp, #{RCP}]")
    e("    add r3, r1, #192")
    e(f"    str r3, [sp, #{RCEND}]")
    e(f"    add {RD}, sp, #{BUF}")
    e(f"    eor r3, r0, {RD}")
    e(f"    str r3, [sp, #{XOR}]")
    e(f"    mov {RS}, r2")
    e("1:")
    # Theta parities, lazily: C word w keeps row 0's pending rotation.
    C = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "lr"]
    e(f"    ldm {RS}, {{r4-r12, lr}}")
    words = [(y, w) for y in range(1, 5) for w in range(10)]

    def par(k):
        y, w = words[k]
        return alu3("eor", C[w], C[w], ("r2", "r3")[k % 2], pC[w] - P[10 * y + w])

    for k, (y, w) in enumerate(words):
        e(f"    ldr {('r2', 'r3')[k % 2]}, [{RS}, #{4 * (10 * y + w)}]")
        if k:
            e(par(k - 1))
    e(par(len(words) - 1))

    # D words: which stay in registers (Belady over the rows' accesses), as gen_asm.py.
    seq = []
    for Y, h in row_order:
        for X in range(5):
            i, sh, _ = src_word(X, Y, h)
            seq.append(2 * (i % 5) + sh)
    initial = list(dict.fromkeys(seq))[:n_res]
    cache, plan, tabled = list(initial), [], set()
    for k, item in enumerate(seq):
        if item in cache:
            plan.append(None)
            continue
        nxt = {c: next((j for j in range(k + 1, len(seq)) if seq[j] == c), len(seq)) for c in cache}
        victim = max(cache, key=nxt.get)
        cache[cache.index(victim)] = item
        plan.append(victim)
        tabled.add(item)

    def allocate(order):
        reg_of = {w: C[w] for w in range(10)}
        uses_left = {w: 2 for w in range(10)}
        free, dreg, steps = ["r2", "r3"], {}, []
        for item in order:
            a, b, _ = d_operands(item)
            for w in (a, b):
                uses_left[w] -= 1
            dying = [reg_of[w] for w in (a, b) if uses_left[w] == 0]
            want_low = item not in initial
            low = set(APOOL) if rows5 else LOW
            d = min(dying + free, key=lambda r: ((r in low) != want_low, r not in dying))
            if not want_low and d in low:
                return None
            if d in free:
                free.remove(d)
            free += [r for r in dying if r != d]
            steps.append((item, d, reg_of[a], reg_of[b]))
            if want_low:
                free.append(d)
            else:
                dreg[item] = d
        return steps, dreg, free

    def d_rotated(item):
        a, b, r = d_operands(item)
        k = (pC[a] - pC[b] - r) % 32 if ch.dform[item] == 0 else (pC[b] + r - pC[a]) % 32
        return (b if ch.dform[item] == 0 else a) if k else None

    rng, order = random.Random(0), list(range(10))
    while True:
        res = allocate(order)
        # v3b: the first D words must not rotate what the last parity instructions wrote
        # (C[9] one instruction, C[8] two instructions before the first D).
        if res is not None:
            if variant != "b":
                break
            first, second = res[0][0][0], res[0][1][0]
            gap = 1 if first in tabled else 0  # a store between the first and the second D
            if d_rotated(first) not in (8, 9) and (gap or d_rotated(second) != 9):
                break
        rng.shuffle(order)
    steps, dreg, free = res
    for item, d, ra, rb in steps:
        a, b, r = d_operands(item)
        if ch.dform[item] == 0:
            e(alu3("eor", d, ra, rb, pC[a] - pC[b] - r))
        else:
            e(alu3("eor", d, rb, ra, pC[b] + r - pC[a]))
        if item in tabled:
            e(f"    str {d}, [sp, #{DT + 4 * item}]")
    if rows5:
        assert sorted(free) == sorted(APOOL) and sorted(dreg.values()) == sorted(DPOOL5)
        ops, p_reg = rows_in_five(ch, sol, row_order, seq, plan, dreg, RS, RD, DT, RCP)
        ops.append(Op(f"    ldr {APOOL[0]}, [sp, #{RCEND}]", [APOOL[0]], ["sp"], "sp", True))
        ops.append(Op(f"    ldr {APOOL[1]}, [sp, #{XOR}]", [APOOL[1]], ["sp"], "sp", True))
        ops.append(Op(f"    mov {RS}, {RD}", [RS], [RD]))
        ops.append(Op(G.alu("eor", RD, RD, APOOL[1]), [RD], [RD, APOOL[1]]))
        out.extend(schedule(ops, min_dist=1))
        e(f"    cmp {p_reg}, {APOOL[0]}")
        e("    bne 1b")
        e(f"    add sp, sp, #{FRAME}")
        e("    pop {r4-r11, pc}")
        e(f"    .size {name}, . - {name}")
        return out
    assert sorted(free) == sorted(f"r{i}" for i in range(2, 8))
    B, T = ["r2", "r3", "r4", "r5", "r6"], "r7"

    ops, k = [], 0
    for Y, h in ROW_ORDER:
        pb = []
        for X in range(5):
            i, sh, rot = src_word(X, Y, h)
            ws = 2 * i + sh
            item = seq[k]
            if plan[k] is not None:
                r = dreg.pop(plan[k])
                dreg[item] = r
                ops.append(Op(f"    ldr {r}, [sp, #{DT + 4 * item}]", [r], ["sp"], "sp", True))
            k += 1
            D = dreg[item]
            ops.append(Op(f"    ldr {B[X]}, [{RS}, #{4 * ws}]", [B[X]], [RS], "rs", True))
            if ch.emode[ws] == "D":
                kk = (pD[item] - P[ws]) % 32
                ops.append(Op(alu3("eor", B[X], D, B[X], kk), [B[X]], [B[X], D], rot=B[X] if kk else None))
            else:
                kk = (P[ws] - pD[item]) % 32
                ops.append(Op(alu3("eor", B[X], B[X], D, kk), [B[X]], [B[X], D], rot=D if kk else None))
            pb.append((pE[ws] + rot) % 32)
        for X in ([1, 2, 3, 4, 0] if Y == 0 else range(5)):
            wo = 2 * (X + 5 * Y) + h
            b0, b1, b2 = B[X], B[(X + 1) % 5], B[(X + 2) % 5]
            p0, p1, p2 = pb[X], pb[(X + 1) % 5], pb[(X + 2) % 5]
            kk = (p2 - p1) % 32
            ops.append(Op(alu3("bic", T, b2, b1, kk), [T], [b1, b2], rot=b1 if kk else None))
            iota = []
            if Y == 0 and X == 0:
                p, rc = B[3], B[4]
                iota.append(Op(f"    ldr {p}, [sp, #{RCP}]", [p], ["sp"], "sp", True))
                if h == 0:
                    iota.append(Op(f"    ldr {rc}, [{p}], #8", [rc, p], [p], "rc", True))
                    iota.append(Op(f"    str {p}, [sp, #{RCP}]", [], [p, "sp"], "sp"))
                else:
                    iota.append(Op(f"    ldr {rc}, [{p}, #-4]", [rc], [p], "rc", True))
            if variant == "b":
                ops += iota  # in program order before the eor: fillers between the bic and it
                iota = []
            if ch.ovar[wo] == "A":
                kk = (p0 - p2) % 32
                ops.append(Op(alu3("eor", T, b0, T, kk), [T], [T, b0], rot=T if kk else None))
                assert P[wo] == p0
            else:
                kk = (p2 - p0) % 32
                ops.append(Op(alu3("eor", T, T, b0, kk), [T], [T, b0], rot=b0 if kk else None))
                assert P[wo] == p2
            ops += iota
            if Y == 0 and X == 0:
                ops.append(Op(G.alu("eor", T, T, B[4]), [T], [T, B[4]]))
            ops.append(Op(f"    str {T}, [{RD}, #{4 * wo}]", [], [T, RD], "rd"))
    ops.append(Op(f"    ldr {B[0]}, [sp, #{RCEND}]", [B[0]], ["sp"], "sp", True))
    ops.append(Op(f"    ldr {B[1]}, [sp, #{XOR}]", [B[1]], ["sp"], "sp", True))
    ops.append(Op(f"    mov {RS}, {RD}", [RS], [RD]))
    ops.append(Op(G.alu("eor", RD, RD, B[1]), [RD], [RD, B[1]]))
    body = schedule(ops, min_dist=(3 if variant == "b" else 1))
    out.extend(body)
    assert ROW_ORDER[-1] == (0, 1)
    e(f"    cmp {B[3]}, {B[0]}")
    e("    bne 1b")
    e(f"    add sp, sp, #{FRAME}")
    e("    pop {r4-r11, pc}")
    e(f"    .size {name}, . - {name}")
    return out


def rows_in_five(ch, sol, row_order, seq, plan, dreg, RS, RD, DT, RCP):
    """The ten row halves in five registers each (APOOL), D words in seven (dreg: item ->
    register, updated by the plan's reloads). Returns the operations in program order and the
    register that holds the round-constant pointer at the end of the round."""
    P, pC, pD, pE = sol
    A = APOOL
    ops, k, p_end = [], 0, None
    assert row_order[-1] == (0, 1) and row_order.index((0, 0)) < len(row_order) - 1
    for Y, h in row_order:
        pb = [None] * 5
        k0 = k

        def e_load(X):
            i, sh, rot = src_word(X, Y, h)
            ws = 2 * i + sh
            item = seq[k0 + X]
            if plan[k0 + X] is not None:
                r = dreg.pop(plan[k0 + X])
                dreg[item] = r
                ops.append(Op(f"    ldr {r}, [sp, #{DT + 4 * item}]", [r], ["sp"], "sp", True))
            ops.append(Op(f"    ldr {A[X]}, [{RS}, #{4 * ws}]", [A[X]], [RS], "rs", True))

        def e_eor(X):
            i, sh, rot = src_word(X, Y, h)
            ws = 2 * i + sh
            item = seq[k0 + X]
            D = dreg[item]
            if ch.emode[ws] == "D":
                kk = (pD[item] - P[ws]) % 32
                ops.append(Op(alu3("eor", A[X], D, A[X], kk), [A[X]], [A[X], D], rot=A[X] if kk else None))
            else:
                kk = (P[ws] - pD[item]) % 32
                ops.append(Op(alu3("eor", A[X], A[X], D, kk), [A[X]], [A[X], D], rot=D if kk else None))
            pb[X] = (pE[ws] + rot) % 32

        def e_ops(X):
            e_load(X)
            e_eor(X)

        def out_ops(X, T, rc=None, load_next=None):
            wo = 2 * (X + 5 * Y) + h
            b0, b1, b2 = A[X], A[(X + 1) % 5], A[(X + 2) % 5]
            p0, p1, p2 = pb[X], pb[(X + 1) % 5], pb[(X + 2) % 5]
            assert T not in (b0, b1) and None not in (p0, p1, p2)
            kk = (p2 - p1) % 32
            ops.append(Op(alu3("bic", T, b2, b1, kk), [T], [b1, b2], rot=b1 if kk else None))
            if ch.ovar[wo] == "A":
                kk = (p0 - p2) % 32
                ops.append(Op(alu3("eor", T, b0, T, kk), [T], [T, b0], rot=T if kk else None))
                assert P[wo] == p0
            else:
                kk = (p2 - p0) % 32
                ops.append(Op(alu3("eor", T, T, b0, kk), [T], [T, b0], rot=b0 if kk else None))
                assert P[wo] == p2
            if rc is not None:
                ops.append(Op(G.alu("eor", T, T, rc), [T], [T, rc]))
            if load_next is not None:   # a load into a register that just became free: the store
                e_load(load_next)       # below then separates it from its use
            ops.append(Op(f"    str {T}, [{RD}, #{4 * wo}]", [], [T, RD], "rd"))

        # Iota's loads come first in program order (their registers are free from the start
        # of the row half), so that the scheduler has the words' loads to put between them.
        rc = None
        if (Y, h) == (0, 0):
            # The pointer through A[4] (then out0's temporary), the constant in A[3] (then E3).
            ops.append(Op(f"    ldr {A[4]}, [sp, #{RCP}]", [A[4]], ["sp"], "sp", True))
            ops.append(Op(f"    ldr {A[3]}, [{A[4]}], #8", [A[3], A[4]], [A[4]], "rc", True))
            ops.append(Op(f"    str {A[4]}, [sp, #{RCP}]", [], [A[4], "sp"], "sp"))
        elif (Y, h) == (0, 1):
            # The last row half: two D registers that its five words do not need hold the
            # pointer (until the loop's end test) and the constant.
            d2 = dict(dreg)
            busy = set()
            for X in range(5):
                item = seq[k0 + X]
                if plan[k0 + X] is not None:
                    d2[item] = d2.pop(plan[k0 + X])
                busy.add(d2[item])
            spare = [r for r in DPOOL5 if r not in busy]
            p_end, rc = spare[0], spare[1]
            ops.append(Op(f"    ldr {p_end}, [sp, #{RCP}]", [p_end], ["sp"], "sp", True))
            ops.append(Op(f"    ldr {rc}, [{p_end}, #-4]", [rc], [p_end], "rc", True))
        e_ops(0)
        e_ops(1)
        e_ops(2)
        if (Y, h) == (0, 0):
            out_ops(0, A[4], rc=A[3], load_next=3)
            e_eor(3)
        else:
            e_ops(3)                    # A[3] is free from the start: before out0
            out_ops(0, A[4], rc=rc)
        out_ops(1, A[4])
        e_ops(4)
        out_ops(4, A[1])
        out_ops(2, A[1])
        out_ops(3, A[0])
        k += 5
    return ops, p_end


def gen_conv(name, P, decode):
    """dst[w] = ror32(src[w], P[w]) (encode) or rol32 (decode); dst may be src."""
    out = G.function(name)
    e = out.append
    e("    push {r4, r5, r6, lr}")
    regs = ["r2", "r3", "r4", "r5", "r6"]
    for g in range(10):
        e("    ldm r1!, {r2, r3, r4, r5, r6}")
        for j, r in enumerate(regs):
            k = P[5 * g + j] % 32
            if decode:
                k = (32 - k) % 32
            if k:
                e(f"    ror {r}, {r}, #{k}")
        e("    stm r0!, {r2, r3, r4, r5, r6}")
    e("    pop {r4, r5, r6, pc}")
    e(f"    .size {name}, . - {name}")
    return out


def gen_inplace(sfx):
    """keccakf1600_v3X_asm(s, rc): interleaved in and out."""
    name = f"keccakf1600_v3{sfx}_asm"
    out = G.function(name)
    e = out.append
    e("    push {r3, r4, r5, lr}")
    e("    mov r4, r0")
    e("    mov r5, r1")
    e("    mov r1, r0")
    e(f"    bl keccak_v3{sfx}_enc_asm")
    e("    mov r0, r4")
    e("    mov r1, r5")
    e("    mov r2, r4")
    e(f"    bl keccakf1600_v3{sfx}_from_asm")
    e("    mov r0, r4")
    e("    mov r1, r4")
    e(f"    bl keccak_v3{sfx}_dec_asm")
    e("    pop {r3, r4, r5, pc}")
    e(f"    .size {name}, . - {name}")
    return out


def gen_oneblock(sfx, P):
    """gen_asm.py's keccak256_oneblock16_asm; the state is built interleaved, encoded in
    place once, permuted in place, and the four output words read with their rotations."""
    name = f"keccak256_oneblock16_v3{sfx}_asm"
    out = G.function(name)
    e = out.append
    Z = G.KECCAK_ZIP_STEPS
    e("    push {r4-r9, lr}")
    e("    sub sp, sp, #204")
    e("    str r0, [sp, #200]")
    e("    mov r9, r3")
    e("    mov r12, sp")
    e("    adds r8, r2, #7")
    e("    lsrs r8, r8, #3")
    e("    beq 2f")
    e("1:")
    e("    ldrd r4, r5, [r1], #8")
    out += G.zip_steps("r4", "r6", Z)
    out += G.zip_steps("r5", "r6", Z)
    e("    lsr r6, r4, #16")
    e("    bfi r4, r5, #16, #16")
    e("    bfi r5, r6, #0, #16")
    e("    strd r4, r5, [r12], #8")
    e("    subs r8, #1")
    e("    bne 1b")
    e("2:")
    e("    movs r4, #0")
    e("    movs r5, #0")
    e("    add r7, sp, #200")
    e("3:")
    e("    strd r4, r5, [r12], #8")
    e("    cmp r12, r7")
    e("    bne 3b")
    e("    bic r4, r2, #7")
    e("    and r5, r2, #7")
    e("    lsls r5, r5, #2")
    e("    movs r6, #1")
    e("    lsls r6, r5")
    e("    ldr r7, [sp, r4]")
    e("    eors r7, r6")
    e("    str r7, [sp, r4]")
    e("    ldr r7, [sp, #132]")
    e("    eor r7, r7, #0x80000000")
    e("    str r7, [sp, #132]")
    e("    mov r0, sp")
    e("    mov r1, sp")
    e(f"    bl keccak_v3{sfx}_enc_asm")
    e("    mov r0, sp")
    e("    mov r1, r9")
    e("    mov r2, sp")
    e(f"    bl keccakf1600_v3{sfx}_from_asm")
    for w in range(4):               # the output lanes back to the interleaved form
        if P[w] % 32:
            e(f"    ldr r4, [sp, #{4 * w}]")
            e(f"    ror r4, r4, #{(32 - P[w]) % 32}")
            e(f"    str r4, [sp, #{4 * w}]")
    e("    ldr r12, [sp, #200]")
    e("    mov r1, sp")
    e("    movs r8, #2")
    e("4:")
    e("    ldrd r4, r5, [r1], #8")
    e("    lsr r6, r4, #16")
    e("    bfi r4, r5, #16, #16")
    e("    bfi r5, r6, #0, #16")
    out += G.zip_steps("r4", "r6", Z[::-1])
    out += G.zip_steps("r5", "r6", Z[::-1])
    e("    strd r4, r5, [r12], #8")
    e("    subs r8, #1")
    e("    bne 4b")
    e("    add sp, sp, #204")
    e("    pop {r4-r9, pc}")
    e(f"    .size {name}, . - {name}")
    return out


def gen_chain(sfx, P):
    """gen_asm.py's keccak256_chain16_asm with the state built directly in the v3
    representation: val is words 8..11 and head[2..7] words 2..7, already rotated by the
    caller; lane 0 (words 0, 1: P = 0) is built here; the two padding words are constants;
    a step's output words 0..3 become the next value with one rotation each."""
    assert P[0] == 0 and P[1] == 0
    name = f"keccak256_chain16_v3{sfx}_asm"
    out = G.function(name)
    e = out.append
    Zr = "r0, r1, r2, r3, r10, r11, lr"
    e("    push {r4-r11, lr}")
    e("    sub sp, sp, #204")
    e("    mov r4, r0")
    e("    mov r5, r1")
    e("    mov r6, r2")
    e("    mov r7, r3")
    e("    ldr r8, [sp, #240]")
    e("1:")
    e("    mov r0, r6")
    out += G.zip_steps("r0", "r1", G.KECCAK_ZIP_STEPS)
    e("    ldr r2, [r5]")
    e("    lsr r3, r2, #16")
    e("    bfi r2, r0, #16, #16")
    e("    bfi r0, r3, #0, #16")
    e("    strd r2, r0, [sp]")
    e("    add r12, r5, #8")
    e("    ldm r12, {r0, r1, r2, r3, r10, r11}")
    e("    add r12, sp, #8")
    e("    stm r12!, {r0, r1, r2, r3, r10, r11}")
    e("    ldm r4, {r0, r1, r2, r3}")
    e("    stm r12!, {r0, r1, r2, r3}")
    e(f"    mov r0, #{ror32(1, P[12]):#010x}")           # word 12: padding byte 48
    for r in ("r1", "r2", "r3", "r10", "r11", "lr"):
        e(f"    mov {r}, #0")
    e(f"    stm r12!, {{{Zr}}}")                         # words 12-18
    e("    movs r0, #0")
    e(f"    stm r12!, {{{Zr}}}")                         # 19-25
    e(f"    stm r12!, {{{Zr}}}")                         # 26-32
    e(f"    mov r0, #{ror32(0x80000000, P[33]):#010x}")  # word 33: padding byte 135
    e(f"    stm r12!, {{{Zr}}}")                         # 33-39
    e("    movs r0, #0")
    e(f"    stm r12!, {{{Zr}}}")                         # 40-46
    e("    stm r12!, {r0, r1, r2}")                      # 47-49
    e("    mov r0, sp")
    e("    mov r1, r8")
    e("    mov r2, sp")
    e(f"    bl keccakf1600_v3{sfx}_from_asm")
    e("    ldm sp, {r0, r1, r2, r3}")
    for j in range(4):                                   # output word j (P[j]) as input word 8 + j
        k = (P[8 + j] - P[j]) % 32
        if k:
            e(f"    ror r{j}, r{j}, #{k}")
    e("    stm r4, {r0, r1, r2, r3}")
    e("    adds r6, #1")
    e("    subs r7, #1")
    e("    bne 1b")
    e("    add sp, sp, #204")
    e("    pop {r4-r11, pc}")
    e(f"    .size {name}, . - {name}")
    return out


# ---------------------------------------------------------------------------
# A small interpreter of the emitted text (the forms used above), to check the round
# before anything is written: registers, a word-addressed memory, cmp/bne on label 1.

def run_text(lines, regs, mem):
    def val(tok):
        tok = tok.strip()
        return int(tok[1:], 0) if tok.startswith("#") else regs[tok]

    def reglist(s):
        out = []
        for part in s.strip("{} ").split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-")
                out += [f"r{i}" for i in range(int(a[1:]), int(b[1:]) + 1)]
            else:
                out.append(part)
        return out

    labels = {ln.strip()[:-1]: i for i, ln in enumerate(lines) if ln.strip().endswith(":")}
    pc, flag_ne, executed = 0, False, 0
    while pc < len(lines):
        ln = lines[pc].strip()
        pc += 1
        if not ln or ln.endswith(":") or ln.startswith(".") or ln.startswith("@"):
            continue
        executed += 1
        mn, _, rest = ln.partition(" ")
        rest = rest.strip()
        if mn in ("push", "pop"):
            continue
        if mn == "bne":
            if flag_ne:
                pc = labels[rest[:-1]]
            continue
        if mn in ("ldm", "stm"):
            base, _, lst = rest.partition(",")
            base = base.strip()
            wb = base.endswith("!")
            base = base.rstrip("!")
            a = regs[base]
            for r in reglist(lst):
                if mn == "ldm":
                    regs[r] = mem[a]
                else:
                    mem[a] = regs[r]
                a += 4
            if wb:
                regs[base] = a
            continue
        if mn in ("ldr", "str"):
            m = re.fullmatch(r"(\w+), \[(\w+)(?:, #(-?\d+))?\](?:, #(-?\d+))?", rest)
            assert m, ln
            rt, base, off, post = m.group(1), m.group(2), int(m.group(3) or 0), m.group(4)
            a = regs[base] + off
            if mn == "ldr":
                regs[rt] = mem[a]
            else:
                mem[a] = regs[rt]
            if post:
                regs[base] += int(post)
            continue
        ops = [t.strip() for t in rest.split(",")]
        if mn == "cmp":
            flag_ne = regs[ops[0]] != val(ops[1])
            continue
        if mn == "mov":
            regs[ops[0]] = val(ops[1])
            continue
        if mn == "ror":
            regs[ops[0]] = ror32(regs[ops[1]], val(ops[2]))
            continue
        base = mn.rstrip("s") if mn in ("eors", "bics", "adds", "subs") else mn
        assert base in ("eor", "bic", "add", "sub"), ln
        if len(ops) == 2:
            ops = [ops[0], ops[0], ops[1]]
        b = val(ops[2])
        if len(ops) == 4:
            m = re.fullmatch(r"ror #(\d+)", ops[3])
            assert m, ln
            b = ror32(b, int(m.group(1)))
        a = val(ops[1])
        regs[ops[0]] = {"eor": a ^ b, "bic": a & ~b, "add": a + b, "sub": a - b}[base] & M32
    return executed


def check_from(lines, P, n=3, seed=7):
    rng = random.Random(seed)
    rcs = []
    for rc in G.keccak_rc64():
        rcs += list(G.interleave(rc))
    for t in range(n):
        lanes = [rng.getrandbits(64) for _ in range(25)] if t else [0] * 25
        want = to_words(keccak_f(lanes))
        A = to_words(lanes)
        mem = {}
        SRC, DST, RCA, SP = 0x1000, 0x2000, 0x3000, 0x8000
        inplace = (t == n - 1)
        if inplace:
            SRC = DST
        for w in range(50):
            mem[DST + 4 * w] = 0xDEADBEEF
            mem[SRC + 4 * w] = ror32(A[w], P[w])
        for i, v in enumerate(rcs):
            mem[RCA + 4 * i] = v
        regs = {f"r{i}": 0 for i in range(13)}
        regs.update(lr=0, sp=SP + 252, r0=DST, r1=RCA, r2=SRC)
        body = [ln for ln in lines if not ln.strip().startswith((".global", ".type", ".thumb_func", ".size"))]
        body = [ln for ln in body if not (ln.strip().endswith(":") and not ln.strip()[0].isdigit())]
        steps = run_text(body, regs, mem)
        got = [rol32(mem[DST + 4 * w], P[w]) for w in range(50)]
        assert got == want, f"round check failed (case {t})"
        if not inplace:
            assert all(mem[SRC + 4 * w] == ror32(A[w], P[w]) for w in range(50)), "src written"
    return steps


def analyse(lines):
    """Static facts about the loop body (two consecutive iterations are walked, the second is
    counted, so that a producer in the previous iteration is seen): instructions, cycles of
    the device's model, and for every rotated operand the kind of instruction that wrote its
    register and how many instructions earlier (1, 2, 3, 4 = four or more)."""
    i0 = next(i for i, ln in enumerate(lines) if ln.strip() == "1:")
    i1 = next(i for i, ln in enumerate(lines) if ln.strip() == "bne 1b")
    body = [ln.strip() for ln in lines[i0 + 1:i1 + 1]]
    st = dict(instructions=len(body), rotated=0, ror=0, loads=0, stores=0, ldm_words=0, load_use=0,
              bytes_est=0, by_dist={})
    last = {}  # register -> (index, kind)
    for it in range(2):
        for n, ln in enumerate(body):
            idx = it * len(body) + n
            mn, _, rest = ln.partition(" ")
            toks = [t.strip() for t in rest.split(",")]
            m = re.search(r"(\w+), ror #\d+$", rest)
            rot_reg = m.group(1) if m and mn != "ror" else None
            defs, kind = [], "alu"
            if mn == "ldr":
                defs, kind = [toks[0]], "load"
                m2 = re.search(r"\[(\w+)\], #", rest)
                if m2:
                    defs.append(m2.group(1))
            elif mn == "ldm":
                lst = rest[rest.index("{") + 1:rest.index("}")]
                for part in lst.split(","):
                    part = part.strip()
                    if "-" in part:
                        a, b = part.split("-")
                        defs += [f"r{i}" for i in range(int(a[1:]), int(b[1:]) + 1)]
                    else:
                        defs.append(part)
                kind = "ldm"
            elif mn in ("str", "cmp", "bne"):
                pass
            else:
                defs = [toks[0]]
            if mn == "ldr":
                used = set(re.findall(r"\[(\w+)", rest))
            elif mn == "ldm":
                used = {toks[0].rstrip("!")}
            elif mn == "str":
                used = set(re.findall(r"\b(r\d+|lr|sp)\b", rest))
            elif mn == "bne":
                used = set()
            else:
                srcs = toks[1:] if len(toks) > 2 or mn in ("mov", "cmp") else toks
                if mn == "cmp":
                    srcs = toks
                used = set(re.findall(r"\b(r\d+|lr|sp)\b", " ".join(srcs)))
            if it == 1:
                if mn == "ldr":
                    st["loads"] += 1
                elif mn == "str":
                    st["stores"] += 1
                elif mn == "ldm":
                    st["ldm_words"] += len(defs)
                elif mn == "ror":
                    st["ror"] += 1
                for r in used:
                    if r in last and last[r][1] == "load" and idx - last[r][0] == 1:
                        st["load_use"] += 1
                if rot_reg:
                    st["rotated"] += 1
                    pi, pk = last[rot_reg]
                    key = f"{'bic' if mn.startswith('bic') else 'eor'}<-{pk}@{min(idx - pi, 4)}"
                    st["by_dist"][key] = st["by_dist"].get(key, 0) + 1
            for r in defs:
                last[r] = (idx, kind)
    st["by_dist"] = dict(sorted(st["by_dist"].items()))
    # the device's model: 1 cycle an instruction, an ldm of N words N cycles, the taken branch 2
    st["cycles_free"] = st["instructions"] + st["ldm_words"] - (1 if st["ldm_words"] else 0) + 1 + st["load_use"]
    st["rot_prev"] = sum(v for k, v in st["by_dist"].items() if k.endswith("@1"))
    st["rot_within2"] = sum(v for k, v in st["by_dist"].items() if k.endswith(("@1", "@2")))
    return st


def build(variant):
    ch, sol, sc = choose(variant)
    P = sol[0]
    sfx = variant
    name = f"keccakf1600_v3{sfx}_from_asm"
    fn = gen_from(name, variant, ch, sol, rows5=(variant == "a"))
    steps = check_from(fn, P)
    text = fn + [""] + gen_conv(f"keccak_v3{sfx}_enc_asm", P, False) + [""] + gen_conv(f"keccak_v3{sfx}_dec_asm", P, True)
    text += [""] + gen_inplace(sfx) + [""] + gen_oneblock(sfx, P) + [""] + gen_chain(sfx, P)
    return dict(variant=variant, P=P, text=text, fn=fn, stats=analyse(fn), steps=steps, score=sc, choices=ch, sol=sol)


# ---------------------------------------------------------------------------
# Timing probes (BENCH mode 35 of a TEST build, bench_perm.c): what the device run of
# 2026-11-11 left open. That run's probe 51 was `eor r8, r8, r9, ror #1 ; eor r9, r9, r10,
# ror #2 ; eor r10, r10, r11, ror #3 ; eor r11, r11, r8, ror #4 ; ...`: the rotated register
# was written THREE instructions earlier, by an eor. Not measured: a producer one or two
# instructions earlier, a bic as the consumer, a load as the producer, lsl instead of ror.
#
#   void keccak_v3_probe_<name>(uint32_t passes, const uint32_t buf[8])    passes >= 1
#
# Each pass executes PROBE_N instructions of one pattern, then `subs` and a taken `bne`. Only
# registers are written (r2-r12, saved and restored); buf is read (8 words of the app's RAM).
# Nothing is stored, no stack pointer arithmetic beyond push and pop, no indirect branch but
# the return. Each function is in its own section: a build that does not call them (every
# device-mode build) links none.
PROBE_N = 192
PROBES = [
    # name, what the row decides (the counts are a round's, from this generator's analysis)
    ("eor_plain", "unit: eor rA, rK, rA (32-bit encoding), the operand written by the previous instruction"),
    ("eor_ror_d1", "eor with a ror operand written by the PREVIOUS instruction (v3a: 32 a round, v3b: none)"),
    ("eor_ror_d2", "eor with a ror operand written 2 instructions earlier (v3a: 10 a round, v3b: none)"),
    ("eor_ror_d3", "eor with a ror operand written 3 instructions earlier (the case of the first run's probe 51)"),
    ("bic_ror_d1", "bic with a ror operand written by the previous instruction (neither variant has one)"),
    ("bic_ror_d2", "bic with a ror operand written 2 instructions earlier (v3a: 1 a round)"),
    ("bic_ror_d3", "bic with a ror operand written 3 instructions earlier (both: 2 a round; 43 at 4 or more)"),
    ("eor_lsl_d1", "eor with an lsl operand written by the previous instruction: lsl against ror (eor_ror_d1)"),
    ("ldr_eor_ror_d1", "a load, then eor with that register as a ror operand (over ldr_eor_d1 = the rotation's share; neither variant has one)"),
    ("ldr_eor_d1", "unit for the row above: the same loads and plain eors (the first run: 1.47 cycles an instruction)"),
    ("ldr_eor_ror_d2", "loads used as ror operands two instructions later (v3a: 35 a round, v3b: 2)"),
    ("ldr_eor_d2", "unit for the row above: the same loads, plain eors (the first run: 1.00)"),
    ("ldr_eor_ror_d3", "loads used as ror operands three instructions later (v3a: 35 a round, v3b: 72)"),
    ("chi_a", "v3a's chi pair: bic T, E2, E1, ror ; eor T, E0, T, ror (the eor rotates what the bic just wrote)"),
    ("chi_b", "v3b's chi pair: bic T, E2, E1, ror ; eor T, T, E0, ror (E0 written four or more instructions earlier)"),
]


def gen_probe(name):
    fn = f"keccak_v3_probe_{name}"
    out = [f'    .section .text.{fn}, "ax", %progbits', "    .balign 4"] + G.function(fn)
    e = out.append
    e("    push {r4-r11, lr}")
    e("    mov r12, r0")
    e("    ldm r1, {r4-r11}")
    e("    ldr r2, [r1, #0]")
    e("    ldr r3, [r1, #4]")
    e("1:")
    n0 = len(out)
    K = ["r4", "r5", "r6", "r7"]          # operands that are never written
    A = ["r8", "r9", "r10", "r11"]        # chains
    rot = lambda i: 1 + (7 * i) % 31
    if name == "eor_plain":
        for i in range(PROBE_N):
            e(f"    eor {A[0]}, {K[i % 4]}, {A[0]}")
    elif name[:8] in ("eor_ror_", "bic_ror_", "eor_lsl_"):
        op, sh, d = name[:3], name[4:7], int(name[-1])
        for i in range(PROBE_N):
            e(f"    {op} {A[i % d]}, {K[i % 4]}, {A[i % d]}, {sh} #{rot(i)}")
    elif name in ("ldr_eor_ror_d1", "ldr_eor_d1"):
        for i in range(PROBE_N // 2):
            e(f"    ldr r2, [r1, #{4 * (i % 8)}]")
            e(f"    eor {A[i % 2]}, {A[i % 2]}, r2" + (f", ror #{rot(i)}" if "ror" in name else ""))
    elif name in ("ldr_eor_ror_d2", "ldr_eor_d2"):
        for i in range(PROBE_N // 4):
            e(f"    ldr r2, [r1, #{4 * (2 * i % 8)}]")
            e(f"    ldr r3, [r1, #{4 * ((2 * i + 1) % 8)}]")
            e(f"    eor {A[0]}, {A[0]}, r2" + (f", ror #{rot(2 * i)}" if "ror" in name else ""))
            e(f"    eor {A[1]}, {A[1]}, r3" + (f", ror #{rot(2 * i + 1)}" if "ror" in name else ""))
    elif name == "ldr_eor_ror_d3":
        # the parity pattern of the round: ldr a ; eor (b, loaded 3 earlier) ; ldr b ; eor (a) ; ...
        for i in range(PROBE_N // 2):
            e(f"    ldr {('r2', 'r3')[i % 2]}, [r1, #{4 * (i % 8)}]")
            e(f"    eor {A[i % 2]}, {A[i % 2]}, {('r3', 'r2')[i % 2]}, ror #{rot(i)}")
    elif name == "chi_a":
        for i in range(PROBE_N // 2):
            e(f"    bic r2, {K[i % 4]}, {K[(i + 1) % 4]}, ror #{rot(i)}")
            e(f"    eor {A[i % 4]}, {A[i % 4]}, r2, ror #{rot(i + 3)}")
    elif name == "chi_b":
        for i in range(PROBE_N // 2):
            e(f"    bic r2, {K[i % 4]}, {K[(i + 1) % 4]}, ror #{rot(i)}")
            e(f"    eor {A[i % 4]}, r2, {A[i % 4]}, ror #{rot(i + 3)}")
    else:
        raise ValueError(name)
    assert len(out) - n0 == PROBE_N, name
    e("    subs r12, r12, #1")
    e("    bne 1b")
    e("    pop {r4-r11, pc}")
    e(f"    .size {fn}, . - {fn}")
    return out


def probes_file():
    out = ["@ Generated by scripts/gen_keccak_v3.py -- do not edit. TEST builds only (BENCH mode 35, bench_perm.c).",
           "    .syntax unified", "    .thumb", ""]
    for name, _ in PROBES:
        out += gen_probe(name) + [""]
    return "\n".join(out)


def probes_header():
    out = ["// Generated by scripts/gen_keccak_v3.py -- do not edit. The timing probes of BENCH mode 35",
           "// (bench_perm.c, TEST builds): P2 = the probe's number below.", "#pragma once", "", "#include <stdint.h>", "",
           f"#define KECCAK_V3_PROBE_N     {PROBE_N}u  // instructions a pass (then subs and a taken bne)",
           f"#define KECCAK_V3_PROBE_COUNT {len(PROBES)}u", ""]
    for i, (name, what) in enumerate(PROBES):
        out.append(f"void keccak_v3_probe_{name}(uint32_t passes, const uint32_t buf[8]);  // {i}: {what}")
    out += ["", "#define KECCAK_V3_PROBE_CALL(id, passes, buf) \\", "    switch (id) { \\"]
    for i, (name, _) in enumerate(PROBES):
        out.append(f"        case {i}: keccak_v3_probe_{name}((passes), (buf)); break; \\")
    out += ["        default: break; \\", "    }", ""]
    return "\n".join(out)


def header(builds):
    out = ["// Generated by scripts/gen_keccak_v3.py -- do not edit.",
           "// The v3 representation of a Keccak state: word w of the bit-interleaved state, rotated",
           "// right by KECCAK_V3x_ROT[w] bits, in the same slot (keccak.h, KECCAK_PERM 3 and 4).",
           "#pragma once", ""]
    for b in builds:
        P = b["P"]
        out.append(f"#define KECCAK_V3{b['variant'].upper()}_ROT \\")
        for g in range(5):
            row = ", ".join(f"{p:2d}" for p in P[10 * g:10 * g + 10])
            out.append(f"    {'{' if g == 0 else ' '}{row}{'}' if g == 4 else ','}{'' if g == 4 else ' \\'}")
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    builds = [build("a"), build("b")]
    # One section per variant: a build links only the variant(s) it calls (--gc-sections).
    asm = ["@ Generated by scripts/gen_keccak_v3.py -- do not edit.", "    .syntax unified", "    .thumb", ""]
    for b in builds:
        asm += [f'    .section .text.keccak_v3{b["variant"]}, "ax", %progbits', "    .balign 4"] + b["text"] + [""]
    (OUT / "keccak_v3_thumb2.S").write_text("\n".join(asm))
    (OUT / "keccak_v3_rot.h").write_text(header(builds))
    (OUT / "keccak_v3_probes_thumb2.S").write_text(probes_file())
    (OUT / "keccak_v3_probes.h").write_text(probes_header())
    print("wrote", OUT / "keccak_v3_thumb2.S", OUT / "keccak_v3_rot.h", OUT / "keccak_v3_probes_thumb2.S",
          OUT / "keccak_v3_probes.h")
    if "--report" in sys.argv:
        ref = analyse(G.gen_keccakf(v2=True))
        print("reference v2:", ref)
        for b in builds:
            print(f"v3{b['variant']}: score {b['score']} stats {b['stats']}")
            print("   P =", b["P"])
            print("   D forms", b["choices"].dform, "mode S words", [w for w in range(50) if b["choices"].emode[w] == "S"],
                  "form B words" if b["variant"] == "a" else "form A words",
                  [w for w in range(50) if b["choices"].ovar[w] == ("B" if b["variant"] == "a" else "A")])
            print("   instructions simulated for one call:", b["steps"])
