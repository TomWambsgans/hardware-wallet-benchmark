"""Run the device's Thumb-2 Keccak-f[1600] and the routines around it under Unicorn (ARMv8-M):
check each one against a Python reference and the calling convention, and count its
instructions. (The base app's BLAKE2s and SHA-256 went with its scheme; the leanSPHINCS signer
on this code path is tests/emu/run_ls.py.)

    tests/emu/build.sh && .venv/bin/python tests/emu/run.py
"""

from __future__ import annotations

import os
import pathlib
import struct
import sys

from Crypto.Hash import keccak
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn import arm_const as R

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
from gen_asm import KECCAK_RHO, interleave, keccak_rc64  # noqa: E402

ELF = pathlib.Path(__file__).resolve().parent / os.environ.get("EMU_BUILD", "build") / "emu.elf"
M32 = 0xFFFFFFFF

# --- Keccak-f[1600] reference (plain 64-bit lanes) -------------------------------------

M64 = (1 << 64) - 1


def rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccakf_ref(a):
    a = list(a)
    for rc in keccak_rc64():
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1)
            for y in range(0, 25, 5):
                a[x + y] ^= d
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y], KECCAK_RHO[x + 5 * y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + i - i % 5] & b[(i % 5 + 2) % 5 + i - i % 5]) for i in range(25)]
        a[0] ^= rc
    return a


def interleaved(lanes) -> bytes:
    return struct.pack("<50I", *(w for lane in lanes for w in interleave(lane)))


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


# --- Emulator ---------------------------------------------------------------------------

RET = 0x7FFF0000
STACK_TOP = 0x2000EF00  # sp at the call; the CALLER_FRAME bytes above it stand for the caller's frame
CALLER_FRAME = 0x100
BUF_H, BUF_M = 0x2000F100, 0x2000F200
BUF_S, BUF_IN = 0x2000F300, 0x2000F400  # Keccak state (200 bytes), input
CALLEE_SAVED = (R.UC_ARM_REG_R4, R.UC_ARM_REG_R5, R.UC_ARM_REG_R6, R.UC_ARM_REG_R7, R.UC_ARM_REG_R8,
                R.UC_ARM_REG_R9, R.UC_ARM_REG_R10, R.UC_ARM_REG_R11)


class Emu:
    def __init__(self):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_M33)
        self.uc.mem_map(0x00010000, 0x40000)
        self.uc.mem_map(0x20000000, 0x10000)
        self.uc.mem_map(RET, 0x1000)
        with open(ELF, "rb") as fh:
            elf = ELFFile(fh)
            for seg in elf.iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                    self.uc.mem_write(seg["p_vaddr"], seg.data())
            self.sym = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name}
        self.fixed_saved = False  # True: the same callee-saved register values at every call
        self.count = 0
        self.uc.hook_add(UC_HOOK_CODE, lambda uc, addr, size, user: setattr(self, "count", self.count + 1))

    def call(self, name, *args):
        """Call per the AAPCS and check the callee honours it: r4-r11 and sp preserved, and
        nothing written above sp (the caller's frame, stack arguments included)."""
        uc = self.uc
        for reg, val in zip((R.UC_ARM_REG_R0, R.UC_ARM_REG_R1, R.UC_ARM_REG_R2, R.UC_ARM_REG_R3), args):
            uc.reg_write(reg, val & M32)
        stack_args = struct.pack(f"<{len(args) - 4}I", *args[4:]) if len(args) > 4 else b""
        canary = stack_args + os.urandom(CALLER_FRAME - len(stack_args))
        uc.mem_write(STACK_TOP, canary)
        uc.reg_write(R.UC_ARM_REG_SP, STACK_TOP)
        saved = {reg: 0x51515151 if self.fixed_saved else int.from_bytes(os.urandom(4), "little") for reg in CALLEE_SAVED}
        saved[R.UC_ARM_REG_R9] = self.sym["_sb"]  # -frwpi static base
        for reg, val in saved.items():
            uc.reg_write(reg, val)
        uc.reg_write(R.UC_ARM_REG_LR, RET | 1)
        self.count = 0
        uc.emu_start(self.sym[name] | 1, RET)
        for reg, val in saved.items():
            assert uc.reg_read(reg) == val, f"{name}: callee-saved register not preserved"
        assert uc.reg_read(R.UC_ARM_REG_SP) == STACK_TOP, f"{name}: sp not restored"
        assert bytes(uc.mem_read(STACK_TOP, CALLER_FRAME)) == canary, f"{name}: wrote into the caller's frame"
        return self.count

    def put(self, addr, data: bytes):
        self.uc.mem_write(addr, data)

    def get(self, addr, n) -> bytes:
        return bytes(self.uc.mem_read(addr, n))


def squeeze128(data: bytes) -> bytes:
    """PRF8's output (SPEC 2.2): the first 128 bytes of the sponge's output block for a one-block
    input, from this file's own Keccak-f reference."""
    m = bytearray(data) + b"\x01" + bytes(135 - len(data))
    m[-1] |= 0x80
    lanes = list(struct.unpack("<17Q", bytes(m))) + [0] * 8
    return struct.pack("<16Q", *keccakf_ref(lanes)[:16])


def adrs_bytes(a) -> bytes:
    return bytes(16) + struct.pack(">4I", *a)


def fast_paths(emu, counts, cases=100):
    """ls_hash.h's six single-block functions (the fast paths unless the build has
    -DLS_HASH_FAST=0) and the context forms of ls_hash_fast.h against Keccak-256 of SPEC.md's
    layouts; then what a PRF call leaves on the stack."""
    A, B, C, D, O, CTX, ST = (BUF_IN + 0x100 * i for i in range(1, 8))  # scratch, 256 bytes apart
    for i in range(cases):
        seed, a, b, sk, msg = os.urandom(16), os.urandom(16), os.urandom(16), os.urandom(32), os.urandom(32)
        adrs = struct.unpack("<4I", os.urandom(16))
        ab = adrs_bytes(adrs)
        emu.put(A, seed), emu.put(B, struct.pack("<4I", *adrs)), emu.put(C, a), emu.put(D, b)
        counts["ls_th16 (F, 64 bytes)"] = emu.call("ls_th16", O, A, B, C)
        assert emu.get(O, 16) == keccak256(seed + ab + a)[:16]
        counts["ls_th32 (H, 80 bytes)"] = emu.call("ls_th32", O, A, B, C, D)
        assert emu.get(O, 16) == keccak256(seed + ab + a + b)[:16]
        emu.put(D, sk)
        counts["ls_prf (PRF, 80 bytes)"] = emu.call("ls_prf", O, A, D, B)
        assert emu.get(O, 16) == keccak256(seed + ab + sk)[:16]
        start = adrs[3] % 4
        emu.put(O, a)
        counts["ls_th16_chain, 3 steps"] = emu.call("ls_th16_chain", O, A, B, start, 3)
        v = a
        for k in range(3):
            v = keccak256(seed + adrs_bytes(adrs[:3] + ((start + k) & M32,)) + v)[:16]
        assert emu.get(O, 16) == v
        counter = int.from_bytes(os.urandom(4), "little")
        emu.call("ls_enc_init", CTX, A, adrs[1], C)
        counts["ls_enc_hash (Enc, 68 bytes)"] = emu.call("ls_enc_hash", O, CTX, counter)
        enc = keccak256(seed + adrs_bytes((7, adrs[1], 0, 0)) + a + counter.to_bytes(4, "big"))[:16]
        assert emu.get(O, 16) == enc
        emu.put(D, msg)
        counts["ls_h_msg (H_msg, 84 bytes)"] = emu.call("ls_h_msg", O, C, A, A, D)
        assert emu.get(O, 25) == keccak256(a + seed + seed + msg + bytes(4))[:25]
        # The context forms: one input state, values as lanes.
        emu.call("ls_th_init", CTX, A)
        emu.call("ls_val_from_bytes", ST, C)
        counts["ls_th_f (F on a context)"] = emu.call("ls_th_f", ST + 16, CTX, B, ST)
        emu.call("ls_val_to_bytes", O, ST + 16)
        assert emu.get(O, 16) == keccak256(seed + ab + a)[:16]
        counts["ls_th_h (H on a context)"] = emu.call("ls_th_h", ST + 32, CTX, B, ST, ST + 16)
        emu.call("ls_val_to_bytes", O, ST + 32)
        assert emu.get(O, 16) == keccak256(seed + ab + a + keccak256(seed + ab + a)[:16])[:16]
        counts["ls_th_chain, 3 steps (context)"] = emu.call("ls_th_chain", ST, CTX, B, start, 3)
        emu.call("ls_val_to_bytes", O, ST)
        assert emu.get(O, 16) == v
        emu.put(D, sk)
        emu.call("ls_prf_init", CTX, A, D)
        counts["ls_prf_out, 32 bytes (PRF2 on a context)"] = emu.call("ls_prf_out", O, 32, CTX, B)
        assert emu.get(O, 32) == keccak256(seed + ab + sk)
        counts["ls_prf_squeeze (PRF8: 8 values, held output state)"] = emu.call("ls_prf_squeeze", ST, CTX, B)
        got8 = b""
        for k in range(8):   # value k = words 4k .. 4k + 3 of the output state, as lanes
            emu.call("ls_val_to_bytes", O, ST + 16 * k)
            got8 += emu.get(O, 16)
        assert got8 == squeeze128(seed + ab + sk) and got8[:32] == keccak256(seed + ab + sk)
        emu.call("ls_enc_init", D, A, adrs[1], C)
        emu.call("ls_enc_fast_init", CTX, D)
        counts["ls_enc_fast_trial (a counter trial)"] = emu.call("ls_enc_fast_trial", ST, CTX, counter)
        assert emu.uc.reg_read(R.UC_ARM_REG_R0) == sum((x >> s) & 3 for x in enc for s in (6, 4, 2, 0))
        emu.put(D, msg)
        emu.call("ls_hmsg_init", CTX, C, A, A, D)
        counts["ls_hmsg_leaf (a grind attempt)"] = emu.call("ls_hmsg_leaf", ST, CTX)
        assert emu.uc.reg_read(R.UC_ARM_REG_R0) == int.from_bytes(keccak256(a + seed + seed + msg + bytes(4))[22:25], "big")
        emu.call("ls_hmsg_next", CTX, C)
        counts["ls_hmsg_next + ls_hmsg_leaf"] = emu.count + emu.call("ls_hmsg_leaf", ST, CTX)
        r1 = ((int.from_bytes(a, "big") + 1) % (1 << 128)).to_bytes(16, "big")
        assert emu.get(C, 16) == r1
        assert emu.uc.reg_read(R.UC_ARM_REG_R0) == int.from_bytes(keccak256(r1 + seed + seed + msg + bytes(4))[22:25], "big")
    # What a PRF call leaves below the caller's stack pointer must not depend on SK.seed: the
    # same call with two seeds, the dead stack compared (the output buffer is elsewhere).
    def residue(fn, *args):
        emu.put(STACK_TOP - 0x800, bytes(0x800))
        emu.fixed_saved = True  # the registers a callee saves are the caller's, not secrets
        emu.call(fn, *args)
        emu.fixed_saved = False
        return emu.get(STACK_TOP - 0x800, 0x800)

    res = {}
    for name, call in (("ls_prf", lambda: residue("ls_prf", O, A, D, B)),
                       ("ls_prf_out", lambda: (emu.call("ls_prf_init", CTX, A, D), residue("ls_prf_out", O, 32, CTX, B))[1]),
                       ("ls_prf_vals", lambda: (emu.call("ls_prf_init", CTX, A, D), residue("ls_prf_vals", O, 2, CTX, B))[1]),
                       # PRF8 / the held output state (layout 3, the surrogates): the caller owns and wipes
                       # the output state (ST); nothing secret may stay below the caller's stack pointer
                       ("ls_prf_squeeze", lambda: (emu.call("ls_prf_init", CTX, A, D), residue("ls_prf_squeeze", ST, CTX, B))[1])):
        emu.put(D, bytes(32))
        r0 = call()
        emu.put(D, os.urandom(32))
        r1 = call()
        res[name] = sum(x != y for x, y in zip(r0, r1))
    generic = os.environ.get("EMU_GENERIC") == "1"
    print("dead stack after a PRF call, bytes that depend on SK.seed: " + ", ".join(f"{k} {v}" for k, v in res.items())
          + (" (generic build: reported, not required)" if generic else " (must be 0)"))
    assert generic or not any(res.values()), "a PRF fast path leaves secret-dependent stack behind"


def v3_tables():
    """KECCAK_V3A_ROT / KECCAK_V3B_ROT of keccak_v3_rot.h: the rotation of each state word."""
    import re
    text = (pathlib.Path(__file__).resolve().parents[2] / "ledger-app/src/crypto/keccak_v3_rot.h").read_text()
    text = text.replace("\\\n", " ")
    out = {}
    for m in re.finditer(r"#define KECCAK_V3([AB])_ROT\s+\{([^}]*)\}", text):
        out[m.group(1).lower()] = [int(x) for x in m.group(2).split(",")]
    assert sorted(out) == ["a", "b"] and all(len(v) == 50 for v in out.values())
    return out


def ror32(x, k):
    k %= 32
    return ((x >> k) | (x << (32 - k))) & M32 if k else x


def v3_checks(emu, rc, counts, cases=300):
    """keccak_v3_thumb2.S, both variants: every entry point against the reference, in the v3
    representation (word w rotated right by the table's P[w]) where the entry point uses it."""
    for sfx, P in v3_tables().items():
        enc = lambda words: struct.pack("<50I", *(ror32(w, P[i]) for i, w in enumerate(words)))
        dec = lambda raw: struct.pack("<50I", *(ror32(w, 32 - P[i]) for i, w in enumerate(struct.unpack("<50I", raw))))
        frm, inplace = f"keccakf1600_v3{sfx}_from_asm", f"keccakf1600_v3{sfx}_asm"
        for case in range(cases):
            lanes = struct.unpack("<25Q", os.urandom(200)) if case else (0,) * 25
            plain = interleaved(lanes)
            words = struct.unpack("<50I", plain)
            want = interleaved(keccakf_ref(lanes))
            # the conversions, to another buffer and in place
            emu.put(BUF_IN, plain), emu.put(BUF_S, os.urandom(200))
            emu.call(f"keccak_v3{sfx}_enc_asm", BUF_S, BUF_IN)
            assert emu.get(BUF_S, 200) == enc(words) and emu.get(BUF_IN, 200) == plain
            emu.call(f"keccak_v3{sfx}_dec_asm", BUF_S, BUF_S)
            assert emu.get(BUF_S, 200) == plain
            emu.call(f"keccak_v3{sfx}_enc_asm", BUF_IN, BUF_IN)
            assert emu.get(BUF_IN, 200) == enc(words)
            # from a prepared state to an output state; the input stays
            emu.put(BUF_S, os.urandom(200))
            counts[frm] = emu.call(frm, BUF_S, rc, BUF_IN)
            assert dec(emu.get(BUF_S, 200)) == want and emu.get(BUF_IN, 200) == enc(words)
            # onto itself
            emu.call(frm, BUF_IN, rc, BUF_IN)
            assert dec(emu.get(BUF_IN, 200)) == want
            # in place on a plain interleaved state
            emu.put(BUF_S, plain)
            counts[inplace] = emu.call(inplace, BUF_S, rc)
            assert emu.get(BUF_S, 200) == want
            # the one-block hash
            block = os.urandom(64)
            n = os.urandom(1)[0] % 65
            emu.put(BUF_M, block[:n].ljust(64, b"\0"))
            counts[f"keccak256_oneblock16_v3{sfx}_asm"] = emu.call(f"keccak256_oneblock16_v3{sfx}_asm", BUF_H, BUF_M, n, rc)
            assert emu.get(BUF_H, 16) == keccak256(block[:n])[:16]
        # the chain's assembly: head words 2..7 and the value (state words 8..11) in the v3 form
        for steps in (1, 2, 3, 7, 20):
            head = os.urandom(32) + bytes(32)
            v = os.urandom(16)
            p = int.from_bytes(os.urandom(4), "little") % (1 << 32 if steps == 20 else 1 << 16)
            lanes = struct.unpack("<4Q", head[:32])
            hw = [w for lane in lanes for w in interleave(lane)]
            hw[0] = interleave(int.from_bytes(head[:4], "little"))[0] | interleave(int.from_bytes(head[:4], "little"))[1] << 16
            hw = hw[:2] + [ror32(w, P[i]) for i, w in enumerate(hw) if i >= 2]
            emu.put(BUF_IN, struct.pack("<8I", *hw))
            vw = [w for lane in struct.unpack("<2Q", v) for w in interleave(lane)]
            emu.put(BUF_H, struct.pack("<4I", *(ror32(w, P[8 + i]) for i, w in enumerate(vw))))
            counts[f"keccak256_chain16_v3{sfx}_asm, {steps} steps"] = emu.call(f"keccak256_chain16_v3{sfx}_asm", BUF_H, BUF_IN, p, steps, rc)
            blk = bytearray(head[:48])
            for k in range(steps):
                blk[4:8] = ((p + k) & M32).to_bytes(4, "little")
                blk[32:48] = v
                v = keccak256(bytes(blk))[:16]
            expect = [w for lane in struct.unpack("<2Q", v) for w in interleave(lane)]
            got = [ror32(w, 32 - P[8 + i]) for i, w in enumerate(struct.unpack("<4I", emu.get(BUF_H, 16)))]
            assert got == expect, (sfx, steps)
        # the benchmark's selector: variant 3 / 4 permutes in that variant's own representation
        num = {"a": 3, "b": 4}[sfx]
        lanes = struct.unpack("<25Q", os.urandom(200))
        emu.put(BUF_S, enc(struct.unpack("<50I", interleaved(lanes))))
        emu.call("keccak_bench_permute", BUF_S, num, 2)
        emu.call("keccak_bench_decode", BUF_S, num)
        assert emu.get(BUF_S, 200) == interleaved(keccakf_ref(keccakf_ref(lanes)))
    print(f"keccak_v3_thumb2.S: v3a and v3b, 6 entry points each, match the reference on {cases} random states "
          "(conversions, from, onto itself, in place, one-block hash) and chains of 1 to 20 steps")


def main():
    emu = Emu()
    emu.call("keccak_setup")
    rc = emu.sym["g_rc"]  # the RAM table, as on the device
    # Our own Keccak-f reference first: Keccak-256 of a short input, one permutation.
    lanes = [0] * 25
    lanes[0], lanes[16] = 0x01, 1 << 63
    assert struct.pack("<4Q", *keccakf_ref(lanes)[:4]) == keccak256(b"")
    counts = {}
    for _ in range(300):
        block = os.urandom(64)
        n = os.urandom(1)[0] % 65
        msg = block[:n]

        lanes = struct.unpack("<25Q", os.urandom(200))
        emu.put(BUF_S, interleaved(lanes))
        counts["keccakf1600_asm"] = emu.call("keccakf1600_asm", BUF_S, rc)
        assert emu.get(BUF_S, 200) == interleaved(keccakf_ref(lanes))

        emu.put(BUF_M, msg.ljust(64, b"\0"))
        counts["keccak256_oneblock16_asm"] = emu.call("keccak256_oneblock16_asm", BUF_H, BUF_M, n, rc)
        assert emu.get(BUF_H, 16) == keccak256(msg)[:16]

        # The second permutation (keccak_v2_thumb2.S): in place; from another state, which
        # stays as it was; from the destination itself.
        emu.put(BUF_S, interleaved(lanes))
        counts["keccakf1600_v2_asm"] = emu.call("keccakf1600_v2_asm", BUF_S, rc)
        assert emu.get(BUF_S, 200) == interleaved(keccakf_ref(lanes))
        emu.put(BUF_S, os.urandom(200))
        emu.put(BUF_IN, interleaved(lanes))
        counts["keccakf1600_v2_from_asm"] = emu.call("keccakf1600_v2_from_asm", BUF_S, rc, BUF_IN)
        assert emu.get(BUF_S, 200) == interleaved(keccakf_ref(lanes)) and emu.get(BUF_IN, 200) == interleaved(lanes)
        emu.call("keccakf1600_v2_from_asm", BUF_IN, rc, BUF_IN)
        assert emu.get(BUF_IN, 200) == interleaved(keccakf_ref(lanes))
    # The Keccak sponge's C (absorb, pad, squeeze: bit interleaving) over several blocks.
    for n_words in (0, 1, 33, 34, 35, 68, 100):
        data = os.urandom(4 * n_words)
        emu.put(BUF_S, bytes(200))
        rest = data
        while True:
            take = rest[:136]
            emu.put(BUF_IN, take)
            emu.call("keccak_absorb", BUF_S, BUF_IN, len(take) // 4)
            if len(rest) <= 135:
                break
            emu.call("keccak_permute", BUF_S)
            rest = rest[136:]
        emu.call("keccak_pad", BUF_S, len(rest))
        emu.call("keccak_permute", BUF_S)
        emu.call("keccak_squeeze", BUF_H, BUF_S, 8)
        assert emu.get(BUF_H, 32) == keccak256(data), n_words
    # The fused WOTS chain (C around the assembly permutation).
    for steps in range(9):
        head = bytearray(os.urandom(64))
        head[48:] = bytes(16)
        v = os.urandom(16)
        p = int.from_bytes(os.urandom(2), "little")
        emu.put(BUF_M, bytes(head))
        emu.put(BUF_H, v)
        n = emu.call("keccak256_chain16", BUF_H, BUF_M, p, steps)
        if steps in (1, 7):
            counts[f"keccak256_chain16, {steps} step{'s' * (steps > 1)}"] = n
        for k in range(steps):
            head[4:8] = (p + k).to_bytes(4, "little")
            head[32:48] = v
            v = keccak256(bytes(head[:48]))[:16]
        assert emu.get(BUF_H, 16) == v, steps
    # Its assembly directly (5th argument on the stack): lanes in, lanes out.
    for steps in (1, 3, 7):
        head = os.urandom(32) + bytes(32)
        v = os.urandom(16)
        p = int.from_bytes(os.urandom(2), "little")
        lanes = struct.unpack("<4Q", head[:32])
        hw = [w for lane in lanes for w in interleave(lane)]
        hw[0] = interleave(int.from_bytes(head[:4], "little"))[0] | interleave(int.from_bytes(head[:4], "little"))[1] << 16
        emu.put(BUF_IN, struct.pack("<8I", *hw))
        emu.put(BUF_H, struct.pack("<4I", *(w for lane in struct.unpack("<2Q", v) for w in interleave(lane))))
        counts["keccak256_chain16_asm"] = emu.call("keccak256_chain16_asm", BUF_H, BUF_IN, p, steps, rc)
        blk = bytearray(head[:48])
        for k in range(steps):
            blk[4:8] = (p + k).to_bytes(4, "little")
            blk[32:48] = v
            v = keccak256(bytes(blk))[:16]
        expect = [w for lane in struct.unpack("<2Q", v) for w in interleave(lane)]
        assert list(struct.unpack("<4I", emu.get(BUF_H, 16))) == expect, steps
    # The wipes: exactly the words asked for, at p and just below sp.
    emu.put(BUF_S - 16, b"\xA5" * 232)
    emu.call("keccak_wipe_asm", BUF_S, 51)
    assert emu.get(BUF_S - 16, 232) == b"\xA5" * 16 + bytes(204) + b"\xA5" * 12
    emu.put(STACK_TOP - 400, b"\xA5" * 400)
    emu.call("keccak_stack_wipe_asm", 96)
    assert emu.get(STACK_TOP - 400, 400) == b"\xA5" * 16 + bytes(384)
    if "keccakf1600_v3a_from_asm" in emu.sym:
        v3_checks(emu, rc, counts)
        for num in (1, 2):   # the benchmark's loops over the two older permutations
            lanes = struct.unpack("<25Q", os.urandom(200))
            emu.put(BUF_S, interleaved(lanes))
            emu.call("keccak_bench_permute", BUF_S, num, 3)
            emu.call("keccak_bench_decode", BUF_S, num)
            assert emu.get(BUF_S, 200) == interleaved(keccakf_ref(keccakf_ref(keccakf_ref(lanes))))
    fast_paths(emu, counts)
    print("all 5 assembly functions match the reference on 300 random inputs and honour the calling convention;")
    print("the Keccak-256 sponge matches over 0 to 400 bytes; the fused chain matches for 0 to 8 steps")
    for name, c in counts.items():
        print(f"  {name:30s} {c:6d} instructions")


if __name__ == "__main__":
    main()
