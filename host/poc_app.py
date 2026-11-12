"""Host side of the leanSPHINCS PoC app's APDUs (ledger-poc/APDU.md), over any transport with
the interface of host/ledger_hid.Ledger: apdu(cla, ins, p1, p2, data, timeout_s) -> bytes, raising
an exception with a .sw attribute on a status word other than 0x9000.

Used by host/poc_bench.py (a real device over USB) and tests/emu/speculos_poc.py (Speculos).
"""

from __future__ import annotations

import time

CLA = 0xE0
INS_INFO, INS_KEYGEN, INS_GET_PUBKEY, INS_SIGN, INS_GET_SIG, INS_GET_STATS, INS_BENCH, INS_NOP, INS_SET_STATE, \
    INS_RESET = range(1, 11)
APP_NAME_DEVICE = "leanSPHINCS PoC"    # the default build (device mode), dist/leansphincs-poc-device.apdu
APP_NAME_TEST = "leanSPHINCS TEST"     # LS_TEST_MODE=1, dist/leansphincs-poc-test.apdu: the measurements
APP_NAME = APP_NAME_TEST               # what host/poc_bench.py expects
SIG_BYTES, SIG_CHUNK = 4420, 240
SLICE = 11_600

SW_NO_KEY, SW_EXHAUSTED, SW_STATE, SW_FAULT, SW_CEILING, SW_SEQUENCE, SW_NOT_TEST_MODE, SW_LAST_EPOCH = \
    0x6985, 0xB001, 0xB002, 0xB003, 0xB004, 0xB005, 0xB006, 0xB007
SW_WRONG_LENGTH, SW_WRONG_P1P2 = 0x6700, 0x6A86
FLAG_TEST_MODE, FLAG_NEVER_REUSE, FLAG_STATE_OK, FLAG_KEYGEN_RUNS, FLAG_SIGN_RUNS, FLAG_SIG_READY, FLAG_OTHER_MODE, \
    FLAG_BAD_HEADER = 1, 2, 4, 8, 16, 32, 64, 128
BENCH_PERM, BENCH_F, BENCH_CHAIN, BENCH_H, BENCH_NVM, BENCH_OS_KECCAK = range(6)
# Modes 6 to 17 (ledger-app/src/bench_fast.c); P2 = 1 selects the generic path where there are two.
BENCH_PERM_BASE, BENCH_PERM_V2, BENCH_PRF, BENCH_PRF2, BENCH_ENC, BENCH_HMSG, BENCH_CHAIN3, BENCH_GRIND, \
    BENCH_COUNTER, BENCH_F_CTX, BENCH_H_CTX, BENCH_CHAIN3_CTX = range(6, 18)
NVM_SIZES = (1, 512, 16384)  # BENCH_NVM, P2 = 0, 1, 2

# GET_STATS in test mode: the reference's phase names, in the firmware's order.
PHASES = ("keygen_seed", "keygen_kept", "keygen_leaves", "keygen_nodes", "keygen_surrogates",
          "prf_msg", "grind", "fors", "wots_counter", "wots_secrets", "wots_chains", "path",
          "check_digest", "check_verify", "test_rng")
STAGES = {1: "grind", 2: "fors", 3: "wots_counter", 4: "finish", 5: "done"}


def be(b: bytes) -> int:
    return int.from_bytes(b, "big")


class PocApp:
    def __init__(self, transport, timeout_s: float = 600.0):
        self.t, self.timeout_s = transport, timeout_s

    def apdu(self, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"") -> bytes:
        return self.t.apdu(CLA, ins, p1, p2, data, timeout_s=self.timeout_s)

    def timed(self, ins: int, p1: int = 0, p2: int = 0, data: bytes = b""):
        t0 = time.perf_counter()
        out = self.apdu(ins, p1, p2, data)
        return out, time.perf_counter() - t0

    # ---- plain commands ----

    def info(self) -> dict:
        b = self.apdu(INS_INFO)
        assert len(b) == 29, b.hex()
        p = b[3:19]
        return {"version": f"{b[0]}.{b[1]}.{b[2]}", "params_hex": p.hex(),
                "params": {"profile": p[0], "fts": p[1], "n": p[2], "h": p[3], "d": p[4], "k": p[5], "a": p[6],
                           "v": p[7], "digit_bits": p[8], "T": be(p[9:11]), "digest_bytes": p[11],
                           "digest_layout": p[12], "kept_bits": p[13], "kept_layout": p[14], "secret_layout": p[15]},
                "key_status": b[19], "epoch": be(b[20:24]), "state_count": be(b[24:26]), "flags": b[26],
                "test_mode": bool(b[26] & FLAG_TEST_MODE), "never_reuse": bool(b[26] & FLAG_NEVER_REUSE),
                "state_ok": bool(b[26] & FLAG_STATE_OK), "keygen_running": bool(b[26] & FLAG_KEYGEN_RUNS),
                "sign_running": bool(b[26] & FLAG_SIGN_RUNS), "sig_ready": bool(b[26] & FLAG_SIG_READY),
                "other_mode_key": bool(b[26] & FLAG_OTHER_MODE), "bad_header": bool(b[26] & FLAG_BAD_HEADER),
                "keygen_next_rank": be(b[27:29])}

    def nop(self) -> float:
        return self.timed(INS_NOP)[1]

    def pubkey(self) -> bytes:
        return self.apdu(INS_GET_PUBKEY)

    def set_state(self, s: int):
        self.apdu(INS_SET_STATE, data=s.to_bytes(2, "big"))

    def reset(self):
        self.apdu(INS_RESET, data=b"RESET")

    def stats(self) -> dict:
        """Test build only: a device-mode build answers B006 (no statistics leave it)."""
        b = self.apdu(INS_GET_STATS)
        out = {"perms_total": be(b[:4])}
        if len(b) > 4:  # test mode
            out["perms"] = {p: be(b[4 + 4 * i: 8 + 4 * i]) for i, p in enumerate(PHASES)}
            at = 4 + 4 * len(PHASES)
            out.update({"attempts": be(b[at:at + 4]), "kept_hits": be(b[at + 4:at + 8]),
                        "used_hits": be(b[at + 8:at + 12]), "coin_draws": be(b[at + 12:at + 16]),
                        "reused": b[at + 16], "wots_counter": be(b[at + 17:at + 21]), "rank": be(b[at + 21:at + 23]),
                        "steps": be(b[at + 23:at + 27]), "state_keccak": b[at + 27:at + 59].hex()})
            at += 59   # appended: the leaf tag, the key-generation re-check, the tagless skips
            out["perms"]["tag"] = be(b[at:at + 4])
            out["perms"]["keygen_recheck"] = be(b[at + 4:at + 8])
            out["tagless_skips"] = be(b[at + 8:at + 12])
        return out

    def bench(self, mode: int, count: int, p2: int = 0):
        """Returns (response, seconds)."""
        return self.timed(INS_BENCH, mode, p2, count.to_bytes(4, "big"))

    # ---- key generation ----

    @staticmethod
    def _keygen_status(b: bytes, dt: float) -> dict:
        r = {"more": b[0] == 1, "next_rank": be(b[1:3]), "s": dt}
        if len(b) >= 11:  # test build; a device-mode build gives no counts
            r.update({"perms": be(b[3:7]), "perms_total": be(b[7:11])})
        return r

    def keygen_begin(self, seed: bytes | None = None, epoch: int = 0, rotate: bool = False) -> dict:
        """seed given: test build (seed and epoch from the host). None: the device's TRNG, epoch 0
        (device-mode build only; a test build answers B006); rotate: the stored seed at the next
        epoch. Runs phase A and the first slice."""
        data = b"" if seed is None else seed + epoch.to_bytes(4, "big")
        b, dt = self.timed(INS_KEYGEN, 0, 1 if rotate else 0, data)
        return self._keygen_status(b, dt)

    def keygen_step(self, budget: int | None = None) -> dict:
        b, dt = self.timed(INS_KEYGEN, 1, 0, b"" if budget is None else budget.to_bytes(4, "big"))
        return self._keygen_status(b, dt)

    def keygen_status(self) -> dict:
        b, dt = self.timed(INS_KEYGEN, 2)
        return self._keygen_status(b, dt)

    def keygen_run(self, first: dict, budget: int | None = None, max_steps: int | None = None) -> list[dict]:
        """Steps until the key is ready (or max_steps more APDUs). Returns every APDU's status,
        `first` (the begin's or a status) included."""
        log = [first]
        while log[-1]["more"] and (max_steps is None or len(log) - 1 < max_steps):
            log.append(self.keygen_step(budget))
        return log

    # ---- signing ----

    def sign(self, msg: bytes, rnd_seed: bytes | None = None, budget: int | None = None) -> dict:
        """One signature: begin, steps, GET_SIG. Returns the signature and one record per APDU
        (seconds; in test mode also the stage after the step and its permutations)."""
        assert len(msg) == 32 and (rnd_seed is None or len(rnd_seed) == 32)
        apdus = []
        b, dt = self.timed(INS_SIGN, 0, 0, msg + (rnd_seed or b""))
        apdus.append(self._sign_status("begin", b, dt))
        bdata = b"" if budget is None else budget.to_bytes(4, "big")
        while b[0] == 1:
            b, dt = self.timed(INS_SIGN, 1, 0, bdata)
            apdus.append(self._sign_status("step", b, dt))
        t0 = time.perf_counter()
        sig = b"".join(self.apdu(INS_GET_SIG, i) for i in range(-(-SIG_BYTES // SIG_CHUNK)))
        assert len(sig) == SIG_BYTES
        return {"signature": sig, "apdus": apdus, "sign_s": sum(a["s"] for a in apdus),
                "get_sig_s": time.perf_counter() - t0, "get_sig_apdus": -(-SIG_BYTES // SIG_CHUNK)}

    @staticmethod
    def _sign_status(kind: str, b: bytes, dt: float) -> dict:
        r = {"apdu": kind, "more": b[0] == 1, "s": dt}
        if len(b) >= 10:  # test mode
            r.update({"stage": STAGES.get(b[1], str(b[1])), "perms": be(b[2:6]), "perms_total": be(b[6:10])})
        return r
