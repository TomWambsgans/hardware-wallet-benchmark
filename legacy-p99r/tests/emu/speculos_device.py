"""A DEVICE-MODE build of the PoC app (LS_TEST_MODE=0) under Speculos: the host cannot choose the
seed, the randomness or the state; a key from the emulator's random generator signs, the
signatures verify under the Python reference's verifier; rotation gives another key at epoch 1.

    tests/emu/speculos_device.sh <device-mode app.elf>     # this test, then leanVM's and the EVM verifier on its signatures
    scripts/speculos-rootless.sh run <device-mode app.elf> -- python tests/emu/speculos_device.py [--dump DIR]

--dump DIR writes the signatures made here: verify_lines.txt ("pk msg sig" per line, then tampered
ones in tampered_lines.txt) and the two EVM fixtures ls1-LedgerP99r.json and ls1-LedgerP99r-q.json
(the format of vectors/leansphincs-p99r/checks/make_evm_fixtures.py), 10 signatures per key.

Speculos' random generator stands for the device's TRNG; nothing here says anything about it.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))
TOP = ROOT.parent  # the repository root: the shared host/ledger_hid.py and tests/emu/speculos_apdu.py
sys.path.append(str(TOP / "host"))
sys.path.append(str(TOP / "tests" / "emu"))

import leansphincs_ref as ref  # noqa: E402
from poc_app import (APP_NAME_DEVICE, BENCH_NVM, INS_GET_STATS, INS_KEYGEN, INS_SET_STATE, INS_SIGN, PocApp,  # noqa: E402
                     SW_NO_KEY, SW_NOT_TEST_MODE, SW_SEQUENCE, SW_WRONG_LENGTH)
from speculos_apdu import ApduError, Speculos  # noqa: E402

N = 0


def check(name: str, ok: bool, detail: str = ""):
    global N
    N += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}{(': ' + detail) if detail else ''}", flush=True)
    if not ok:
        raise SystemExit(f"FAILED: {name}")


def sw_of(f) -> int:
    try:
        f()
    except ApduError as e:
        return e.sw
    return 0x9000


def fixture(pk: bytes, items: list) -> dict:
    """An EVM fixture, as vectors/leansphincs-p99r/checks/make_evm_fixtures.py writes them."""
    h = pk.hex()
    return {"h": 24, "k": 17, "a": 10, "T": 127, "w": 2, "v": 64, "kept": 11, "sigSize": 4420, "permutations": 289,
            "count": len(items), "pkSeed": "0x" + h[:32] + "0" * 32, "pkRoot": "0x" + h[32:] + "0" * 32,
            "vectors": [{"message": "0x" + m.hex(), "sig": "0x" + sig.hex()} for m, sig in items]}


def four_signatures(app: PocApp, pk: bytes, tag: bytes, n: int = 10) -> list:
    items = []
    for i in range(n):
        m = ref.keccak256(tag + bytes([i]))
        sig = app.sign(m)["signature"]
        assert ref.verify(pk, m, sig)
        items.append((m, sig))
    return items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", default=None)
    ap.add_argument("--foreign-key", action="store_true",
                    help="the NVM image holds a key made by the TEST build: it must not be loaded")
    args = ap.parse_args()
    dev = Speculos()
    app = PocApp(dev, timeout_s=3600)
    name, _ = dev.running_app()
    check("the app's name is the device-mode build's (\"leanSPHINCS PoC\")", name == APP_NAME_DEVICE, name)
    if args.foreign_key:
        info = app.info()
        check("a key stored by the test build is not loaded by the device-mode build: no key, flag 40 (other mode)",
              info["key_status"] == 0 and info["other_mode_key"] and not info["test_mode"])
        check("with it: GET_PUBKEY, SIGN and the rotation are refused (6985)",
              sw_of(app.pubkey) == SW_NO_KEY and sw_of(lambda: app.apdu(INS_SIGN, 0, 0, bytes(32))) == SW_NO_KEY
              and sw_of(lambda: app.apdu(INS_KEYGEN, 0, 1)) == SW_NO_KEY)
        dev.close()
        print(f"speculos_device (foreign key): {N} checks passed")
        return
    info = app.info()
    check("INFO: a device-mode build (no test-mode flag), no key", not info["test_mode"] and info["key_status"] == 0)
    check("a host-chosen seed is refused (B006)",
          sw_of(lambda: app.apdu(INS_KEYGEN, 0, 0, bytes(36))) == SW_NOT_TEST_MODE and app.info()["key_status"] == 0)
    check("SET_STATE is refused (B006)", sw_of(lambda: app.apdu(INS_SET_STATE, 0, 0, b"\x03\xff")) == SW_NOT_TEST_MODE)
    check("rotation without a key is refused (6985)", sw_of(lambda: app.apdu(INS_KEYGEN, 0, 1)) == SW_NO_KEY)
    log = app.keygen_run(app.keygen_begin())
    pk = app.pubkey()
    info = app.info()
    check("KEYGEN step with a host-chosen budget is refused (6700): the app chooses its slice",
          sw_of(lambda: app.apdu(INS_KEYGEN, 1, 0, (1).to_bytes(4, "big"))) == SW_WRONG_LENGTH)
    check(f"key generation from the device's random seed: {len(log)} APDUs, epoch 0, count 0; the status carries "
          "no permutation count", info["key_status"] == 2 and info["epoch"] == 0 and info["state_count"] == 0
          and abs(len(log) - {2: 51, 3: 47}.get(info["params"]["secret_layout"], 51)) <= 2   # SPEC 4.2, 5.4
          and all("perms" not in x for x in log))
    msg = ref.keccak256(b"device-mode message")
    check("host-chosen signing randomness is refused (B006), no leaf is used",
          sw_of(lambda: app.apdu(INS_SIGN, 0, 0, msg + bytes(32))) == SW_NOT_TEST_MODE and app.info()["state_count"] == 0)
    r1 = app.sign(msg)
    r2 = app.sign(msg)
    check("two signatures of one message verify under the reference and differ; the count is 2",
          ref.verify(pk, msg, r1["signature"]) and ref.verify(pk, msg, r2["signature"])
          and r1["signature"] != r2["signature"] and app.info()["state_count"] == 2)
    check("the sign status is one byte (no stage, no count) and GET_STATS is refused (B006): no signing statistics",
          all("stage" not in a and "perms" not in a for a in r1["apdus"])
          and sw_of(lambda: app.apdu(INS_GET_STATS)) == SW_NOT_TEST_MODE)
    app.apdu(INS_SIGN, 0, 0, msg)
    check("SIGN step with a host-chosen budget is refused (6700); the signature in progress goes on with the app's slice",
          sw_of(lambda: app.apdu(INS_SIGN, 1, 0, (1).to_bytes(4, "big"))) == SW_WRONG_LENGTH
          and sw_of(lambda: app.apdu(INS_SIGN, 1, 0, (11600).to_bytes(4, "big"))) == SW_WRONG_LENGTH
          and app.apdu(INS_SIGN, 1)[0] in (0, 1) and app.info()["state_count"] in (2, 3))
    out = [app.bench(BENCH_NVM, 2, p2)[0] for p2 in (0, 1, 2)]
    check("BENCH NVM (1, 512, 16,384 bytes) answers the count, never a byte read from flash",
          all(o == (2).to_bytes(4, "big") + bytes(12) for o in out), str([o.hex() for o in out]))
    count_before = app.info()["state_count"]
    bad = bytearray(r1["signature"])
    bad[2000] ^= 1
    check("a flipped signature bit does not verify (the reference's verifier)", not ref.verify(pk, msg, bytes(bad)))
    items1 = four_signatures(app, pk, b"device-mode key 1 message ")
    check(f"ten more messages signed under the first key verify (reference); the count went from {count_before} "
          f"to {count_before + 10}; the key is unchanged by BENCH", app.info()["state_count"] == count_before + 10
          and app.pubkey() == pk)
    log = app.keygen_run(app.keygen_begin(rotate=True))
    pk2 = app.pubkey()
    info = app.info()
    check("rotation: the stored seed at epoch 1 gives another key, count 0",
          pk2 != pk and info["epoch"] == 1 and info["state_count"] == 0 and info["key_status"] == 2)
    r3 = app.sign(msg)
    check("a signature under the rotated key verifies under it and not under the old key",
          ref.verify(pk2, msg, r3["signature"]) and not ref.verify(pk, msg, r3["signature"]))
    items2 = four_signatures(app, pk2, b"device-mode key 2 message ")
    check("ten more messages signed under the rotated key verify (reference); the count is 11",
          app.info()["state_count"] == 11)
    dev.close()
    if args.dump:
        d = pathlib.Path(args.dump)
        d.mkdir(parents=True, exist_ok=True)
        good = [(pk, m, s) for m, s in items1] + [(pk2, m, s) for m, s in items2] + [(pk, msg, r1["signature"])]
        (d / "verify_lines.txt").write_text("".join(f"{k.hex()} {m.hex()} {s.hex()}\n" for k, m, s in good))
        tampered = []
        for j, (k, m, s) in enumerate(good):
            t = bytearray(s)
            t[(977 * j + 13) % len(t)] ^= 0x20
            tampered.append((k, m, bytes(t)))
        tampered.append((pk, items2[0][0], items2[0][1]))  # a signature of the other key
        (d / "tampered_lines.txt").write_text("".join(f"{k.hex()} {m.hex()} {s.hex()}\n" for k, m, s in tampered))
        (d / "ls1-LedgerP99r.json").write_text(json.dumps(fixture(pk, items1), indent=1))
        (d / "ls1-LedgerP99r-q.json").write_text(json.dumps(fixture(pk2, items2), indent=1))
        print(f"dumped {len(good)} signatures and {len(tampered)} tampered ones to {d}")
    print(f"speculos_device: {N} checks passed")


if __name__ == "__main__":
    main()
