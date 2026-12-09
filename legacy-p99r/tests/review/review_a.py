"""Review part A (crypto review R3, test review F4 / F5) as a regression test, against the
DEVICE-mode app under Speculos: what the host could do before, and can no longer do.

  before: SIGN steps with a host budget of 1 showed every grind attempt (steps - 17 - (c + 1) - 1
          = t), GET_STATS returned the permutation total (t + known terms + the K-dependent path
          cost), so the host got R0 = R - (t - 1) and every rejected index; BENCH's NVM mode
          returned bytes of the leaf cache.
  now:    a step takes no data (6700), GET_STATS answers B006, the sign status is one byte, the
          key-generation status has no count, BENCH returns its count only.

    scripts/speculos-rootless.sh run dist/leansphincs-poc-device-layout3.elf -- python tests/review/review_a.py
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))
sys.path.insert(0, str(ROOT / "tests" / "emu"))
TOP = ROOT.parent  # the repository root: the shared host/ledger_hid.py and tests/emu/speculos_apdu.py
sys.path.append(str(TOP / "host"))
sys.path.append(str(TOP / "tests" / "emu"))

import leansphincs_ref as ref  # noqa: E402
from poc_app import (BENCH_NVM, INS_GET_STATS, INS_KEYGEN, INS_SIGN, PocApp, SW_NOT_TEST_MODE,  # noqa: E402
                     SW_WRONG_LENGTH)
from speculos_apdu import ApduError, Speculos  # noqa: E402

FAILS = 0


def verdict(ok: bool, what: str):
    global FAILS
    FAILS += not ok
    print(f"A {'PASS' if ok else 'FAIL'}: {what}", flush=True)


def sw_of(f) -> int:
    try:
        f()
    except ApduError as e:
        return e.sw
    return 0x9000


dev = Speculos()
app = PocApp(dev, timeout_s=3600)
info = app.info()
verdict(not info["test_mode"], "a device-mode build")
log = app.keygen_run(app.keygen_begin())
pk = app.pubkey()
verdict(all(set(x) == {"more", "next_rank", "s"} for x in log), "the key-generation status carries no permutation count")
verdict(sw_of(lambda: app.apdu(INS_KEYGEN, 1, 0, (1).to_bytes(4, "big"))) == SW_WRONG_LENGTH,
        "KEYGEN step with a budget is refused (6700)")
msg = ref.keccak256(b"review part A")
b = app.apdu(INS_SIGN, 0, 0, msg)
verdict(len(b) == 1, "the sign status is one byte")
tried = [sw_of(lambda: app.apdu(INS_SIGN, 1, 0, n.to_bytes(4, "big"))) for n in (1, 2, 11600, 0xFFFFFFFF)]
verdict(all(t == SW_WRONG_LENGTH for t in tried), f"SIGN step with a host budget of 1, 2, 11,600, 2^32 - 1 is refused: {[hex(t) for t in tried]}")
steps = 0
while b[0] == 1:
    b = app.apdu(INS_SIGN, 1)
    steps += 1
    if len(b) != 1:
        verdict(False, "a sign status longer than one byte")
sig = b"".join(app.apdu(5, i) for i in range(19))
verdict(ref.verify(pk, msg, sig), f"the signature verifies; it took {steps} steps of the app's own budget (before: one step per attempt)")
verdict(sw_of(lambda: app.apdu(INS_GET_STATS)) == SW_NOT_TEST_MODE, "GET_STATS is refused (B006): no permutation total")
out = app.bench(BENCH_NVM, 2, 2)[0]
verdict(out == (2).to_bytes(4, "big") + bytes(12), f"BENCH NVM returns its count, not flash bytes: {out.hex()}")
dev.close()
print(f"review part A against the app: {FAILS} FAIL")
sys.exit(1 if FAILS else 0)
