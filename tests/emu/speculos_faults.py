"""The fault countermeasures of the final-set app under Speculos, through its APDUs. Run by
tests/emu/speculos_faults.sh in phases that share one NVM image:

  --phase 1   the fault-injection build (scripts/build.sh fault; APDU 0B arms one fault for the next
              signature): key generation of vector key 0; A signed (the first signature under its top
              leaf); B, under the same top leaf, with a faulted middle tree: refused (B003), nothing
              to read, counter unchanged; B without the fault: its top key signs what A's did; a
              faulted FORS key, bottom tree, counter search, and a faulted middle tree at a top
              leaf's first signature: each refused; a power cut right after the tag write of D
  --phase 2   the same build, image reloaded: the counter; D signs under the tag written before the
              cut; A with a faulted middle tree is refused (the tag survived the restart); A without
              the fault gives the same bytes as before
  --damage    (no emulator) flips one bit of the tag record of A's top leaf in the NVM image
  --phase 3   the TEST build of dist/ on that image: A and B (that top leaf) are refused (B002), C
              (another top leaf) signs; this build has no fault-injection APDU

Signatures are verified by tests/signer/ref.py. Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from speculos_apdu import ApduError, Speculos
from speculos_app import CLA, CM_ALL, FAULT, GET_SIG, INFO, KEYGEN, PUBKEY, SIGN, check, info, read_sig, run_op, sw_of
import speculos_app

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import ref  # noqa: E402

FORS_KEY, BOTTOM_ROOT, MIDDLE_ROOT, COUNTER0, CUT_AFTER_TAG = 1, 2, 3, 4, 9
TAG_OFF, TAG_SLOT, TAGS_PER_PG, PAGE = 36352, 32, 16, 512
L2 = 18 + 3240 + 2 * (4 + 36 * 18) + (6 + 6) * 18
TOP_WOTS = slice(L2, L2 + 4 + 36 * 18)
SW_STORE, SW_FAULT, SW_SEQUENCE = 0xB002, 0xB003, 0xB005


def msg(i):
    return hashlib.sha256(b"speculos faults %d" % i).digest() + bytes(4)


def top_leaf(s, k, m):
    """The top leaf the randomizer walk lands on for m under vector key k (ref.py's Scheme.sign, its walk only)."""
    seed, pk = bytes.fromhex(k["seed"]), bytes.fromhex(k["pk"])
    n = s.n
    keys = ref.prf(b"leanSPHINCS".ljust(n, b"\0"), ref.adrs(0, 0, ref.KEYGEN), seed, n + 32)
    P, sk_prf, root = keys[:n], keys[n:], pk[n:]
    assert P == pk[:n]
    out = ref.H(sk_prf + P + ref.FRAME + m)
    R0, step = int.from_bytes(out[:n], "little"), int.from_bytes(out[n:32], "little") | 1
    i = 0
    while True:
        R = ((R0 + i * step) % (1 << (8 * n))).to_bytes(n, "little")
        idx, _ = s.fields(s.digest(P, root, m, R))
        if idx >> (s.below(s.d - 1) + s.kept) == 0:
            return idx >> s.below(s.d - 1)
        i += 1


def sign(dev, m, fault=0):
    """(signature or None, status word)"""
    if fault:
        dev.apdu(CLA, FAULT, fault)
    try:
        run_op(dev, SIGN, m)
    except ApduError as e:
        return None, e.sw
    return read_sig(dev), 0x9000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, default=0)
    ap.add_argument("--damage", default=None, help="the NVM image to damage (no emulator)")
    ap.add_argument("--json", required=True)
    args = ap.parse_args()
    k = json.load(open(ROOT / "tests" / "signer" / "vectors.json"))["keys"][0]
    pk = bytes.fromhex(k["pk"])
    s = ref.params()
    J = pathlib.Path(args.json)
    rec = json.loads(J.read_text()) if J.exists() else {}

    if args.damage:
        img = bytearray(pathlib.Path(args.damage).read_bytes())
        leaf = rec["top"]
        off = TAG_OFF + (leaf // TAGS_PER_PG) * PAGE + (leaf % TAGS_PER_PG) * TAG_SLOT
        check(img[off + 30] == 0x7A, "the NVM image holds a tag for top leaf %d (the store is at offset 0 of the image)" % leaf)
        img[off + 5] ^= 1
        pathlib.Path(args.damage).write_bytes(img)
        print("      one bit of that record flipped in the image")
        return finish()

    dev = Speculos()
    name, version = dev.running_app()
    if args.phase == 1:
        i = info(dev)
        check(name == "leanSPHINCS final FAULT" and i["cm"] == CM_ALL | 0x80, "the fault-injection build: %r %s, INFO countermeasures %#04x" % (name, version, i["cm"]))
        check(sw_of(lambda: dev.apdu(CLA, FAULT, 99)) == 0x6A86, "an unknown fault point is refused")
        run_op(dev, KEYGEN, bytes.fromhex(k["seed"]))
        check(dev.apdu(CLA, PUBKEY) == pk, "key generation: public key = vector")
        # A and B under one top leaf; C, D and E under top leaves of their own.
        tops, by_top, pair, j = {}, {}, None, 0
        while pair is None or len(by_top) < 6:
            m = msg(j)
            tops[m] = top_leaf(s, k, m)
            if pair is None and tops[m] in by_top:
                pair = (by_top[tops[m]], m)
            by_top.setdefault(tops[m], m)
            j += 1
        A, B = pair
        C, D, E = [m for m in by_top.values() if tops[m] != tops[A]][:3]
        rec.update(A=A.hex(), B=B.hex(), C=C.hex(), D=D.hex(), top=tops[A])
        print("      %d messages walked; A and B share top leaf %d" % (j, tops[A]))
        sa, _ = sign(dev, A)
        check(sa is not None and s.verify(pk, A, sa)[0], "A, the first signature under top leaf %d: verified by ref.py" % tops[A])
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[6] == 19749 and ph[7] == 70782 and ph[8] > 0, "  its second computations: FORS %d, both lower trees %d, counter searches %d permutations" % (ph[6], ph[7], ph[8]))
        sb, sw = sign(dev, B, MIDDLE_ROOT)
        check(sb is None and sw == SW_FAULT and sw_of(lambda: dev.apdu(CLA, GET_SIG, 0)) == SW_SEQUENCE and info(dev)["count"] == 1,
              "B, same top leaf, a faulted middle tree: refused (B003), no signature to read, counter 1")
        sb, _ = sign(dev, B)
        check(sb is not None and s.verify(pk, B, sb)[0] and sb[TOP_WOTS] == sa[TOP_WOTS], "B without the fault: verified, its top key signs exactly what A's did")
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[7] == 35391, "  the middle tree was built once (the tag covers it): trees again %d permutations" % ph[7])
        for what, point, m in (("FORS key", FORS_KEY, C), ("bottom tree", BOTTOM_ROOT, C), ("counter search of the middle layer", COUNTER0 + 1, C),
                               ("middle tree at a top leaf's first signature", MIDDLE_ROOT, E)):
            sf, sw = sign(dev, m, point)
            check(sf is None and sw == SW_FAULT and info(dev)["count"] == 2, "a faulted %s: refused (B003), counter 2" % what)
        sc, _ = sign(dev, C)
        check(sc is not None and s.verify(pk, C, sc)[0] and info(dev)["count"] == 3, "C without a fault: verified, counter 3")
        sd, sw = sign(dev, D, CUT_AFTER_TAG)
        check(sd is None and info(dev)["count"] == 3, "D stopped right after its tag write (as a power cut would): nothing released, counter 3; the emulator is now stopped")
        rec.update(sig_a=sa.hex())
    elif args.phase == 2:
        A, D = bytes.fromhex(rec["A"]), bytes.fromhex(rec["D"])
        check(info(dev)["count"] == 3 and dev.apdu(CLA, PUBKEY) == pk, "after the restart: the key, counter 3")
        sd, _ = sign(dev, D)
        check(sd is not None and s.verify(pk, D, sd)[0] and info(dev)["count"] == 4, "D signs under the tag written before the cut; counter 4")
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[7] == 35391, "  (its middle tree built once: the tag was found in flash)")
        sf, sw = sign(dev, A, MIDDLE_ROOT)
        check(sf is None and sw == SW_FAULT, "A with a faulted middle tree: refused (B003): the tag of top leaf %d survived the restart" % rec["top"])
        sa, _ = sign(dev, A)
        check(sa is not None and sa.hex() == rec["sig_a"], "A without the fault: the same bytes as before the restart")
    elif args.phase == 3:
        A, B, C = (bytes.fromhex(rec[x]) for x in "ABC")
        i = info(dev)
        check(name == "leanSPHINCS final TEST" and i["cm"] == CM_ALL and i["count"] == 5, "the TEST build of dist/ on that image: counter 5, no fault injector")
        check(sw_of(lambda: dev.apdu(CLA, FAULT, MIDDLE_ROOT)) == 0x6D00, "no fault-injection APDU in the build of dist/ (6D00)")
        for nm, m in (("A", A), ("B", B)):
            sf, sw = sign(dev, m)
            check(sf is None and sw == SW_STORE, "%s, whose top leaf's record is damaged: refused (B002), fail closed" % nm)
        sc, _ = sign(dev, C)
        check(sc is not None and s.verify(pk, C, sc)[0] and info(dev)["count"] == 6, "C, another top leaf: signs; counter 6")
    dev.close()
    J.write_text(json.dumps(rec, indent=1) + "\n")
    return finish()


def finish():
    if speculos_app.FAILS:
        print("FAILED: %d" % len(speculos_app.FAILS))
        sys.exit(1)


if __name__ == "__main__":
    main()
