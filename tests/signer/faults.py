#!/usr/bin/env python3
"""Fault injection against the final-set signer's countermeasures (ledger-app/src/crypto/lsf_dev.h,
LSF_CM_*), through lsf_cli built with the test-only injector (-DLSF_FAULT_HOOK=1).

Default build (every countermeasure): each injected fault is refused, nothing is released, the counter
does not advance, no tag is written, and the same message then signs normally; the tag records survive
a power cut between the tag write and the counter write, refuse when damaged or erased, and stay with
the stored key while a new key generation has only begun.

    --off          a build with every LSF_CM_* = 0: the same faults release signatures that verify
                   (the threat, shown on the signer itself: one top key signing two codewords)
    --no-middle    a build with LSF_CM_DOUBLE_MIDDLE=0: a fault at a top leaf's first use is released
                   and recorded; the leaf then refuses every honest signature (one codeword only:
                   availability is lost, not security)
    --no-tags      a build with LSF_CM_TOP_TAGS=0: the middle tree is built twice at every signature

    python3 -I tests/signer/faults.py --cli PATH [--off | --no-middle | --no-tags] [--run "qemu-arm -cpu cortex-m33"]
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ref  # noqa: E402
from check import Cli, check, finish  # noqa: E402

FORS_KEY, BOTTOM_ROOT, MIDDLE_ROOT, COUNTER0, FORS_KEY2, BOTTOM_ROOT2, CUT_AFTER_TAG = 1, 2, 3, 4, 7, 8, 9
TAG_OFF, TAG_SLOT, TAGS_PER_PG, PAGE, KEPT = 36352, 32, 16, 512, 512
KIND_EMPTY, KIND_TAG = 0xE5, 0x7A
L2 = 18 + 3240 + 2 * (4 + 36 * 18) + (6 + 6) * 18     # offset of the top layer in a signature
TOP_WOTS = slice(L2, L2 + 4 + 36 * 18)                  # its counter and one-time signature
FAULT, STORE = -4, -3
BIG = 1 << 30


def msg(i):
    return hashlib.sha256(b"faults %d" % i).digest() + b"\0\0\0" + bytes([i & 0xFF])


def tag_off(leaf):
    return TAG_OFF + (leaf // TAGS_PER_PG) * PAGE + (leaf % TAGS_PER_PG) * TAG_SLOT


class Dev:
    def __init__(self, cli):
        self.cli = cli

    def count(self):
        return int(self.cli.cmd("init")[6])

    def sign(self, m, fault=0, restart=0):
        """(signature or None, error code, permutations)"""
        if fault:
            self.cli.cmd("fault %d" % fault)
        out = self.cli.cmd("sign %s %d %d" % (m.hex(), BIG, restart))
        if fault:
            self.cli.cmd("fault 0")
        if out[0] != "sig":
            return None, int(out[1]), None
        return bytes.fromhex(out[1]), 0, int(out[3])

    def peek(self, off, n):
        return bytes.fromhex(self.cli.cmd("peek %d %d" % (off, n))[1])

    def write(self, off, data):
        for i, b in enumerate(data):
            self.cli.cmd("fill %d 1 %d" % (off + i, b))

    def slot(self, leaf):
        return self.peek(tag_off(leaf), TAG_SLOT)

    def walk(self, m):
        w = self.cli.cmd("walk " + m.hex())
        return int(w[2])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--off", action="store_true")
    ap.add_argument("--no-middle", action="store_true")
    ap.add_argument("--no-tags", action="store_true")
    args = ap.parse_args()
    s = ref.params()
    keys = json.load(open(os.path.join(HERE, "vectors.json")))["keys"]
    k = keys[0]
    pk = bytes.fromhex(k["pk"])
    cli = Cli(args.cli, args.run)
    dev = Dev(cli)
    cm = cli.cmd("cm")[1:]
    want = ["0"] * 5 if args.off else ["1", "0", "1", "1", "1"] if args.no_middle else ["0", "1", "1", "1", "1"] if args.no_tags else ["1"] * 5
    check(cm == want, "countermeasures compiled in: tags, middle, bottom, FORS, recheck = %s" % " ".join(cm))
    check(cli.cmd("fault 0") == ["ok"], "the build has the test-only fault injector")
    out = cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
    check(out[1] == k["pk"], "key 0 of the vectors")

    # Messages and the top leaves their walks land on: A and B under one top leaf, and others on
    # top leaves of their own.
    top_of, by_top, pair, i = {}, {}, None, 0
    while pair is None or len([m for m in by_top.values() if m not in pair]) < 16:
        m = msg(i)
        top_of[m] = dev.walk(m)
        if pair is None and top_of[m] in by_top:
            pair = (by_top[top_of[m]], m)
        by_top.setdefault(top_of[m], m)
        i += 1
    A, B = pair
    top = top_of[A]
    fresh = iter([m for m in by_top.values() if top_of[m] != top])
    print("      %d messages walked; A and B share top leaf %d" % (i, top))

    def ok(sig, m):
        return sig is not None and s.verify(pk, m, sig)[0]

    if args.off:
        sa, _, _ = dev.sign(A)
        sb, _, _ = dev.sign(B, MIDDLE_ROOT)
        check(ok(sb, B), "OFF: a faulted middle root under a used top leaf is released, and verifies")
        check(sa is not None and sb is not None and sa[TOP_WOTS] != sb[TOP_WOTS],
              "OFF: the top key of leaf %d has now signed two different codewords (the forgery precondition)" % top)
        for name, point in (("FORS key", FORS_KEY), ("bottom root", BOTTOM_ROOT), ("layer-0 counter", COUNTER0),
                            ("layer-1 counter", COUNTER0 + 1), ("top-layer counter", COUNTER0 + 2)):
            m = next(fresh)
            sf, _, _ = dev.sign(m, point)
            check(ok(sf, m), "OFF: a fault in the %s is released, and verifies" % name)
        cli.close()
        return finish()

    if args.no_tags:
        sa, _, pa = dev.sign(A)
        sb, err, _ = dev.sign(B, MIDDLE_ROOT)
        check(ok(sa, A) and sb is None and err == FAULT, "no tags: the middle tree is built twice at every signature; a faulted one is refused")
        sb, _, pb = dev.sign(B)
        check(ok(sb, B) and sb[TOP_WOTS] == sa[TOP_WOTS], "no tags: B without the fault signs what A's top key signed (%s and %s permutations)" % (f"{pa:,}", f"{pb:,}"))
        cli.close()
        return finish()

    if args.no_middle:
        # Trust on first use without the double computation: the fault is released and recorded.
        c0 = dev.count()
        sa, _, _ = dev.sign(A, MIDDLE_ROOT)
        check(ok(sa, A) and dev.count() == c0 + 1, "no double middle: a fault at the first use of top leaf %d is released (it verifies) and recorded" % top)
        sb, err, _ = dev.sign(B)
        sa2, err2, _ = dev.sign(A)
        check(sb is None and err == FAULT and sa2 is None and err2 == FAULT and dev.count() == c0 + 1,
              "  that leaf then refuses every honest signature: its key signed one codeword and signs no other (availability lost, no second codeword)")
        m = next(fresh)
        check(ok(dev.sign(m)[0], m), "  other top leaves sign")
        cli.close()
        return finish()

    # ---- every countermeasure ----
    tags = dev.peek(TAG_OFF, KEPT * TAG_SLOT)
    check(all(tags[TAG_SLOT * j + 30] == KIND_EMPTY for j in range(KEPT)) and len(set(tags[TAG_SLOT * j + 22:TAG_SLOT * j + 30] for j in range(KEPT))) == KEPT,
          "after key generation each of the 512 top leaves has an empty record with its own check")
    sa, _, pa = dev.sign(A)
    rec = dev.slot(top)
    check(ok(sa, A), "A, first use of top leaf %d: signed (%s permutations: the middle tree built twice)" % (top, f"{pa:,}"))
    check(rec[30] == KIND_TAG and rec[18:22] == sa[L2:L2 + 4], "  its record is now a tag, with the counter of the signature's top layer")
    c0 = dev.count()
    sb, err, _ = dev.sign(B, MIDDLE_ROOT)
    check(sb is None and err == FAULT and dev.count() == c0 and dev.slot(top) == rec,
          "B, same top leaf, a faulted middle root: refused by the tag (FAULT), nothing released, counter %d, tag unchanged" % c0)
    sb, _, pb = dev.sign(B)
    check(ok(sb, B) and sb[TOP_WOTS] == sa[TOP_WOTS] and dev.slot(top) == rec,
          "B again, no fault: released (%s permutations), its top key signs exactly what A's did" % f"{pb:,}")
    for name, point in (("FORS key (first computation)", FORS_KEY), ("FORS key (second computation)", FORS_KEY2),
                        ("bottom root (first computation)", BOTTOM_ROOT), ("bottom root (second computation)", BOTTOM_ROOT2),
                        ("middle root at a top leaf's first use", MIDDLE_ROOT), ("layer-0 counter", COUNTER0),
                        ("layer-1 counter", COUNTER0 + 1), ("top-layer counter", COUNTER0 + 2)):
        m = next(fresh)
        c0, before = dev.count(), dev.slot(top_of[m])
        sf, err, _ = dev.sign(m, point)
        check(sf is None and err == FAULT and dev.count() == c0 and dev.slot(top_of[m]) == before and before[30] == KIND_EMPTY,
              "a fault in the %s: refused (FAULT), nothing released, counter unchanged, no tag written" % name)
        check(ok(dev.sign(m)[0], m), "  the same message without the fault: signed")

    # A power cut between the tag write and the counter write: the tag stays, no signature left the
    # device, the counter did not move; the same message then signs, under the recorded tag.
    m = next(fresh)
    c0 = dev.count()
    sf, err, _ = dev.sign(m, CUT_AFTER_TAG)
    rec_m = dev.slot(top_of[m])
    check(sf is None and dev.count() == c0 and rec_m[30] == KIND_TAG, "power cut right after a tag write: nothing released, counter unchanged (%d), the tag is in flash" % c0)
    sf, _, _ = dev.sign(m, restart=1)
    check(ok(sf, m) and dev.count() == c0 + 1 and sf[L2:L2 + 4] == rec_m[18:22] and dev.slot(top_of[m]) == rec_m,
          "  after the restart the same message signs under that tag; counter %d" % (c0 + 1))

    # Damaged, erased and overwritten records: that top leaf refuses (fail closed); restored, it signs.
    off = tag_off(top)
    for name, damage in (("one bit of the root flipped", lambda: cli.cmd("poke %d 1" % (off + 5))),
                         ("one bit of the kind flipped", lambda: cli.cmd("poke %d 1" % (off + 30))),
                         ("erased to zeros (zeros are not an empty record)", lambda: cli.cmd("fill %d %d 0" % (off, TAG_SLOT))),
                         ("erased to 0xFF", lambda: cli.cmd("fill %d %d 255" % (off, TAG_SLOT))),
                         ("the whole page of 16 records zeroed", lambda: cli.cmd("fill %d %d 0" % (TAG_OFF + (top // TAGS_PER_PG) * PAGE, PAGE)))):
        page = dev.peek(TAG_OFF + (top // TAGS_PER_PG) * PAGE, PAGE)
        damage()
        c0 = dev.count()
        sf, err, _ = dev.sign(A)
        check(sf is None and err == STORE and dev.count() == c0, "the tag of top leaf %d %s: refused (STORE), nothing released" % (top, name))
        dev.write(TAG_OFF + (top // TAGS_PER_PG) * PAGE, page)
    sf, _, _ = dev.sign(A)
    check(sf is not None and sf[TOP_WOTS] == sa[TOP_WOTS], "the record restored: top leaf %d signs, the same codeword" % top)
    # An empty record of another leaf copied over a tag (a tag made "empty" again) is refused: the check covers the leaf.
    other = next(j for j in range(KEPT) if j != top and dev.slot(j)[30] == KIND_EMPTY)
    dev.write(off, dev.slot(other))
    sf, err, _ = dev.sign(A)
    check(sf is None and err == STORE, "the empty record of leaf %d copied over the tag of leaf %d: refused (the check covers the leaf)" % (other, top))
    dev.write(off, rec)
    cli.cmd("poke %d 1" % (off + 5))
    m = next(fresh)
    check(ok(dev.sign(m)[0], m), "a damaged record does not affect another top leaf (%d)" % top_of[m])
    cli.cmd("poke %d 1" % (off + 5))

    # A key generation that has only begun (power cut before its first step): the stored key's counter
    # and tags are untouched, so if the new header is lost the old key comes back whole.
    n0 = dev.count()
    tags = dev.peek(TAG_OFF, KEPT * TAG_SLOT)
    check(cli.cmd("kgbegin %s" % keys[1]["seed"]) == ["kgbegin", "1"], "a key generation begun over the stored key, then the power cut")
    st = cli.cmd("init")
    seqs = [int.from_bytes(dev.peek(h + 8, 4), "little") for h in (0, PAGE)]
    newest = 0 if seqs[0] > seqs[1] else PAGE
    check(st[2] == "1" and dev.peek(TAG_OFF, KEPT * TAG_SLOT) == tags, "  it would resume (status 1); the tags of the stored key are untouched")
    cli.cmd("poke %d 255" % (newest + 20))
    st = cli.cmd("init")
    check(st[2] == "2" and int(st[6]) == n0, "  the new header lost (damaged): the stored key is back, counter %d" % n0)
    sb2, _, _ = dev.sign(B)
    check(sb2 == sb, "  and signs under its tags as before")
    cli.cmd("poke %d 255" % (newest + 20))
    # The new key completed: counter 0, every record empty for the new key, its vector signature.
    k1 = keys[1]
    out = cli.cmd("keygen %s %d 1" % (k1["seed"], 30000))
    tags1 = dev.peek(TAG_OFF, KEPT * TAG_SLOT)
    check(out[1] == k1["pk"] and dev.count() == 0 and all(tags1[TAG_SLOT * j + 30] == KIND_EMPTY for j in range(KEPT)) and tags1 != tags,
          "key 1 generated (in steps, the state re-read after each): counter 0, 512 empty records of its own")
    out = cli.cmd("sign %s %d 0" % (k1["sigs"][0]["m"], BIG))
    check(out[0] == "sig" and out[1] == k1["sigs"][0]["sig"], "  its first vector signature, byte for byte")
    cli.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
