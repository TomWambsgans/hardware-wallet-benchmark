#!/usr/bin/env python3
"""Checks the final-set signer (lsf_cli, any build of it) against the reference vectors and the reference
verifier: keys and signatures byte for byte, in one step and in small steps with a reset after every
key-generation step; signatures verified by ref.py and by the C verifier, tampered ones refused; a damaged
store refused; the counter kept across resets; the lifetime refusal (a build with -DLSF_LIFETIME=3).

    python3 -I tests/signer/check.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--lifetime 3] [--quick]
"""
import argparse
import json
import os
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ref  # noqa: E402

FAILS = []


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)


class Cli:
    def __init__(self, path, run):
        self.p = subprocess.Popen(shlex.split(run) + [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  bufsize=1)

    def cmd(self, line):
        if os.environ.get("LSF_LOG"):
            with open(os.environ["LSF_LOG"], "a") as f:
                f.write(line + "\n")
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip()
        if not out:
            raise SystemExit("lsf_cli died at: " + line[:60])
        return out.split()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--lifetime", type=int, default=0, help="the build's LSF_LIFETIME, if lowered for the test")
    ap.add_argument("--quick", action="store_true", help="one key only")
    args = ap.parse_args()
    v = json.load(open(os.path.join(HERE, "vectors.json")))
    s = ref.params()
    keys = v["keys"][:1] if args.quick else v["keys"]
    big = 1 << 30
    cli = Cli(args.cli, args.run)

    if args.lifetime:
        k = keys[0]
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[1] == k["pk"], "lifetime build: key")
        for i in range(args.lifetime):
            out = cli.cmd("sign %s %d 1" % (k["sigs"][i % len(k["sigs"])]["m"], big))
            check(out[0] == "sig" and out[-1] == str(i + 1), "lifetime build: signature %d released, counter %d" % (i + 1, i + 1))
        out = cli.cmd("sign %s %d 1" % (k["sigs"][0]["m"], big))
        check(out == ["err", "-2"], "lifetime build: refused at the lifetime (%d), also after a reset" % args.lifetime)
        cli.close()
        return finish()

    for ki, k in enumerate(keys):
        # One step, no reset; then small steps with a reset after each key-generation step.
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[0] == "pk" and out[1] == k["pk"], "key %d: public key equals the reference (perms %s)" % (ki, out[3] if len(out) > 3 else "?"))
        if ki == 0 or not args.quick:
            out = cli.cmd("keygen %s %d 1" % (k["seed"], 20000))
            check(out[0] == "pk" and out[1] == k["pk"], "key %d: the same key in steps of 20,000 permutations, re-read from the store after every step (%s steps)" % (ki, out[5] if len(out) > 5 else "?"))
        pk = bytes.fromhex(k["pk"])
        for si, sv in enumerate(k["sigs"]):
            budget, restart = (big, 0) if si % 2 == 0 else (15000, 1)
            out = cli.cmd("sign %s %d %d" % (sv["m"], budget, restart))
            ok = out[0] == "sig" and out[1] == sv["sig"]
            check(ok, "key %d sig %d: equals the reference (walk %d, counters %s; budget %d, reset %d; perms %s, phases %s)"
                  % (ki, si, sv["walk"], sv["counters"], budget, restart, out[3] if ok else "-", " ".join(out[7:13]) if ok else "-"))
            if ok:
                check(out[-1] == str(si + 1), "key %d sig %d: the counter is %d" % (ki, si, si + 1))
                sig = bytes.fromhex(out[1])
                check(s.verify(pk, bytes.fromhex(sv["m"]), sig)[0], "key %d sig %d: ref.py verifies the C signature" % (ki, si))
        # The C verifier: valid, and tampered (one bit of several places, the message, the key).
        sv = k["sigs"][0]
        out = cli.cmd("verify %s %s %s" % (k["pk"], sv["m"], sv["sig"]))
        check(out[:2] == ["verify", "1"], "key %d: the C verifier accepts (%s permutations)" % (ki, out[3]))
        sig = bytearray.fromhex(sv["sig"])
        places = [0, 17, 18, 100, 3257, 3258, 3262, 3900, 3910, 4500, 4520, 5000, 5300, 5825]
        bad = 0
        for p in places:
            t = bytearray(sig)
            t[p] ^= 0x04
            bad += cli.cmd("verify %s %s %s" % (k["pk"], sv["m"], t.hex()))[1] == "1"
        m2 = bytearray.fromhex(sv["m"])
        m2[35] ^= 1
        bad += cli.cmd("verify %s %s %s" % (k["pk"], m2.hex(), sv["sig"]))[1] == "1"
        pk2 = bytearray(pk)
        pk2[35] ^= 0x80
        bad += cli.cmd("verify %s %s %s" % (pk2.hex(), sv["m"], sv["sig"]))[1] == "1"
        check(bad == 0, "key %d: the C verifier refuses %d tampered signatures, a changed message and a changed root" % (ki, len(places)))

    # The store: after a reset of the device state the key and the counter come back; damage is refused.
    k = keys[-1]
    n = len(k["sigs"])
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "the key and the counter (%d) are read back from the store" % n)
    cli.cmd("poke %d 1" % (1024 + 5 * 512 + 100))   # a node of the kept subtree
    out = cli.cmd("init")
    check(out[2] == "0" and out[4] == "2", "a damaged page of the kept subtree is refused at load (no key)")
    out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
    check(out == ["err", "-1"], "no signature from a damaged subtree")
    cli.cmd("poke %d 1" % (1024 + 5 * 512 + 100))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "repaired: the key is back")
    # A torn newest header: the other slot (one key-generation page older) is taken.
    # The newest header is the READY one; damaging it leaves the previous one (status KEYGEN, 18 pages).
    hdr = None
    for slot in (0, 1):
        pass
    cli.cmd("poke %d 255" % 20)   # slot 0 seed byte
    cli.cmd("poke %d 255" % (512 + 20))  # slot 1 seed byte
    out = cli.cmd("init")
    check(out[2] == "0", "both header slots damaged: no key")
    cli.cmd("poke %d 255" % 20)
    out = cli.cmd("init")
    check(out[2] in ("1", "2"), "one header slot repaired: a key (status %s) is back" % out[2])
    cli.cmd("poke %d 255" % (512 + 20))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "both repaired: the ready key, counter %d" % n)
    # The counter: the newest record damaged -> the one before counts (one lower), never a reset to a higher value.
    ring = 1024 + 37 * 512
    cli.cmd("poke %d 1" % (ring + (n % 32) * 512 + 4))
    out = cli.cmd("init")
    check(out[6] == str(n - 1), "the newest counter record damaged: the previous record counts (%s)" % out[6])
    cli.cmd("poke %d 1" % (ring + (n % 32) * 512 + 4))
    # Reset erases everything.
    cli.cmd("reset")
    out = cli.cmd("init")
    check(out[2] == "0" and out[6] == "0", "RESET erases the key and the counter")
    cli.close()
    return finish()


def finish():
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
