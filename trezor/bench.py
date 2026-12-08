"""Benchmark SPHINCS+ on a Trezor running the prodtest firmware of trezor/build.sh.

    .venv/bin/python trezor/bench.py                  # Safe 3, every hash -> results/trezor-safe3.json
    .venv/bin/python trezor/bench.py --model T3W1     # Safe 7, every hash -> results/trezor-safe7.json
    .venv/bin/python trezor/bench.py --hash sha256 --sigs 1

Talks to prodtest's text command line over its USB serial port. For each hash:
compression throughput; keygen on the seed of vectors/<hash>.json, public key checked;
the vector messages signed and compared byte for byte; --sigs random messages signed
and verified with the Python reference. Timings are the device's CPU cycles.

The Safe 7 adds sha256-padded (standard SHA-256: its vectors are vectors/sha256-padded.json)
and sha256-padded-hw (the same hash on the HASH peripheral, the same vectors). It first
runs the device's self-test (peripheral and software padded SHA-256 against trezor-crypto),
and records, for the SHA-256 hashes, the construction, the H calls and real SHA-256 blocks
of each operation (checked against host/sphincs_ref.py's accounting) and per-call cycles of
a chain step and a tree node. "compressions" stays in bare-compression units for every hash.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import time

import serial
from serial.tools import list_ports

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "host"))
import sphincs_ref  # noqa: E402

CPU_HZ = 160_000_000  # STM32U585 / STM32U5G as configured by the Trezor firmware (systick_cycles)

MODELS = {
    "T3B1": {"device": "Trezor Safe 3 (T3B1)", "out": "results/trezor-safe3.json",
             "hashes": ["blake2s", "sha256", "keccak256"]},
    "T3W1": {"device": "Trezor Safe 7 (T3W1)", "out": "results/trezor-safe7.json",
             "hashes": ["blake2s", "sha256", "keccak256", "sha256-padded", "sha256-padded-hw"]},
}
VECTORS_OF = {"sha256-padded-hw": "sha256-padded"}  # same hash, other engine
CONSTRUCTION = {"sha256": "bare-compression", "sha256-padded": "fips180-4-padded",
                "sha256-padded-hw": "fips180-4-padded"}
EXTENDED = ("sha256-padded", "sha256-padded-hw")  # th_calls, padded_blocks, cycles per call


class Prodtest:
    def __init__(self, port: str | None = None):
        if port is None:
            ports = [p.device for p in list_ports.comports() if p.vid == 0x1209]
            if not ports:
                raise SystemExit("no Trezor serial port found: is the prodtest firmware running?")
            port = ports[0]
        self.port = port
        self.ser = serial.Serial(port, 115200, timeout=600)
        # leave interactive mode if a terminal left it on (it colors OK/ERROR); a no-op otherwise
        self.ser.write(b".\r")
        time.sleep(0.5)
        self.ser.reset_input_buffer()

    def cmd(self, line: str) -> tuple[list[str], list[str]]:
        """Send a command; return (OK fields, PROGRESS lines)."""
        self.ser.write((line + "\r").encode())  # \r alone: every \r or \n ends a line
        progress = []
        while True:
            raw = self.ser.readline()
            if not raw:
                raise TimeoutError(f"no reply to {line.split()[0]}")
            reply = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode(errors="replace")).strip()
            if reply.startswith("OK"):
                return reply.split()[1:], progress
            if reply.startswith("ERROR"):
                raise RuntimeError(f"{line.split()[0]}: {reply}")
            if reply.startswith("PROGRESS"):
                progress.append(reply)
            # '#' traces and the echo of interactive mode are ignored

    @staticmethod
    def cycles(hi: str, lo: str) -> int:
        return (int(hi) << 32) | int(lo)


def run(dev: Prodtest, hash_name: str, n_random: int, extended_fw: bool) -> dict:
    ref_name = VECTORS_OF.get(hash_name, hash_name)
    ref = sphincs_ref.Sphincs(ref_name)
    vectors = sphincs_ref.load_vectors(ref_name)
    r = {}
    if hash_name in CONSTRUCTION and extended_fw:
        r["construction"] = CONSTRUCTION[hash_name]

    # ~1 s of work, so that the USB round trip stays out of the clock check
    hi, lo, _ = dev.cmd(f"sphincs-bench {hash_name} 1000")[0]
    count = max(50000, int(1000 * CPU_HZ / dev.cycles(hi, lo)) // 1000 * 1000)
    t0 = time.perf_counter()
    hi, lo, _ = dev.cmd(f"sphincs-bench {hash_name} {count}")[0]
    wall = time.perf_counter() - t0
    cyc = dev.cycles(hi, lo) / count
    r["measured_hz"] = dev.cycles(hi, lo) / wall  # slightly low: includes the USB round trip
    assert abs(r["measured_hz"] / CPU_HZ - 1) < 0.05, f"CPU clock is not {CPU_HZ} Hz: {r['measured_hz']:.0f}"
    r["compression_cycles"], r["compression_us"] = cyc, cyc / CPU_HZ * 1e6
    what = "one-block hash (48 B)" if hash_name in EXTENDED else "compression"
    print(f"{hash_name}: {cyc:.0f} cycles = {r['compression_us']:.2f} us per {what} "
          f"({CPU_HZ / cyc:,.0f}/s)")
    extended = hash_name in EXTENDED
    if extended:
        r["compression_bench"] = "one-block SHA-256 (a 48-byte Th, padding included), not a bare compression"
        chain, node, overhead, calls = (int(x) for x in dev.cmd(f"sphincs-cycles {hash_name}")[0])
        r["th_cycles"] = {"chain_step_48B": chain / 10, "tree_node_64B": node / 10, "loop_overhead": overhead / 10,
                          "calls": calls, "method": "DWT CYCCNT, loop overhead subtracted"}
        print(f"  Th per call: chain step (48 B) {chain / 10:.1f} cycles, tree node (64 B) {node / 10:.1f} cycles")

    seed = vectors[0]["seed"]
    messages = [v for v in vectors if v["seed"] == seed]
    account = sphincs_ref.account(ref_name, seed, [v["message"] for v in messages]) if extended else None
    pp, root, hi, lo, comps, *more = dev.cmd(f"sphincs-keygen {hash_name} {seed.hex()}")[0]
    assert (bytes.fromhex(pp), bytes.fromhex(root)) == (vectors[0]["public_param"], vectors[0]["root"]), \
        "public key differs from the vector"
    r["keygen_s"], r["keygen_compressions"] = dev.cycles(hi, lo) / CPU_HZ, int(comps)
    if extended:
        r["keygen_th_calls"], r["keygen_padded_blocks"] = int(more[0]), int(more[1])
        a = account["keygen"]
        assert (int(comps), *map(int, more)) == (a["compressions"], a["th_calls"], a["padded_blocks"]), \
            "keygen counters differ from the host accounting"
    print(f"  keygen {r['keygen_s']:.2f} s ({int(comps):,} compressions), public key = vector's")

    def sign(msg: bytes):
        (hi, lo, comps, _, _, _, _, *more), progress = dev.cmd(f"sphincs-sign {hash_name} {msg.hex()}")
        sig = b"".join(bytes.fromhex(p.split()[3]) for p in progress if p.split()[1] == "sig")
        return sig, dev.cycles(hi, lo) / CPU_HZ, int(comps), [int(x) for x in more]

    def entry(message: str, dt: float, comps: int, more: list[int]) -> dict:
        e = {"message": message, "s": dt, "compressions": comps}
        if extended:
            e["th_calls"], e["padded_blocks"] = more
        return e

    r["signatures"] = []
    for i, v in enumerate(messages):
        sig, dt, comps, more = sign(v["message"])
        assert sig == v["signature"], "signature differs from the vector"
        if extended:
            a = account["signatures"][i]
            assert [comps, *more] == [a["compressions"], a["th_calls"], a["padded_blocks"]], \
                "signature counters differ from the host accounting"
        r["signatures"].append(entry("vector", dt, comps, more))
        print(f"  sign {dt:5.2f} s ({comps:,} compressions), vector message: identical to the vector")
    for _ in range(n_random):
        msg = os.urandom(32)
        sig, dt, comps, more = sign(msg)
        assert ref.verify(bytes.fromhex(pp), bytes.fromhex(root), msg, sig), "signature does not verify"
        r["signatures"].append(entry(msg.hex(), dt, comps, more))
        print(f"  sign {dt:5.2f} s ({comps:,} compressions), random message: verifies")
    times = [s["s"] for s in r["signatures"]]
    r["sign_s_mean"], r["sign_s_min"], r["sign_s_max"] = statistics.fmean(times), min(times), max(times)
    return r


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", choices=list(MODELS), default="T3B1")
    p.add_argument("--hash", choices=[*MODELS["T3W1"]["hashes"], "all"], default="all")
    p.add_argument("--sigs", type=int, default=3, help="random-message signatures per hash (default 3)")
    p.add_argument("--port", help="serial port (default: the first Trezor one)")
    p.add_argument("--out", help="default: results/trezor-safe3.json (T3B1), results/trezor-safe7.json (T3W1)")
    args = p.parse_args()
    model = MODELS[args.model]
    if args.hash not in ("all", *model["hashes"]):
        p.error(f"{args.model} has no {args.hash}")

    dev = Prodtest(args.port)
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    res = {"date": datetime.datetime.now().isoformat(timespec="seconds"), "device": model["device"],
           "firmware": "prodtest + SPHINCS+ commands (trezor/build.sh)", "cpu_hz": CPU_HZ,
           "repo_commit": commit, "hashes": {}}
    extended_fw = args.model != "T3B1"
    if extended_fw:
        (checked,), _ = dev.cmd("sphincs-selftest")
        print(f"self-test: HASH peripheral and software padded SHA-256 = trezor-crypto on {checked} lengths")
    for h in model["hashes"] if args.hash == "all" else [args.hash]:
        res["hashes"][h] = run(dev, h, args.sigs, extended_fw)

    print(f"\n{'hash':16s} {'compression':>16s} {'per second':>11s} {'keygen':>8s} {'sign (mean, min-max)':>24s}")
    for h, r in res["hashes"].items():
        print(f"{h:16s} {r['compression_us']:6.2f} us ({r['compression_cycles']:4.0f} c) "
              f"{1e6 / r['compression_us']:11,.0f} {r['keygen_s']:6.2f} s "
              f"{r['sign_s_mean']:8.2f} s ({r['sign_s_min']:.2f}-{r['sign_s_max']:.2f})")
    out = REPO / (args.out or model["out"])
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(f"wrote {out.relative_to(REPO) if out.is_relative_to(REPO) else out}")


if __name__ == "__main__":
    main()
