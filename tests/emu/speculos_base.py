"""The base app (PQ Bench, commit 75209fc) under Speculos: INFO, then key generation and
signatures for one hash, compared byte for byte with vectors/<hash>.json. The same APDU
sequence as host/pqbench.py steps 2 and 3, over Speculos' TCP port instead of USB.

    scripts/speculos-rootless.sh --base            # builds nothing: needs legacy-p99r/scripts/build-rootless.sh --base first
    SPECULOS_APDU_PORT=<port> python tests/emu/speculos_base.py --vectors <tree>/vectors --hash keccak256

Times printed are emulation wall-clock on this host, not device times.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import time

from speculos_apdu import Speculos

CLA = 0xE0
INS_INFO, INS_KEYGEN, INS_SIGN, INS_GET_SIG, INS_BENCH, INS_NOP, INS_BENCH_OS = range(1, 8)
HASHES = {"blake2s": 0, "sha256": 1, "keccak256": 2}
SIG_CHUNK = 240


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--vectors", default=str(pathlib.Path(__file__).resolve().parents[2] / "vectors"))
    p.add_argument("--hash", choices=list(HASHES), default="keccak256")
    p.add_argument("--port", type=int, default=None, help="default: $SPECULOS_APDU_PORT")
    args = p.parse_args()

    doc = json.loads((pathlib.Path(args.vectors) / f"{args.hash}.json").read_text())
    vectors, sig_bytes = doc["vectors"], doc["signature_bytes"]
    hid = HASHES[args.hash]

    dev = Speculos(args.port)
    name, version = dev.running_app()
    info = dev.apdu(CLA, INS_INFO)
    print(f"app '{name}' {version}; INFO = {info.hex()} (version {info[0]}.{info[1]}.{info[2]}, have_key {list(info[3:6])})")
    assert name == "PQ Bench" and len(info) == 6 and tuple(info[:3]) == tuple(int(x) for x in version.split("."))
    assert dev.apdu(CLA, INS_NOP) == b""

    seed = bytes.fromhex(vectors[0]["seed"])
    t0 = time.perf_counter()
    out = dev.apdu(CLA, INS_KEYGEN, hid, data=seed, timeout_s=3600)
    dt = time.perf_counter() - t0
    pp, root, comps = out[:16], out[16:32], int.from_bytes(out[32:36], "big")
    assert (pp.hex(), root.hex()) == (vectors[0]["public_param"], vectors[0]["root"]), "public key differs from the vector"
    print(f"{args.hash}: keygen {comps:,} compressions ({dt:.1f} s emulated wall-clock): public key = vector's")
    assert dev.apdu(CLA, INS_INFO)[3 + hid] == 1

    n = 0
    for v in vectors:
        if v["seed"] != vectors[0]["seed"]:
            continue
        t0 = time.perf_counter()
        out = dev.apdu(CLA, INS_SIGN, hid, data=bytes.fromhex(v["message"]), timeout_s=3600)
        dt = time.perf_counter() - t0
        sig = b"".join(dev.apdu(CLA, INS_GET_SIG, i) for i in range(-(-sig_bytes // SIG_CHUNK)))
        assert len(sig) == sig_bytes and sig.hex() == v["signature"], "signature differs from the vector"
        n += 1
        print(f"{args.hash}: sign {int.from_bytes(out[:4], 'big'):,} compressions ({dt:.1f} s): "
              f"{len(sig)}-byte signature identical to the vector")
    dev.close()
    print(f"speculos_base: INFO answered, keygen and {n} signatures match vectors/{args.hash}.json")


if __name__ == "__main__":
    main()
