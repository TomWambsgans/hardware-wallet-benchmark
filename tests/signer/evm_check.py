#!/usr/bin/env python3
"""Signatures made by the final-set app checked by the EVM verifier of lean-sphincs (evm/src/LeanSphincs.sol at
3219d4a), run with Foundry on a COPY of its evm/ directory in a temporary directory (lean-sphincs is not touched).

    python3 -I tests/signer/evm_check.py [record.json ...]

Signatures: the vectors of tests/signer/vectors.json (which the C signer reproduces byte for byte) and the
device-mode signatures in each given record (tests/emu/speculos_app.sh writes them, under a key from the
device's random generator). Each must verify; each with one bit flipped must not. Needs forge and solc 0.8.33.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
EVM = pathlib.Path(os.environ.get("LEAN_SPHINCS_EVM", "/projects/lean-sphincs/evm"))


def main():
    sigs = []
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())
    for k in v["keys"]:
        for s in k["sigs"][:2]:
            sigs.append(("vector", k["pk"], s["m"], s["sig"]))
    for rec in sys.argv[1:]:
        for s in json.loads(pathlib.Path(rec).read_text()).get("device_signatures", []):
            sigs.append(("device-mode app under Speculos", s["pk"], s["m"], s["sig"]))
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="lsf-evm-"))
    shutil.copytree(EVM / "src", tmp / "src")
    shutil.copy(EVM / "foundry.toml", tmp / "foundry.toml")
    (tmp / "test").mkdir()
    body = []
    for i, (what, pk, m, sig) in enumerate(sigs):
        P, root = pk[:36].ljust(64, "0"), pk[36:].ljust(64, "0")
        m0, m1 = m[:64], m[64:].ljust(64, "0")
        flip = bytearray.fromhex(sig)
        flip[(i * 997) % len(flip)] ^= 0x10
        body.append(f"""
    function test_{i}() public view {{  // {what}
        bytes memory s = hex"{sig}";
        require(v.verify(bytes32(0x{P}), bytes32(0x{root}), bytes32(0x{m0}), bytes32(0x{m1}), s), "valid signature refused");
        require(!v.verify(bytes32(0x{P}), bytes32(0x{root}), bytes32(0x{m0}), bytes32(0x{m1}), hex"{flip.hex()}"), "tampered accepted");
    }}""")
    (tmp / "test" / "Device.t.sol").write_text("""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {LeanSphincs} from "../src/LeanSphincs.sol";
contract DeviceTest {
    LeanSphincs v = new LeanSphincs();
""" + "".join(body) + "\n}\n")
    solc = pathlib.Path.home() / ".local/share/svm/0.8.33/solc-0.8.33"
    cmd = ["forge", "test", "--offline"] + (["--use", str(solc)] if solc.exists() else [])
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    print("\n".join(l for l in r.stdout.splitlines() if "Suite result" in l or "FAIL" in l), r.stderr[-2000:])
    ok = r.returncode == 0 and f"{len(sigs)} passed; 0 failed" in r.stdout
    print(("PASS  " if ok else "FAIL  ") + f"EVM verifier (lean-sphincs evm/src at 3219d4a): {len(sigs)} signatures accepted, "
          f"one-bit changes refused ({sum(1 for s in sigs if s[0] != 'vector')} from the device-mode app)")
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
