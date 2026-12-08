"""The device's scheme code, built natively (portable C), against vectors/ (every hash).

    python3 tests/native/check.py

Two builds: spx_native with hash.c, as the Ledger app and the Trezor Safe 3 use it, and
spx_native_ext with crypto-ext/hash_ext.c (hash.c wrapped, plus sha256-padded), as the
Trezor Safe 7 uses it. The second also runs sha256-padded through the platform hook, and,
if the host reference's dependencies are installed, checks its counters (compressions,
H calls, padded blocks) against host/sphincs_ref.py's accounting.
"""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "ledger-app" / "src" / "crypto"
EXT = ROOT / "crypto-ext"
BIN = ROOT / "tests" / "native" / "spx_native"
BIN_EXT = ROOT / "tests" / "native" / "spx_native_ext"
CRYPTO = [str(SRC / f) for f in ("blake2s.c", "sha256.c", "keccak.c", "sphincs.c")]

subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-I", str(SRC), str(ROOT / "tests/native/spx_native.c"),
                *(str(SRC / f) for f in ("hash.c", "blake2s.c", "sha256.c", "keccak.c", "sphincs.c")), "-o", str(BIN)],
               check=True)
subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-DHASH_EXT", "-I", str(SRC), "-I", str(EXT),
                str(ROOT / "tests/native/spx_native.c"), str(EXT / "hash_ext.c"), *CRYPTO, "-o", str(BIN_EXT)],
               check=True)

try:
    sys.path.insert(0, str(ROOT / "host"))
    import sphincs_ref
except ImportError as e:
    sphincs_ref = None
    print(f"(counters not checked: host reference unavailable, {e})")

for binary, hash_name, vector_name in [
    (BIN, "blake2s", "blake2s"), (BIN, "sha256", "sha256"), (BIN, "keccak256", "keccak256"),
    (BIN_EXT, "blake2s", "blake2s"), (BIN_EXT, "sha256", "sha256"), (BIN_EXT, "keccak256", "keccak256"),
    (BIN_EXT, "sha256-padded", "sha256-padded"), (BIN_EXT, "sha256-padded-platform", "sha256-padded"),
]:
    vectors = json.loads((ROOT / "vectors" / f"{vector_name}.json").read_text())["vectors"]
    counted = None
    for v in vectors:
        pp, root, sig, *counts = subprocess.run([str(binary), hash_name, v["seed"], v["message"]], check=True,
                                                capture_output=True, text=True).stdout.split()
        assert (pp, root) == (v["public_param"], v["root"]), f"{hash_name}: public key differs"
        assert sig == v["signature"], f"{hash_name}: signature differs"
        if counts and sphincs_ref is not None and vector_name in ("sha256-padded", "blake2s"):
            a = sphincs_ref.account(vector_name, bytes.fromhex(v["seed"]), [bytes.fromhex(v["message"])])
            want = [op[k] for op in (a["keygen"], a["signatures"][0])
                    for k in ("compressions", "th_calls", "padded_blocks")]
            got = [int(x) for x in counts]
            if vector_name != "sha256-padded":
                got[2], got[5], want[2], want[5] = 0, 0, 0, 0  # padded blocks: counted for sha256-padded only
            assert got == want, f"{hash_name}: counters {got} != reference {want}"
            counted = got
    what = "-ext" if binary == BIN_EXT else ""
    note = f"; counters = host accounting {counted}" if counted else ""
    print(f"spx_native{what} {hash_name}: {len(vectors)} vectors reproduced (public key and signature, "
          f"byte for byte){note}")
