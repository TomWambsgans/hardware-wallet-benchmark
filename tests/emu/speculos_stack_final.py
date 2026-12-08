"""Stack high-water mark of the final-set app under Speculos, by the method of speculos_stack.py: after
boot the untouched part of the stack area is filled with 0xA5 through /proc/<qemu>/mem, a key generation
and signatures run through the APDUs, and the lowest overwritten byte gives the deepest stack reached.
Emulated: Speculos runs syscalls in host code and models no interrupt frames.

    env/venv-speculos/bin/python tests/emu/speculos_stack_final.py dist-final/leansphincs-final-test.elf
"""
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "emu"))
sys.path.insert(0, str(ROOT / "tests" / "final"))

from elftools.elf.elffile import ELFFile  # noqa: E402
import ref  # noqa: E402
from speculos_apdu import Speculos  # noqa: E402
from speculos_final import CLA, INFO, PUBKEY, SIGN, KEYGEN, read_sig, run_op  # noqa: E402


def qemu_pid(port):
    procs = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                cmd = open(f"/proc/{p}/cmdline").read()
                ppid = int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1])
                procs[int(p)] = (cmd, ppid)
            except OSError:
                pass
    roots = [p for p, (c, _) in procs.items() if f"--apdu-port\0{port}\0" in c and "qemu-arm" not in c]
    todo = list(roots)
    while todo:
        cur = todo.pop()
        if "qemu-arm" in procs[cur][0]:
            return cur
        todo += [p for p, (_, pp) in procs.items() if pp == cur]
    raise SystemExit("no qemu child")


def main():
    elf = sys.argv[1]
    with open(elf, "rb") as f:
        sym = {s.name: s["st_value"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()
               if s.name in ("_stack", "_estack")}
    base, ram0 = 0x50000000, 0xDA7A0000
    lo, hi = base + sym["_stack"] - ram0, base + sym["_estack"] - ram0
    envdir = pathlib.Path(os.environ.get("LEDGER_POC_ENV", ROOT / "env"))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    run = tempfile.mkdtemp(prefix="lsf-stack-")
    env = dict(os.environ, PATH=f"{envdir}/arch/root/usr/bin:{envdir}/venv-speculos/bin:" + os.environ["PATH"])
    proc = subprocess.Popen([f"{envdir}/venv-speculos/bin/speculos", "--model", "nanosp", "--display", "headless",
                             "--apdu-port", str(port), "--api-port", "0", os.path.abspath(elf)], cwd=run, env=env,
                            stdout=open(os.path.join(run, "speculos.log"), "wb"), stderr=subprocess.STDOUT,
                            start_new_session=True)
    for _ in range(100):
        probe = socket.socket()
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            probe.close()
            break
        probe.close()
        time.sleep(0.1)
    try:
        measure(port, lo, hi)
    finally:
        os.killpg(proc.pid, signal.SIGKILL)


def measure(port, lo, hi):
    dev = Speculos(port)
    test = dev.apdu(CLA, INFO)[19] & 1
    time.sleep(0.5)
    mem = open(f"/proc/{qemu_pid(port)}/mem", "r+b", buffering=0)

    def read():
        mem.seek(lo)
        return mem.read(hi - lo)

    b = read()
    first = next(i for i, x in enumerate(b) if x)
    fill_to = first - 64
    mem.seek(lo + 8)
    mem.write(b"\xa5" * (fill_to - 8))

    def depth():
        b = read()
        i = next((i for i in range(8, fill_to) if b[i] != 0xA5), fill_to)
        return (hi - lo) - i if i < fill_to else None

    print(f"stack area {hi - lo:,} bytes; boot mark {(hi - lo) - first:,} bytes ({'test' if test else 'device'} build)")
    v = json.loads((ROOT / "tests" / "final" / "vectors.json").read_text())["keys"][1]
    run_op(dev, KEYGEN, bytes.fromhex(v["seed"]) if test else b"", test=bool(test))
    print(f"deepest stack after a whole key generation: {depth():,} bytes")
    pk = dev.apdu(CLA, PUBKEY)
    s = ref.params()
    for sv in v["sigs"][:3]:
        m = bytes.fromhex(sv["m"])
        run_op(dev, SIGN, m, test=bool(test))
        assert s.verify(pk, m, read_sig(dev))[0]
    print(f"deepest stack after 3 signatures with GET_SIG: {depth():,} bytes")
    dev.close()


if __name__ == "__main__":
    main()
