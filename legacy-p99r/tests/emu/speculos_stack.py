"""Stack high-water mark of the whole app under Speculos (the method of the test review,
notes/ledger-poc/review-test.md section 1): after boot the untouched part of the app's stack area
is filled with 0xA5 through /proc/<qemu>/mem, workloads run through the APDUs, and the lowest
overwritten byte gives the deepest stack reached. Emulated: Speculos runs syscalls in host code
and models no interrupt frames.

    env/venv-speculos/bin/python tests/emu/speculos_stack.py dist/leansphincs-poc-test-layout3.elf

The script starts Speculos itself: reading another process's memory needs it to be a descendant.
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
sys.path.insert(0, str(ROOT / "host"))
sys.path.insert(0, str(ROOT / "tests" / "emu"))
TOP = ROOT.parent  # the repository root: the shared host/ledger_hid.py and tests/emu/speculos_apdu.py
sys.path.append(str(TOP / "host"))
sys.path.append(str(TOP / "tests" / "emu"))

from elftools.elf.elffile import ELFFile  # noqa: E402
import leansphincs_ref as ref  # noqa: E402
from poc_app import BENCH_NVM, PocApp  # noqa: E402
from speculos_apdu import Speculos  # noqa: E402


def qemu_pid(port: int) -> int:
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
    assert roots, "no Speculos on that port"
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
    envdir = pathlib.Path(os.environ.get("LEDGER_POC_ENV", TOP / "env"))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    run = tempfile.mkdtemp(prefix="ls-stack-")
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
        measure(elf, port, lo, hi)
    finally:
        os.killpg(proc.pid, signal.SIGKILL)


def measure(elf, port, lo, hi):
    dev = Speculos(port)
    app = PocApp(dev, timeout_s=3600)
    info = app.info()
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

    print(f"stack area {hi - lo:,} bytes; boot mark {(hi - lo) - first:,} bytes ({'test' if info['test_mode'] else 'device'} build)")
    vfile = "vectors_layout3.json" if info["params"]["secret_layout"] == 3 else "vectors.json"   # the app's layout
    vec = json.loads((ROOT / "vectors/leansphincs-p99r" / vfile).read_text())["key"]
    if info["test_mode"]:
        app.keygen_run(app.keygen_begin(bytes.fromhex(vec["seed"]), vec["epoch"]))
    else:
        app.keygen_run(app.keygen_begin())
    print(f"deepest stack after a whole key generation: {depth()}")
    pk = app.pubkey()
    for i in range(4):
        m, rnd = ref.keccak256(b"stack msg" + bytes([i])), ref.keccak256(b"stack rnd" + bytes([i]))
        if info["test_mode"]:
            app.set_state(1023)
            sig = app.sign(m, rnd)["signature"]
            app.stats()
        else:
            sig = app.sign(m)["signature"]
        assert ref.verify(pk, m, sig)
    print(f"deepest stack after 4 signatures with GET_SIG: {depth()}")
    for mode in range(6):
        for p2 in ((0, 1, 2) if mode == BENCH_NVM else (0,)):
            app.bench(mode, 3, p2)
    app.keygen_run(app.keygen_begin(rotate=True))
    app.sign(ref.keccak256(b"x"))
    app.reset()
    print(f"deepest stack after BENCH in every mode, a rotation, a signature, RESET: {depth()}")
    dev.close()


if __name__ == "__main__":
    main()
