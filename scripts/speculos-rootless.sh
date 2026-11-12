#!/usr/bin/env bash
# Speculos (Ledger's emulator) without Docker and without root: the pip package in a private
# venv (env/venv-speculos) plus a private qemu-arm-static taken from the Arch Linux package
# qemu-user-static (env/arch). Headless, APDU server on a free TCP port.
#
#   scripts/speculos-rootless.sh run <app.elf> -- cmd [args]   start, run cmd with SPECULOS_APDU_PORT set, stop
#   scripts/speculos-rootless.sh start <app.elf>               start in the background; prints the port and the pid
#   scripts/speculos-rootless.sh stop                          stop the instance started by `start`
#   scripts/speculos-rootless.sh --base                        base app (env/base, built by build-rootless.sh --base):
#                                                              INFO, keygen and signatures against vectors/keccak256.json
#   scripts/speculos-rootless.sh setup                         install only
#
# Environment: SPECULOS_APDU_PORT (default: a free port), SPECULOS_ARGS (extra options, e.g.
# "--deterministic-rng 42" or "--load-nvram --save-nvram"), SPECULOS_LOG (default env/run/speculos-<port>.log).
# Speculos listens on every interface (it has no bind option); the REST API is disabled (--api-port 0).
# cmd runs with env/venv-speculos/bin first in PATH and tests/emu in PYTHONPATH (speculos_apdu.py).
# First run downloads packages: set https_proxy if needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
VENV="$ENVDIR/venv-speculos"
ARCH="$ENVDIR/arch"
QEMU="$ARCH/root/usr/bin/qemu-arm-static"
RUN="$ENVDIR/run"
SPECULOS_VERSION="0.27.4"

setup() {
    if ! "$VENV/bin/python" -c 'import speculos, Crypto' 2>/dev/null; then
        export UV_PYTHON_INSTALL_DIR="$ENVDIR/uv-python" UV_CACHE_DIR="$ENVDIR/uv-cache"
        [ -x "$VENV/bin/python" ] || uv venv -q --python 3.12 "$VENV"
        uv pip install -q --python "$VENV/bin/python" "speculos==$SPECULOS_VERSION" pycryptodome
    fi
    if [ ! -x "$QEMU" ]; then
        # An Arch package unpacked into a private prefix: the sync database gives the file name and its
        # SHA-256, the mirror gives the file.
        local mirror="https://geo.mirror.pkgbuild.com/extra/os/x86_64" file sum
        mkdir -p "$ARCH/db/sync" "$ARCH/db/local" "$ARCH/pkg" "$ARCH/root"
        curl -fsSL -o "$ARCH/db/sync/extra.db" "$mirror/extra.db"
        read -r file sum < <(bsdtar -xOf "$ARCH/db/sync/extra.db" 'qemu-user-static-[0-9]*/desc' |
            awk '/^%FILENAME%$/ {getline f} /^%SHA256SUM%$/ {getline s} END {print f, s}')
        curl -fsSL -o "$ARCH/pkg/$file" "$mirror/$file"
        echo "$sum  $ARCH/pkg/$file" | sha256sum -c --quiet -
        bsdtar -xf "$ARCH/pkg/$file" -C "$ARCH/root" usr/bin/qemu-arm-static
        echo "$file $sum" > "$ARCH/qemu-user-static.txt"
    fi
}

free_port() {
    python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

SPID=""
start() {  # start <app.elf>: sets SPID and PORT, returns when the APDU port accepts connections
    local elf="$1"
    [ -f "$elf" ] || { echo "speculos-rootless: no such file: $elf" >&2; exit 1; }
    mkdir -p "$RUN"
    PORT="${SPECULOS_APDU_PORT:-$(free_port)}"
    LOG="${SPECULOS_LOG:-$RUN/speculos-$PORT.log}"
    # setsid: its own process group, so that stopping it also stops its qemu child.
    # shellcheck disable=SC2086
    PATH="$(dirname "$QEMU"):$VENV/bin:$PATH" setsid "$VENV/bin/speculos" --model nanosp --display headless \
        --apdu-port "$PORT" --api-port 0 ${SPECULOS_ARGS:-} "$elf" > "$LOG" 2>&1 &
    SPID=$!
    local i
    for i in $(seq 1 100); do
        if ! kill -0 "$SPID" 2>/dev/null; then
            echo "speculos-rootless: Speculos exited at start; log:" >&2; tail -20 "$LOG" >&2; exit 1
        fi
        if python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$PORT" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    echo "speculos-rootless: the APDU port $PORT did not open; log:" >&2; tail -20 "$LOG" >&2
    stop_pid "$SPID"; exit 1
}

stop_pid() {  # the process group created by setsid
    kill -TERM -- "-$1" 2>/dev/null || kill -TERM "$1" 2>/dev/null || true
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$1" 2>/dev/null || return 0; sleep 0.2; done
    kill -KILL -- "-$1" 2>/dev/null || true
}

run() {  # run <app.elf> cmd [args]
    local elf="$1"; shift
    start "$elf"
    trap 'stop_pid "$SPID"' EXIT
    echo "speculos-rootless: Speculos $SPECULOS_VERSION on APDU port $PORT (pid $SPID, log $LOG)" >&2
    local rc=0
    SPECULOS_APDU_PORT="$PORT" PATH="$VENV/bin:$PATH" PYTHONPATH="$ROOT/tests/emu${PYTHONPATH:+:$PYTHONPATH}" "$@" || rc=$?
    return $rc
}

case "${1:-}" in
    setup)
        setup
        echo "speculos $("$VENV/bin/python" -c 'from importlib.metadata import version; print(version("speculos"))'); $("$QEMU" --version | head -1)" ;;
    start)
        [ $# -eq 2 ] || { echo "usage: $0 start <app.elf>" >&2; exit 2; }
        setup; start "$2"
        echo "$SPID $PORT" > "$RUN/started"
        echo "SPECULOS_APDU_PORT=$PORT pid=$SPID log=$LOG" ;;
    stop)
        [ -f "$RUN/started" ] || { echo "speculos-rootless: nothing started" >&2; exit 1; }
        read -r SPID PORT < "$RUN/started"; stop_pid "$SPID"; rm -f "$RUN/started" ;;
    run)
        [ $# -ge 4 ] && [ "$3" = "--" ] || { echo "usage: $0 run <app.elf> -- cmd [args]" >&2; exit 2; }
        setup; elf="$2"; shift 3; run "$elf" "$@" ;;
    --base)
        setup
        ELF="$ENVDIR/base/ledger-app/build/nanos2/bin/app.elf"
        [ -f "$ELF" ] || "$ROOT/scripts/build-rootless.sh" --base
        echo "app.elf $(sha256sum "$ELF" | cut -d' ' -f1)"
        run "$ELF" python "$ROOT/tests/emu/speculos_base.py" --vectors "$ENVDIR/base/vectors" --hash "${BASE_HASH:-keccak256}" ;;
    *)
        sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
