#!/usr/bin/env bash
# The host checks of the README (section 0) without Docker:
#   tests/emu/build.sh       the device's Thumb-2 code, compiled with the device's flags (emu.elf)
#   tests/emu/run.py         run under Unicorn, against the Python reference
#   tests/native/check.py    the scheme's C code built natively, against vectors/
# The compile step runs in the pinned builder image through scripts/rootless-bin/docker (a
# stand-in for `docker run`); Python is a private venv in env/venv (unicorn, pyelftools,
# pycryptodome), created on first use with uv.
#
#   scripts/emu-rootless.sh            this tree
#   scripts/emu-rootless.sh --base     a pristine clone of the base commit (env/base)
#   SRC=/path/to/tree scripts/emu-rootless.sh
#   EMU_STEPS="build emu native" (default) selects the steps.
#
# First run downloads the image, a Python and three packages: set https_proxy if needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ENVDIR="${LEDGER_POC_ENV:-$TOP/env}"
IMAGE_DEFAULT="ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder-lite@sha256:442b6fa0407e243333a1be723f6d817c775ac78db198b56f63b833acf0930160"
BASE_COMMIT="75209fc"
STEPS="${EMU_STEPS:-build emu native}"

if [ "${1:-}" = "--base" ]; then
    SRC="$ENVDIR/base"
    if [ "$(git -C "$SRC" rev-parse --short=7 HEAD 2>/dev/null)" != "$BASE_COMMIT" ]; then
        rm -rf "$SRC"
        git clone -q --no-checkout "$ROOT" "$SRC"
        git -C "$SRC" checkout -q --detach "$BASE_COMMIT"
    fi
else
    SRC="${SRC:-$ROOT}"
fi
SRC="$(cd "$SRC" && pwd)"

PY="$ENVDIR/venv/bin/python"
if ! "$PY" -c 'import unicorn, elftools, Crypto' 2>/dev/null; then
    export UV_PYTHON_INSTALL_DIR="$ENVDIR/uv-python" UV_CACHE_DIR="$ENVDIR/uv-cache"
    [ -x "$PY" ] || uv venv -q --python 3.12 "$ENVDIR/venv"
    uv pip install -q --python "$PY" unicorn pyelftools pycryptodome
fi

for step in $STEPS; do
    case "$step" in
        build)
            echo "== tests/emu/build.sh (pinned builder image, rootless)"
            PATH="$TOP/scripts/rootless-bin:$PATH" IMAGE="${IMAGE:-$IMAGE_DEFAULT}" "$SRC/tests/emu/build.sh"
            echo "emu.elf $(sha256sum "$SRC/tests/emu/build/emu.elf" | cut -d' ' -f1)"
            ;;
        emu)
            echo "== tests/emu/run.py (Unicorn)"
            "$PY" "$SRC/tests/emu/run.py"
            ;;
        native)
            if [ -f "$SRC/tests/native/check.py" ]; then   # the base app's scheme (--base)
                echo "== tests/native/check.py (host cc)"
                "$PY" "$SRC/tests/native/check.py"
            else                                           # the leanSPHINCS signer: core and device library
                echo "== tests/native/ls_check.sh, ls_dev_check.sh (host cc; no sanitizer, no Thumb-2 run)"
                LS_SANITIZE=0 "$SRC/tests/native/ls_check.sh" | tail -3
                LS_SANITIZE=0 LS_THUMB2=0 "$SRC/tests/native/ls_dev_check.sh" | grep -v "^PASS"
            fi
            ;;
        *) echo "unknown step: $step" >&2; exit 2 ;;
    esac
done
echo "emu-rootless: all steps passed ($STEPS) in $SRC"
