#!/usr/bin/env bash
# scripts/build.sh without Docker: build the Ledger app for the Nano S Plus (TARGET=nanos2)
# with Ledger's app-builder image, pinned by the same digest, and the same SDK commit.
# The image is pulled with curl and unpacked into env/builder (scripts/oci-pull.sh); make runs
# inside it in a user namespace (scripts/in-rootfs.sh), with the tree bound at /work exactly as
# `docker run -v "$ROOT:/work" -w /work/ledger-app` does ($ROOT is legacy-p99r/).
#
#   scripts/build-rootless.sh              build this tree     -> ledger-app/build/nanos2/bin/app.{elf,apdu}
#   scripts/build-rootless.sh --base       build a pristine clone of the base commit in env/base
#                                          and compare app.elf with the SHA-256 in the base README
#   SRC=/path/to/tree scripts/build-rootless.sh    build another checkout (it must be a git repository)
#   LS_TEST_MODE=0 scripts/build-rootless.sh       the signer's build switches (LS_TEST_MODE, LS_NEVER_REUSE,
#                                                  LS_DEV_LAYOUT; ledger-app/Makefile) are passed to make
#
# First run: downloads 1.1 GB (image) and the SDK; set https_proxy if the network needs it
# (notes/phase3/network.md: export https_proxy=http://127.0.0.1:18080 http_proxy=http://127.0.0.1:18080).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ENVDIR="${LEDGER_POC_ENV:-$TOP/env}"  # a git worktree can point this at the main checkout's env/
IMAGE_REPO="ledgerhq/ledger-app-builder/ledger-app-builder-lite"
IMAGE_DIGEST="sha256:442b6fa0407e243333a1be723f6d817c775ac78db198b56f63b833acf0930160"
SDK_COMMIT="d56084c98523794c7920ca5c5b55a703381ba680"  # ledger-secure-sdk, branch API_LEVEL_26
SDK_DIR="$TOP/.sdk"
BASE_COMMIT="75209fc"
BASE_ELF_SHA256="9c8d57dfc6bf5a3067935f5eda5bb15195153344be68e4041106925fe528fad0"  # base README, step 1

MODE=tree
[ "${1:-}" = "--base" ] && MODE=base

"$TOP/scripts/oci-pull.sh" "$IMAGE_REPO" "$IMAGE_DIGEST" "$ENVDIR/builder"

if [ "$(git -C "$SDK_DIR" rev-parse HEAD 2>/dev/null)" != "$SDK_COMMIT" ]; then
    rm -rf "$SDK_DIR"
    git init -q "$SDK_DIR"
    git -C "$SDK_DIR" fetch -q --depth 1 https://github.com/LedgerHQ/ledger-secure-sdk.git "$SDK_COMMIT"
    git -C "$SDK_DIR" checkout -q FETCH_HEAD
fi

if [ "$MODE" = base ]; then
    SRC="$ENVDIR/base"
    if [ "$(git -C "$SRC" rev-parse --short=7 HEAD 2>/dev/null)" != "$BASE_COMMIT" ] ||
       [ -n "$(git -C "$SRC" status --porcelain 2>/dev/null)" ]; then
        rm -rf "$SRC"
        git clone -q --no-checkout "$ROOT" "$SRC"
        git -C "$SRC" checkout -q --detach "$BASE_COMMIT"
    fi
else
    SRC="${SRC:-$ROOT}"
fi
SRC="$(cd "$SRC" && pwd)"

# The SDK generates the home-screen icon into glyphs/ and lists that directory before building:
# start from an empty one so every build is identical.
rm -rf "$SRC/ledger-app/glyphs" && mkdir -p "$SRC/ledger-app/glyphs"
# APP_DIR=/work: this tree is not the top of a git repository any more, and the SDK takes the app's
# directory from `git rev-parse --show-toplevel` unless it is given.
# The SDK lives at the repository root (.sdk), outside this tree: bound at /work/.sdk as before the move
# into legacy-p99r/, so the paths inside the builder are unchanged.
BINDS=(-b "$SRC:/work" -b "$(readlink -f "$SDK_DIR"):/work/.sdk")
# The signer's build switches (ledger-app/Makefile), if set by the caller.
SWITCHES=()
for v in LS_TEST_MODE LS_NEVER_REUSE LS_DEV_LAYOUT LS_HASH_FAST KECCAK_PERM LS_DEV_KEPT_FILTER; do
    [ -z "${!v:-}" ] || SWITCHES+=(-e "$v=${!v}")
done
"$TOP/scripts/in-rootfs.sh" "$ENVDIR/builder" "${BINDS[@]}" -w /work/ledger-app \
    -e BOLOS_SDK=/work/.sdk -e TARGET=nanos2 "${SWITCHES[@]+"${SWITCHES[@]}"}" -- \
    bash -c "set -o pipefail; make APP_DIR=/work clean >/dev/null 2>&1 && make APP_DIR=/work -j 2>&1 | grep -v 'No names found'"

ELF="$SRC/ledger-app/build/nanos2/bin/app.elf"
GOT="$(sha256sum "$ELF" | cut -d' ' -f1)"
echo "app.elf  $GOT  $ELF"
[ -f "${ELF%.elf}.apdu" ] && echo "app.apdu $(sha256sum "${ELF%.elf}.apdu" | cut -d' ' -f1)  ${ELF%.elf}.apdu"
if [ "$MODE" = base ]; then
    if [ "$GOT" = "$BASE_ELF_SHA256" ]; then
        echo "base build reproduced: app.elf SHA-256 equals the base README's"
    else
        echo "base build DIFFERS: README says $BASE_ELF_SHA256" >&2
        exit 1
    fi
fi
