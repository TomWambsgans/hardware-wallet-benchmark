#!/usr/bin/env bash
# Build Trezor's production-test firmware (prodtest) with the SPHINCS+ benchmark commands
# and the crypto of ledger-app/src/crypto (same C scheme, same Thumb-2 compressions), for
#
#   MODEL=T3B1 (default)  Trezor Safe 3: trezor/prodtest_sphincs.c, as before;
#   MODEL=T3W1            Trezor Safe 7: trezor/prodtest_sphincs_ext.c, which adds
#                         sha256-padded (standard SHA-256, crypto-ext/hash_ext.c) in software
#                         and on the STM32U5 HASH peripheral (sha256-padded-hw).
#
# 1. clones trezor-firmware at a pinned commit into trezor/trezor-firmware/ (gitignored),
# 2. adds our files and the model's build patch on a local branch `sphincs-bench` (build.rs:
#    compile our sources; build-docker.sh: skip the signing fingerprints, which have no
#    label for a custom vendor header and would abort the build); for T3W1 also the HASH
#    peripheral driver xsha256.{c,h}, taken from trezor-firmware's branch
#    andrewkozlik/slh-dsa-hw-sha at a pinned commit (not copied into this repository),
# 3. runs Trezor's reproducible Docker build (Nix inside Docker; the first run builds the
#    environment and takes a while) for prodtest, non-production, signed with the public
#    development keys, under the "unsafe" vendor header: what an unlocked production
#    bootloader accepts (a red "UNSAFE, DO NOT USE!" warning at boot).
#
# BUILDER=native skips Docker and builds in trezor/trezor-firmware/ with its own nix-shell
# and uv (faster where Nix is installed; not reproducible).
#
# Output: the path of prodtest.bin, printed at the end.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TF="$ROOT/trezor/trezor-firmware"
PRODTEST="core/embed/projects/prodtest"
MODEL="${MODEL:-T3B1}"
BUILDER="${BUILDER:-docker}"
XSHA256_COMMIT=""

case "$MODEL" in
T3B1)
    TREZOR_COMMIT="3227ea8110e2ca2a53439b123f3d764655e9f9ae"  # trezor-firmware main, 2026-09-26
    PATCH="prodtest-build.patch"
    COMMANDS="prodtest_sphincs.c"
    ;;
T3W1)
    # trezor-firmware main 335a9a46, the base of andrewkozlik/slh-dsa-hw-sha, so that the
    # driver builds against the tree it was written for. T3B1's pin, 3227ea8, is an
    # ancestor; T3B1 stays there so that its build does not change.
    TREZOR_COMMIT="335a9a464b271f906a99e0eaac4de20e20f8b4a0"
    XSHA256_COMMIT="0ddffe14d3a0ad2111d131ab15696c4ffa71eccc"  # andrewkozlik/slh-dsa-hw-sha
    PATCH="prodtest-build-t3w1.patch"
    COMMANDS="prodtest_sphincs_ext.c prodtest_sphincs_diag.c"
    ;;
*)
    echo "MODEL must be T3B1 or T3W1" >&2
    exit 2
    ;;
esac
VENDOR_HEADER_REL="core/embed/models/$MODEL/vendorheader/vendorheader_unsafe_signed_prod.bin"

if [ ! -d "$TF/.git" ]; then
    git init -q "$TF"
    git -C "$TF" remote add origin https://github.com/trezor/trezor-firmware.git
fi
for commit in "$TREZOR_COMMIT" $XSHA256_COMMIT; do
    if ! git -C "$TF" cat-file -e "$commit^{commit}" 2>/dev/null; then
        git -C "$TF" fetch -q --depth 1 origin "$commit"
    fi
done
git -C "$TF" checkout -q -f -B sphincs-bench "$TREZOR_COMMIT"
git -C "$TF" clean -q -dfx -e build -e ci

mkdir -p "$TF/$PRODTEST/cmd/sphincs"
cp "$ROOT"/ledger-app/src/crypto/{sphincs,hash,blake2s,sha256,keccak}.{c,h} \
   "$ROOT"/ledger-app/src/crypto/{blake2s,sha256,keccak}_thumb2.S "$TF/$PRODTEST/cmd/sphincs/"
for f in $COMMANDS; do
    cp "$ROOT/trezor/$f" "$TF/$PRODTEST/cmd/"
done
if [ -n "$XSHA256_COMMIT" ]; then
    cp "$ROOT"/crypto-ext/hash_ext.{c,h} "$TF/$PRODTEST/cmd/sphincs/"
    for f in inc/sec/xsha256.h stm32u5/xsha256.c; do
        git -C "$TF" show "$XSHA256_COMMIT:core/embed/sec/hash_processor/$f" > "$TF/core/embed/sec/hash_processor/$f"
    done
fi
git -C "$TF" apply "$ROOT/trezor/$PATCH"
git -C "$TF" add -A
git -C "$TF" -c user.name=build -c user.email=build@localhost commit -q -m "prodtest: SPHINCS+ benchmark"

cd "$TF"
if [ "$BUILDER" = native ]; then
    git submodule update -q --init --recursive --depth 1
    rm -rf .venv  # git clean leaves it half-removed; uv rebuilds it from its cache
    # the Docker build's settings, as environment variables
    CMD="uv sync -q && TREZOR_MODEL=$MODEL PRODUCTION=0 VENDOR_HEADER='$TF/$VENDOR_HEADER_REL' \
        uv run make -C core build_prodtest"
    if [ -n "${IN_NIX_SHELL:-}" ]; then
        bash -c "$CMD"  # already in a trezor-firmware nix-shell
    else
        nix-shell --run "$CMD"
    fi
    ls "$TF/core/build/artifacts/$MODEL/prodtest.bin"
    exit
fi
PRODUCTION=0 VENDOR_HEADER="/reproducible-build/trezor-firmware/$VENDOR_HEADER_REL" \
    ./build-docker.sh --models "$MODEL" --targets prodtest --skip-bitcoinonly sphincs-bench
find "$TF/build" -name 'prodtest*.bin' -newer "$ROOT/trezor/build.sh" -print
