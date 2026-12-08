#!/bin/bash
# Native build and tests of the leanSPHINCS C core (ledger-app/src/crypto/ls_*.c).
#
#   tests/native/ls_check.sh            # build, run every test, print the measurements
#   LS_EXHAUSTIVE=1 tests/native/ls_check.sh   # also flip every single bit of one signature (slower)
#   LS_SANITIZE=0 ...                   # skip the AddressSanitizer / UBSan run
#   CC=clang ...                        # another compiler
#   LS_CROSS=0 ...                      # skip the cross-check with vectors/leansphincs-p99r
#
# Vectors: tests/native/ls_vectors/{p99r,h8,alt}.txt, written by the Rust oracle
# (tests/native/ls_oracle/build.sh, then `ls_oracle_NAME gen N`). The tests (a), (b), (c) need
# only those files. Test (d) also needs the oracle binary of the h8 shape to verify the C
# signatures with the Rust verifier: $LS_ORACLE_DIR/bin/ls_oracle_h8 (it is skipped, loudly, if
# the binary is missing).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC=$ROOT/ledger-app/src/crypto
T=$ROOT/tests/native
OUT=${LS_BUILD_DIR:-$T/build-ls}
ORACLE=${LS_ORACLE_DIR:-/projects/leanSPHINCS/data/phase3/c-core-oracle}
CC=${CC:-cc}
# The core is C99 without extensions; the base app's keccak.c is built with its own flags.
STRICT="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wmissing-prototypes -Werror"
CORE="ls_hash ls_hash_fast ls_wots ls_fors ls_merkle ls_verify"
# LS_EXTRA_DEFS="-DLS_HASH_FAST=0": the generic hash paths only (ls_hash_fast.h).
mkdir -p "$OUT"

# build NAME "DEFINES" "EXTRA FLAGS" TEST.c  ->  $OUT/NAME
build() {
    local name=$1 defs="$2 ${LS_EXTRA_DEFS:-}" extra=$3 test=$4 objs=()
    local dir=$OUT/obj-$name
    mkdir -p "$dir"
    $CC -O2 -Wall -Wextra $extra -I "$SRC" -c "$SRC/keccak.c" -o "$dir/keccak.o"
    objs+=("$dir/keccak.o")
    for f in $CORE; do
        $CC $STRICT $extra $defs -I "$SRC" -c "$SRC/$f.c" -o "$dir/$f.o"
        objs+=("$dir/$f.o")
    done
    $CC -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Werror $extra $defs -I "$SRC" -I "$T" "$T/$test" "${objs[@]}" -o "$OUT/$name"
}

H8="-DLS_H=8"
ALT="-DLS_H=22 -DLS_K=13 -DLS_A=12 -DLS_T=124"

echo "== build ($CC)"
build ls_test_p99r "" "" ls_test_vectors.c
build ls_test_h8 "$H8" "" ls_test_vectors.c
build ls_test_alt "$ALT" "" ls_test_vectors.c
build ls_sign_h8 "$H8" "" ls_test_sign.c
build ls_measure "" "" ls_measure.c
build ls_verify_cli "" "" ls_verify_cli.c

echo "== (a) (b) (c) at P99r: Rust signatures, bit flips, building blocks"
"$OUT/ls_test_p99r" "$T/ls_vectors/p99r.txt" ${LS_EXHAUSTIVE:+exhaustive}

echo "== (a) (b) (c) at h = 8 (same family, whole tree)"
"$OUT/ls_test_h8" "$T/ls_vectors/h8.txt"

echo "== (a) (b) (c) at another shape, h = 22, k = 13, a = 12, T = 124 (only ls_params.h's constants differ)"
"$OUT/ls_test_alt" "$T/ls_vectors/alt.txt"

echo "== (d) sign in C at h = 8, verify in Rust"
"$OUT/ls_sign_h8" "$T/ls_vectors/h8.txt" "$OUT/h8_c_signatures.txt" "$OUT/h8_c_tampered.txt"
if [ -x "$ORACLE/bin/ls_oracle_h8" ]; then
    n=$(wc -l < "$OUT/h8_c_signatures.txt")
    ok=$("$ORACLE/bin/ls_oracle_h8" verify < "$OUT/h8_c_signatures.txt" | grep -c '^ok$' || true)
    bad=$("$ORACLE/bin/ls_oracle_h8" verify < "$OUT/h8_c_tampered.txt" | grep -c '^err: ' || true)
    echo "(d) Rust verifier: $ok of $n C signatures accepted, $bad of $n tampered ones refused"
    [ "$ok" = "$n" ] && [ "$bad" = "$n" ] || { echo "FAIL: (d) Rust verifier"; exit 1; }
    echo "PASS (Rust side)"
else
    echo "SKIPPED: (d) Rust side: no $ORACLE/bin/ls_oracle_h8 (tests/native/ls_oracle/build.sh h8 8 17 10 127 3 8)"
fi

# The Ledger-profile Python signer's lines "pk msg sig expected" (the SPEC agent's file, if it is
# there): the C verifier must agree with every expectation.
CROSS=${LS_CROSS_FILE:-$ROOT/vectors/leansphincs-p99r/checks/verify_inputs.txt}
if [ "${LS_CROSS:-1}" = 1 ] && [ -f "$CROSS" ]; then
    echo "== cross-check: the C verifier on $(basename "$(dirname "$(dirname "$CROSS")")")/checks/verify_inputs.txt"
    "$OUT/ls_verify_cli" < "$CROSS" > "$OUT/cross.txt"
    awk 'NF >= 4 {print ($4 == "1" ? "accept" : "reject")}' "$CROSS" > "$OUT/cross_expected.txt"
    awk '{print $1}' "$OUT/cross.txt" > "$OUT/cross_got.txt"
    if cmp -s "$OUT/cross_expected.txt" "$OUT/cross_got.txt"; then
        echo "cross-check: $(grep -c '^accept' "$OUT/cross.txt") accepted and $(grep -c '^reject' "$OUT/cross.txt") rejected, as expected by the file"
    else
        echo "FAIL: cross-check: the C verifier disagrees with the file's expectations (see $OUT/cross.txt)"; exit 1
    fi
else
    echo "== cross-check skipped (no $CROSS)"
fi

if [ "${LS_SANITIZE:-1}" = 1 ]; then
    echo "== the same tests under AddressSanitizer and UBSan"
    SAN="-g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
    build ls_test_p99r_san "" "$SAN" ls_test_vectors.c
    build ls_sign_h8_san "$H8" "$SAN" ls_test_sign.c
    "$OUT/ls_test_p99r_san" "$T/ls_vectors/p99r.txt" | tail -1
    "$OUT/ls_sign_h8_san" "$T/ls_vectors/h8.txt" "$OUT/h8_c_signatures_san.txt" "$OUT/h8_c_tampered_san.txt" | tail -1
    cmp "$OUT/h8_c_signatures.txt" "$OUT/h8_c_signatures_san.txt"
fi

echo "== measurements (permutation counts; not device timings)"
"$OUT/ls_measure" "$T/ls_vectors/p99r.txt" "${LS_SEARCHES:-2000}" | tee "$OUT/measure.txt"
mean=$(sed -n 's/^counter search over .* mean \([0-9.]*\) trials.*/\1/p' "$OUT/measure.txt")
python3 -I "$T/ls_search_probability.py" 64 127 "$mean" "${LS_SEARCHES:-2000}"
echo "== ALL PASS"
