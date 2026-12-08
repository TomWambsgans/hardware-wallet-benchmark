#!/usr/bin/env bash
# A device-mode build of the app (LS_TEST_MODE=0) under Speculos, then the two compatibility
# oracles on the signatures it made there (keys from the emulator's random generator, leaves
# anywhere in the 2^24 tree): leanVM's Rust verifier at the P99r shape and the single-layer EVM
# verifier. See tests/emu/speculos_device.py.
#
#   scripts/build-dist.sh && tests/emu/speculos_device.sh      # default: dist/leansphincs-poc-device-layout3.elf
#
# Oracles (each skipped, loudly, if it is not there):
#   LS_ORACLE_DIR/bin/ls_oracle_p99r   leanVM's verifier (tests/native/ls_oracle/build.sh p99r 24 17 10 127 3 11)
#   LS_EVM_DIR                         a checkout of the EVM verifier with test/LedgerP99rVectors.t.sol
#                                      (notes/ledger-poc/spec-ref.md); it is COPIED to the run directory, never written
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOP="$(cd "$ROOT/.." && pwd)"   # the repository root: shared scripts/, host/ledger_hid.py, tests/emu/speculos_apdu.py, env/, .sdk, .venv
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-poc-device-layout3.elf}")"
RUN="${POC_RUN_DIR:-${LEDGER_POC_ENV:-$TOP/env}/run/device-$$}"
ORACLE="${LS_ORACLE_DIR:-/projects/leanSPHINCS/data/phase3/c-core-oracle}/bin/ls_oracle_p99r"
EVM="${LS_EVM_DIR:-/projects/leanSPHINCS/refs/SPHINCs-ls-ledger}"
mkdir -p "$RUN"
cd "$RUN"
SPECULOS_LOG="$RUN/device.log" "$TOP/scripts/speculos-rootless.sh" run "$ELF" -- python "$ROOT/tests/emu/speculos_device.py" --dump "$RUN/dump"
n=$(wc -l < dump/verify_lines.txt); t=$(wc -l < dump/tampered_lines.txt)
if [ -x "$ORACLE" ]; then
    ok=$("$ORACLE" verify < dump/verify_lines.txt | grep -c '^ok$' || true)
    bad=$("$ORACLE" verify < dump/tampered_lines.txt | grep -c '^err: ' || true)
    echo "leanVM's Rust verifier (P99r): $ok of $n app signatures accepted, $bad of $t tampered ones refused"
    [ "$ok" = "$n" ] && [ "$bad" = "$t" ] || { echo "FAIL: leanVM verifier"; exit 1; }
    echo "PASS  leanVM verifier"
else
    echo "SKIPPED: leanVM verifier: no $ORACLE"
fi
if command -v forge >/dev/null && [ -f "$EVM/test/LedgerP99rVectors.t.sol" ]; then
    rm -rf "$RUN/evm" && cp -r "$EVM" "$RUN/evm"
    cp dump/ls1-LedgerP99r.json dump/ls1-LedgerP99r-q.json "$RUN/evm/test/fixtures/"
    (cd "$RUN/evm" && forge test --offline --match-path test/LedgerP99rVectors.t.sol 2>&1) | tee "$RUN/evm_verify.log" | grep -E '^\[(PASS|FAIL)|^Suite result|^Ran ' || true
    grep -q 'Suite result: FAILED\|\[FAIL' "$RUN/evm_verify.log" && { echo "FAIL: EVM verifier"; exit 1; }
    [ "$(grep -c '^Suite result: ok' "$RUN/evm_verify.log")" = 2 ] || { echo "FAIL: EVM verifier did not run both suites (see $RUN/evm_verify.log)"; exit 1; }
    echo "PASS  EVM verifier (straight-line and compact builds): the app's signatures accepted, flips refused"
else
    echo "SKIPPED: EVM verifier: no forge or no $EVM/test/LedgerP99rVectors.t.sol"
fi
echo "== ALL PASS (speculos_device)"
