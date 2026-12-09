#!/usr/bin/env bash
# Install the built leanVM Verify app on a USB-connected, unlocked Nano S Plus, then open it (as scripts/load.sh
# does for PQ Bench). The device asks to allow the unsigned manager, then to confirm the install: accept both.
#
# ALLOW-LIST (safety review of 2026-11-11, the same rule as scripts/load.sh): a file is sent only
# if its SHA-256 is BOTH in dist/SHA256SUMS AND in scripts/APPROVED-APDU-SHA256, under its own
# name. No build of the leanVM Verify app has been through the device-safety review, so none is
# listed and THIS SCRIPT LOADS NOTHING until one is reviewed and added to both files.
# Any crash of an unsigned app may wipe the device (legacy-p99r/SAFETY.md): throwaway recovery phrase only.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/leanvm-pow/ledger/app/build/nanos2/bin"
PY="$ROOT/.venv/bin/python"
APPROVED="$ROOT/scripts/APPROVED-APDU-SHA256"
[ -f "$BIN/app.apdu" ] && [ -f "$BIN/app.elf" ] || { echo "no $BIN/app.apdu: nothing to load" >&2; exit 1; }
[ -f "$APPROVED" ] && [ -f "$ROOT/dist/SHA256SUMS" ] || { echo "no $APPROVED or no dist/SHA256SUMS: nothing is loaded" >&2; exit 1; }
for f in "$BIN/app.apdu" "$BIN/app.elf"; do
    h="$(sha256sum "$f" | cut -d' ' -f1)"; n="leanvm-verify-$(basename "$f")"
    grep -qxF "$h  $n" "$ROOT/dist/SHA256SUMS" && grep -v '^#' "$APPROVED" | grep -qxF "$h  $n" || {
        echo "REFUSED: $f ($h) is not in dist/SHA256SUMS and scripts/APPROVED-APDU-SHA256 (as $n): not loaded." >&2
        echo "No leanVM Verify build has been through the device-safety review of 2026-11-11 (legacy-p99r/SAFETY.md)." >&2; exit 1; }
done
echo "This is an UNSIGNED RESEARCH APP: any crash of an unsigned app may wipe the device (it happened on 2026-11-11, legacy-p99r/SAFETY.md)."
echo "Use a device set up with a THROWAWAY recovery phrase for every run; restore the real phrase only afterwards."
if [ "${LEANSPHINCS_THROWAWAY_SEED:-}" != "yes" ]; then
    printf 'Does this device hold ONLY a throwaway recovery phrase? Type yes to load: '
    read -r answer || answer=""
    [ "$answer" = "yes" ] || { echo "not loaded." >&2; exit 1; }
fi

cd "$ROOT/host"
"$PY" - <<'PYEOF'
import time
from ledger_hid import Ledger
d = Ledger()
if d.running_app()[0] != "BOLOS":
    d.quit_app()
    d.close()
    time.sleep(2)
    d = Ledger()
v = d.device_version()
d.close()
print(f"device: target {v['target_id']}, firmware {v['se_version']}")
if v["target_id"] != "0x33100004" or not v["se_version"].startswith("1.6."):
    raise SystemExit("expected a Nano S Plus (0x33100004) on firmware 1.6.x, the SDK this repo builds with")
PYEOF
"$PY" -m ledgerblue.runScript --scp --fileName "$BIN/app.apdu" --elfFile "$BIN/app.elf" 2>&1 | grep -v "b'04"
"$PY" - <<'PYEOF'
import time
from ledger_hid import ApduError, Ledger
d = Ledger()
d.open_app("leanVM Verify")
d.close()
for _ in range(10):
    time.sleep(1.5)
    try:
        d = Ledger()
        name = d.running_app()[0]
        d.close()
        if name == "leanVM Verify":
            print("leanVM Verify is open")
            break
    except ApduError:
        d.close()
else:
    raise SystemExit("could not open leanVM Verify: open it on the device")
PYEOF
