#!/usr/bin/env bash
# Install one of the two built apps (scripts/build-dist.sh) on a USB-connected, unlocked Nano S
# Plus, then open it.
#
#   scripts/load.sh device     dist/leansphincs-poc-device.apdu, app "leanSPHINCS PoC": the signer
#   scripts/load.sh test       dist/leansphincs-poc-test.apdu, app "leanSPHINCS TEST": the host chooses the
#                              seed, the randomness and the state. For the measurements; NEVER for a real key.
#
# The file is checked against dist/SHA256SUMS before it is sent. The device asks to allow the
# unsigned manager, then to confirm the install: accept both. A running app is closed first; an
# earlier install of the same app is replaced. The two apps have different names, so both can
# be installed; each keeps its own storage.
set -euo pipefail
case "${1:-}" in
    device) APP_NAME="leanSPHINCS PoC" ;;
    test)   APP_NAME="leanSPHINCS TEST" ;;
    *) echo "usage: $0 device|test   (device: the signer; test: the measurement build, never for a real key)" >&2; exit 2 ;;
esac
MODE="$1"
export APP_NAME

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
APDU="$DIST/leansphincs-poc-$MODE.apdu"
ELF="$DIST/leansphincs-poc-$MODE.elf"
PY="$ROOT/.venv/bin/python"
[ -f "$APDU" ] && [ -f "$ELF" ] && [ -f "$DIST/SHA256SUMS" ] || { echo "no $APDU: run scripts/build-dist.sh" >&2; exit 1; }
(cd "$DIST" && grep " leansphincs-poc-$MODE\\." SHA256SUMS | sha256sum -c --quiet -) || { echo "$APDU does not match dist/SHA256SUMS" >&2; exit 1; }
echo "loading $APDU ($(sha256sum "$APDU" | cut -d' ' -f1)) as \"$APP_NAME\""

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
"$PY" -m ledgerblue.runScript --scp --fileName "$APDU" --elfFile "$ELF" 2>&1 | grep -v "b'04"
"$PY" - <<'PYEOF'
import time
from ledger_hid import ApduError, Ledger
d = Ledger()
import os
APP = os.environ["APP_NAME"]
d.open_app(APP)
d.close()
for _ in range(10):
    time.sleep(1.5)
    try:
        d = Ledger()
        name = d.running_app()[0]
        d.close()
        if name == APP:
            print(f"{APP} is open")
            break
    except ApduError:
        d.close()
else:
    raise SystemExit(f"could not open {APP}: open it on the device")
PYEOF
