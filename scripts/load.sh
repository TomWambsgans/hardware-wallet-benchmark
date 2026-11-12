#!/usr/bin/env bash
# Install one of the two built apps (scripts/build-dist.sh) on a USB-connected, unlocked Nano S
# Plus, then open it.
#
#   scripts/load.sh device     dist/leansphincs-poc-device.apdu, app "leanSPHINCS PoC": the signer
#   scripts/load.sh test       dist/leansphincs-poc-test.apdu, app "leanSPHINCS TEST": the host chooses the
#                              seed, the randomness and the state. For the measurements; NEVER for a real key.
#
# ALLOW-LIST (safety review of 2026-11-11): the .apdu and its .elf are sent only if the SHA-256
# of each is BOTH in dist/SHA256SUMS AND in scripts/APPROVED-APDU-SHA256 (the reviewed builds),
# under its own file name. Anything else is refused before the device is touched. Nothing here
# can stop `python -m ledgerblue.runScript` used by hand: do not use it.
#
# SAFETY (SAFETY.md): any crash of an unsigned app may wipe the device. Use a device set up with
# a THROWAWAY recovery phrase for every run; restore the real phrase only afterwards.
#
# The device asks to allow the unsigned manager, then to confirm the install: accept both. A
# running app is closed first; an earlier install of the same app is replaced. The two apps have
# different names, so both can be installed; each keeps its own storage.
set -euo pipefail
case "${1:-}" in
    device) APP_NAME="leanSPHINCS PoC" ;;
    test)   APP_NAME="leanSPHINCS TEST" ;;
    *) echo "usage: $0 device|test   (device: the signer; test: the measurement build, never for a real key)" >&2; exit 2 ;;
esac
MODE="$1"
# Second argument "layout3": the build with secret layout 3 (SPEC 3.4; dist/leansphincs-poc-$MODE-layout3.*).
# "layout3-v3a": the same with the v3a permutation (KECCAK_PERM=3; dist/leansphincs-poc-$MODE-layout3-v3a.*).
# Same app name as the layout-2 build of that mode, so it replaces it; a key made by one is not
# loaded by the other (the header records the layout).
case "${2:-}" in
    "") ;;
    layout3) MODE="$MODE-layout3" ;;
    layout3-v3a) MODE="$MODE-layout3-v3a" ;;
    *) echo "usage: $0 device|test [layout3|layout3-v3a]" >&2; exit 2 ;;
esac
export APP_NAME

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
APDU="$DIST/leansphincs-poc-$MODE.apdu"
ELF="$DIST/leansphincs-poc-$MODE.elf"
PY="$ROOT/.venv/bin/python"
APPROVED="$ROOT/scripts/APPROVED-APDU-SHA256"
[ -f "$APDU" ] && [ -f "$ELF" ] && [ -f "$DIST/SHA256SUMS" ] || { echo "no $APDU: run scripts/build-dist.sh" >&2; exit 1; }
[ -f "$APPROVED" ] || { echo "no $APPROVED (the list of approved hashes): nothing is loaded" >&2; exit 1; }
# The allow-list: each of the two files must be, under its own name, in dist/SHA256SUMS and in the approved list.
for f in "$APDU" "$ELF"; do
    h="$(sha256sum "$f" | cut -d' ' -f1)"; n="$(basename "$f")"
    grep -qxF "$h  $n" "$DIST/SHA256SUMS" || { echo "REFUSED: $f ($h) is not in dist/SHA256SUMS: not loaded. Run scripts/build-dist.sh." >&2; exit 1; }
    grep -v '^#' "$APPROVED" | grep -qxF "$h  $n" || {
        echo "REFUSED: $f ($h) is not in scripts/APPROVED-APDU-SHA256: not loaded." >&2
        echo "Only the reviewed builds listed there are loaded (SAFETY.md). A new build needs the safety re-verification first." >&2; exit 1; }
done
# Belt and braces: the builds withdrawn on 2026-11-11 (15:28, BENCH mode 48: a jump into RAM, an app fault; the device wiped itself).
case "$(sha256sum "$APDU" | cut -d' ' -f1)" in
    83a70c61df4e9e681da4617631b461bc393529c7baa41571c2c0f95408229715|21a9936424ed4c549fdcebc5c38d50aca9fe4972c2d559a507a4c07196ce7093|79ec1d57bf619165ccc84a510aef8e7a00e8b164cf93ee5fd948da5a5b397bae|238154cb56c26139d157e093a55a8e16b08577bdc245179c4642d5f616f8ab28|1cc425042a26bff48deef088695c0b443398eb8f17a2d06440064bea9a47891b)
        echo "REFUSED: $APDU is one of the builds withdrawn on 2026-11-11 (SAFETY.md): not loaded. Run scripts/build-dist.sh." >&2; exit 1 ;;
esac
cat <<'WARN'
================================================================================================
 This is an UNSIGNED RESEARCH APP. ANY CRASH OF AN UNSIGNED APP MAY WIPE THE DEVICE.
 On 2026-11-11 a test build of this app made this Nano S+ reset itself to factory state (seed
 erased). The most plausible cause is the operating system's reaction to an app fault
 ("protection mode" after crashes or unexpected resets); Ledger has not confirmed it. Execution
 from RAM was the trigger of that fault, not the only thing that can cause one.
 -> Use a device set up with a THROWAWAY recovery phrase for every run. Restore your real
    phrase only afterwards, after deleting the app. A factory reset also erases passkeys, the
    Passwords app's entries and other apps' settings.
 -> Do not cut the power while the app works unless you chose the opt-in power-cut test.
 -> At the first abnormal sign (USB error, reboot, Ledger logo, "Booting n%", unexpected PIN
    prompt): STOP, send nothing more (SAFETY.md, "At the first abnormal sign").
================================================================================================
WARN
if [ "${LEANSPHINCS_THROWAWAY_SEED:-}" != "yes" ]; then
    printf 'Does this device hold ONLY a throwaway recovery phrase? Type yes to load: '
    read -r answer || answer=""
    [ "$answer" = "yes" ] || { echo "not loaded." >&2; exit 1; }
fi
echo "loading $APDU ($(sha256sum "$APDU" | cut -d' ' -f1)) as \"$APP_NAME\": an approved build (scripts/APPROVED-APDU-SHA256)"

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
