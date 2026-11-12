# Device session for app 0.2.2: v3a against the second version (layout 3)

**Approval.** The independent safety review of 2026-11-12 (`notes/ledger-poc/safety-review-combined.md`)
approved the two layout-3 TEST builds after host-side changes; those changes are made and
re-verified (`notes/ledger-poc/session-scripts-fix.md`), and the four lines (`.apdu` and `.elf` of
`test-layout3-v3a` and `test-layout3`) are now in `scripts/APPROVED-APDU-SHA256`. `scripts/load.sh`
loads those two builds and refuses every other one. Nothing of 0.2.2 has run on a device. Every rule of `SAFETY.md` holds; this page only orders the
work. Background: `notes/ledger-poc/combined.md`, `notes/ledger-poc/keccak-v3.md`.

**Which binaries, in which order**

| order | file (`dist/`) | app name | permutation of the signer | what runs on it |
|---|---|---|---|---|
| first | `leansphincs-poc-test-layout3-v3a.apdu` | leanSPHINCS TEST | v3a (`KECCAK_PERM=3`, never run on a device) | M0 (every permutation and probe row: v2, v3a, v3b side by side), M2, M4 (no power cut), M3 (50 signatures), M1 (up to 32 s, at most the app's cap) |
| second | `leansphincs-poc-test-layout3.apdu` | leanSPHINCS TEST (replaces the first) | the second version (device-proven) | M4 (no power cut), M3 (50 signatures) |

Hashes: `dist/SHA256SUMS` (also in `scripts/APPROVED-PENDING-REVIEW` and `notes/ledger-poc/combined.md`).
The device-mode builds (`leansphincs-poc-device-layout3[-v3a].apdu`) are not part of this session.

**One command** runs the session, step by step, and stops at the first error:

    scripts/device-session.sh            # part A (v3a), then part B (v2); about 25 minutes
    scripts/device-session.sh summary    # the side-by-side table again, from the result files

It asks for a typed `ok` before each step, after you have looked at the device; anything else
stops it. **It stops by itself at the first error** (below, "What a stop looks like"): any timeout
(no answer within 60 s), USB error, unexpected status word, failed check of a result, or a v3a
permutation slower than the 245 us the app's caps assume. It never retries, never resumes, and
never loads the second build after a failure. Results: `results/session-0.2.2/v3a-layout3.json`, `v2-layout3.json`, and a log of the
whole session in the same directory. It never asks for a power cut. It was rehearsed end to end
on Speculos (`tests/emu/device_session_rehearsal.sh`), and with the emulator killed (or not
answering) while an APDU of M0, M1, M3 or M4 was in flight: each time the script stopped at once
with a non-zero exit and contacted nothing more (`notes/ledger-poc/session-scripts-fix.md`). The
emulator says nothing about timing or about what the secure element tolerates.

## What a stop looks like

The host prints the failing APDU's error (for example `M0 perm v3a  FAILED (TimeoutError: no
response within 60.0s): STOP`, or `M1 one APDU of ... permutations: FAILED (...): STOP`, or
`M4 slice 11 FAILED (...): STOP`), a Python traceback, `STOP: M0 failed: ...`, and then the
session's banner:

    ################################################################################################
    STOP at M0 (v3a-layout3): host/poc_bench.py --only M0 exited with 1 (the error is printed just above)
    do not retry; unplug, check the device screen, and report
    Nothing more was sent to the device and nothing more will be loaded. Do not rerun this script.
    DEVICE-SESSION.md, 'At the first abnormal sign'. Log: results/session-0.2.2/session-....log
    ################################################################################################

The script exits with status 1. `STOP at <step>` names the exact point: `preflight`, `part A:
scripts/load.sh ...`, `first contact (KECCAK_PERM n)`, `M0 (v3a-layout3)` ... `M1 (v3a-layout3)`,
`part B: ...`, or a shell line (`command failed (exit n) at scripts/device-session.sh line N: ...`).
The result file keeps every row measured before the stop and a `"stopped"` record (step, error,
time); `results/session-0.2.2/SESSION-STOPPED` is written, and the script refuses to start again
(any part) while that file exists. Do not delete it to "try again": that is a decision for after
the report.

**What to do: do not retry; unplug, check the device screen, and report.** Then follow "At the
first abnormal sign" below (steps 11 to 13) and send the log, the JSON file and `SESSION-STOPPED`.

What stops the session (each is "the first abnormal sign"):

- any timeout: the host waits at most 60 s for one answer (`host/poc_app.py` `APDU_TIMEOUT_S`;
  M1's probes wait 3 x their length + 15 s, at most 60 s). 60 s is above the 45 s the app's caps
  allow one APDU and below the 64 s one APDU has computed once on this device;
- any USB / HID read or write error, a closed link, a device that is not found;
- any status word other than `9000`, except `6A86` ("no such BENCH mode"), which M0 records as a
  refused row; this session then stops anyway, because every M0 row must be answered;
- M0: a permutation row whose result differs from the reference, a refused row, or a permutation
  the caps price at 245 us (`v3a`, every BENCH 33 row, and the signer's rows in the v3a build)
  measured slower than 245 us: the caps' 45 s bound on one APDU would not hold;
- M1: any probe that fails (it is recorded, then the script stops);
- M4: a lost link during the key generation. No power cut is made in this session, so there is
  nothing to resume: the script stops, sends no INFO, and does not continue the key generation;
- a result file that does not show the step complete (M2's three rows, M4's vector key, M3's
  signatures, M1's probes all answered).

## Before anything

1. **A throwaway recovery phrase only.** Set the Nano S+ up as a new device with a fresh phrase
   and a PIN that you will not mistype (three wrong PINs wipe it by design). No passkeys / FIDO2
   resident keys, no Passwords-app entries, nothing a factory reset would destroy. Restore the real
   phrase only after step 14.
2. **Delete any earlier build of this app** from the dashboard, or with
   `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS TEST"`
   (and `"leanSPHINCS PoC"`). Work only from this tree.
3. **Check the files**: `cd dist && sha256sum -c SHA256SUMS` prints twelve `OK`;
   `dist/BUILD-INFO.txt` says app version 0.2.2. The approved list holds the lines of the
   two `.apdu` and two `.elf` of the table above: `2114076d...16c9  leansphincs-poc-test-layout3-v3a.apdu`
   and `b207386b...3899  leansphincs-poc-test-layout3.apdu` (and their `.elf`). No
   `results/session-0.2.2/SESSION-STOPPED` from an earlier attempt.
4. Device settings: auto-lock off (or long), PIN entered, dashboard shown. Plug it directly into
   the computer, no hub. Close Ledger Live and anything else that talks to the device.
5. Keep this page open. Note the time at each step.

## The session (`scripts/device-session.sh`)

6. **Load the v3a build** (the script calls `scripts/load.sh test layout3-v3a`): it checks the
   allow-list, prints the warning, asks whether the device holds only a throwaway phrase (type
   `yes`), and the device asks twice for permission: accept. Normal: the install takes longer than
   a usual app (221 KB of storage); `leanSPHINCS TEST` opens with "TEST MODE / unsigned PoC".
7. **First contact** (automatic after your `ok`): INFO must say version `0.2.2`, a test build, no
   key; ten NOPs; BENCH 34 must say `KECCAK_PERM 3`; four short permutation runs of 100 (BENCH 0,
   32, and 33 with the second version and v3a), each answered well under a second. Any other
   answer stops the script: it is not the build you meant to load.
8. **M0** (2 to 3 minutes, short APDUs): the hash paths, the layouts, then the permutation rows
   (`v2_reference`, `v3a`, `v3b`, `base_v1`, `signer_stack`, `signer_global_0_mod_32`; each
   result is checked against the reference) and the 15 probes. The script prints them side by
   side with the model: v3a 143.3 us if rotated operands are free (H1), 155.5 if one written by the
   previous instruction costs a cycle (H2), 212.6 if every one costs a cycle (H3); v3b 144.8 /
   144.8 / 214.5; the second version 162.5 to 162.8 (measured on 2026-11-11).
9. **M2** (seconds): 40, 40 and 6 NVM writes. **M4**: the key generation to its end, about 47 APDUs
   of about 2 s, **no power cut**; it must end with the vector's public key. **M3**: 50
   signatures of about 10 s each (about 9 minutes); each is verified and replayed against the
   reference. **M1** last: one APDU each of about 1, 2, 4, 8, 16 s, then one at the app's cap of
   183,673 permutations (about 26 s if v3a is as fast as modelled, at most 43 s at its worst
   model; never more than 45 s, since M0 stopped the session if v3a is slower than 245 us). During
   every APDU the screen is frozen and comes back.
10. **Load the second-version build** (`scripts/load.sh test layout3`: it replaces the TEST app,
    whose storage goes with it), first contact with `KECCAK_PERM 2`, **M4** (no power cut), **M3**
    (50 signatures). The script ends with the summary: M3's rate and mean of both builds and their
    ratio, against Tom Wambsgans' 5,774 permutations/s.

**A normal run**: every APDU answers `9000` or a documented refusal (`6A86`, `6700`, `6985`, `B001`,
`B004` to `B008`); no Ledger logo, no PIN prompt, no "Booting" screen; the device answers NOP
right after each step.

## Never

- Load anything that `scripts/load.sh` refuses, or use `python -m ledgerblue.runScript` by hand.
- Send APDUs by hand beyond what this page says, or counts or budgets above the caps (`APDU.md`).
- Cut the power while the device works; pull the cable during an install or a RESET.
- Run `host/poc_bench.py --power-cut` in this session.
- Restart the script after a stop "to see": a stop is an abnormal sign until understood.

## At the first abnormal sign

A USB read error or a timeout where an answer was due; the Ledger logo or a reboot; a PIN prompt
you did not cause; "Booting n%"; a frozen screen that does not come back within the expected time
plus a minute; a status word `6Fxx`, `B002` or `B003`; a permutation row whose result differs
from the reference (the script stops with an assertion).

11. **Stop. If the script has not stopped by itself, answer anything but `ok`, or press Ctrl-C if
    an APDU hangs (it gives up by itself after 60 s). Do not retry; unplug, check the device
    screen, and report. Send nothing more, do not rerun the script, do not reload the app.** Write down the last line the host printed, the
    time and what the screen shows. The log is in `results/session-0.2.2/`.
12. If the screen is frozen: wait one more minute, then unplug once, replug, enter the PIN
    carefully. If it boots to the dashboard: delete the app (step 2) before anything else and
    report. Do not try the same command again: the one public count is three resets to
    protection mode.
13. If it shows "Booting n%" or protection mode: leave it plugged in until it finishes; expect a
    reset to factory state. If it comes back in factory state, that is the incident of
    2026-11-11 again: keep the host log and load no build of this app on a device whose contents
    matter.

## Afterwards

14. Delete the app (step 2). Then restore the real phrase, or keep the device as a test device.
15. Send `results/session-0.2.2/` (both JSON files and the log). What the rows decide is in
    `notes/ledger-poc/keccak-v3.md` (section "Device bench rows"): v3a near 143 us => adopt v3a as
    the default in a later version (after its own review); v3a near 155 and v3b near 145 => v3b;
    both at or above 162 => keep the second version.
