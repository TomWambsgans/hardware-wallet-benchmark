# Device session for app 0.3.0 (layout 3, the second version of the permutation)

**What this is.** The procedure for the next measurement run on a Nano S+: the 0.3.0 layout-3
TEST build, the configuration that won the session of 2026-11-12 (app 0.2.2, part B:
`results/session-0.2.2/v2-layout3.json`; key generation 90.8 s, 50 signatures in 11.29 s mean,
5,957 permutations/s in signing, every signature verified). 0.3.0 is that code minus the keccak-v3
permutation (v3a measured 167.0 us against the second version's 162.5 us and was removed). Every
rule of `SAFETY.md` holds; this page only orders the work. Background:
`notes/ledger-poc/fold-0.3.0.md`; the 0.2.2 session: `notes/ledger-poc/combined.md`,
`results/README.md`.

**Which binary**

| file (`dist/`) | app name | SHA-256 of the `.apdu` (`.elf`) | what runs on it |
|---|---|---|---|
| `leansphincs-poc-test-layout3.apdu` (`scripts/load.sh test`) | leanSPHINCS TEST | `87038fa052e20a833f72e29b5935279c967285f4c478f276ea9e57ba6822aead` (`42bfc3392fac602b75859ee5a3073338e6715cbadfb1e587a6096a1c0aaa8333`) | M0 (every BENCH row, the permutation rows checked against the reference), M2, M4 (no power cut), M3 (50 signatures), M1 (up to 32 s, at most the app's cap) |

It is in `scripts/APPROVED-APDU-SHA256` with the device-mode layout-3 build (`22b089a5...`), which
is not part of this session. Nothing else loads.

**One command** runs the session, step by step, and stops at the first error:

    scripts/device-session.sh            # load, first contact, M0, M2, M4, M3 (50), M1; about 20 minutes
    scripts/device-session.sh short      # load, first contact, M4, M3 (50): the 2026-11-12 numbers again
    scripts/device-session.sh summary    # the summary again, from the result file

**The two questions and the words they want.**

- `scripts/load.sh` asks once: "Does this device hold ONLY a throwaway recovery phrase?". **Type
  the word `yes` and press Enter** (`ok` is accepted too; upper or lower case, spaces ignored).
  Any other answer loads nothing and sends nothing to the device; the session then ends with
  "not loaded" (exit status 3) **without** the `SESSION-STOPPED` mark: start it again when ready.
  (On 2026-11-12 this prompt took only `yes`, refused another answer and stopped the session once;
  `results/session-0.2.2/session-20261112T132452.log`.)
- Before each step the session asks about what the device shows. **Type the word `ok` and press
  Enter to go on** (`yes` is accepted too). Anything else stops the session: answer anything else
  whenever you see something abnormal.

**It stops by itself at the first error** (below, "What a stop looks like"): any timeout (no answer
within 60 s), USB error, unexpected status word, failed check of a result, or a permutation slower
than 180 us (the speed at which the app's cap of 250,000 permutations in one APDU would pass 45 s;
the device measured 162.5 us). It never retries and never resumes. Results:
`results/session-0.3.0/test-layout3.json` and a log of the whole session in the same directory. It
never asks for a power cut. It was rehearsed end to end on Speculos
(`tests/emu/device_session_rehearsal.sh`), and with the emulator killed (or not answering) while an
APDU of the first contact, M0, M1, M3 or M4 was in flight, and with a permutation row made slower
than 180 us: each time it stopped at once with a non-zero exit and contacted nothing more
(`notes/ledger-poc/fold-0.3.0.md`). The emulator says nothing about timing or about what the
secure element tolerates.

## What a stop looks like

The host prints the failing APDU's error (for example `M0 perm v2_reference  FAILED (TimeoutError:
no response within 60.0s): STOP`, `M1 one APDU of ... permutations: FAILED (...): STOP`, or
`M4 slice 11 FAILED (...): STOP`), a Python traceback, `STOP: M0 failed: ...`, and then the
session's banner:

    ################################################################################################
    STOP at M0 (test-layout3): host/poc_bench.py --only M0 exited with 1 (the error is printed just above)
    do not retry; unplug, check the device screen, and report
    Nothing more was sent to the device and nothing more will be loaded. Do not rerun this script.
    DEVICE-SESSION.md, 'At the first abnormal sign'. Log: results/session-0.3.0/session-....log
    ################################################################################################

The script exits with status 1. `STOP at <step>` names the exact point: `preflight`,
`scripts/load.sh test`, `first contact`, `M0 (test-layout3)` ... `M1 (test-layout3)`, or a shell
line (`command failed (exit n) at scripts/device-session.sh line N: ...`). The result file keeps
every row measured before the stop and a `"stopped"` record (step, error, time);
`results/session-0.3.0/SESSION-STOPPED` is written, and the script refuses to start again while
that file exists. Do not delete it to "try again": that is a decision for after the report.

**What to do: do not retry; unplug, check the device screen, and report.** Then follow "At the
first abnormal sign" below and send the log, the JSON file and `SESSION-STOPPED`.

What stops the session (each is "the first abnormal sign"):

- any timeout: the host waits at most 60 s for one answer (`host/poc_app.py` `APDU_TIMEOUT_S`;
  M1's probes wait 3 x their length + 15 s, at most 60 s). 60 s is above the 45 s the app's caps
  allow one APDU and below the 64 s one APDU has computed once on this device;
- any USB / HID read or write error, a closed link, a device that is not found;
- any status word other than `9000`, except `6A86` ("no such BENCH mode"), which M0 records as a
  refused row; this session then stops anyway, because every M0 row must be answered;
- M0: a permutation row whose result differs from the reference, a refused row, or a permutation
  measured slower than 180 us;
- M1: any probe that fails (it is recorded, then the script stops);
- M4: a lost link during the key generation. No power cut is made in this session, so there is
  nothing to resume: the script stops, sends no INFO, and does not continue the key generation;
- a result file that does not show the step complete (M2's three rows, M4's vector key, M3's
  signatures, M1's probes all answered).

## Before anything

1. **A throwaway recovery phrase only.** Set the Nano S+ up as a new device with a fresh phrase
   and a PIN that you will not mistype (three wrong PINs wipe it by design). No passkeys / FIDO2
   resident keys, no Passwords-app entries, nothing a factory reset would destroy. Restore the real
   phrase only after the last step.
2. **Delete any earlier build of this app** from the dashboard, or with
   `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS TEST"`
   (and `"leanSPHINCS PoC"`). Work only from this tree.
3. **Check the files**: `cd dist && sha256sum -c SHA256SUMS` prints eight `OK`;
   `dist/BUILD-INFO.txt` says app version 0.3.0; the test build's `.apdu` is `87038fa0...aead`. No
   `results/session-0.3.0/SESSION-STOPPED` from an earlier attempt.
4. Device settings: auto-lock off (or long), PIN entered, dashboard shown. Plug it directly into
   the computer, no hub. Close Ledger Live and anything else that talks to the device. **Do not
   cut the power at any point of this session.**
5. Keep this page open. Note the time at each step.

## The session (`scripts/device-session.sh`)

6. **Load** (the script calls `scripts/load.sh test`): it checks the allow-list, prints the
   warning, asks whether the device holds only a throwaway phrase (**type `yes`**), and the device
   asks twice for permission: accept both on the device. Normal: the install takes longer than a
   usual app (221 KB of storage); `leanSPHINCS TEST` opens with "TEST MODE / unsigned PoC".
7. **First contact** (automatic after your `ok`): INFO must say version `0.3.0`, a test build,
   secret layout 3, no key; ten NOPs; three short permutation runs of 100 (BENCH 0, and 32 with the
   state on the stack and in a global), each answered well under a second. Any other answer stops
   the script: it is not the build you meant to load.
8. **M0** (about 2 minutes, short APDUs): the bare permutation and the hash paths, the layout rows
   (BENCH 18 to 20), then the two permutation rows of BENCH 32, each checked against the
   reference: 162.5 us and 159.5 us on 2026-11-12.
9. **M2** (seconds): 40, 40 and 6 NVM writes (2.5 ms a page on 2026-11-12). **M4**: the key
   generation to its end, 47 APDUs of about 2 s, **no power cut**; it must end with the vector's
   public key (90.8 s on 2026-11-12). **M3**: 50 signatures at the worst state (1,023 used leaves),
   11.3 s each on average on 2026-11-12 (about 10 minutes); each is verified and replayed against
   the reference. **M1** last: one APDU each of about 1, 2, 4, 8, 16 and 32 s (at most the app's
   cap of 250,000 permutations, 40.6 s at 162.5 us; never more than 45 s, since M0 stopped the
   session if the permutation is slower than 180 us). During every APDU the screen is frozen and
   comes back.
10. The script ends with the summary: M3's mean, p99 and rate against Tom Wambsgans' 5,774
    permutations/s and against the 5,957/s of 2026-11-12.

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
    screen, and report. Send nothing more, do not rerun the script, do not reload the app.** Write
    down the last line the host printed, the time and what the screen shows. The log is in
    `results/session-0.3.0/`.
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
15. Send `results/session-0.3.0/` (the JSON file and the log).
