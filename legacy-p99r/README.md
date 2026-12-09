# leanSPHINCS PoC: a Ledger Nano S Plus signer with a pruned key and device state

> [!NOTE]
> **Historical: the device-measured PoC at P99r; superseded by the final set at the repository root**
> ([`../README.md`](../README.md)). Kept for its device results (`results/`) and the safety record
> (`SAFETY.md`), which the final-set app follows.
>
> Paths and commands in this folder are relative to `legacy-p99r/` (run them from here). Shared at
> the repository root: `.venv/`, `env/`, `.sdk/`, the tools `scripts/in-rootfs.sh`, `oci-pull.sh`,
> `speculos-rootless.sh`, `elf-budget.py`, `stack-estimate.py`, `rootless-bin/`, and the modules
> `host/ledger_hid.py`, `host/usb_throughput.py`, `tests/emu/speculos_apdu.py`; the scripts here find
> them there (so `.venv/bin/python` below is `../.venv/bin/python` from this folder).

A proof-of-concept app that generates a key and signs with the hash-based scheme leanSPHINCS at
the parameter set P99r (`24|fors|a10|k17|w4|T127`: one tree of 2^24 one-time keys, 4,420-byte
signatures, 32-byte public key). The device keeps only 2^11 secret leaves of the tree, remembers
which of them it has used in a 256-byte bitmap in flash, records for each used leaf what its
one-time key signed (an 8-byte tag), and refuses to sign after 1,024.
The exact signer is `SPEC.md`; the APDUs are `APDU.md`; this file is how to build, load,
measure and read the results.

**Version 0.3.0 (this tree, 2026-11-12): the device-proven configuration.** Secret layout 3
(eight secrets per PRF call, SPEC 3.4 and D20) is the default of both builds, and the second
version of the Keccak permutation (`KECCAK_PERM=2`) is the only optimized one. This is the code
that ran on a Nano S+ on 2026-11-12 as app 0.2.2 (`results/session-0.2.2/v2-layout3.json`: key
generation 90.8 s, 50 signatures at the worst state in 11.29 s mean, 5,957 permutations/s in
signing, every signature verified), minus the keccak-v3 permutation that 0.2.2 also carried (v3a
measured 167.0 us a permutation against the second version's 162.5 us: slower, so removed with
its BENCH modes 33 to 35). All the safety fixes and caps of 0.2.1 are in. **The two layout-3
builds of `dist/` are the only ones `scripts/load.sh` loads** (`scripts/APPROVED-APDU-SHA256`;
what proved them: `SAFETY.md`, top). They have not themselves run on a device: the same source
did, with v3 in it (`notes/ledger-poc/fold-0.3.0.md`).

## Safety: read this before loading anything

**This is an unsigned research app. Any crash of an unsigned app may wipe the device. Use a
device set up with a throwaway recovery phrase for every run, and restore the real phrase only
afterwards** (after deleting the app). A factory reset also erases what is not derived from the
phrase: passkeys, the Passwords app's entries, other apps' settings.

**What happened on 2026-11-11.** A test build of this tree (built at 15:28) had a benchmark, BENCH
mode 48, that copied the Keccak permutation's machine code into RAM and jumped to it, to see
whether flash fetches limited its speed. On a Nano S+ (firmware 1.6.1) the other benchmark rows
(modes 32 to 47 and the probes 49 to 60) ran twice without incident; then
`host/poc_bench_perm.py --ram-exec` sent mode 48. The device answered a read error and then
**reset itself to factory state: the seed on it was erased.**

**The cause, as the independent safety review found it** (`notes/ledger-poc/safety-review.md`
section 1; the first version of this section said "the secure element treats execution from RAM
as an attack", which was too narrow). Most plausibly it was **the operating system's reaction to
an app fault**: the jump into the RAM buffer was an instruction fetch from memory the app may not
execute, the processor raised a fault in the app, and the OS treats app crashes and unexpected
resets as a security event ("protection mode"), which ends in a reset to factory state. **RAM
execution was the trigger of the fault, not a special rule**: a wild pointer, a NULL dereference,
a stack overflow or a store outside the app's memory are faults of the same kind. **Ledger has
not confirmed this**; nothing public says whether one fault is enough on a Nano S+ or a counter
is involved. The two sources the reviewer fetched (2026-11-11 18:23 CET; quoted here as the
review recorded them):

- ledger-secure-sdk issue 1555, "Disabling protection mode" (https://github.com/LedgerHQ/ledger-secure-sdk/issues/1555).
  A developer whose app "sometimes crash[es] and reset[s] the device (even if it works on
  Speculos)" reports that "every 3 resets turn the device into protection mode". The answer, from
  an account GitHub marks as a contributor: "there is no custom firmware available that disables
  the device protection mode. This behavior is actually a core security feature inherent to all
  Ledger hardware devices. It is designed to protect the device's critical assets from potential
  physical or side-channel attacks when consecutive crashes or unexpected resets occur." The
  developer's follow-up, unanswered: "a reset already happens before the device enters protection
  mode, at which point the main secret key has been wiped."
- Advisory GHSA-376f-cc2v-g94c in LedgerHQ/app-zcash (https://github.com/LedgerHQ/app-zcash/security/advisories/GHSA-376f-cc2v-g94c):
  one NULL pointer dereference in app code on a Ledger Stax; "the device rebooted and came back up
  in the out-of-box onboarding flow"; "No PIN was entered anywhere in that window, so this is not
  the three-failed-PIN wipe path"; "I'm reporting the wipe as an observation, not as an explained
  mechanism". An ordinary app memory fault, no RAM execution, device wiped.

**So the bar is: no fault of any kind, under any host input and any stored state, and no pattern
of repeated resets.** What was done (`SAFETY.md`, `notes/ledger-poc/safety-rebuild.md`,
`notes/ledger-poc/safety-review.md`, `notes/ledger-poc/safety-fixes.md`): mode 48 and every other
experimental permutation variant are gone; what remains in BENCH is plain computation over the
app's own data; the review found no host input that leaves the app's memory, and required three
changes, which every build since 0.2.1 has: one APDU can no longer be made to compute longer than
about 45 s (a BENCH count or a test build's step budget above the cap answers `B008`), BENCH 4
cannot wear the flash, and a damaged kept table can no longer overrun the tree walk's stack.
`scripts/load.sh` loads only the approved builds (`scripts/APPROVED-APDU-SHA256`): today the two
0.3.0 layout-3 builds, and **no earlier build of this tree** (0.1 / 0.2.0 without caps, 0.2.1,
0.2.2; hashes in `SAFETY.md`).

**The rules, in short** (the procedure: `SAFETY.md`; a scripted session: `DEVICE-SESSION.md`):

1. **Throwaway recovery phrase only.** `scripts/load.sh` asks "Does this device hold ONLY a
   throwaway recovery phrase?": the word that loads is **`yes`** (`ok` is accepted too, any case);
   anything else loads nothing and sends nothing to the device.
2. **No power cuts** while the app works. Nothing here asks for one unless you opt in
   (`host/poc_bench.py --power-cut`); `scripts/device-session.sh` never does.
3. **At the first abnormal sign, stop** (a USB error, a timeout, a reboot, the Ledger logo,
   "Booting", an unexpected PIN prompt, a frozen screen): send nothing more, do not retry, unplug,
   and report. `scripts/device-session.sh` asks before each step; the word that goes on is
   **`ok`** (`yes` is accepted too); anything else stops the session.

Even so: nobody outside Ledger knows the full list of what the device reacts to. Treat every load
of this app as something that may cost you whatever is on the device.

## Which binary to load

`scripts/build-dist.sh` builds both modes in both secret layouts, all with the second version of
the permutation. Load by mode, with `scripts/load.sh test` or `scripts/load.sh device`: that is
layout 3, the default. It loads a file only if its hash is in `dist/SHA256SUMS` **and** in the list
of approved builds `scripts/APPROVED-APDU-SHA256` (an allow-list: everything else is refused).

| you want to | load | app name on the device | SHA-256 of the `.apdu` (the `.elf` next to it) |
|---|---|---|---|
| **run the measurements M0 to M5** (`host/poc_bench.py`, `scripts/device-session.sh`) or the known-answer tests | `dist/leansphincs-poc-test-layout3.apdu` (`scripts/load.sh test`) | `leanSPHINCS TEST` | `87038fa052e20a833f72e29b5935279c967285f4c478f276ea9e57ba6822aead` (`42bfc3392fac602b75859ee5a3073338e6715cbadfb1e587a6096a1c0aaa8333`) |
| anything else: try the signer as it is meant to run | `dist/leansphincs-poc-device-layout3.apdu` (`scripts/load.sh device`) | `leanSPHINCS PoC` | `22b089a5769211419c2ad256a980eb11728c12e2fc6b509ba0f52d47c1fb6bd3` (`45003ec99cfd003cb9c2a5c72ce39efb9207be8fc06726d6bb49a4580038542f`) |
| (not approved: refused by `load.sh`) the same with secret layout 2 | `dist/leansphincs-poc-{test,device}-layout2.apdu` (`scripts/load.sh test layout2`) | the same | test `d39458df...`, device `7d2a850f...` (`dist/SHA256SUMS`) |

The measurements need the **test build**: M3 preloads the state to 1,023 used leaves and M4 uses
the vector seed, and only the test build lets the host do that. **The test build must never hold a
key that matters**, and it cannot make one by itself: it refuses to generate a key from the
device's random generator. The device-mode build is the Makefile's default; it accepts nothing
from the host but messages. `host/poc_bench.py` sees the layout in INFO, uses
`vectors_layout3.json` and writes `results/poc-nanosp-layout3.json` (or what `--out` names); it
talks only to app version 0.3.0. The hashes above are of the builds made here on 2026-11-12
(version 0.3.0; `scripts/build-dist.sh` run four times, identical) with the pinned builder image
and SDK. If your build gives other hashes, `dist/SHA256SUMS` is what `load.sh` checks, and
`load.sh` will refuse it until it is in `scripts/APPROVED-APDU-SHA256`.

## Warnings

- **Unsigned research app.** Installing it needs the device's "unsafe manager" prompt. **Any
  crash of an unsigned app may wipe the device: use a device set up with a throwaway recovery
  phrase for every run and restore the real phrase only afterwards.** On 2026-11-11 a benchmark
  mode of this app made a Nano S+ reset itself to factory state (section Safety above), and the
  base project's author once had to wipe a Nano S Plus after a bug in hand-written assembly hung it.
- **No on-screen confirmation.** Any host that can talk to the app can make it sign, generate a
  new key over the old one, or reset it.
- **Key material is unencrypted in the app's flash**: the 32-byte seed, the table of kept leaves
  and the caches. The app never reads the device's own recovery phrase.
- **The test build** (`leanSPHINCS TEST`, home screen "TEST MODE") lets the host choose the seed and
  the signing randomness and overwrite the used-leaf state. That is what makes the known-answer
  tests and the worst-case measurement possible, and it removes every security property. It never
  makes a key from the device's random generator, so every key in it has a seed the host knows.
  **Never put a key that matters in it.**
- **The device-mode build** (`leanSPHINCS PoC`, the default) takes its randomness from the device's
  generator (`cx_rng_no_throw`) and, for the seed, draws 32 bytes from it at key generation and
  stores them in the app's flash. The specification leaves the seed source open (SPEC.md section
  9): this is a placeholder, not a decision. **Such a key has no backup: it cannot be restored from
  the recovery phrase, and deleting or updating the app is expected to lose it** (not tested on a
  device: M5). Funds at an address controlled only by such a key would be lost with it.
- A device-mode build returns no signing statistics and takes no step budget from the host, but
  **the host can still time it**: the duration of a signature tells the host how many grind
  attempts it took (SPEC.md 4.7). Nothing of that is visible in the signature.
- A key made by one build is not loaded by the other (the header records the build mode).
- The screen freezes during each slice of work (about 2 s modelled). What a reinstall or an OS
  update does to the key and the state is measurement M5.

## What is in the box

| path | what |
|---|---|
| `ledger-app/src/crypto/ls_*.{h,c}` | the scheme's core (hashes, WOTS+C, FORS, Merkle, verifier) |
| `ledger-app/src/crypto/ls_dev.{h,c}` | the device signer, no SDK dependency: seed', kept set, surrogates, caches, key generation and signing in slices, state, leaf tags, fault checks, test mode |
| `dist/` | the built apps (test and device mode, layouts 3 and 2), `SHA256SUMS`, `BUILD-INFO.txt` (`scripts/build-dist.sh`) |
| `ledger-app/src/main.c`, `bench_fast.c`, `bench_perm.c` | the app: APDUs, NVM, benchmarks (BENCH: plain computation only; a device-mode build has modes 0 to 17, the test build also 18 to 20 and 32) |
| `SAFETY.md` | what was removed after the incident of 2026-11-11, what BENCH still contains, the withdrawn binaries' hashes |
| `ledger-app/src/crypto/keccak*.{c,S}` | the base app's Keccak-f[1600] (hand-written Thumb-2) |
| `host/leansphincs_ref.py`, `vectors/leansphincs-p99r/` | the Python reference and its known answers |
| `host/poc_app.py`, `host/poc_bench.py`, `host/poc_bench_perm.py`, `host/session_summary.py` | the host side of the APDUs; the device measurements M0 to M5; BENCH 32 by itself (the permutation, state on the stack or in a global); the summary of a session |
| `scripts/device-session.sh`, `DEVICE-SESSION.md` | a measurement session on the device, step by step, stopping at the first error |
| `results/` | the device results (`results/README.md`: which build, what it showed) |
| `tests/native/ls_dev_check.sh` | the library against the vectors on this machine (also under sanitizers and as Thumb-2 under qemu) |
| `tests/emu/speculos_poc.sh`, `speculos_device.sh`, `speculos_bench.sh`, `speculos_perm.sh`, `run_app.py`, `run_app_perm.py` | the test build and the device-mode build under Speculos; the measurement script's logic under Speculos; instruction counts under Unicorn |
| `tests/review/run.sh` | the two reviews' attacks as regression tests (each must be refused) |
| `scripts/build-dist.sh`, `build-rootless.sh`, `elf-budget.py`, `stack-estimate.py` | both apps into `dist/`; one build without Docker; the flash and RAM budget; the stack estimate |

## Build

```sh
export https_proxy=http://127.0.0.1:18080 http_proxy=http://127.0.0.1:18080   # only where the network needs it
scripts/build-dist.sh      # the apps -> dist/leansphincs-poc-{test,device}-layout{3,2}.{apdu,elf}, dist/SHA256SUMS,
                           # dist/budget-*.txt (flash, NVM pages, globals, stack estimate), dist/BUILD-INFO.txt
```

That is the only build to run before loading. It works without Docker (user namespaces; the first
run downloads the pinned builder image and SDK, then the Python environment `env/venv` used for the
budget lines is made by `scripts/emu-rootless.sh`, next section). `scripts/load.sh` takes its files
from `dist/` only, never from `ledger-app/build/`, which holds whatever was built last.

Other builds exist for the tests and are **not for loading**: `scripts/build-rootless.sh` builds
one variant into `ledger-app/build/nanos2/bin/app.{elf,apdu}` according to the environment
(`LS_TEST_MODE=1`, `LS_NEVER_REUSE=1`, `LS_DEV_LAYOUT=2` or `1`; default: device mode, layout 3), and
`scripts/build.sh` does the same with Docker. If you run one of them, run `scripts/build-dist.sh`
again before `scripts/load.sh` so that `dist/` and its hashes are what you load.

## Check it without a device

In this order (the second line creates `env/venv` and `env/arch`, which later lines use):

```sh
scripts/build-dist.sh            # the apps
scripts/emu-rootless.sh          # the Keccak assembly under Unicorn, then the native checks (creates env/venv)
tests/native/ls_dev_check.sh     # library vs vectors: key, signatures, tags, state page, power cuts, faults; sanitizers; Thumb-2 under qemu (2 min)
tests/review/run.sh              # the reviews' attacks: each must print PASS (refused)
tests/emu/speculos_poc.sh        # the test build (layout 3; vectors_layout3.json) under Speculos vs vectors, over emulator restarts; zeroed state page; foreign key
tests/emu/speculos_device.sh     # the device-mode build under Speculos, its signatures under the Rust and EVM verifiers
tests/emu/speculos_bench.sh      # the logic of host/poc_bench.py under Speculos, incl. a kill during a slice (its times mean nothing)
tests/emu/speculos_perm.sh       # BENCH 32 answers; every removed mode (33 to 63, v3's 33 to 35 included) is refused; the device-mode build has modes 0 to 17 only
tests/emu/speculos_caps.sh       # the caps on one APDU: a BENCH count (every mode, both builds) or a step budget above the cap answers B008
(cd tests/emu && ../../env/venv/bin/python run_app.py)   # the signer of the test build under Unicorn: instructions per permutation, a modelled rate
tests/emu/device_session_rehearsal.sh   # scripts/device-session.sh end to end under Speculos (every question answered ok)
```

## Load on a Nano S Plus

Needs a Nano S Plus on firmware 1.6.x (the SDK this builds with; `scripts/load.sh` refuses
anything else), unlocked, on the dashboard, and a Python environment with the host packages. On
Linux the user also needs access to the Ledger's USB HID interface (Ledger's udev rules).

```sh
python3 -m venv .venv && .venv/bin/pip install -r host/requirements.txt
scripts/load.sh test      # for the measurements: dist/leansphincs-poc-test-layout3.apdu, opens "leanSPHINCS TEST"
scripts/load.sh device    # otherwise:            dist/leansphincs-poc-device-layout3.apdu, opens "leanSPHINCS PoC"
```

`load.sh` without an argument does nothing but say so: there is no default, so that the wrong
build is never loaded by habit. It refuses any file whose SHA-256 is not both in `dist/SHA256SUMS`
and in `scripts/APPROVED-APDU-SHA256` (and every known earlier build by hash), prints the warning,
asks whether the device holds only a throwaway recovery phrase (**type the word `yes`** and press
Enter; `ok` also works, in any case; anything else loads nothing, exit status 3), and prints the
SHA-256 of the file it sends; compare it with the table at the top. Follow the numbered procedure of `SAFETY.md` for the first load: which
commands in which order, what a normal run looks like, what to do at the first abnormal sign. Accept both prompts on the device (allow the unsafe manager, confirm the
install). The app carries 221 KB of zeroed storage, so the install takes longer than a usual
app's. The two apps have different names: both can be installed side by side, each with its own
storage. `scripts/load.sh` loaded the 0.2.2 builds on 2026-11-12 (`results/session-0.2.2/`); it has not been run with the
0.3.0 files (no device here). Remove the apps afterwards:

```sh
.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS TEST"
.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS PoC"
```

## Run the measurements

With the **test build** loaded and open (`scripts/load.sh test`; the script refuses the other one):

```sh
.venv/bin/python host/poc_bench.py            # M0 M2 M4 M3 M5(before) M1 -> results/poc-nanosp-layout3.json
```

or the scripted session, which loads, asks before each step and stops at the first error:
`scripts/device-session.sh` (`DEVICE-SESSION.md`).

What you have to do, in this order (first load: follow `SAFETY.md`'s procedure, which runs the
measurements one by one, smallest first):

1. **M4, key generation, runs to its end without asking for anything** (about 50 APDUs of 2 s).
   **The power-cut test is opt-in**: `.venv/bin/python host/poc_bench.py --only M4 --power-cut`.
   **Warning: an unexpected reset is what the device's protection mode is reported to count**
   ("consecutive crashes or unexpected resets"; one public report counts three resets, after which
   the device resets itself to factory state; whether a deliberate power cut during an app's
   computation counts is not known). Only on a device with a throwaway recovery phrase, at most
   one cut per session, and wait for a normal boot before anything else. With `--power-cut`, after
   12 slices the script prints `CUT POWER NOW` and keeps the device working; pull the USB cable
   while the slice lines are still printing. The result file is saved after every answered slice.
   The script notices the dead link and asks you to replug, unlock, reopen `leanSPHINCS TEST` and
   press Enter; it then reads the checkpoint the app kept, finishes the key generation and checks
   the public key. If the script itself has ended, run `.venv/bin/python host/poc_bench.py --only
   M4 --m4-phase resume`, then `--only M3,M5,M1` for the rest. Do not repeat the cut "a few times"
   as an earlier version of this README suggested.
2. Wait for M3 (50 signatures) and M1 (probes of 1, 2, 4, 8, 16 and 32 s). **One APDU of 64 s was
   proven once on 2026-11-11 (`results/poc-nanosp.json`) and is no longer probed**: the app refuses
   more than 250,000 permutations in one APDU (`B008`) and the script refuses `--m1-max-s` above
   32. At the modelled rate the whole run is about a quarter of an hour: 1.7 min of key
   generation, 50 signatures of 12 to 14 s on average, one minute of M1 probes, the rest short
   [modelled, not measured].
3. **M5, the reinstall, last.** The script records the key and the state as its final action and
   then prints the M5 instructions. Do exactly this, with nothing in between:

```sh
scripts/load.sh test                                         # reinstall the SAME build; send the app nothing before this
.venv/bin/python host/poc_bench.py --only M5 --m5 after      # writes the verdict into the same file
```

No measurement cuts power during a **signature**, and this README no longer suggests doing it by
hand: a cut is an unexpected reset (see the warning above). If you decide to test it anyway, it is
the same opt-in risk as `--power-cut`: throwaway recovery phrase, one cut per session (start
`host/poc_bench.py --only M3 --sigs 20`, pull the cable once, replug, reopen, run `--only M5 --m5
before` and look at `state_ok` and the count: the count may have grown by one, a "state
inconsistent" (`state_ok` false) is the torn state page this cannot rule out here).

| | what it measures | where in the JSON |
|---|---|---|
| M0 | microseconds per bare Keccak-f, per F (64-byte hash), per chain step, per H (80-byte hash), per OS Keccak-256; the rate inside real signing, overall and per stage | `M0.*.us_each`, `M0.rate_in_signing_per_second`, `M0.rate_per_stage_per_second` |
| M1 | the longest single APDU that still answers (1, 2, 4, ... s of permutations, up to `--m1-max-s`, default and maximum 32; 64 s was proven once on 2026-11-11 and is no longer probed) | `M1.probes`, `M1.longest_ok_s`, `M1.first_failure_target_s` |
| M2 | milliseconds per NVM write of 1, 512 and 16,384 bytes | `M2.write_*_bytes.ms_each` |
| M3 | `--sigs` signatures (default 50) at 1,023 used leaves (the slowest state that signs), each verified and recomputed by the Python reference | `M3.seconds` (mean, p50, p95, p99, max), `M3.over_32_s`, `M3.over_35_s`, `M3.signatures[]` (seconds per stage, permutations per phase, per-APDU log), `M3.extrapolation` |
| M4 | key generation of the vector key to its end (default: no power cut); with the opt-in `--power-cut`: where the cut fell, what checkpoint the app kept; answered slices, seconds, the public key against the vector | `M4.seconds_total`, `M4.power_cut`, `M4.cut`, `M4.resume`, `M4.under_180_s` |
| M5 | whether the key and the state survive an app reinstall | `M5.before`, `M5.after`, `M5.verdict`, `M5.unchanged_by_M1` |

Reading them against the budgets (`PHASE3-LEDGER.md` section 4):

- **Signing: p99 at most 32 s and P(T > 35 s) at most 10⁻³.** `M3.seconds.p99` and `M3.over_35_s`
  are the direct evidence, but 50 or 200 signatures cannot show a 10⁻³ tail. `M3.extrapolation`
  divides the specification's law of the permutation count (mean 70,103, p99 133,953, p99.9
  171,827 at 1,023 used leaves) by the rate measured inside signing: compare its `p99` with 32 s
  and `permutations_in_35_s` with the law (P(more than 171,827) = 10⁻³).
- **Key generation under 180 s:** `M4.seconds_total` (the answered slices: 578,622 permutations,
  of which 51,639 re-check the stored caches; a slice lost to the cut is done again and adds its
  time once more in reality).
- **The slice size.** The app works in APDUs of about 11,600 permutations (2 s at the reference
  rate). If `M0` shows another rate, or `M1` shows that long APDUs are fine: in the test build the
  budget of a step is a parameter of the step APDUs (`APDU.md`; at most 250,000 permutations, above
  that the app answers `B008`); in the device-mode build it is the
  constant `LS_DEV_SLICE` (the host does not choose it), a rebuild.
- **M5.** `ERASED` means a reinstall cannot cause leaf reuse but loses the key; `SURVIVED` means the
  state travels with the key; `DANGER` (same key, other state) is the case the design must exclude.
- `meta.measured` is true only for a USB run. A file written against Speculos says so in
  `meta.transport` and its times are the emulator's.

M1 is run last because a failed probe may leave the app or the link dead: reopen the app.
`--only M3 --sigs 200` adds signatures later (the file is merged, M3 replaced).

## What has and has not been verified

Verified here, by emulation and on this machine (details and numbers: `notes/ledger-poc/fixes.md`,
`firmware.md` and `fold-0.3.0.md` in the campaign directory); the device results are in `results/`
(`results/README.md`):

- The library reproduces the vector key (public key, kept table, the 163,808-byte cache, the
  permutation count of every phase, each of the 46 tree slices and the 5 re-check slices) and all
  11 vector signatures byte for byte, with the same attempt counts, coin draws, states, tags and
  per-phase counts; it refuses at 1,024 used leaves; key generation interrupted in 16 power-cut
  scenarios, and signing cut into other slices, give the same bytes. The same runs are clean under
  AddressSanitizer and UBSan, and pass compiled for Cortex-M33 Thumb-2 with the assembly Keccak
  under qemu-arm.
- A reused leaf is signed again only with the codeword recorded at its first release: the vectors'
  two faulted reuses (a flipped FORS secret, a skipped least counter) are refused although the
  withheld signatures would verify; a used leaf without a tag is never reused; a signature cut
  between the state write and the tag write leaves such a leaf.
- A state page of zeros, an erased or a torn one is refused; a damaged header root, a damaged cache
  at key generation, a key of the other build mode are refused (native, and the zeroed page and the
  foreign key also through the built apps under Speculos).
- The built apps, under Speculos, do the same through their APDUs, including a key generation
  resumed after an emulator restart and after a kill during a slice, and the state surviving a restart.
- The vector signatures and 21 signatures made by the device-mode build under Speculos (keys from
  the emulator's random generator) verify under leanVM's Rust verifier and the EVM verifier; the
  tampered ones are refused.
- The signer inside the built test app runs correctly when the image is loaded at another address
  than it was linked for (`tests/emu/run_app.py`, under Unicorn); the same run counts
  instructions, from which a device rate is modelled (not measured).

Not verified:

- **These 0.3.0 files on a device.** The same source with v3 in it (0.2.2, layout 3, second
  version) ran on 2026-11-12: key generation and 50 signatures (`results/session-0.2.2/v2-layout3.json`;
  M0, M2 and M1 of that session ran on the v3a build of the same source); no power cut, and not
  the device-mode build's random generator. Speculos
  replaces the OS: its NVM writes are host memory copies and cannot tear; a kill of the emulator
  falls between two NVM writes or inside the computation, never inside a page write.
- The install of the 0.3.0 files on a device.
- A power cut in the middle of one NVM page write. Every stored page that matters now carries a
  check (checkpoint: check word; state page: magic and check word; caches: re-check before the key
  is usable, root check at load; tags: any damage refuses), so a torn page is refused rather than
  trusted, but a torn **state** page then makes the key unusable. How likely that is on the device
  is what the opt-in power-cut test (`host/poc_bench.py --power-cut`: read its warning first) is for.
- A rollback of the state page to an older content (physical access) is not detected.
- The stack depth is an estimate from frame sizes (3,888 bytes for the device-mode build, 3,952
  for the test build, of 30,340) and an emulated high-water mark under Speculos that equals it
  (`tests/emu/speculos_stack.py`); the real OS's interrupt frames are not in either.
- Side channels and fault injection beyond the modelled single faults: the code is not
  constant-time, the hand-written Keccak has no countermeasure, and the host can time the device.
- The device-mode seed source, the user interface (no confirmation of anything) and any production
  concern.
