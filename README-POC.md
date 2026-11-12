# leanSPHINCS PoC: a Ledger Nano S Plus signer with a pruned key and device state

A proof-of-concept app that generates a key and signs with the hash-based scheme leanSPHINCS at
the parameter set P99r (`24|fors|a10|k17|w4|T127`: one tree of 2^24 one-time keys, 4,420-byte
signatures, 32-byte public key). The device keeps only 2^11 secret leaves of the tree, remembers
which of them it has used in a 256-byte bitmap in flash, records for each used leaf what its
one-time key signed (an 8-byte tag), and refuses to sign after 1,024.
The exact signer is `SPEC.md`; the APDUs are `APDU.md`; this file is how to build, load,
measure and read the results.

**Nothing here has run on a device.** The app was built with Ledger's pinned SDK, run under the
Speculos emulator and checked against known-answer vectors. Every device time in this repository's
notes is modelled; the script below is what measures them.

## Which binary to load

`scripts/build-dist.sh` builds two apps with different names and file names. Load by name, with
`scripts/load.sh device` or `scripts/load.sh test`; it checks the file against `dist/SHA256SUMS`.

| you want to | load | app name on the device | SHA-256 of the `.apdu` (the `.elf` next to it) |
|---|---|---|---|
| **run the measurements M0 to M5** (`host/poc_bench.py`) or the known-answer tests | `dist/leansphincs-poc-test.apdu` (`scripts/load.sh test`) | `leanSPHINCS TEST` | `865d98917b1f0709ef3de6573458029d2d148ded9b5fb01198c4c1cdbc709d99` (`dd6ac2b85f53ad39b01983c19bf461fd661e94e18439cdcbc090725ecc86d610`) |
| anything else: try the signer as it is meant to run | `dist/leansphincs-poc-device.apdu` (`scripts/load.sh device`) | `leanSPHINCS PoC` | `085fc90cc5185bbdab64a26cfc3b2eade39d4e0a801eb6e9d07791efd3e70bd4` (`d2860f2ebeca3dbc3ed50ddc9b824547461fccc3e4bb8b1da4b47732e0b6ea40`) |

The measurements need the **test build**: M3 preloads the state to 1,023 used leaves and M4 uses
the vector seed, and only the test build lets the host do that. **The test build must never hold a
key that matters**, and it cannot make one by itself: it refuses to generate a key from the
device's random generator. The device-mode build is the Makefile's default; it accepts nothing
from the host but messages. The hashes above are of the builds made here on 2026-11-11 (after the Keccak speed-up merge;
built twice, identical) with the pinned builder image and SDK (the build was bit-reproducible in the reviewers' rebuild of the
earlier revision; these two files have not been rebuilt on another machine). If your build gives
other hashes, `dist/SHA256SUMS` is what `load.sh` checks; say so with your results.

## Warnings

- **Unsigned research app.** Installing it needs the device's "unsafe manager" prompt. Use a
  device that holds nothing of value, and keep its recovery phrase: the base project's author
  once had to wipe a Nano S Plus after a bug in hand-written assembly hung it.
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
| `dist/` | the two built apps and `SHA256SUMS` (`scripts/build-dist.sh`) |
| `ledger-app/src/main.c` | the app: APDUs, NVM, benchmarks |
| `ledger-app/src/crypto/keccak*.{c,S}` | the base app's Keccak-f[1600] (hand-written Thumb-2) |
| `host/leansphincs_ref.py`, `vectors/leansphincs-p99r/` | the Python reference and its known answers |
| `host/poc_app.py`, `host/poc_bench.py` | the host side of the APDUs; the device measurements M0 to M5 |
| `tests/native/ls_dev_check.sh` | the library against the vectors on this machine (also under sanitizers and as Thumb-2 under qemu) |
| `tests/emu/speculos_poc.sh`, `speculos_device.sh`, `speculos_bench.sh`, `run_app.py` | the test build and the device-mode build under Speculos; the measurement script's logic under Speculos; instruction counts under Unicorn |
| `tests/review/run.sh` | the two reviews' attacks as regression tests (each must be refused) |
| `scripts/build-dist.sh`, `build-rootless.sh`, `elf-budget.py`, `stack-estimate.py` | both apps into `dist/`; one build without Docker; the flash and RAM budget; the stack estimate |

## Build

```sh
export https_proxy=http://127.0.0.1:18080 http_proxy=http://127.0.0.1:18080   # only where the network needs it
scripts/build-dist.sh      # both apps -> dist/leansphincs-poc-{device,test}.{apdu,elf}, dist/SHA256SUMS,
                           # dist/budget-{device,test}.txt (flash, NVM pages, globals, stack estimate)
```

That is the only build to run before loading. It works without Docker (user namespaces; the first
run downloads the pinned builder image and SDK, then the Python environment `env/venv` used for the
budget lines is made by `scripts/emu-rootless.sh`, next section). `scripts/load.sh` takes its files
from `dist/` only, never from `ledger-app/build/`, which holds whatever was built last.

Other builds exist for the tests and are **not for loading**: `scripts/build-rootless.sh` builds
one variant into `ledger-app/build/nanos2/bin/app.{elf,apdu}` according to the environment
(`LS_TEST_MODE=1`, `LS_NEVER_REUSE=1`, `LS_DEV_LAYOUT=1`; default: device mode), and
`scripts/build.sh` does the same with Docker. If you run one of them, run `scripts/build-dist.sh`
again before `scripts/load.sh` so that `dist/` and its hashes are what you load.

## Check it without a device

In this order (the second line creates `env/venv` and `env/arch`, which later lines use):

```sh
scripts/build-dist.sh            # the two apps
scripts/emu-rootless.sh          # the Keccak assembly under Unicorn, then the native checks (creates env/venv)
tests/native/ls_dev_check.sh     # library vs vectors: key, signatures, tags, state page, power cuts, faults; sanitizers; Thumb-2 under qemu (2 min)
tests/review/run.sh              # the reviews' attacks: each must print PASS (refused)
tests/emu/speculos_poc.sh        # the test build under Speculos vs vectors, over emulator restarts; zeroed state page; foreign key
tests/emu/speculos_device.sh     # the device-mode build under Speculos, its signatures under the Rust and EVM verifiers
tests/emu/speculos_bench.sh      # the logic of host/poc_bench.py under Speculos, incl. a kill during a slice (its times mean nothing)
(cd tests/emu && ../../env/venv/bin/python run_app.py)   # the signer of the test build under Unicorn: instructions per permutation, a modelled rate
```

## Load on a Nano S Plus

Needs a Nano S Plus on firmware 1.6.x (the SDK this builds with; `scripts/load.sh` refuses
anything else), unlocked, on the dashboard, and a Python environment with the host packages. On
Linux the user also needs access to the Ledger's USB HID interface (Ledger's udev rules).

```sh
python3 -m venv .venv && .venv/bin/pip install -r host/requirements.txt
scripts/load.sh test      # for the measurements: dist/leansphincs-poc-test.apdu, opens "leanSPHINCS TEST"
scripts/load.sh device    # otherwise:            dist/leansphincs-poc-device.apdu, opens "leanSPHINCS PoC"
```

`load.sh` without an argument does nothing but say so: there is no default, so that the wrong
build is never loaded by habit. It prints the SHA-256 of the file it sends; compare it with the
table at the top. Accept both prompts on the device (allow the unsafe manager, confirm the
install). The app carries 221 KB of zeroed storage, so the install takes longer than a usual
app's. The two apps have different names: both can be installed side by side, each with its own
storage. `scripts/load.sh` has not been run with these apps (no device here). Remove them afterwards:

```sh
.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS TEST"
.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS PoC"
```

## Run the measurements

With the **test build** loaded and open (`scripts/load.sh test`; the script refuses the other one):

```sh
.venv/bin/python host/poc_bench.py            # M0 M2 M4 M3 M5(before) M1 -> results/poc-nanosp.json
```

What you have to do, in this order:

1. **M4, the power cut.** After 12 slices of the key generation the script prints
   `CUT POWER NOW` and keeps the device working. **Pull the USB cable while the slice lines are
   still printing: the cut must fall while the device is computing or writing, not while it is
   idle.** The result file is saved after every answered slice, so nothing is lost. The script
   notices the dead link and asks you to replug, unlock, reopen `leanSPHINCS TEST` and press Enter;
   it then reads the checkpoint the app kept, finishes the key generation and checks the public
   key. If the script itself has ended, run `.venv/bin/python host/poc_bench.py --only M4
   --m4-phase resume`, then `--only M3,M5,M1` for the rest. If you do not cut, the key generation
   simply ends and the file says no cut was made (`M4.power_cut`). One cut tests one instant:
   repeat `--only M4` a few times, cutting at other moments (early, late, during the last slices).
2. Wait for M3 (50 signatures) and M1 (probes up to 64 s). At the modelled rate the whole run is
   about a quarter of an hour: 1.7 min of key generation, 50 signatures of 12 to 14 s on average,
   two minutes of M1 probes, the rest short [modelled, not measured].
3. **M5, the reinstall, last.** The script records the key and the state as its final action and
   then prints the M5 instructions. Do exactly this, with nothing in between:

```sh
scripts/load.sh test                                         # reinstall the SAME build; send the app nothing before this
.venv/bin/python host/poc_bench.py --only M5 --m5 after      # writes the verdict into the same file
```

No measurement cuts power during a **signature**: do it by hand if you can (start
`host/poc_bench.py --only M3 --sigs 20`, pull the cable at random moments, replug, reopen, run
`--only M5 --m5 before` and look at `state_ok` and the count: the count may have grown by one, a
"state inconsistent" (`state_ok` false) is the torn state page this cannot rule out here).

| | what it measures | where in the JSON |
|---|---|---|
| M0 | microseconds per bare Keccak-f, per F (64-byte hash), per chain step, per H (80-byte hash), per OS Keccak-256; the rate inside real signing, overall and per stage | `M0.*.us_each`, `M0.rate_in_signing_per_second`, `M0.rate_per_stage_per_second` |
| M1 | the longest single APDU that still answers (1, 2, 4, ... s of permutations, up to `--m1-max-s`, default 64) | `M1.probes`, `M1.longest_ok_s`, `M1.first_failure_target_s` |
| M2 | milliseconds per NVM write of 1, 512 and 16,384 bytes | `M2.write_*_bytes.ms_each` |
| M3 | `--sigs` signatures (default 50) at 1,023 used leaves (the slowest state that signs), each verified and recomputed by the Python reference | `M3.seconds` (mean, p50, p95, p99, max), `M3.over_32_s`, `M3.over_35_s`, `M3.signatures[]` (seconds per stage, permutations per phase, per-APDU log), `M3.extrapolation` |
| M4 | key generation of the vector key with a power cut during the work: answered slices, seconds, where the cut fell, what checkpoint the app kept, the public key against the vector | `M4.seconds_total`, `M4.power_cut`, `M4.cut`, `M4.resume`, `M4.under_180_s` |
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
  budget of a step is a parameter of the step APDUs (`APDU.md`); in the device-mode build it is the
  constant `LS_DEV_SLICE` (the host does not choose it), a rebuild.
- **M5.** `ERASED` means a reinstall cannot cause leaf reuse but loses the key; `SURVIVED` means the
  state travels with the key; `DANGER` (same key, other state) is the case the design must exclude.
- `meta.measured` is true only for a USB run. A file written against Speculos says so in
  `meta.transport` and its times are the emulator's.

M1 is run last because a failed probe may leave the app or the link dead: reopen the app.
`--only M3 --sigs 200` adds signatures later (the file is merged, M3 replaced).

## What has and has not been verified

Verified here, by emulation and on this machine, never on a device (details and numbers:
`notes/ledger-poc/fixes.md` and `firmware.md` in the campaign directory):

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

- **Anything on a device**: no time, no NVM behaviour, no random generator, no power cut. Speculos
  replaces the OS: its NVM writes are host memory copies and cannot tear; a kill of the emulator
  falls between two NVM writes or inside the computation, never inside a page write.
- The install on a device and `scripts/load.sh` with these apps.
- A power cut in the middle of one NVM page write. Every stored page that matters now carries a
  check (checkpoint: check word; state page: magic and check word; caches: re-check before the key
  is usable, root check at load; tags: any damage refuses), so a torn page is refused rather than
  trusted, but a torn **state** page then makes the key unusable. How likely that is on the device
  is what M4 and a hand-made signing cut are for.
- A rollback of the state page to an older content (physical access) is not detected.
- The stack depth is an estimate from frame sizes (3,888 bytes for the device-mode build, 3,952
  for the test build, of 30,340) and an emulated high-water mark under Speculos that equals it
  (`tests/emu/speculos_stack.py`); the real OS's interrupt frames are not in either.
- Side channels and fault injection beyond the modelled single faults: the code is not
  constant-time, the hand-written Keccak has no countermeasure, and the host can time the device.
- The device-mode seed source, the user interface (no confirmation of anything) and any production
  concern.
