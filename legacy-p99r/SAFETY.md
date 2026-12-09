# Safety note (2026-11-11, corrected after the independent device-safety review; updated 2026-11-12 for app 0.3.0)

**The rule. Any crash of an unsigned app may wipe the device. Use a device set up with a
throwaway recovery phrase for every run, and restore the real phrase only afterwards** (after
deleting the app). A factory reset also erases what is not derived from the phrase: passkeys /
FIDO2 resident keys, the Passwords app's entries, other apps' settings. Do not use a device that
carries such data. The loading procedure is at the end of this note.

**Three rules for every session** (the procedure below and `DEVICE-SESSION.md` spell them out):

1. **Throwaway phrase only.** `scripts/load.sh` asks "Does this device hold ONLY a throwaway
   recovery phrase?". **The word that loads is `yes`** (`ok` is accepted too; upper or lower case,
   spaces ignored). Anything else, or no answer, loads nothing and sends nothing to the device
   (exit status 3). On 2026-11-12 the load prompt refused an answer other than `yes` once and
   stopped the session (its other questions want `ok`); the prompt now names the word it wants
   and takes either.
2. **No power cuts** while the app works. Nothing asks for one unless you opt in
   (`host/poc_bench.py --power-cut`); `scripts/device-session.sh` never does.
3. **Stop at the first abnormal sign** (below): send nothing more, do not retry, unplug, report.
   `scripts/device-session.sh` asks before each step; **the word that goes on is `ok`** (`yes` is
   accepted too); anything else stops the session.

## Version 0.3.0 (this tree, 2026-11-12): the binaries to load

0.3.0 is the configuration that ran on the device on 2026-11-12 as app 0.2.2 (`results/session-0.2.2/`,
`DEVICE-SESSION.md`): **secret layout 3** (now the default of both builds) with **the second version
of the permutation** (`KECCAK_PERM=2`), all the safety fixes and caps of 0.2.1, the session scripts
that stop at the first error, **minus the keccak-v3 permutation** that 0.2.2 also carried (v3a was
slower on the device, 167.0 against 162.5 us a permutation; `keccak_v3_*`, `KECCAK_PERM` 3 / 4 and
BENCH 33 to 35 are gone; the caps are the second version's again, the 0.2.1 table). Details:
`notes/ledger-poc/fold-0.3.0.md`.

**The only binaries `scripts/load.sh` sends** (`dist/`, built 2026-11-12, app version 0.3.0; built
four times, identical; `dist/SHA256SUMS` and `scripts/APPROVED-APDU-SHA256`). `scripts/load.sh` is
an **allow-list**: it sends a file only if its hash is in **both** lists, under its own name;
everything else is refused before the device is touched.

| file | load with | SHA-256 |
|---|---|---|
| `leansphincs-poc-test-layout3.apdu` (the measurements; load this one first) | `scripts/load.sh test` | `87038fa052e20a833f72e29b5935279c967285f4c478f276ea9e57ba6822aead` |
| `leansphincs-poc-test-layout3.elf` | | `42bfc3392fac602b75859ee5a3073338e6715cbadfb1e587a6096a1c0aaa8333` |
| `leansphincs-poc-device-layout3.apdu` (the signer, device mode) | `scripts/load.sh device` | `22b089a5769211419c2ad256a980eb11728c12e2fc6b509ba0f52d47c1fb6bd3` |
| `leansphincs-poc-device-layout3.elf` | | `45003ec99cfd003cb9c2a5c72ce39efb9207be8fc06726d6bb49a4580038542f` |

**What proved them.** (1) The device session of 2026-11-12 ran the same source with v3 in it: the
0.2.2 layout-3 test build with the second version (`b207386b...` `.apdu`) generated a key (90.8 s)
and made 50 signatures (11.29 s mean, every one verified), and the v3a build of the same source
ran M0 (every BENCH row), M2, M4, M3 and M1 up to 31.9 s, without incident. (2) The 0.3.0 ELFs were
re-verified here (`data/phase3/fold-0.3.0/`): against the device-proven 0.2.2 v2 test ELF
(`6f9c3ba5...` `.elf`) **no instruction form, mnemonic, system instruction or indirect branch it
does not have** (the reviewer's `scan_elf.py` / `compare_scan.py` and the operand-form scan; the
two "forms" a device build lists are the bytes of the `LS_TAG` string, not code), one executable
segment, no function outside it, no RAM address in literals or branch targets; function by
function the test build equals the proven one minus the v3 and probe functions, with
`bench_perm` (modes 33 to 35 gone) and `bench_count_max` (the second version's table) back to
0.2.1 and the version bytes 0.3.0. A Speculos APDU fuzz of about 300,000 APDUs per build, the
whole app under Unicorn with exact memory windows (about 125,000 APDUs per build), the native
ASan + UBSan replay of the fuzz logs, the shaped kept tables and the alignment watches found
nothing; every test suite passes (`notes/ledger-poc/fold-0.3.0.md`). **These 0.3.0 files have not
themselves run on a device.**

**Built, tested, NOT approved** (refused by `load.sh`): the layout-2 builds of 0.3.0,
`leansphincs-poc-test-layout2.apdu` `d39458df4be9041c3e1c7b25e6ec803af373f7bcd7e73daeeb6cc7fc1db7ef7b`
(`.elf` `eba77a8adc4d30562ed6d56f562509e99ab38f7dab660fc06c2f975b8d68210f`) and
`leansphincs-poc-device-layout2.apdu` `7d2a850f268329622281adf23fae7d112f9857d0fb194d5196d5b94fcb6eb3c9`
(`.elf` `e283f5d39791465ec7769b4c9c1b1b1461f29ba30701fbe86e96e2e1bb5cd04f`). They passed the same
checks; nobody has decided to load them.

**Every earlier build is refused** (none is in the approved list; the uncapped ones also by hash):

| build | `.apdu` SHA-256 | why not |
|---|---|---|
| 0.2.2 test layout 3, second version (the device session's part B) | `b207386b5e34a17418ac85a923fd2776f82ed979bc65943ee187db2b95723899` | superseded by 0.3.0 (the same minus v3) |
| 0.2.2 test layout 3, v3a (part A) | `2114076df51995c4e3087aae11b1f73fdae8f67c78bc13e03d9781655ee816c9` | v3 removed; caps priced for v3 |
| 0.2.2 device layout 3 / layout 3 v3a / test / device | `d4deae6c...`, `cbf192d2...`, `4ed3db5f...`, `db39eee4...` | never approved |
| 0.2.1 (eight builds of 2026-11-11 19:07, table below) | `aa81f856...`, `8892423c...`, `0b2440e2...`, `334d33ad...` | superseded; never ran on a device |
| 0.2.0 of 17:55 and ledger-poc's own 0.1 / 0.2.0 `dist/` (commit `a9fb743`) | `fab582ab...`, `b8f3b9de...`, `2ea601f0...`, `59dd9de6...`; `865d9891...` (test), `085fc90c...` (device) | **no caps**: refused by hash in `scripts/load.sh` even if listed |
| the withdrawn builds of 15:28 (mode 48) | table below | the incident |

**Device-mode builds** have BENCH 0 to 17 only; **test builds** 0 to 20 and 32 (`APDU.md`).

The rest of this note is the history (the incident and the changes of 0.2.0 / 0.2.1, all still in
0.3.0) and the loading procedure, updated for 0.3.0.

---


**Incident.** A test build of this tree (built 2026-11-11 15:28) contained BENCH mode 48, which
copied the Keccak permutation's code into RAM and jumped to it. Sent to a Nano S+ on firmware
1.6.1 (`host/poc_bench_perm.py --ram-exec`), it made the device answer a read error and then reset
itself to factory state: the seed was erased. Modes 32 to 47 and probes 49 to 60 had run twice
before it without incident (`results/poc-perm-nanosp.json`).

**Cause (corrected).** The first version of this note said "most likely the secure element treats
execution from RAM as an attack". The independent review (`notes/ledger-poc/safety-review.md`,
section 1) found the evidence to be broader: **most plausibly the wipe was the operating system's
reaction to an app fault**. The jump into the RAM buffer was an instruction fetch from memory the
app has no execute right on; the processor raised a fault in the app; the OS treats app crashes
and unexpected resets as a security event ("protection mode"), and the device came back in
factory state. **RAM execution was the trigger of that fault, not a rule of its own**: any CPU
fault of an app (a bad pointer, a NULL dereference, execution of data, a stack overflow, a store
outside the app's memory) and repeated unexpected resets belong to the same class. **Ledger has
not confirmed it.** Not known either: whether one fault is enough on a Nano S+ or a counter is
involved; whether a deliberate power cut during an app's computation counts as an unexpected
reset; anything specific to firmware 1.6.1.

The two sources the reviewer fetched (2026-11-11 18:23 CET), quoted as the review recorded them
(they were not fetched again for this note):

- **ledger-secure-sdk issue 1555**, "Disabling protection mode", opened 2026-05-16
  (https://github.com/LedgerHQ/ledger-secure-sdk/issues/1555). A developer whose app "sometimes
  crash[es] and reset[s] the device (even if it works on Speculos)" notices that "every 3 resets
  turn the device into protection mode". The answer of 2026-05-18, from an account GitHub marks as
  a contributor: "there is no custom firmware available that disables the device protection mode.
  This behavior is actually a core security feature inherent to all Ledger hardware devices. It is
  designed to protect the device's critical assets from potential physical or side-channel attacks
  when consecutive crashes or unexpected resets occur." The developer's follow-up, unanswered: "a
  reset already happens before the device enters protection mode, at which point the main secret
  key has been wiped."
- **Advisory GHSA-376f-cc2v-g94c in LedgerHQ/app-zcash**
  (https://github.com/LedgerHQ/app-zcash/security/advisories/GHSA-376f-cc2v-g94c): one NULL
  pointer dereference in app-side code on a Ledger Stax: "the device rebooted and came back up in
  the out-of-box onboarding flow"; "No PIN was entered anywhere in that window, so this is not the
  three-failed-PIN wipe path"; "I'm reporting the wipe as an observation, not as an explained
  mechanism". An ordinary app memory fault, no RAM execution, device wiped.

**Consequence.** "No execution from RAM" is necessary and far from sufficient. The bar is: no CPU
fault of any kind, under any host input and any stored state, and no pattern of repeated resets.

**Power cuts.** An unexpected reset is exactly what the protection mode is reported to count. The
measurement script's power-cut test (M4) is therefore **opt-in** (`host/poc_bench.py --power-cut`,
off by default, with a warning and a typed confirmation over USB); by default M4 runs the key
generation to its end and asks for no cut. The README no longer suggests cutting power during a
signature. If you opt in: throwaway recovery phrase, at most one cut per session, and wait for a
normal boot before anything else.

**Removed from the firmware, the host scripts, the tests and the documents**

- BENCH mode 48: the RAM code buffer, the copy, the call through a pointer into data, its
  assembly source (`keccakf_var_ram`), the host flag `--ram-exec` and its row.
- Every other experimental permutation mode: 33 to 35 (unrolled), 37 to 41 (aligned loop heads),
  42 (XKCP), 43 (Adomnicai), 45 (round constants read from flash); the state placements P2 = 2 to
  7 (other alignments; a stack pointer moved with `alloca`); the cycle-model probes 49 to 60.
  Files: `ledger-app/src/crypto/keccak_variants_*.S`, `scripts/import_keccak_variants.py`,
  `scripts/keccak_variants_src/`, `tests/emu/variants_check.sh`, `tests/emu/run_variants.py`, the
  variant generators of `scripts/gen_asm.py`.
- BENCH modes 18 to 20 from **device-mode** builds (they stay in the test build).

No build of this tree contains a path that executes from RAM, from the stack or from NVM data.

**Added at 17:55**: `ls_store_read` / `ls_store_write` (`main.c`) refuse any range outside the
signer's storage, so an offset bug cannot become an `nvm_write` at another flash address.

**Added at 19:07 (version 0.2.1), the changes the independent safety review required or
recommended** (`notes/ledger-poc/safety-review.md`, `notes/ledger-poc/safety-fixes.md`):

1. **Step budget cap** (test build, `main.c`): a KEYGEN or SIGN step takes a budget of at most
   250,000 permutations (about 45 s at the measured rate); a larger one is **refused with `B008`**
   and nothing is done. One APDU of 64 s is the longest that ever ran on a device.
2. **BENCH count cap** (both builds, `main.c`): per mode, the largest count that keeps one APDU
   under about 45 s at the measured costs; BENCH 4 (NVM writes) at most 64 writes of one page or
   8 writes of 16 KB. Above the cap: **`B008`**, before any work (`APDU.md` has the table).
3. **The tree walk's stack is bounded** (`ls_dev.c`): every push checks the capacity (24 entries
   in key generation, 12 in a signature's path node). With a damaged kept table in flash the walk
   used to write past the 12-entry array (the reviewer made the test ELF read through a corrupted
   pointer, jump to a garbage address and store past the end of RAM); now the signer answers
   FAULT (`B003`), releases nothing and never indexes out of bounds.
4. `keccak_wipe`: the compiler refuses any call whose word count is not a constant non-zero
   multiple of 3 (the assembly routine would otherwise run on through memory).
5. The storage guard's zero fill on a refused read is bounded to one page.
6. `scripts/load.sh` (and `leanvm-pow/ledger/load.sh`): an allow-list, below.
7. `host/poc_bench.py`: M1's longest probe is 32 s; the power-cut test is opt-in (`--power-cut`).

**What BENCH still contains** (all of it plain computation over the app's own data; `APDU.md`)

| modes | build | what | ran on a Nano S+ |
|---|---|---|---|
| 0 to 17 | device and test | the reviewed app's modes: permutations, the hash paths, NVM writes into the app's own scratch pages through `nvm_write`, the OS's Keccak through the SDK | yes (2026-11-11, `results/poc-nanosp.json`; 2026-11-12, `results/session-0.2.2/v3a-layout3.json`) |
| 18 to 20 | test only | PRF8, FORS trees and WOTS+C keys per secret layout: the signer's own loops | yes (2026-11-12, M0 of the 0.2.2 session) |
| 32, P2 = 0 or 1 | test only | the signer's permutation, the state on the stack or in an aligned global | yes (2026-11-12, the 0.2.2 session; before that as rows of the withdrawn build) |

Modes 33 to 35 of 0.2.2 (keccak-v3: a permutation by number, the build's switches, timing probes) ran on the device on 2026-11-12 and were removed in 0.3.0 with v3; every mode from 33 to 63 now answers `6A86`.

**Superseded, do not load: the 0.2.1 builds** (built 2026-11-11 19:07 in `data/phase3/keccak-opt2/tree`; approved that day, never run on a device; since 0.3.0 no longer in `scripts/APPROVED-APDU-SHA256`, so `load.sh` refuses them).

| file | SHA-256 |
|---|---|
| `leansphincs-poc-test.apdu` (layout 2: load this one first) | `aa81f85615997ce2a678bb83c4c349a04261e5791a0db910558c8157ee47d4ab` |
| `leansphincs-poc-test.elf` | `a418391c83bd85880055618966f18ddab0e7f452c270319ed936f0204ccf1d6e` |
| `leansphincs-poc-device.apdu` | `8892423cd5cbd3e2589300a541bfcc8f752407505e79655fde060efe1b1adef1` |
| `leansphincs-poc-device.elf` | `db54e5178f85d38c810b42003e190599bb1a7a281194fc78edf8ea7575221bd0` |
| `leansphincs-poc-test-layout3.apdu` | `0b2440e2b13b9d5553502f2f4a720233060f9effd01bd6320a70b7f790622d1e` |
| `leansphincs-poc-test-layout3.elf` | `f515acd16acdf30122fbc1bac8262519c41d77b5039c0369d51ec4226096a8bd` |
| `leansphincs-poc-device-layout3.apdu` | `334d33ad3bda1a85bff40cb40c3eade79a2cfd96533b9bbece77fc5d494da4b4` |
| `leansphincs-poc-device-layout3.elf` | `1645c22587160f5ce2791050f10999935aa0d11ec4a65c91a7e07ceb3a5147f7` |

**Superseded, do not load** (the builds of 17:55, version 0.2.0: reviewed, no mode 48, but without
the caps and the walk-stack check; `load.sh` refuses them: not in the approved list, and by hash). `.apdu`
hashes: test `fab582abfff4341dc63289efb8bc983492508d6cfb2d691732e04a79fc09f919`, device
`b8f3b9de022dc62d9d84a96b6465ccb2836bae653cafef025ec257f6ffd6d922`, test layout 3
`2ea601f00647f93d5407947c4d90a08eff384a65f84a6ae2e6d302da915c9847`, device layout 3
`59dd9de642ef67ad5508916d73c7bb0644ddc6919a122f7b5c236fadf0a15f06`. The same holds for the
device-measured app of 2026-11-11 (`ledger-poc` commit `a9fb743`, `dist/leansphincs-poc-{test,device}.apdu`
`865d9891...` / `085fc90c...`: it has no caps either; its host scripts kept the counts small).

**Withdrawn, never load** (the builds of 2026-11-11 15:28; `scripts/load.sh` also refuses the
`.apdu` files by hash). The two test builds contain mode 48; the two device-mode builds did not,
but are withdrawn with them.

| file | SHA-256 |
|---|---|
| `leansphincs-poc-test.apdu` | `83a70c61df4e9e681da4617631b461bc393529c7baa41571c2c0f95408229715` |
| `leansphincs-poc-test.elf` | `f23854b48e047e6cbbc03e1834f00c2abe97ee087c7ba78342063e59e90bb2fa` |
| `leansphincs-poc-test-layout3.apdu` | `79ec1d57bf619165ccc84a510aef8e7a00e8b164cf93ee5fd948da5a5b397bae` |
| `leansphincs-poc-test-layout3.elf` | `bb265754a716977b8d7dd7857770710c047d5de26e89de619b6c2adeb86a5f10` |
| `leansphincs-poc-device.apdu` | `21a9936424ed4c549fdcebc5c38d50aca9fe4972c2d559a507a4c07196ce7093` |
| `leansphincs-poc-device.elf` | `78a1d6525f778f3d9f7b8ba8a0f6b043558d81647de3814794bc16de20879eb3` |
| `leansphincs-poc-device-layout3.apdu` | `238154cb56c26139d157e093a55a8e16b08577bdc245179c4642d5f616f8ab28` |
| `leansphincs-poc-device-layout3.elf` | `ff8113f5a4831bd421fb32a05cd1c280a55bbc30e64b9af7a59468a8827f8253` |

Also withdrawn: the sub-agent's test build of the same day with mode 48 (`test.apdu`
`1cc425042a26bff48deef088695c0b443398eb8f17a2d06440064bea9a47891b`, `test.elf`
`da7e9adddc98c92df931ee029964b8dbf64787c59b1682a31057811044755167`; no longer on this disk), and the
patch `keccak-opt2.patch.WITHDRAWN-contains-mode48` next to this tree, which would put the source
of mode 48 back (kept, clearly named; do not apply it). The last linked image that contained the
mode-48 code, an emulator ELF that could not be loaded on a device
(`data/phase3/keccak-opt2/work/d3/tree/tests/emu/build/emu_variants.elf`), was deleted on
2026-11-11 with this rebuild. Three object files and the source of mode 48 remain in that work
directory (`data/phase3/keccak-opt2/work/d3/tree`, the sub-agent's tree, marked by
`work/d3/DO-NOT-LOAD.txt`): nothing there can be loaded on a device as it is; never build from it.

## Loading procedure (first load of the 0.3.0 builds)

The same steps, scripted, with a typed `ok` between them: `scripts/device-session.sh` (`DEVICE-SESSION.md`).

**Before anything**

1. **The device must hold nothing you cannot lose.** It is in factory state now: set it up as a
   *new* device with a fresh **throwaway recovery phrase** and a PIN, and do every experiment on
   that. Restore the real phrase only after the last experiment, after deleting both apps. Do not
   use a device that carries passkeys / FIDO2 resident keys, Passwords-app entries or other data a
   factory reset would destroy.
2. **Remove the old app and the old files.** On the device dashboard: if `leanSPHINCS TEST` or
   `leanSPHINCS PoC` is still listed, delete it:
   `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS TEST"`
   (and `"leanSPHINCS PoC"`). On the host: work only from this tree; delete or rename every other
   checkout and every `host/poc_bench_perm.py` that knows `--ram-exec`.
3. **Check the files.** `cd dist && sha256sum -c SHA256SUMS` must print eight `OK`. The test
   build's `.apdu` is `87038fa052e20a833f72e29b5935279c967285f4c478f276ea9e57ba6822aead`.
4. Device settings: auto-lock off or long (a locked device answers `5515`, harmless, but it stops
   the scripts). Plug the device directly into the computer, no hub. Close Ledger Live and
   anything else that talks to the device.

**Loading and first contact** (one build only: the test build, layout 3)

5. `scripts/load.sh test`. It refuses anything that is not an approved build, prints the warning
   and asks whether the device holds only a throwaway recovery phrase: **type the word `yes` and
   press Enter** (`ok` also works). Check the hash it prints (`87038fa0...aead`). Accept the two prompts on the device. Normal: the install
   takes longer than a usual app (221 KB of storage), the script ends with `leanSPHINCS TEST is
   open`, the screen shows the app name with "TEST MODE / unsigned PoC".
6. First APDUs, by hand, before any script. `cd host && ../.venv/bin/python`, then:

   ```python
   from ledger_hid import Ledger; from poc_app import PocApp
   app = PocApp(Ledger())
   app.info()                    # 'version': '0.3.0', 'test_mode': True, 'key_status': 0, secret_layout 3
   [app.nop() for _ in range(10)]
   app.bench(0, 100)
   app.bench(32, 100, 0); app.bench(32, 100, 1)
   ```

   Each answers within a second. If `version` is not `0.3.0`, stop: it is not this build. These
   are the paths that already ran on the device. Stop here if anything is abnormal.
7. Then the new signer code, smallest step first, in the same Python prompt:

   ```python
   import json; k = json.load(open("../vectors/leansphincs-p99r/vectors_layout3.json"))["key"]
   app.keygen_begin(bytes.fromhex(k["seed"]), k["epoch"])   # one APDU, about 2 s; 'more': True
   app.info()                                               # 'keygen_running': True
   app.keygen_step()                                        # one slice, about 2 s
   app.info()
   ```

   Leave the prompt (`exit()`). Only then, one at a time, from the tree's root:
   `.venv/bin/python host/poc_bench.py --only M0`, then `--only M2`, then `--only M4` (key
   generation to its end, **no power cut asked for**: 47 APDUs of about 2 s, 90.8 s on 2026-11-12), then
   `--only M3 --sigs 5`, then `--only M3`, then `--only M5` and its reinstall as the script
   prints, and `--only M1` last (probes of 1 to 32 s).
8. **A normal run**: every APDU answers `9000` (or a documented refusal: `6A86`, `6700`, `6985`,
   `B001`, `B004` to `B008`); the screen is frozen while an APDU computes (2 s per slice; up to
   32 s in M1) and comes back; no Ledger logo, no PIN prompt, no "Booting" screen.

**Never send, never do**

- Any binary other than the two approved `.apdu` (`scripts/APPROVED-APDU-SHA256`);
  never `python -m ledgerblue.runScript` by hand; nothing from another checkout.
- Anything to an app whose INFO says a version other than `0.3.0` (`host/poc_bench.py` refuses it):
  0.1 / 0.2.0 have no caps, 0.2.x builds have other caps. Delete it.
- A BENCH count or a step budget above the caps. The firmware refuses them (`B008`) and
  `host/poc_app.py` does not send them; do not build such APDUs by hand to "see".
- A power cut while the device works, unless you chose the opt-in test (`host/poc_bench.py --only
  M4 --power-cut`): then at most one cut per session, on the throwaway phrase, and wait for a
  normal boot before the next step. Never pull the cable during RESET. Never repeat a cut.
- More than one build installed while you are still qualifying the first: the device-mode build
  only after the test build has completed M0 to M3.
- Wrong PINs: three in a row wipe the device by design.

**At the first abnormal sign** (a USB read error or a timeout where an answer was due; the Ledger
logo or a reboot; a PIN prompt you did not cause; "Booting n%"; a frozen screen that does not come
back after the expected time plus a minute; a status word `6Fxx`, `B002` or `B003`)

9. **Stop. Send nothing more, do not rerun the script, do not reload the app.** Write down the
   last APDU the host printed and what the screen shows.
10. If the screen is frozen: wait one more minute, then unplug once, replug, enter the PIN
    carefully. If it boots to the dashboard, delete the app (`ledgerblue.deleteApp`) before
    anything else and report. Do not try the same command again "to see": the one public count is
    three resets to protection mode.
11. If it shows "Booting n%" or protection mode: leave it plugged in until it finishes; expect a
    reset to factory state.
12. If it comes back in factory state: that is the incident again. Keep the host log; do not load
    any build of this app on a device whose contents matter.

**Afterwards**: delete both apps (`ledgerblue.deleteApp`, step 2), then restore the real phrase.

Audit, review, tests and budgets: `notes/ledger-poc/safety-rebuild.md`, `notes/ledger-poc/safety-review.md`,
`notes/ledger-poc/safety-fixes.md`, `notes/ledger-poc/safety-review-combined.md`, `notes/ledger-poc/fold-0.3.0.md`.
