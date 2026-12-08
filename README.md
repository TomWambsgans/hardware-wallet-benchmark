# leanSPHINCS on a Ledger Nano S Plus

A hardware-wallet signer for **leanSPHINCS**, a post-quantum, hash-based signature for Ethereum:
SPHINCS+ (the FIPS 205 layout) with every hash Keccak-256, WOTS+C and FORS one-time keys, 18-byte
hashes and a security proof in Lean 4 (143 bits). This app implements its **final parameter set**,
lean-sphincs commit `3219d4a60eff6f85cf652e95063f60d66f98b703` (`parameters.tex`; reference signer
`evm/gen.py`), on a Ledger Nano S Plus.

**Status: not yet run on a device; the builds are not approved for loading.** Everything below is
checked under emulation (native, Speculos, Unicorn, qemu) against the reference; the device times are
modelled from the permutation rate measured with the earlier PoC. App 0.5.0 adds **fault
countermeasures** (below): they cost about 10 s a signature.

- [`legacy-p99r/`](legacy-p99r/README.md): the device-measured proof of concept at an earlier
  parameter set (P99r: one tree of height 24, 4,420-byte signatures), kept as history: 5,957 Keccak
  permutations per second while signing on a real Nano S Plus, key generation 90.8 s, 11.3 s a signature.
- [`BENCHMARK.md`](BENCHMARK.md): the upstream README. This repository is a fork of
  [TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark).

| | final set |
|---|---|
| structure | FORS under a 3-layer hypertree, heights 22, 6, 6 (top first), h = 34 |
| hash | Th = Keccak-256(P ‖ ADRS ‖ x) truncated to n = 18 bytes; secrets SHAKE256(P ‖ ADRS ‖ SK.seed), 7 per call |
| FORS / WOTS+C | 18 trees of height 9 / 36 chains of 16 (4-bit digits), target sum 340, 4-byte counter |
| sizes | signature 5,826 B, public key 36 B (P ‖ root), message 36 B |
| signer profile | keeps the first 2^9 leaves of the top layer (13 surrogate levels above), rebuilds the two lower trees per signature; lifetime 715,800 signatures (lean-sphincs `scripts/scheme.py` LIMITS[21]) |

App 0.5.0, in `ledger-app/` (the P99r app is in `legacy-p99r/ledger-app/`, its builds in `legacy-p99r/dist/`).
**The builds in `dist/` are NOT approved for loading**: `scripts/APPROVED-SHA256` is
empty on purpose, so `scripts/load.sh` refuses them until the user has reviewed them.

## What it costs on the device

Permutations are exact (emulation of the built app, byte-for-byte equal to the reference). Seconds
are **modelled, not measured**: no device ran this app.

| operation | Keccak-f permutations | at 5,957/s (P99r app, measured) | modelled for this binary |
|---|---|---|---|
| key generation | **284,538** | 47.8 s | 49 to 50 s |
| one signature, expected, under a top leaf that has signed | **165,574** | 27.8 s | 28.7 to 29.4 s |
| one signature, expected, the first under a top leaf | **200,968** | 33.7 s | 34.9 to 35.7 s |
| the same signature without the fault countermeasures | 105,275 (model: 106,023) | 17.7 s | 18.3 to 18.7 s |

- **Per signature, without the countermeasures (105,275)**: randomizer 1, grinding into the kept
  subtree 2^13 = 8,192 expected (one permutation each; the vectors: 138 to 37,417), FORS 19,749,
  WOTS+C counters 3 × 1,719 expected, the two lower trees 70,782, the top one-time key 552,
  verification before release and the counter record 841. The model (`scripts/scheme.py
  sign(9, 16 KiB)`, 106,023 at this commit) counts no verification but a partial rebuild of the top
  subtree, which this app caches whole in flash.
- **What the fault countermeasures add** (next section; `tests/signer/costs.py` measures it):

  | countermeasure | permutations | modelled |
  |---|---|---|
  | the FORS key computed twice | 19,749 | 3.4 to 3.5 s |
  | the bottom tree built twice | 35,391 | 6.1 to 6.3 s |
  | the three counter searches run twice | 5,158 expected | 0.9 s |
  | the top-layer tag: read when the walk ends, compared at release | 2 | 0 |
  | **every signature** | **60,299** | **10.5 to 10.7 s** |
  | the first signature under a top leaf: the middle tree built twice, the tag written | 35,394 more | 6.1 to 6.3 s more |

  A key has 512 top leaves, so 512 of its signatures are "the first under a top leaf": most of a
  key's first 500 signatures (319 expected), 439 of the first 1,000, about 3,500 signatures until
  every top leaf has signed; over the lifetime of 715,800 signatures they are 0.07%.
- **Key generation**: 283,514 for the kept subtree (as before), 1,024 for the 512 empty tag records
  (written and read back).
- **Modelled seconds**: `tests/emu/unicorn_app.py` counts the instructions of the built app under
  Unicorn: 10,637 per permutation in signing, 10,499 in key generation, against 10,089 for the P99r
  app that measured 5,957/s on the device. With the P99r calibration (16.31 to 16.69 ns an
  instruction) that is 5,630 to 5,760 permutations/s. USB and NVM writes are not in the model (one
  signature reads 25 APDUs of 240 bytes; the P99r app measured about 5 ms per APDU and 2.5 ms per
  page write).
- One APDU computes at most about 62,000 permutations at the app's own step (about 11 s; measured
  under Speculos), so a signature is 3 computing APDUs (4 for the first under a top leaf); the test
  build's budget is capped at 230,000 (+ one unit of at most 15,500), about 43 s.
- Tom's page (sphincs.art "144 multi trees") shows 105,152 for signing: its `data.json` has target
  sum 338, the lean-sphincs commit used here has 340 (more WOTS+C counter attempts).

## Fault countermeasures

**Why.** In this signer profile one-time keys sign more than once: a kept top key signs the root of
its middle tree about 1,400 times over the lifetime, a middle key the root of its bottom tree about
22 times, a bottom key its FORS key whenever its leaf is drawn again (2^21 leaves, 715,800
signatures). Each always signs the same value with the same least counter, so it shows one WOTS+C
codeword. **One transient fault** in the value such a key signs (a wrong hash while a lower tree or
the FORS key is rebuilt) or in its counter search (the least counter missed) would make it sign a
second codeword, in a signature that is consistent with itself: it verifies, so verification before
release does not see it. Two codewords under one WOTS+C key are the precondition of a forgery (the
grafting attack on SPHINCS+ signers). App 0.4.0 had only the verification and the comparison of the
top one-time key with its cached leaf.

**What is checked before a signature can be read** (`src/crypto/lsf_dev.h`, each a compile-time
flag `LSF_CM_*`, all on in `dist/`; honest signatures are byte for byte the same with or without):

| a fault in | would make this key sign another codeword | check |
|---|---|---|
| the FORS trees or their key | the bottom key | the 18 FORS trees are rebuilt from secrets derived again, and the FORS key compared (`LSF_CM_DOUBLE_FORS`) |
| the bottom tree | the middle key | the bottom tree is built twice, the roots compared (`LSF_CM_DOUBLE_BOTTOM`) |
| the middle tree | the top key | **a tag in flash** (`LSF_CM_TOP_TAGS`): the first signature under a top leaf records what its key signed (the middle root and the counter, both as the verifier recomputes them from the finished signature); every later signature under that leaf must sign exactly that |
| a counter search, any layer | that layer's key (same value, another counter) | the search is run a second time from 0 and must stop at the same counter with the same digits (`LSF_CM_COUNTER_RECHECK`) |
| the top one-time key | (a signature that does not verify) | compared with the cached leaf, as before |
| anything else in the signature | (a signature that does not verify) | the whole signature is verified, as before |

Each check that passes sets a bit; the signature is released only if it verified **and** every bit
is set. A failed check answers B003 (a damaged record: B002), releases nothing, wipes the signature
buffer and does not advance the counter.

**The tags** (trust on first use, 16 KB of flash). Building all 512 middle trees at key generation
would cost 18 million permutations, so the expected roots are not stored in advance. Instead:

- Key generation writes one **empty record** per kept top leaf (32 pages of 16 records of 32 bytes:
  root, counter, an 8-byte check over kind, root, counter, the leaf and the key, and a kind byte).
  Zeros or 0xFF are not an empty record: an erased page is told from a leaf that has not signed.
- The first signature under a top leaf turns its record into a **tag**, written and read back before
  the counter record and before the signature can be read. A record that is not empty is never
  written again.
- `LSF_CM_DOUBLE_MIDDLE`: at that first signature the middle tree is built twice. This is for
  **availability only**: the tag already limits the top key to one codeword, but without the second
  build a fault at a leaf's first signature would be released (it verifies) and recorded, and that
  leaf would then refuse every honest signature. (`tests/signer/faults.py --no-middle` shows it.)
- A record that fails its check (damaged, torn, erased, or another leaf's record copied over it)
  **refuses that top leaf for good** (B002): messages whose walk lands on it cannot be signed with
  this key. Other top leaves are not affected.
- Power cuts: after the tag write and before the counter write, the tag stays, nothing was released
  and the counter did not move; the message then signs under that tag. A key generation that has
  only begun leaves the stored key's counter and tags untouched (they are cleared and written anew
  in the last unit of key generation), so if the new header is lost the old key comes back whole.

**What this does not cover.**

- **Two faults**: the same wrong value in both computations, or a wrong value together with a
  skipped comparison or a forced check bit. The comparisons are plain (`equal()`, one branch, one
  bit in RAM), not hardened.
- **A persistent fault is not seen by computing twice** (both computations are wrong alike). The
  ones looked at are caught elsewhere: a corrupted seed or P in RAM, or a corrupted Keccak round
  constant (they are copied to RAM), give another top one-time key than the cached leaf, and
  records whose checks fail. This is an argument, not a test.
- **Rollback or rewriting of the flash** (physical access): an older image gives the tags and the
  counter of that time. Not detected, as before.
- **A torn write of a tag page** (a power cut inside one of the 544 page writes of a key's life,
  about 1.4 s in all at 2.5 ms a write): up to 16 records of that page may fail their check, and
  those top leaves then refuse. Availability, not security; not testable under Speculos; a
  production design would keep two copies in different pages. What `nvm_write` guarantees across a
  power loss is a question for Ledger.
- **Key generation is computed once**: a fault there gives a consistent other key, or a cached
  leaf that never matches (that leaf refuses). No second codeword, but it is not detected then.
- **Side channels**: nothing is done (no masking; the host can time the device).
- The fault model is transient faults in computed values. Faults on control flow are covered only
  as far as the bounds at the head of each signing phase and the check bits go.

**How it is tested.** A test-only injector (`LSF_FAULT_HOOK`) flips one bit of a leaf next to the
opened one, so that the faulted tree, its root and the released path stay consistent (the fault
verification cannot see), or skips the least counter once. It is in no build of `dist/`
(`scripts/build.sh` fails if it is; `scripts/load.sh` refuses such a file; INFO's last byte has bit
7 set in such a build). Natively (`tests/signer/faults.py`, also under ASan+UBSan and as Thumb-2
under qemu) and through the APDUs of an emulator-only build under Speculos
(`tests/emu/speculos_faults.sh`): every injected fault is refused with nothing released; with every
countermeasure compiled out the same faults are released as signatures that verify, and one top key
signs two different codewords.

## What the app does

- `src/crypto/lsf.c`: the hashes over the PoC's Keccak core (the second version of the Thumb-2
  permutation, `keccak_permute_from`), one-block hashes through templates of the fixed 40-byte head,
  a fast path for chain steps, WOTS+C, FORS, Merkle trees, the digest, the randomizer walk and the
  verifier.
- `src/crypto/lsf_dev.c`: key generation and signing as resumable state machines over a 52 KB store:
  - two header slots written alternately (seed, P, SK.prf, root, the 13 surrogates, progress; a
    sequence number and a check word), so a torn header write leaves the previous header;
  - the kept subtree (1,023 nodes) in 37 pages of 28 nodes, each with a check word, all checked at
    load: a damaged page means no key;
  - a 32-slot ring of signature-counter records (bound to the key's root, each with a check word);
    the newest valid record counts. The counter is written and read back **before** a signature
    can be read; at 715,800 the app refuses to sign (B001);
  - 512 tag records, one per kept top leaf, in 32 pages (the fault countermeasures above);
  - key generation in units of one page (28 leaves, about 15,500 permutations) with the header
    updated after each: an unplug resumes at the last page. Its last unit clears the counter ring
    and writes the empty tag records, then the header that makes the key usable;
  - signing in units (a run of grinding attempts, a FORS tree, a counter run, a lower-tree leaf, the
    top key, the verification, and the second computations of the fault countermeasures); the top
    one-time key is compared with the cached leaf, and the whole signature is verified before
    release (B003 otherwise; nothing released).
  - 3 KB of stack below each entry point is zeroed at its end.
- `src/main.c`: APDUs INFO (its last byte: the countermeasures compiled in), KEYGEN, GET_PUBKEY,
  SIGN, GET_SIG, GET_STATS (test build), NOP, RESET; no BENCH. Every store access is bounded to the
  store and to one page. Test build "leanSPHINCS final
  TEST": the host gives the seed, the answers carry permutation counts, budgets up to the cap.
  Device build "leanSPHINCS final": seed from the device's random generator, no counts.
- Flash 97 KB of 400 KB (code 44 KB, NVM data 53 KB); RAM 9.0 KB of globals; deepest stack 4,008 of
  31,964 bytes by the static estimate (`dist/budget-*.txt`), 3,944 by the emulated high-water mark
  (the OS's interrupt frames are in neither).
- Flash wear, against 200,000 erase cycles a page (ST33K1M5), counting one erase per page write: a
  counter-ring page is written 715,800 / 32 = 22,400 times over a key's lifetime (11%); a tag page
  17 times per key (once at key generation, once per first signature of its 16 leaves); the header
  and subtree pages only at key generation.

## Build, check, load

```sh
scripts/build.sh                     # dist/leansphincs-final-{test,device}.{apdu,elf}, SHA256SUMS, budget-*.txt
tests/signer/run.sh                  # native (all vectors), ASan+UBSan, LSF_LIFETIME=3, fault injection and its variants, Thumb-2 + assembly Keccak under qemu-arm
tests/emu/speculos_app.sh            # the apps under Speculos: vectors through APDUs, restarts, refusals, device-mode signatures
scripts/build.sh fault && scripts/build.sh   # the emulator's fault-injection build (tests/emu/build/, never dist/), then dist/ again
tests/emu/speculos_faults.sh         # injected faults refused through the APDUs; tags across a restart, a power cut, a damaged record
python3 -I tests/signer/costs.py --cli tests/signer/build/lsf_cli   # permutations by phase, what each countermeasure adds
env/venv-speculos/bin/python tests/emu/speculos_app_stack.py dist/leansphincs-final-test.elf
(cd tests/emu && ../../env/venv/bin/python unicorn_app.py)   # instructions per permutation, modelled seconds
python3 -I tests/signer/evm_check.py env/run/final-*/speculos_app.json   # lean-sphincs' EVM verifier (copy, forge, solc 0.8.33)
python3 -I tests/signer/gen_vectors.py > tests/signer/vectors.json          # regenerate the vectors from tests/signer/ref.py
```

`tests/signer/ref.py` is `evm/gen.py`'s `Scheme` copied verbatim at 3219d4a: the compatibility
oracle. If the scheme changes in lean-sphincs, copy it again and regenerate the vectors.

Loading (only after the user has added the two files' hashes to `scripts/APPROVED-SHA256`):

```sh
scripts/load.sh test                 # "leanSPHINCS final TEST": the measurements, never a real key
scripts/load.sh device               # "leanSPHINCS final"
```

Same allow-list logic, the same single question ("Does this device hold ONLY a throwaway recovery
phrase?", the word that loads is `yes`) and the same exit codes as `legacy-p99r/scripts/load.sh`.

## Device session (for the user)

**legacy-p99r/SAFETY.md applies in full: throwaway recovery phrase only; at the first abnormal sign, stop
(legacy-p99r/SAFETY.md, "At the first abnormal sign").** The P99r app of the same tooling ran on this device
without incident on 2026-11-12; this app has not run on any device.

1. Review, then add the two lines of `dist/SHA256SUMS` for the test build to
   `scripts/APPROVED-SHA256`.
2. `scripts/load.sh test`, accept both prompts on the device, open "leanSPHINCS final TEST".
3. `.venv/bin/python host/bench.py --sigs 20 --again 10` (about 1 minute of key generation in 5
   APDUs of at most about 11 s; then 20 signatures of about 35 s, each the first under its top leaf,
   and the first 10 messages signed again, about 29 s each, the cost of a key in use: about 17
   minutes in all; the screen freezes during each APDU). It refuses a build without every
   countermeasure, checks the public key and the first 4 signatures against the vectors, verifies
   every signature, checks that a message signed again gives the same bytes, and writes
   `results/session-final/final-<time>.json` with the wall-clock per APDU, the permutations by
   phase and the rate.
4. Optional, the resume test: run step 3 again after unplugging during key generation (only between
   two APDUs: the script prints each). INFO then shows the pages done; KEYGEN P1=1 continues.
5. Delete the app: `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS final TEST"`.

The script was rehearsed under Speculos (`--speculos PORT`): key and signatures equal to the vectors,
8 signatures and 5 signed again with the same bytes, counter 13.

## Verified and not verified

Verified here:

- The C signer reproduces the reference byte for byte: 3 keys and 12 signatures
  (`tests/signer/vectors.json`), in one step and in small steps with the device state re-read from
  the store after every key-generation step; natively, under ASan+UBSan, and as Cortex-M33 Thumb-2
  with the assembly Keccak under qemu-arm.
- The built apps under Speculos: the vectors through the APDUs, key generation resumed after an
  emulator restart, the key and the counter after a restart, the device build refusing the test
  build's key, host seeds and budgets refused in the device build, a budget over the cap refused
  (B008), wrong lengths refused, no fault-injection APDU in either build of `dist/`.
- **The fault countermeasures**, natively (also under ASan+UBSan and as Thumb-2 under qemu) and
  through the APDUs of the emulator's fault-injection build under Speculos: a faulted FORS key
  (either computation), bottom tree (either computation), middle tree (under a top leaf that has
  signed, and at a first signature) and a skipped least counter at each layer are each refused,
  nothing released, the counter and the tags unchanged, and the same message then signs; a
  signature under a top leaf that has signed has the same top one-time signature as the first; the
  tags survive an emulator restart and a stop right after a tag write; damaged, erased (zeros,
  0xFF) and transplanted records are refused (B002) while other top leaves sign; a key generation
  only begun leaves the stored key's counter and tags intact. With every countermeasure compiled
  out, the same faults are released as signatures that verify (one top key signs two codewords);
  without the double middle tree, a first-use fault is recorded and that leaf then refuses.
  Every variant reproduces the vectors.
- The built test app under Unicorn, loaded at another address than its link address (position
  independence): key and signatures equal to the vectors.
- `tests/signer/ref.py` and lean-sphincs' EVM verifier (`evm/src/LeanSphincs.sol` at 3219d4a, run on a
  copy) accept the signatures, including two made by the device-mode app under Speculos with a key
  from its random generator; one-bit changes are refused by both the C and the EVM verifier.
- The store: a damaged subtree page means no key and no signature; a damaged newest header leaves
  the other slot; a damaged newest counter record leaves the previous one; RESET erases all; the
  counter refuses at the lifetime (a build with `LSF_LIFETIME=3`), also after a reset.
- `scripts/load.sh` refuses both builds (the allow-list is empty), and refuses a file with the
  fault injector even when listed (tried on a copy; nothing was sent anywhere).

Not verified:

- **Anything on a device**: no device ran these builds. The seconds above are modelled.
- **The safety re-verification the P99r builds had before approval** (an APDU fuzz of about 280,000
  APDUs per build, the ELF comparison against a device-proven build, whole-app emulation with exact
  memory windows): not done for these builds. That is why the allow-list is empty.
- A power cut in the middle of an NVM page write (Speculos cannot tear a write). Every stored page
  carries a check, and the header and counter are written alternately/ring-wise so a torn write
  falls back to the previous record; that is the design, not a test on hardware. A torn write of a
  tag page would make up to 16 top leaves refuse (see "Fault countermeasures").
- A damaged or erased newest counter record lowers the counter by one (the previous record counts);
  an erased ring after signatures would restart it at zero. A rollback of the flash to an older
  content (physical access) is not detected.
- The seed comes from the device's random generator and lives only in the app's flash: uninstalling
  or updating the app loses the key (as in the P99r PoC); no derivation from the recovery phrase.
- Faults beyond one transient fault in a computed value (two faults, a skipped comparison with a
  wrong value, the flash rewritten): see "What this does not cover". No fault was injected on
  hardware: the injector is a software hook in an emulator build.
- Side channels; no on-screen confirmation; the screen freezes during each APDU.

## Notes on the specification

- `parameters.tex` and `evm/gen.py` agree on everything this port uses (target sum 340, digest
  fields, randomizer walk, address layout, surrogates, kept subtree = the first 2^9 top leaves).
- `evm/gen.py`'s docstring says its test signatures come from "two keys, whose kept subtrees lie at
  different places of the top layer", while its `keygen` always keeps leaves 0 to 511 (as
  `parameters.tex` says). The port follows `keygen` and `parameters.tex`.
- The page's figures (target sum 338, signing 105,152) are of another revision than the commit used
  here (340, 106,023 in `scripts/scheme.py`).
- `parameters.tex` gives the Ledger figures "with a 16 KiB node cache"; this app keeps the whole
  kept subtree (18.4 KB) in flash and none in RAM.
