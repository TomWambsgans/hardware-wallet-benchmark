# leanSPHINCS on a Ledger Nano S Plus

A hardware-wallet signer for **leanSPHINCS**, a post-quantum, hash-based signature for Ethereum:
SPHINCS+ (the FIPS 205 layout) with every hash Keccak-256, WOTS+C and FORS one-time keys, 18-byte
hashes and a security proof in Lean 4 (143 bits). This app implements its **final parameter set**,
lean-sphincs commit `3219d4a60eff6f85cf652e95063f60d66f98b703` (`parameters.tex`; reference signer
`evm/gen.py`), on a Ledger Nano S Plus.

**Status: not yet run on a device; the builds are not approved for loading.** Everything below is
checked under emulation (native, Speculos, Unicorn, qemu) against the reference; the device times are
modelled from the permutation rate measured with the earlier PoC.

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

App 0.4.0, in `ledger-app/` (the P99r app is in `legacy-p99r/ledger-app/`, its builds in `legacy-p99r/dist/`).
**The builds in `dist/` are NOT approved for loading**: `scripts/APPROVED-SHA256` is
empty on purpose, so `scripts/load.sh` refuses them until the user has reviewed them.

## What it costs on the device

Permutations are exact (emulation of the built app, byte-for-byte equal to the reference). Seconds
are **modelled, not measured**: no device ran this app.

| operation | Keccak-f permutations | at 5,957/s (P99r app, measured) | modelled for this binary |
|---|---|---|---|
| key generation | **283,514** (model: 283,162) | 47.6 s | 49 to 50 s |
| one signature, expected | **105,275** (model: 106,023) | 17.7 s | 18.3 to 18.7 s |
| one signature, the 12 vector signatures | 94,284 to 132,270 (+841 verification), mean 106,904 + 841 | 16 to 22 s | |

- **Per signature**: randomizer 1, grinding into the kept subtree 2^13 = 8,192 expected (one
  permutation each; the vectors: 138 to 37,417), FORS 19,749, WOTS+C counters 3 × 1,719 expected,
  the two lower trees 70,782, the top one-time key 552, **verification before release 841**. The
  model (`scripts/scheme.py sign(9, 16 KiB)`, 106,023 at this commit) counts no verification but a
  partial rebuild of the top subtree, which this app caches whole in flash.
- **Modelled seconds**: `tests/emu/unicorn_app.py` counts the instructions of the built app under
  Unicorn: 10,638 per permutation in signing, 10,490 in key generation, against 10,089 for the P99r
  app that measured 5,957/s on the device. With the P99r calibration (16.31 to 16.69 ns an
  instruction) that is 5,630 to 5,760 permutations/s. USB and NVM writes are not in the model (one
  signature reads 25 APDUs of 240 bytes; the P99r app measured about 5 ms per APDU).
- One APDU computes at most about 62,000 permutations at the app's own step (about 11 s; measured
  under Speculos); the test build's budget is capped at 230,000 (+ one unit of at most 15,500),
  about 43 s.
- Tom's page (sphincs.art "144 multi trees") shows 105,152 for signing: its `data.json` has target
  sum 338, the lean-sphincs commit used here has 340 (more WOTS+C counter attempts).

## What the app does

- `src/crypto/lsf.c`: the hashes over the PoC's Keccak core (the second version of the Thumb-2
  permutation, `keccak_permute_from`), one-block hashes through templates of the fixed 40-byte head,
  a fast path for chain steps, WOTS+C, FORS, Merkle trees, the digest, the randomizer walk and the
  verifier.
- `src/crypto/lsf_dev.c`: key generation and signing as resumable state machines over a 36 KB store:
  - two header slots written alternately (seed, P, SK.prf, root, the 13 surrogates, progress; a
    sequence number and a check word), so a torn header write leaves the previous header;
  - the kept subtree (1,023 nodes) in 37 pages of 28 nodes, each with a check word, all checked at
    load: a damaged page means no key;
  - a 32-slot ring of signature-counter records (bound to the key's root, each with a check word);
    the newest valid record counts. The counter is written and read back **before** a signature
    can be read; at 715,800 the app refuses to sign (B001);
  - key generation in units of one page (28 leaves, about 15,500 permutations) with the header
    updated after each: an unplug resumes at the last page;
  - signing in units (a run of grinding attempts, a FORS tree, a counter run, a lower-tree leaf, the
    top key, the verification); the top one-time key is compared with the cached leaf, and the whole
    signature is verified before release (B003 otherwise; nothing released).
  - 3 KB of stack below each entry point is zeroed at its end.
- `src/main.c`: APDUs INFO, KEYGEN, GET_PUBKEY, SIGN, GET_SIG, GET_STATS (test build), NOP, RESET; no
  BENCH. Every store access is bounded to the store and to one page. Test build "leanSPHINCS final
  TEST": the host gives the seed, the answers carry permutation counts, budgets up to the cap.
  Device build "leanSPHINCS final": seed from the device's random generator, no counts.
- Flash 76 KB of 400 KB (code 39 KB, NVM data 36 KB); RAM 8.4 KB of globals; deepest stack 4,096 of
  32,548 bytes (static estimate and emulated high-water mark agree; the OS's interrupt frames are in
  neither).

## Build, check, load

```sh
scripts/build.sh                     # dist/leansphincs-final-{test,device}.{apdu,elf}, SHA256SUMS, budget-*.txt
tests/signer/run.sh                  # native (all vectors), ASan+UBSan, LSF_LIFETIME=3, Thumb-2 + assembly Keccak under qemu-arm
tests/emu/speculos_app.sh            # the apps under Speculos: vectors through APDUs, restarts, refusals, device-mode signatures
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
3. `.venv/bin/python host/bench.py --sigs 20` (about 1 minute of key generation in 5 APDUs of
   at most about 11 s, then 20 signatures of about 20 s; the screen freezes during each APDU).
   It checks the public key and the first 4 signatures against the vectors, verifies every
   signature, and writes `results/session-final/final-<time>.json` with the wall-clock per APDU,
   the permutations and the rate.
4. Optional, the resume test: run step 3 again after unplugging during key generation (only between
   two APDUs: the script prints each). INFO then shows the pages done; KEYGEN P1=1 continues.
5. Delete the app: `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS final TEST"`.

The script was rehearsed under Speculos (`--speculos PORT`): key and signatures equal to the vectors,
counter 5 after 5 signatures.

## Verified and not verified

Verified here:

- The C signer reproduces the reference byte for byte: 3 keys and 12 signatures
  (`tests/signer/vectors.json`), in one step and in small steps with the device state re-read from
  the store after every key-generation step; natively, under ASan+UBSan, and as Cortex-M33 Thumb-2
  with the assembly Keccak under qemu-arm.
- The built apps under Speculos: the vectors through the APDUs, key generation resumed after an
  emulator restart, the key and the counter after a restart, the device build refusing the test
  build's key, host seeds and budgets refused in the device build, a budget over the cap refused
  (B008), wrong lengths refused.
- The built test app under Unicorn, loaded at another address than its link address (position
  independence): key and signatures equal to the vectors.
- `tests/signer/ref.py` and lean-sphincs' EVM verifier (`evm/src/LeanSphincs.sol` at 3219d4a, run on a
  copy) accept the signatures, including two made by the device-mode app under Speculos with a key
  from its random generator; one-bit changes are refused by both the C and the EVM verifier.
- The store: a damaged subtree page means no key and no signature; a damaged newest header leaves
  the other slot; a damaged newest counter record leaves the previous one; RESET erases all; the
  counter refuses at the lifetime (a build with `LSF_LIFETIME=3`), also after a reset.

Not verified:

- **Anything on a device**: no device ran these builds. The seconds above are modelled.
- **The safety re-verification the P99r builds had before approval** (an APDU fuzz of about 280,000
  APDUs per build, the ELF comparison against a device-proven build, whole-app emulation with exact
  memory windows): not done for these builds. That is why the allow-list is empty.
- A power cut in the middle of an NVM page write (Speculos cannot tear a write). Every stored page
  carries a check, and the header and counter are written alternately/ring-wise so a torn write
  falls back to the previous record; that is the design, not a test on hardware.
- A damaged or erased newest counter record lowers the counter by one (the previous record counts);
  an erased ring after signatures would restart it at zero. A rollback of the flash to an older
  content (physical access) is not detected.
- The seed comes from the device's random generator and lives only in the app's flash: uninstalling
  or updating the app loses the key (as in the P99r PoC); no derivation from the recovery phrase.
- Side channels and fault injection beyond the verification before release and the cached-leaf
  comparison; no on-screen confirmation; the screen freezes during each APDU.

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
