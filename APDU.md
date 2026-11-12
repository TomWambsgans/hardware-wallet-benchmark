# leanSPHINCS PoC app: APDUs

Two builds of one source (`ledger-app/src/main.c`), version 0.2.2 (`scripts/build-dist.sh`; 0.2.1 = 0.2.0 with the caps and checks of the safety review of 2026-11-11, `SAFETY.md`; 0.2.2 = 0.2.1 with the v3 permutation selectable at build time (`KECCAK_PERM=3`, v3a; the default stays 2, the second version), BENCH 33 to 35 in test builds, and the caps priced for the build's permutation):

| build | app name | file | for |
|---|---|---|---|
| device mode (the default) | `leanSPHINCS PoC` | `dist/leansphincs-poc-device.apdu` | the signer: seed and randomness from the device |
| test build (`LS_TEST_MODE=1`) | `leanSPHINCS TEST` | `dist/leansphincs-poc-test.apdu` | known-answer tests and the measurements; **never a real key** |

Host side: `host/poc_app.py`. The signer behind the commands is `ledger-app/src/crypto/ls_dev.{h,c}`
(`SPEC.md`).

All commands: CLA `E0`, short APDUs (`CLA INS P1 P2 Lc data`), integers big-endian. A response is
`data ‖ SW`; `9000` is success. Nothing is confirmed on the screen (research app). **P1, P2 and the
length are checked on every command**: a P1 or P2 the table does not list answers `6A86`, a length
it does not list `6700`, and nothing is done.

Only the test build (INFO flag bit 0) accepts a host-chosen seed, host-chosen randomness, SET_STATE
and a step budget, and only it reports counts, stages and GET_STATS. Only the device-mode build
makes a key from the device's random generator. Whatever one build refuses for being the other
answers `B006`. Each build loads only keys of its own mode (SPEC 4.1, 6.1).

## Commands

| INS | name | P1 | P2 | data | response |
|---|---|---|---|---|---|
| 01 | INFO | 0 | 0 | none | 29 bytes, below |
| 02 | KEYGEN | 0 begin | 0 | none (device mode: a new seed), or seed(32) ‖ epoch(4) (test build) | keygen status |
| 02 | KEYGEN | 0 begin | 1 rotate | none | keygen status |
| 02 | KEYGEN | 1 step | 0 | none; test build: or budget(4) | keygen status |
| 02 | KEYGEN | 2 status | 0 | none | keygen status |
| 03 | GET_PUBKEY | 0 | 0 | none | PK.seed(16) ‖ PK.root(16) |
| 04 | SIGN | 0 begin | 0 | message(32); test build: or message(32) ‖ rnd_seed(32) | sign status |
| 04 | SIGN | 1 step | 0 | none; test build: or budget(4) | sign status |
| 05 | GET_SIG | chunk i (0..18) | 0 | none | signature bytes [240 i, 240 i + 240) (the last chunk has 100) |
| 06 | GET_STATS | 0 | 0 | none | test build: 135 bytes, below; device mode: `B006` |
| 07 | BENCH | mode 0..17 (test build: also 18..20 and 32..35, see below) | 0 (mode 4: size class 0..2; modes 19, 20: the secret layout minus 1, 0..2; modes 1..3, 8, 10..14: 0 the build's path, 1 the generic one) | count(4) | 16 bytes (mode 5: 32), below |
| 08 | NOP | 0 | 0 | none | none (round-trip baseline) |
| 09 | SET_STATE | 0 | 0 | s(2) | none; test mode only |
| 0A | RESET | 0 | 0 | ASCII `RESET` | none |

### INFO (01)

| bytes | content |
|---|---|
| 0..3 | app version: major, minor, patch |
| 3..19 | the parameter set: the 16 key-shaping bytes of `enc` (SPEC 3.1) without the epoch: profile 1, FTS kind 0, n 16, h 24, d 1, k 17, a 10, v 64, digit bits 2, T (2 bytes) 127, digest bytes 25, digest layout 1, kept bits 11, kept-set layout 1, secret layout (1, 2 or 3). P99r with layout 2: `0100101801110a4002007f19010b0102`, with layout 3: `...0103` |
| 19 | key status: 0 none, 1 key generation running (resumable), 2 ready |
| 20..24 | key epoch |
| 24..26 | state count (used leaves; 0 unless the key is ready) |
| 26 | flags: 01 test build, 02 never-reuse build, 04 state consistent (the state page passed its checks), 08 key generation in progress, 10 signature in progress, 20 a signature is ready for GET_SIG, 40 the stored key was made by the other build mode and is not loaded, 80 the stored public key failed its check at load and the key is not loaded |
| 27..29 | key generation progress: the next kept leaf (0..2047), 0 if none runs |

### KEYGEN (02)

- **begin** runs phase A (seed', the kept table: 208 permutations, the table and header writes) and
  the first slice of the tree. An existing key is destroyed at once, without confirmation.
  - no data, P2 = 0: **device mode only**: a fresh 32-byte seed from the device's random generator
    (`cx_rng_no_throw`), epoch 0. A test build answers `B006`: it never holds a key whose seed the
    host does not know.
  - no data, P2 = 1: rotation, the stored seed at epoch + 1 (`6985` if there is no ready key of
    this build's mode; `B007` at epoch 2^32 − 1: the epoch never wraps).
  - 36 bytes, P2 = 0: **test build only**: the host's seed and epoch (`B006` in device mode).
- **step** runs one slice: kept leaves until the next one would pass the budget of 11,600
  permutations (at least one leaf is always done), flushes the cache pages and writes the
  checkpoint page. In the test build 4 bytes of data set another budget, **from 1 to 250,000
  permutations (166,000 in a build whose signer runs v3, `KECCAK_PERM` 3 or 4); a larger one is
  refused with `B008` and nothing is done (it is not clamped)**; a
  budget of 0 answers `6700`; in device mode a step with data answers `6700` (the host does not
  choose the budget). When the tree is complete the steps go
  on with the **re-check** (SPEC 4.2 phase V: the tree again from the stored caches, 51,639
  permutations for the vector key, 5 slices); only then is the key ready. If the re-check fails the
  answer is `B003` and there is no key. After a restart (power cut, app closed) the same command
  continues from the last checkpoint (the re-check from its start): INFO shows key status 1.
- **status** returns the same record without working.

Keygen status, test build: `more(1) ‖ next kept leaf(2) ‖ permutations of this APDU(4) ‖ permutations
of the key generation so far(4)`; device mode: `more(1) ‖ next kept leaf(2)` only (the tree's
permutation count depends on the kept set). `more` = 1: call step again, 0: the key is ready (next
kept leaf = 2,048; it is also 2,048 during the re-check). After a resume the running total restarts
(it counts since the app started). `B005` if no key generation is in progress, `6985` for status
with no key.

For the vector key: 51 APDUs (1 begin + 45 tree steps + 5 re-check steps), 578,622 permutations,
the largest APDU 11,798 (begin: 208 + 11,590).

### SIGN (04), GET_SIG (05)

- **begin** refuses at the cap (`B001` when 1,024 leaves are used: rotate) and when the state page
  failed its checks at load (`B002`), draws the 16 hedging bytes (the device's random generator, or
  the test DRBG when a 32-byte `rnd_seed` follows the message: test build only, else `B006`) and
  computes R0. No other work.
- **step** works for about the budget (11,600 permutations; units: one grind attempt, one FORS tree
  of 2,559, one counter trial, the final part of at most about 520): the grind, **the state write
  at acceptance**, FORS, the counter search, chains, path, the three fault checks, then **the leaf
  tag** (SPEC 4.6: written before the first signature of a leaf is released, compared on a reused
  leaf; a mismatch answers `B003` and nothing is released). `more` = 1: call again; 0: the signature
  passed the checks and waits for GET_SIG. Test build: 4 bytes of data set another budget, from 1
  to 250,000 (v3 builds: 166,000; above: `B008`, nothing done; 0: `6700`); device mode: a step with data answers `6700`.
- Sign status: device mode: `more(1)` only. Test build: `more(1) ‖ stage(1) ‖ permutations of this
  APDU(4) ‖ permutations so far(4)` (both without the test DRBG's); stage 1 grind, 2 FORS, 3 counter
  search, 4 final part, 5 done. The stage and the counts would reveal the attempt count, hence test
  build only. What a device-mode build still shows its host is the time each step takes (SPEC 4.7).
- **GET_SIG** returns 240-byte chunks of the 4,420-byte signature, `B005` unless a signature is
  ready. A new SIGN begin, KEYGEN begin, SET_STATE or RESET discards it. An abandoned signature
  (no further step) leaves its leaf marked used, without a tag: that leaf is never signed again.

### GET_STATS (06), test build

Device mode: `B006`, no data (the permutation total of a signature is the attempt count plus known
terms). Test build, 135 bytes:

| bytes | content |
|---|---|
| 0..4 | total permutations of the last operation (test DRBG excluded) |
| 4..64 | 15 counters of 4 bytes, the reference's phases in this order: keygen_seed, keygen_kept, keygen_leaves, keygen_nodes, keygen_surrogates, prf_msg, grind, fors, wots_counter, wots_secrets, wots_chains, path, check_digest, check_verify, test_rng |
| 64..91 | of the current or last signature (zero otherwise): attempts(4), kept hits(4), used-leaf hits(4), coin draws(4), reused leaf(1), WOTS+C counter(4), rank(2), step APDUs(4) |
| 91..123 | Keccak-256 of the 256-byte state bitmap (the bitmap itself is never exported) |
| 123..135 | appended in 0.2.0: the counters tag(4) and keygen_recheck(4), then the tagless skips of the signature(4) |

"Last operation" is the key generation (since begin or since the app started), the signature, or
at start-up the key load (4 permutations: 3 for the key, 1 for the header's root check).

### BENCH (07)

`count` (4 bytes) repetitions; the host times the APDU and subtracts a NOP round trip.

**The count is capped, in both builds** (`main.c`, `bench_count_max`; safety review of 2026-11-11,
finding F1). A count above the mode's cap is **refused with `B008` before any work**; it is not
clamped. The cap keeps one APDU under about 45 s at the costs measured on the Nano S+
(`results/poc-nanosp.json`: 162.5 us a permutation, 2.5 ms a page write, 75 ms for 16 KB), and
mode 4, the only mode that writes flash, cannot rewrite a page more than 64 times in one APDU.
The longest APDU that ever computed on a device took 64 s (2026-11-11); nothing longer is allowed.

**Builds whose signer runs v3 (`KECCAK_PERM` 3 or 4; 0.2.2, `dist/*-layout3-v3a.*`)**: v3 has never run on a
device, and its worst model (`notes/ledger-poc/keccak-v3.md`: every rotated operand one cycle
more, 212.6 us a permutation, times 1.10 if the loop body drifts like the 2 KB cache probe: 234
us) is 1.44 times the second version's 162.5 us. So in such a build every unit that runs the
signer's permutation (all rows below except 4, 5, 6, 7, 33, 35) is priced at **3/2** of the cost
in the table (`PERM_COST` in `main.c`; e.g. modes 0 and 32: 245 us, cap 183,673; one hash: 323 us,
cap 139,318), and a step budget at most 166,000 permutations. Modes 33 and 35 have one price in
every build (their work does not depend on `KECCAK_PERM`).

| mode | one unit costs (measured, rounded up; us) | largest count | one APDU at the cap |
|---|---:|---:|---:|
| 0, 32 (a bare permutation, the signer's) | 163 (v3 builds: 245) | 250,000 (v3: 183,673) | 40.8 s (v3: at most 43 s at 234 us) |
| 6, 7 (the base's / the second version's permutation by name) | 163 | 250,000 | 40.8 s |
| 33 (a permutation by number: base, second, v3a, v3b; test builds) | 245 (3/2 of 163: v3a or v3b at the worst model) | 183,673 | 29.9 s (second version); at most 43 s (v3 at 234 us) |
| 34 (the build's switches; no computation; test builds) | 215 (v3 builds: 323) | 209,302 (139,318) | none |
| 35 (a timing probe pass: 192 register instructions, 3.1 us at one cycle each; test builds) | 25 | 250,000 | 0.8 s at one cycle an instruction; 6.3 s at eight |
| 15, 16 (F, H on a prepared state) | 165 | 250,000 | 41.3 s |
| 2, 9 (a chain step; PRF2 on a prepared state) | 180 | 250,000 | 45.0 s |
| 1, 3, 8, 10, 11, 13, 14, 18 (one hash; the slowest measured is 214.5; 18 never ran on a device) | 215 | 209,302 | 45.0 s |
| 12 (a 3-step chain) | 535 | 84,112 | 45.0 s |
| 17 (a 3-step chain on a prepared state) | 495 | 90,909 | 45.0 s |
| 5 (the OS's Keccak-256) | 1,210 | 37,190 | 45.0 s |
| 19 (a FORS tree: at most 3,071 permutations at 215 us; never ran on a device) | 660,265 | 68 | 44.9 s |
| 20 (a WOTS+C key: at most 264 permutations at 215 us; never ran on a device) | 56,760 | 792 | 45.0 s |
| 4, P2 = 0 or 1 (a write of 1 or 512 bytes: one page) | 2,500 to 2,600 | **64** | 0.17 s |
| 4, P2 = 2 (a write of 16,384 bytes: 32 pages) | 75,000 | **8** | 0.6 s (plus 0.08 s the first time: the pattern area, 32 page writes) |

Mode 4 at its cap rewrites one page 64 times (P2 = 0, 1), or each of the 32 scratch pages 8
times (P2 = 2: 256 page writes in all). `host/poc_app.py` (`bench_count_max`) has the same table
and does not send a count above it (it learns the build's `KECCAK_PERM` from mode 34, `PocApp.detect_perm`;
until then it assumes 2, whose caps a v3 build refuses with `B008` where they are higher);
`tests/emu/speculos_caps.sh` checks every row at its boundary.

| P1 | work | response |
|---|---|---|
| 0 | `count` bare Keccak-f[1600] permutations | 16 bytes of state |
| 1 | `count` calls of F (64-byte tweaked hash, the chain step and FORS leaf), output fed back | 16 |
| 2 | one chain of `count` steps | 16 |
| 3 | `count` calls of H (80-byte tweaked hash: tree nodes; the PRF has the same shape) | 16 |
| 4 | `count` NVM writes into a 16,384-byte scratch area; P2 = 0: 1 byte, 1: 512 bytes (one page), 2: 16,384 bytes (zeros and a second scratch area holding a fixed pattern in turn; there is no RAM for a 16 KB source). The signer's storage is neither read nor written | `count`(4) ‖ 12 zero bytes: no byte read from flash is returned |
| 5 | `count` calls of the OS's Keccak-256 over 64 bytes (the first byte is the previous digest's first byte, the first input all zero) | the last digest (32) |
| 6, 7 | `count` bare permutations with the base app's Keccak-f (6, `keccak_thumb2.S`) and with the second version (7, `keccak_v2_thumb2.S`); mode 0 uses the build's choice (`KECCAK_PERM`) | 16 bytes of state |
| 8 | `count` calls of PRF (80 bytes; SK.seed = the previous output and 16 zero bytes) | 16 |
| 9 | `count` calls of PRF2 on a prepared input state (hash address 0 .. count - 1), as the signer derives its secrets | the last output's two halves XORed (16) |
| 10 | `count` calls of Enc (68 bytes), counters 0 .. count - 1 | the last hash (16) |
| 11 | `count` calls of H_msg (84 bytes; R = the previous digest's first 16 bytes) | 16 |
| 12 | `count` chains of 3 steps, each from the previous end | 16 |
| 13 | `count` grind attempts from R = 0 (H_msg, leaf field, R + 1), acc = 31 acc + leaf field | acc (4) and R's last 12 bytes |
| 14 | `count` counter trials 0 .. count - 1 (Enc and the digit sum), acc = 31 acc + sum | acc (4) and 12 zero bytes |
| 15, 16, 17 | F, H and the 3-step chain on a prepared input state with the value kept as lanes (`ls_th_f`, `ls_th_h`, `ls_th_chain`) | as modes 1, 3, 12 |
| 18 (test build only) | `count` calls of PRF8 on a prepared input state into a held output state (`ls_prf_squeeze`: layout 3's secrets, and since keccak-opt2 the surrogates and layout 2's secrets), hash address 0 .. count - 1 | the last call's eight 16-byte values XORed (16) |
| 19 (test build only) | `count` whole FORS trees (tree i mod 17 of instance 1, leaf i mod 1,024 opened; PK.seed and SK.seed zero) with the secrets of layout P2 + 1 (P2 = 0, 1, 2): 3,071 / 2,559 / 2,175 permutations a tree | the roots XORed (16) |
| 20 (test build only) | `count` WOTS+C public keys (key pairs 0 .. count - 1) with the secrets of layout P2 + 1: 264 / 232 / 208 permutations a key | the leaves XORed (16) |

P2 for modes 1 to 3 and 8 to 14 (except 9): 0 = the build's path (the single-block fast paths of
`ls_hash_fast.c` unless the app was built with `LS_HASH_FAST=0`), 1 = the generic path
(`ls_hash_generic.c`: byte block, absorb, pad, squeeze). Both give the same response. All inputs
of modes 6 to 20 are zero and the address is that of modes 1 to 3. Modes 19 and 20 run the
signer's own loops (the treehash, the chains, T_v) with each secret layout of SPEC 3.4, so one
installed app prices layouts 1, 2 and 3 whatever layout it was built with; modes 21 to 31 do not
exist (`6A86`). **A device-mode build has modes 0 to 17 only** (the modes of the reviewed app of
`notes/ledger-poc/merge.md`); it answers `6A86` to modes 18 to 20 and to modes 32 to 35.

**Modes 32 to 35, test build only** (`bench_perm.c`, `bench_perm.h`; a device-mode build answers
`6A86`), for `host/poc_bench_perm.py` (and `host/poc_bench.py` M0, `perm_variants` and `probes`):

| P1 | P2 | work | response |
|---|---|---|---|
| 32 | 0 | `count` bare permutations of the zero state with the signer's permutation (`keccak_permute_from`, the state onto itself; which permutation that is: `KECCAK_PERM`, mode 34), the state in the handler's stack frame | 16 bytes of state as plain bit-interleaved words, as modes 0, 6, 7 |
| 32 | 1 | the same, the state in a global aligned to 32 bytes (Nano S+, 2026-11-11, second version: 159.5 us against 162.5 on the stack) | the same 16 bytes |
| 33 | 1, 2, 3, 4 | the same on the stack by permutation number: 1 the base's, 2 the second version (the reference), 3 v3a, 4 v3b (`keccak_v3_thumb2.S`; the state in that variant's own representation, decoded once at the end) | the same 16 bytes |
| 34 | 0 | nothing: the build's switches | `KECCAK_PERM`, `LS_HASH_FAST`, `LS_DEV_LAYOUT`, `LS_DEV_KEPT_FILTER`, the number of probes (15), BE16(192), 9 zero bytes |
| 35 | 0 .. 14 | timing probe P2 (`crypto/keccak_v3_probes.h`): `count` passes over 192 instructions of one pattern, then `subs` and `bne`; registers only, plus loads from an 8-word global of the app for probes 8 to 12; nothing is stored; `count` = 0 does not enter the probe | BE32(192), BE32(`count`), 8 zero bytes |

The probes: 0 plain `eor` (the unit); 1, 2, 3 `eor` with a `ror` operand written 1, 2, 3
instructions earlier; 4, 5, 6 the same with `bic`; 7 `eor` with an `lsl` operand written by the
previous instruction; 8 a load used at once as a `ror` operand, 9 its unit (plain `eor`); 10 loads
used as `ror` operands two instructions later, 11 its unit; 12 loads used as `ror` operands three
instructions later; 13 and 14 the chi instruction pairs of v3a and v3b.

Any other P2, and every mode 36 to 63: `6A86`.

**Every BENCH mode is plain computation over the app's own data**: direct calls into the app's own
flash code, reads and writes of the app's own RAM, `nvm_write` into the app's own scratch pages
(mode 4), the OS's hash through the SDK (mode 5). No mode copies code, executes from RAM, from the
stack or from NVM data, moves the stack pointer, reads another address range, or raises a fault.

**Removed on 2026-11-11** (`SAFETY.md`; the numbers 33 to 35 now mean the modes above, which are
other code): modes 33 to 35 as they were (unrolled loops), 37 to 41 (aligned loop
heads), 42 (XKCP), 43 (Adomnicai), 45 (round constants in flash), **48 (the permutation copied to RAM
and executed there: the jump was an app fault, and the Nano S+ on firmware 1.6.1 reset itself to
factory state; most plausibly the operating system's reaction to an app fault, `SAFETY.md`)**, 49 to 60 (cycle-model
probes), and P2 = 2 to 7 of those modes (other alignments, a moved stack pointer). What they
measured before the incident is in `results/poc-perm-nanosp.json`.

### SET_STATE (09), test mode

`s` (2 bytes, 0..2048): the state bitmap gets `s` bits at ranks `(1021 r + 7) mod 2048`, `r < s`
(SPEC 6.2), the count is `s`, the state page is written and **the tag region is cleared**: a
preloaded leaf has no tag, so it is never reused. `6985` without a ready key, `B006` in a
device-mode build.

### RESET (0A)

Erases the header (seed, public key), the checkpoint, the state and the kept table (15 pages) and
forgets the key in RAM. The caches stay in flash; they are rewritten by the next key generation.

## Status words

| SW | meaning |
|---|---|
| 9000 | success |
| 6700 | wrong length |
| 6985 | no key (or key generation not finished) |
| 6A86 | wrong P1 or P2 |
| 6D00 / 6E00 | unknown INS / CLA |
| 6F03 | the OS's Keccak failed (BENCH 5) |
| B001 | key exhausted: 1,024 leaves used, rotate to the next epoch |
| B002 | the stored state page failed its checks at load (magic, check word, epoch, root, count ≠ popcount: a page of zeros, an erased or a torn page); signing is refused |
| B003 | a fault check failed (digit sum on the walked steps, digest, verify before release, leaf tag; since 0.2.1 also: the tree walk would not fit its stack, which only a damaged kept table in flash can cause): nothing is released, the leaf stays used. From KEYGEN step: the re-check of the stored caches failed, there is no key |
| B004 | 2^24 grind attempts or counters without success |
| B005 | no such operation in progress (step without begin, GET_SIG without a signature) |
| B006 | not in this build mode: a host-chosen seed, randomness, state, step statistics in a device-mode build; a key from the device's random generator in a test build |
| B007 | rotation refused: the key is at the last epoch (2^32 − 1) |
| B008 | above this app's cap, refused before any work: a BENCH count above the mode's cap (both builds, section BENCH), or a step budget above 250,000 permutations (test build; 166,000 in a v3 build) |

## NVM layout (the first 187,904 bytes = 367 pages of 512 of `N_nvm_real`; SPEC 4.1)

| offset | bytes | content |
|---|---|---|
| 0 | 512 | header: `LSP1`, profile, layout, status, epoch(4), seed(32), PK(32), build mode (76 bytes used) |
| 512 | 512 | key-generation checkpoint: next kept leaf(2), stack depth(1), 24 × (level, index(3), value(16)), 10 write-back cursors, check word(4) (497 bytes used) |
| 1,024 | 512 | state: bitmap(256), count(2), epoch(4), `LSS1`, PK.root(16), check word(4) (286 bytes used) |
| 1,536 | 6,144 | kept table: 2,048 × 3 bytes, sorted |
| 7,680 | 32,768 | leaf cache: the WOTS+C public key of each kept leaf, by rank |
| 40,448 | 131,072 | level cache: levels 12..23 (131,040 bytes used) |
| 171,520 | 16,384 | leaf tags: 8 bytes per kept leaf, by rank (SPEC 4.6) |

The next 2 × 16,384 bytes (64 pages) are the two scratch areas that only BENCH 4 writes, and one
last page is never written: 432 pages (221,184 bytes) of NVM data in all.
