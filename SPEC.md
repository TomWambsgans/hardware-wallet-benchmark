# leanSPHINCS P99r on a Ledger: the signer, byte-exact (profile version 1)

Status: specification of the proof-of-concept signer, 2026-11-11, revised the same day after two
reviews (`notes/ledger-poc/review-crypto.md`, `review-test.md`; what changed and why:
`notes/ledger-poc/fixes.md`): the leaf tag (4.6), the state page format (4.1), the key-generation
re-check (4.2), the device-mode restrictions (4.7), the corrected table of 2.8. The verifier-visible
format and the key derivation are unchanged. **Added the same day, after the first device
measurements (`notes/ledger-poc/keccak-opt2.md`): secret layout 3** (eight secrets per PRF call,
sections 2.1, 2.2, 3.4, 5.4, 6.2); layouts 1 and 2 and their vectors are unchanged. Reference implementation:
`host/leansphincs_ref.py` (Python, pycryptodome). Known-answer vectors: `vectors/leansphincs-p99r/`.
Every vector signature verifies under leanVM's Rust verifier at the P99r shape and under the
single-layer EVM verifier (section 8). Nothing here has run on a device: every time in seconds is
**modelled** at the reference rate of 5.8 K Keccak-f permutations per second (measured by the base
app's author, `PHASE3-LEDGER.md` section 4); permutation counts are exact counts of the reference
implementation ("counted"), or expectations from exact laws ("expected").

Sources of the verifier-visible format (the oracles): leanVM's ported leanSPHINCS,
`refs/leanVM-p99a/crates/signatures/src/lean_sphincs/{hash,wots,fors,scheme,mod}.rs` at e2f3f065
(cited below as `hash.rs:L` etc.; the shape is set by `params.rs`, generated for P99r by
`data/phase2/guest-counts/set_shape.sh v2-P99r 1 24 17 0 10 127 3 11`), and the EVM verifier
`refs/SPHINCs-ls/src/keccak/gen/LeanSphincs1L_P99r.sol` (`notes/phase2b/evm-verifier.md`).
The signer profile follows `PHASE3-LEDGER.md` section 3, `REPORT.md` section 4.2 and
`REPORT-PHASE2.md` section 7.

Contents: 1 parameters; 2 the scheme (hashes, addresses, digest, WOTS+C, FORS, tree, verification,
byte layouts); 3 the signer's key (seed', kept set, surrogates, secrets); 4 algorithms (key
generation with its memory and flash plan, signing, fault checks, slicing, the leaf tag, the
device-mode restrictions); 5 permutation counts
and the reconciliation with the campaign's model; 6 test mode and vectors; 7 decisions;
8 cross-checks; 9 open items.

---------------------------------------------------------------------------------------------------

## 1. Parameters

| symbol | value | meaning | source |
|---|---|---|---|
| n | 16 | bytes of every hash value, of PK.seed, PK.root and R | `mod.rs:45` (crate `N`) |
| h | 24 | height of the one XMSS tree (d = 1 layer) | `params.rs` `LAYER_HEIGHTS = [24]` |
| k | 17 | FORS trees (plain FORS, no zero field) | `params.rs` |
| a | 10 | height of a FORS tree (1,024 leaves) | `params.rs` |
| v | 64 | WOTS+C chains | `mod.rs:61` |
| w | 4 | chain length (2-bit digits, 3 steps) | `mod.rs:57-59` |
| T | 127 | target sum of the 64 digits | `params.rs` |
| m | 25 | digest bytes: 22 FORS + 0 tree + 3 leaf; one `H_msg` call | `mod.rs:91-100` |
| SIG | 4,420 | signature bytes | `mod.rs:113`, `params.rs` |
| PK | 32 | public key bytes: PK.seed ‖ PK.root | `scheme.rs:29` |
| b | 11 | log2 of the kept leaves (2,048) | profile |
| cap | 1,024 | refuse to sign when the state count s ≥ 1,024 | profile |
| L_c | 12 | tree levels 12..23 are cached whole in flash | profile (section 4.2) |
| tag | 8 | bytes stored per kept leaf: what its one-time key signed | profile (section 4.6) |

Hash: Keccak-256 with Keccak's original padding (Ethereum's `keccak256`, pad byte 0x01, not
SHA3-256's 0x06), rate 136 bytes; a call on L bytes costs `L div 136 + 1` permutations
(`primitives/src/hash.rs`, `permutations`). `Trunc16(x)` = the first 16 bytes of the 32-byte output.
Integers are big-endian unless stated. `BE32(x)` = 4 bytes big-endian.

## 2. The scheme (verifier-visible)

### 2.1 The address ADRS (32 bytes; `hash.rs:30-82`)

| bytes | field | P99r value |
|---|---|---|
| 0..4 | layer | 0 |
| 4..16 | tree (bytes 4..8 zero, 8..16 a u64) | 0 (one tree) |
| 16..20 | type | see below |
| 20..24 | word 1: key pair | leaf index `idx` (WOTS, FORS), else 0 |
| 24..28 | word 2: chain index or tree height | |
| 28..32 | word 3: hash address or tree index | |

So for P99r bytes 0..16 of every address are zero. Types (`hash.rs:19-28`; 9..13 are this
profile's, signer-only, never seen by a verifier):

| type | name | word 1 | word 2 | word 3 | used by |
|---|---|---|---|---|---|
| 0 | WOTS_HASH | idx | chain i (0..63) | position f the step leaves (0..2) | chain step |
| 1 | WOTS_PK | idx | 0 | 0 | WOTS+C public key (the tree leaf) |
| 2 | TREE | 0 | height z (1..24) | node index j | Merkle node |
| 3 | FORS_TREE | idx | height z (0..10) | `(c << (10 − z)) + j` | FORS leaf (z = 0) and node |
| 4 | FORS_ROOTS | idx | 0 | 0 | FORS public key |
| 5 | WOTS_PRF | idx | chain i | 0 | secret, layout 1 |
| 6 | FORS_PRF | idx | 0 | `(c << 10) + s` | secret, layout 1 |
| 7 | WOTS_ENC | idx | 0 | 0 | WOTS+C encoding |
| 8 | PRUNED_NODE | 0 | height z (0..23) | node index j | surrogate node (signer) |
| 9 | KEPT_SET | 0 | 0 | block counter q | kept-set derivation (signer) |
| 10 | WOTS_PRF2 | idx | pair j (0..31) | 0 | secrets 2j, 2j+1, layout 2 |
| 11 | FORS_PRF2 | idx | 0 | `(c << 9) + p` (p = 0..511) | secrets 2p, 2p+1 of tree c, layout 2 |
| 12 | WOTS_PRF8 | idx | group g (0..7) | 0 | secrets 8g .. 8g+7, layout 3 |
| 13 | FORS_PRF8 | idx | 0 | `(c << 7) + g` (g = 0..127) | secrets 8g .. 8g+7 of tree c, layout 3 |

Every 32-bit word is big-endian. Unit vector (in `vectors.json`, `units`): FORS_TREE, idx = 5,
c = 3, z = 2, j = 7 is `00…00 00000003 00000005 00000002 00000307`.

### 2.2 Every hash call

| name | input bytes (in order) | length | perms | output | source |
|---|---|---|---|---|---|
| F (chain step, FORS leaf) | PK.seed(16) ‖ ADRS(32) ‖ value(16) | 64 | 1 | Trunc16 | `hash.rs:88-90` |
| H (Merkle and FORS node) | PK.seed ‖ ADRS ‖ left(16) ‖ right(16) | 80 | 1 | Trunc16 | `scheme.rs:262-269`, `fors.rs:52-55` |
| T_k (FORS public key) | PK.seed ‖ ADRS(FORS_ROOTS) ‖ root_0 ‖ … ‖ root_16 | 320 | 3 | Trunc16 | `fors.rs:57-59` |
| T_v (WOTS+C public key) | PK.seed ‖ ADRS(WOTS_PK) ‖ end_0 ‖ … ‖ end_63 | 1,072 | 8 | Trunc16 | `wots.rs:64-66` |
| Enc | PK.seed ‖ ADRS(WOTS_ENC) ‖ M(16) ‖ BE32(c) | 68 | 1 | Trunc16 | `wots.rs:69-80` |
| PRF | PK.seed ‖ ADRS ‖ SK.seed(32) | 80 | 1 | Trunc16 | `hash.rs:97-100` |
| PRF2 (profile) | PK.seed ‖ ADRS ‖ SK.seed(32) | 80 | 1 | all 32 bytes | section 3.4 |
| PRF8 (profile, layout 3) | PK.seed ‖ ADRS ‖ SK.seed(32) | 80 | 1 | the first 128 bytes of the sponge's output block (below) | section 3.4 |
| PRF_msg | SK.prf(32) ‖ opt_rand(16) ‖ 0x00 ‖ 0x0B ‖ "leanSPHINCS"(11) ‖ M(32) | 93 | 1 | Trunc16 | `hash.rs:104-127` |
| H_msg | R(16) ‖ PK.seed ‖ PK.root(16) ‖ M(32) ‖ BE32(0) | 84 | 1 | all 32 bytes, of which 25 used | `hash.rs:129-142` |
| seed' (profile) | "leanSPHINCS-ledger-v1"(21) ‖ enc(20) ‖ seed(32) | 73 | 1 | 32 bytes | section 3.1 |
| PK.seed | "leanSPHINCS"(11) ‖ seed'(32) ‖ 0x00 | 44 | 1 | Trunc16 | `hash.rs:155-170` |
| SK.prf | "leanSPHINCS"(11) ‖ seed'(32) ‖ 0x01 | 44 | 1 | 32 bytes | `hash.rs:155-170` |
| test DRBG (test mode) | "leanSPHINCS-ledger-test-rng"(27) ‖ rnd_seed(32) ‖ BE32(j) | 63 | 1 | 32 bytes | section 6.1 |
| leaf tag (profile) | "leanSPHINCS-ledger-leaf-tag"(27) ‖ PK.seed(16) ‖ BE32(idx) ‖ P(16) ‖ BE32(c) | 67 | 1 | first 8 bytes, low bit of byte 0 set | section 4.6 |

M is the 32-byte message (a message hash, `mod.rs:49`). `H_msg` takes it unframed; `PRF_msg` frames it
as pure SLH-DSA does, `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M` with ctx = "leanSPHINCS" (`hash.rs:104-118`).
In C, every call of the table except T_k and T_v fits one Keccak block, so a fixed 136-byte buffer
and one permutation per call suffice.

**PRF8, exactly.** Keccak-256 is the sponge Keccak[c = 512] (rate r = 136 bytes, Keccak's original
padding: the byte 0x01 after the input, 0x80 in the last byte of the block) with the first 32 bytes
of its first output block as the digest. PRF8 is the same sponge on the same 80-byte input with the
first **128** bytes of that output block as its output: pad the input to one 136-byte block, XOR it
into the zero state, apply Keccak-f[1600] once, read state bytes 0..127 (lanes 0..15, little-endian).
No second permutation: 128 ≤ r, so this is one squeeze. The first 32 bytes of PRF8(x) equal
Keccak-256(x); the last 8 bytes of the rate (state bytes 128..135) and the 64 bytes of the capacity
are never output. In Python: `keccak_squeeze(x, 128)` of the reference (checked against a
pure-Python Keccak-f; with pycryptodome it is SHAKE256's sponge with the padding byte 0x01 in place
of 0x1F). Unit vectors: `vectors_layout3.json`, `units.prf8_*` and `units.keccak_squeeze128_empty`.

### 2.3 The digest split (`scheme.rs:225-232`)

`D = H_msg(R, PK.seed, PK.root, M)` (32 bytes). Bit p of D is `(D[p >> 3] >> (7 − (p & 7))) & 1`
(most significant bit first).

- FORS leaf of tree c (c = 0..16): `s_c` = bits 10c .. 10c + 9 of D, read as a 10-bit integer, most
  significant first. These use bits 0..169; bits 170..175 (the low 6 bits of D[21]) are unused.
- Leaf index: `idx = D[22] << 16 | D[23] << 8 | D[24]` (all 24 bits; `LEAF_INDEX_BYTES = 3`). There
  is no tree index (one layer). D[25..32] are unused.

### 2.4 WOTS+C (`wots.rs`)

The bottom one-time key of leaf `idx` signs the 16-byte FORS public key `P` (section 2.5).

- Encoding: for a counter c (u32), `E = Enc(c) = Trunc16(Keccak(PK.seed ‖ ADRS(WOTS_ENC, idx) ‖ P ‖ BE32(c)))`.
  Its digits are `x_i = (E[i >> 2] >> (6 − 2 (i & 3))) & 3`, i = 0..63 (base 4, most significant
  first; `wots.rs:83-87`). The counter is admissible if `Σ x_i = 127`.
- Counter search: the signer takes the **least** admissible c, starting at 0 (`wots.rs:93-100`). It
  is never randomized and never resumed from another value: two different counters for one key and
  one P would sign two codewords.
- Chain: `chain(i, start, steps, v)`: for f = start .. start + steps − 1, `v = F(PK.seed, ADRS(WOTS_HASH, idx, i, f), v)`
  (`wots.rs:55-61`). The signature value of chain i is `chain(i, 0, x_i, sk_i)`; the verifier
  completes it with `chain(i, x_i, 3 − x_i, sig_i)`.
- The WOTS+C public key (the tree leaf) is `T_v(PK.seed, ADRS(WOTS_PK, idx), end_0 ‖ … ‖ end_63)`
  with `end_i = chain(i, 0, 3, sk_i)` (`wots.rs:64-66, 121-125`).
- Admissible probability α = #{x ∈ {0..3}^64 : Σ x = 127} / 4^64
  = 272439115791000444184190344895589 / 2658455991569831745807614120560689152 ≈ 1.02480 × 10⁻⁴
  (exact, `expected_counts.json`); expected tries 1/α = 9,757.98.

### 2.5 FORS (`fors.rs`)

Instance `idx` has 17 trees of 1,024 leaves.

- Leaf s of tree c: `F(PK.seed, ADRS(FORS_TREE, idx, 0, (c << 10) + s), sk_{c,s})` (`fors.rs:47-50`).
- Node j at height z (1..10) of tree c: `H(PK.seed, ADRS(FORS_TREE, idx, z, (c << (10 − z)) + j), left ‖ right)`
  (`fors.rs:33-38, 52-55`).
- Root of tree c = node (10, 0). FORS public key `P = T_k(PK.seed, ADRS(FORS_ROOTS, idx), root_0 ‖ … ‖ root_16)`.
- Opening of tree c: `sk_{c,s_c}` then its path: for z = 0..9, the node at height z with index
  `(s_c >> z) XOR 1`.

### 2.6 The Merkle tree (`scheme.rs:245-284, 401-413`, `lib.rs:27-44`)

Height 24, leaves `leaf(i)` = the WOTS+C public key of index i. Node (z, j), z = 1..24:
`H(PK.seed, ADRS(TREE, 0, z, j), node(z−1, 2j) ‖ node(z−1, 2j+1))`; PK.root = node (24, 0). The
authentication path of `idx` is, for z = 0..23, the node `(z, (idx >> z) XOR 1)`. For a pruned key
"node" means the value function of section 3.3; the verifier cannot tell.

### 2.7 Verification (`scheme.rs:416-436`; 289 permutations)

1. `D = H_msg(R, PK.seed, PK.root, M)`; `(idx, s_0..s_16)` by 2.3. (1 perm)
2. For each c: leaf from the revealed secret, then fold the 10 path nodes: at height z the current
   node is the left child iff bit z of s_c is 0; the parent is node `(z+1, s_c >> (z+1))`. (17 × 11)
3. `P = T_k(roots)`. (3)
4. Digits of `Enc(counter)` (1); reject if Σ ≠ 127 (`InadmissibleEncoding`).
5. Complete the chains: Σ (3 − x_i) = 192 − 127 = 65 steps; leaf = T_v(ends) (8).
6. Fold the 24 path nodes as in step 2 with `idx` and ADRS(TREE) (24); accept iff the result equals
   PK.root. Total 1 + 187 + 3 + 1 + 65 + 8 + 24 = 289 (`params.rs` `EXPECT_VERIFY_PERMUTATIONS`).

### 2.8 Byte layouts

Public key (32 B): `PK.seed(16) ‖ PK.root(16)` (`scheme.rs:29-34`). The EVM verifier takes them as
two `bytes32`, each value left-aligned (high 16 bytes) and the low 16 bytes zero.

Signature (4,420 B; `scheme.rs:127-149`):

| offset | length | content |
|---|---|---|
| 0 | 16 | R |
| 16 + 176 c (c = 0..16) | 16 | FORS secret `sk_{c, s_c}` |
| 32 + 176 c + 16 z (z = 0..9) | 16 | FORS path node at height z of tree c |
| 3,008 | 4 | WOTS+C counter, BE32 |
| 3,012 + 16 i (i = 0..63) | 16 | chain value i |
| 4,036 + 16 z (z = 0..23) | 16 | Merkle path node at height z |

(16 + 17 × 176 = 3,008; 3,012 + 64 × 16 = 4,036; 4,036 + 24 × 16 = 4,420. An earlier revision of
this table gave 2,992 / 2,996 / 4,020, which was wrong; the reference, the vectors and the firmware
always had the offsets above.)

## 3. The signer's key (profile; verifier-invisible)

### 3.1 seed' and the expanded key

`seed` is 32 bytes (test mode: from the host; device mode: from the device's own seed derivation,
the firmware's choice, see 9). `epoch` is a u32, starting at 0.

```
enc  = 01 00 10 18 01 11 0a 40 02 || BE16(127) || 19 01 0b 01 || layout || BE32(epoch)       (20 bytes)
       |  |  n  h  d  k  a  v  wb    T             m  dl b  kl   1, 2 or 3 (section 3.4)
       |  FTS kind 0 = plain FORS
       profile layout version 1
seed' = Keccak256("leanSPHINCS-ledger-v1" || enc || seed)                                     (32 bytes)
SK.seed = seed'
PK.seed = Trunc16(Keccak256("leanSPHINCS" || seed' || 00))
SK.prf  =         Keccak256("leanSPHINCS" || seed' || 01)                                     (32 bytes)
```

Fields of enc: profile version (1), FTS kind (0 = FORS), n (16), h (24), d (1), k (17), a (10), v (64),
digit bits (2), T (BE16 127), digest bytes (25), digest layout (1 = leanVM's `H_msg`, md ‖ leaf),
b (11), kept-set layout (1 = section 3.2), secret layout (1, 2 or 3, section 3.4), epoch (BE32). It
covers every key-shaping parameter as `REPORT.md` 4.2 item 2 requires. The three lines after seed'
are leanVM's `expand_key` (`hash.rs:155-170`) applied to seed': with secret layout 1 and the kept set
forced to the first 2^11 leaves, this signer is leanVM's own signer byte for byte (checked, 8.3).
Vector key: seed `S[i] = 37 i + 11 mod 256`, epoch 0, layout 2: enc = `0100101801110a4002007f19010b010200000000`
(layout 3: `...010300000000`, public key `935ddde7f3c6f1c7e7271eb167aae654b6fa7c58a1ad7b7a78df48314c19b8d4`).

What enc does not list is covered by its first byte, the profile version: the hash (Keccak-256 with
the 0x01 padding), the 4-byte width of the WOTS+C counter, the input layout of Enc, the signer-only
address types 8 to 13 and the leaf-tag input. (Layout 3 did not need a new profile version: it adds
address types and a secret-layout value that no existing key uses, and changes nothing a layout-1
or layout-2 key computes.) **Any change to one of these must take a new profile
version**, hence a new seed' and unrelated keys. The counter width matters for the one-time keys: two
builds that differed only in it would sign two codewords with one key.

Not in enc (open item, section 9): the build mode (test or device, 6.1). A test build and a device
build given the same 32-byte seed derive the same key. The mode is recorded in the stored key header
instead (4.1) and each build refuses a key stored by the other; a test build never draws a seed from
the device's random generator and a device build never accepts one from the host, so the two never
hold the same seed unless someone copies it by hand.

Rotation: a new key is the same seed with epoch + 1 (a fresh seed', hence unrelated secrets and
PK). The PoC stores seed and epoch in its flash page unencrypted, as the base app does.
**Epoch limit:** the epoch is a u32 and never wraps. A key at epoch 2^32 − 1 is not rotated (the
device answers "last epoch"): epoch + 1 would be epoch 0, the first key again with an empty state.

### 3.2 The kept set K (2,048 secret uniform leaves)

```
K = [], q = 0
while |K| < 2048:
    blk = PRF2(ADRS(type KEPT_SET, word3 = q))           # Keccak(PK.seed || ADRS || SK.seed), 32 bytes
    for t in 0..9:                                       # bytes 30, 31 unused
        x = blk[3t] << 16 | blk[3t+1] << 8 | blk[3t+2]   # uniform in [0, 2^24)
        if x not in K: append x to K; if |K| == 2048: stop (rest of blk unused)
    q += 1
sort K ascending  ->  the kept table, 2,048 entries of 3 bytes big-endian (6,144 B)
```

Uniformity: the values are independent and uniform over 2^24 (a 24-bit field of a PRF output,
no reduction), and keeping first occurrences until 2,048 distinct gives every 2,048-subset the same
probability (exchangeability). It is secret because SK.seed is. Blocks: 205 (2,050 values) unless
3 or more of them are duplicates (expected duplicates 2,048² / 2^25 ≈ 0.125, so P ≈ 3 × 10⁻⁴ of a
206th block); the vector key uses 205. Device memory: the device
builds it in RAM as an array of 2,048 u32 (8 KB) with a duplicate check by insertion into the sorted
array (at most 2.1 M word moves, no hashing), then writes the 6,144-byte table to flash (12 pages).
Membership of an index: binary search, at most 11 comparisons; the rank r (0..2,047) of a member is
its position in the table.

### 3.3 The tree of a pruned key: real nodes and surrogates

A node (z, j) is **non-empty** if its subtree `[j·2^z, (j+1)·2^z)` holds a kept leaf. Its value is

```
val(0, i)  = leaf(i)                                            if i in K
val(z, j)  = H(PK.seed, ADRS(TREE, 0, z, j), val(z−1, 2j) || val(z−1, 2j+1))   if (z, j) non-empty, z ≥ 1
val(z, j)  = Sur(z, j) = PRF(ADRS(type PRUNED_NODE, word2 = z, word3 = j))      if (z, j) empty
PK.root    = val(24, 0)
```

Only non-empty nodes and the empty children of non-empty nodes ever enter a hash or a path; every
other node is never computed. Surrogates are PRF outputs under SK.seed with an address type no
verifier hash uses (8), so they are domain-separated from every real hash (same input length as H,
different type word). This is leanVM's `pruned_sibling` (`scheme.rs:303-310`) with the node index
j in word 3 instead of the constant 1; for K = {0..2,047} the two coincide (checked, 8.3).

### 3.4 Secret derivation: three layouts

- **Layout 1 (one PRF per secret; leanVM's):** `sk_i = PRF(ADRS(WOTS_PRF, idx, i))` (`wots.rs:48-51`);
  `sk_{c,s} = PRF(ADRS(FORS_PRF, idx, 0, (c << 10) + s))` (`fors.rs:41-45`).
- **Layout 2 (two secrets per PRF call; the default):** `o = PRF2(ADRS(WOTS_PRF2, idx, j))`,
  `sk_{2j} = o[0..16]`, `sk_{2j+1} = o[16..32]` for j = 0..31; `o = PRF2(ADRS(FORS_PRF2, idx, 0, (c << 9) + p))`,
  `sk_{c,2p} = o[0..16]`, `sk_{c,2p+1} = o[16..32]` for p = 0..511.
- **Layout 3 (eight secrets per PRF call; added after the device measurements):**
  `o = PRF8(ADRS(WOTS_PRF8, idx, g))`, `sk_{8g+i} = o[16i .. 16i+16]` for g = 0..7, i = 0..7;
  `o = PRF8(ADRS(FORS_PRF8, idx, 0, (c << 7) + g))`, `sk_{c,8g+i} = o[16i .. 16i+16]` for g = 0..127,
  i = 0..7. Its enc byte is 3 (3.1), so a layout-3 key shares nothing with a layout-1 or layout-2 key
  of the same seed: another seed', kept set, PK.seed and public key. Against layout 2 it saves
  17 × 384 + 24 = **6,552 permutations per signature** and 2,048 × 24 = **49,152 per key generation**
  (section 5.4). Security: below.

**Default since app 0.3.0: layout 3** (D20: the Makefile default of both the test and the device-mode
build; vectors `vectors_layout3.json`, the default file of the app-level test suites). The device
confirmed section 5.4 on 2026-11-12 (app 0.2.2, test build, second version of the permutation,
`results/session-0.2.2/v2-layout3.json`): key generation 90.8 s (47 APDUs, 528,874 permutations), 50
signatures at s = 1,023 in 11.29 s mean (p99 and max 22.28 s), 5,957 permutations/s in signing, every
signature verified; the same device made layout-2 signatures in 11.91 s mean and a layout-2 key in
102.3 s on 2026-11-11 (`results/poc-nanosp.json`). **Layout 2** stays buildable
(`LS_DEV_LAYOUT=2`, `dist/*-layout2.*`) and keeps the main vectors (`vectors.json`, with the searched
reuse vectors); it was the default of apps 0.1 to 0.2.x, and against layout 1 it saves 17 × 512 + 32 = 8,736 permutations per signature (1.5 s modelled)
and 2,048 × 32 = 65,536 at key generation (11.3 s modelled); the campaign's timing model (70.8 K
per signature, 527 K per key generation) assumes it (`data/report/check_pick.py`, "+k·2^(a−1) +
ceil(v/2)" for the one-PRF signer); the verifier never sees secrets except the opened ones, which
are 16-byte PRF outputs either way. Security: each half of a Keccak-256 output is as pseudorandom as
a truncation; the type word separates the pair calls from every other call, and the layout number in
enc separates the two layouts' keys. Layout 1 is a build option because it makes the signer
identical to leanVM's signer (the oracle), which section 8 item 3 uses. A signature opens one leaf
per FORS tree, so it never reveals both halves of one PRF2 output; two signatures on one instance
may, which reveals two secrets, exactly as layout 1 would.

**Security of layout 3.** Claim: under the assumption that already carries layouts 1 and 2 (Keccak
with a secret 256-bit SK.seed in its input is a PRF; in the ideal-permutation model, Keccak-f[1600]
is a random permutation), all the WOTS+C and FORS secrets of a layout-3 key are jointly
indistinguishable from independent uniform 16-byte strings, with the same bound as for layout 2.

1. *One call.* PRF8(x) is the first 1,024 bits of the output of the sponge Keccak[c = 512] on the
   padded input. The sponge construction with a random permutation is indifferentiable from a random
   oracle with arbitrary output length up to a distinguishing advantage of about N²/2^(c+1) for N
   permutation queries (Bertoni, Daemen, Peeters, Van Assche, "On the Indifferentiability of the
   Sponge Construction", EUROCRYPT 2008, LNCS 4965, pp. 181-197, its main theorem; cryptobib key
   `EC:BDPV08`; the bound is quoted from memory, the paper was not re-read for this revision). With c = 512 the bound is N²/2^513: nothing
   below 2^256 work. The bound does not depend on how many output bits are read, as long as they
   are read by the sponge's own squeezing rule; reading 128 bytes of a 136-byte rate is that rule
   (it is what SHAKE256 does for any output length up to 136 bytes per permutation). So PRF8 keyed
   by SK.seed is a PRF with 1,024-bit outputs, to the same advantage as PRF2 with 256-bit outputs
   (key search 2^256, capacity 2^256), and its eight 16-byte fields are jointly uniform and
   independent: the generic 128-bit level of the scheme (n = 16) is not affected. What is *not*
   claimed: more than the capacity's generic security, or anything if more than the rate were read
   (bytes 136..199 are never output).
2. *Many calls.* Distinct calls have distinct inputs (the group index in the address), so their
   outputs are independent in the PRF game, as for layouts 1 and 2.
3. *Domain separation from every other hash call.* An input of PRF8 is 80 bytes with the type word
   12 or 13 at bytes 32..36. Every other call of table 2.2 either has another length, so another
   padded block (F 64, Enc 68, T_k 320, T_v 1,072, PRF_msg 93, H_msg 84, seed' 73, PK.seed / SK.prf
   44, the test DRBG 63, the leaf tag 67), or is an 80-byte call of the form PK.seed ‖ ADRS ‖ 32
   bytes with another type word (H: 2 or 3; PRF: 5, 6, 8; PRF2: 9, 10, 11). No verifier-visible
   hash and no other signer hash uses types 12 and 13, so no PRF8 input is ever the input of
   another call, and the first 32 output bytes of a PRF8 call (which equal Keccak-256 of its input)
   are the output of no other call. A layout-3 key never makes a PRF2 call for a secret and a
   layout-2 key never makes a PRF8 call; and their SK.seed differ anyway (enc).
4. *What a signature reveals.* One secret per FORS tree: 16 of the 128 output bytes of one call.
   The other seven secrets of that call stay secret by item 1 (joint pseudorandomness), exactly as
   the other half of a PRF2 output does in layout 2. Signatures that reuse a FORS instance can
   reveal up to all eight fields of one call (128 of the 200 state bytes after the permutation);
   the 72 unrevealed bytes (576 bits) keep the state, hence SK.seed, out of reach, and the revealed
   fields are the ones layout 1 would reveal too.
5. *What changes for an implementation attack.* One permutation now carries eight secrets instead
   of two: a fault or a leak in one PRF8 call touches eight FORS leaves (or eight chains) of one
   instance. For FORS the leaf tag (4.6) and verify-before-release see such a fault as they see one
   in layout 2 (another P on a used leaf is refused); for key generation a faulted WOTS secret
   gives a wrong leaf value, which is then the stored and re-checked value, as in layout 2. The
   device wipes the whole 128-byte output and the output state after use (the `secret_ctx_t` wipe
   in `ls_dev.c`; the generic path wipes its 200-byte state and 128-byte digest).

## 4. Algorithms

### 4.1 Persistent storage (flash, 512-byte pages; in the app's 400 KB window)

| region | offset | bytes | pages | content |
|---|---:|---:|---:|---|
| key header | 0 | 512 | 1 | magic "LSP1" (0..4), profile 1 (4), layout (5), status (6: 0 empty, 1 key generation running, 2 ready), epoch BE32 (7..11), seed (11..43, unencrypted in the PoC), PK (43..75), build mode (75: 0x44 'D' device, 0x54 'T' test); 76 bytes used |
| keygen checkpoint | 512 | 512 | 1 | next rank r (BE16; 2,048 = tree complete), stack depth (1 B), 24 stack entries of 20 B (z 1 B, j BE24, value 16 B), 10 write-back cursors, check word BE32 (FNV-1a of the bytes before it); 497 bytes used |
| state | 1,024 | 512 | 1 | bitmap (0..256, bit r = byte r >> 3, bit r & 7, LSB first), count BE16 (256..258, = popcount), epoch BE32 (258..262), magic "LSS1" (262..266), PK.root (266..282), check word BE32 (282..286) = FNV-1a-32 of bytes 0..282; 286 bytes used |
| kept table | 1,536 | 6,144 | 12 | 2,048 × 3 B, sorted |
| leaf cache | 7,680 | 32,768 | 64 | val(0, K[r]) for r = 0..2,047, by rank |
| level cache | 40,448 | 131,072 | 256 | for z = 12..23 in order, 2^(24−z) slots of 16 B: val(z, j) at slot j; slots never read are zero (131,040 bytes used) |
| leaf tags | 171,520 | 16,384 | 32 | 2,048 × 8 B by rank (section 4.6); all zero = no tag |
| total | | 187,904 | 367 | 46 % of the 400 KB window |

FNV-1a-32: h = 2166136261; for each byte b: h = ((h XOR b) × 16777619) mod 2^32. It is a check
against torn and blank pages, not against an attacker (who, with write access to the flash, has the
seed anyway).

**The state page is valid only if** its magic is "LSS1", its check word matches, its epoch and
PK.root are the loaded key's, and its count equals the popcount of its bitmap. A page of zeros
(magic), an erased page of 0xFF (magic) and a page torn in the middle of a write (check word, up to
a 2^−32 chance) are therefore all refused: the key loads, the public key can be read, and every SIGN
is refused ("state inconsistent"). Before this revision a page of zeros was a valid empty state for
an epoch-0 key (count 0 = popcount 0, epoch 0): the device would have forgotten every used leaf.
There is one state page and no sequence number: a physical rollback of the page to an older valid
content is not detected (section 9).

**The header is checked at load.** A build loads a header only if its mode byte is its own (a key
made by a test build is never loaded by a device build, and the reverse). For a ready key, PK.seed
in the header must equal the one derived from the stored seed, and PK.root must equal
`H(PK.seed, ADRS(TREE, 0, 24, 0), slot(23, 0) ‖ slot(23, 1))` computed from the two stored level-23
nodes (1 permutation). If not, the key is not loaded: no public key is returned, nothing is signed.

Level z starts at offset `16 · (2^13 − 2^(25−z))` inside the level cache (z = 12 at 0, z = 13 at
65,536, …). The vectors give `kept_table_keccak` = Keccak256(table) and `cache_keccak` =
Keccak256(leaf cache ‖ level cache), with unused slots zero, and the hash of each level.
Of the 8,190 level slots, the vector key writes 6,362 (non-empty nodes and needed surrogates).

Unit vectors: `units.state_page_empty`, `units.state_page_preload_3`, `units.fnv1a_abc`, and
`state_page_after` of every vector signature (the 286 bytes).

Why this cache (decision D6): with the leaf values and levels ≥ 12 stored, any path node at a
level z ≥ 12 is a flash read, and a path node at z < 12 is a subtree of ≤ 2,048 leaves that holds
on average 2^(z+1)/2^13 kept leaves: it is rebuilt from cached leaf values and surrogates, never
from WOTS+C keys. Path cost over all 2,048 leaves of the vector key: min 12, mean 21.2, median 12,
p99 63, max 69 permutations (counted, `checks/stats.json`). The campaign's model used a 1,024-node
cache and 1,035 to 1,290 permutations for the path.

### 4.2 Key generation (resumable)

Input: seed, epoch, layout. RAM: kept-table build 8 KB (phase A only), stack 480 B, one WOTS+C leaf
(the 64 chain ends can be absorbed into T_v as they are produced: one 200-byte Keccak state plus a
136-byte block buffer; or 1 KB of ends), one 512-byte write-back buffer for the leaf cache and one per
level 12..23 (6.5 KB, optional): under 17 KB in total.

```
A. seed', PK.seed, SK.prf (3 perms); kept table (≈205 perms); write table and header (status 1).
B. stack = []                                   # entries (z, j, value); levels strictly decrease to the top
   for r = 0 .. 2047:                           # x = K[r] in increasing order
       x = K[r]; v = leaf(x)                    # WOTS+C public key: secrets, 3 steps on 64 chains, T_v
       store v at leaf cache[r]
       top = 24 if r = 2047 else bitlength(x XOR K[r+1])   # level of the lowest common ancestor
       z = 0, j = x
       while z < top:
           if z + 1 = top and r < 2047: break               # (z, j) is the LCA's left child: wait
           if j odd:
               if stack top is (z, j − 1, u): pop it; left = u
               else: left = Sur(z, j − 1); store(z, j − 1, left)
               right = v
           else:
               left = v; right = Sur(z, j + 1); store(z, j + 1, right)
           store(z, j, v)
           z, j = z + 1, j >> 1
           v = H(PK.seed, ADRS(TREE, 0, z, j), left || right)
       if r < 2047: store(z, j, v); push (z, j, v)
       else: PK.root = v                         # z = 24, j = 0
   store(z, j, v) writes v to level cache slot j of level z if 12 ≤ z ≤ 23 (else nothing).
   When the last leaf is done: flush, write zeros to the level-cache pages never reached, then the
   last checkpoint: next rank 2,048, stack = the single entry (24, 0, PK.root).
V. RE-CHECK (not checkpointed, RAM only): run the loop of B again over r = 0..2047 with
       v = the STORED leaf cache[r]      instead of leaf(x)       (no WOTS+C key is rebuilt)
       store(z, j, v) replaced by: if 12 ≤ z ≤ 23, the stored slot j of level z must equal v
   and at the end the value at (24, 0) must equal the PK.root of B. Any difference: the header
   status goes back to 0 (no key), error FAULT; the key never becomes usable.
C. in this order: the leaf-tag region all zero (32 pages); the state page (bitmap zero, count 0,
   epoch, "LSS1", PK.root, check word); PK into the header; header status 2 (last: this write
   makes the key usable).
```

The re-check (review R6) is there because a power cut inside the rewrite of a partly filled cache
page can damage slots committed by earlier slices: PK.root comes from the RAM stack and would still
be right, and every signature whose path met a damaged slot would be refused after its leaf was
marked used. The re-check costs nodes + surrogates permutations (51,639 for the vector key, about
8.9 s modelled) and reads back every byte a signature path can use: the kept table (it drives the
walk), the leaf cache, the level cache. A restart during V finds the checkpoint "2,048" and begins V
again; a restart during C does V and C again (C's writes are the same bytes).

Every node a signature path can read is stored exactly once, and in increasing j within a level,
so one write-back page per level suffices. This loop equals the recursive definition of 3.3 (checked
by `selftest`: the stack root equals `val(24, 0)` recomputed recursively).

Slices and checkpoints: a slice processes leaves until the next leaf (at most 232 + 48 permutations:
the leaf plus at most 24 nodes and 24 surrogates) would pass 11,600 permutations, flushes the dirty
write-back pages, then writes the checkpoint page (next r and the stack) last. The checkpoint write
commits the slice; a power cut before it repeats the slice, whose writes are deterministic and so
idempotent. On resume: read the checkpoint, reload the partial pages from flash. The reference
counts **46 slices** for the vector key's tree, the largest 11,598 permutations; phase A (208 perms)
shares the first slice. Phase V is sliced by the same rule on its own costs: **5 more slices**
(11,584, 11,598, 11,583, 11,581, 5,293 for the vector key), so a key generation is 51 APDUs. Key
generation never needs more than one slice's state in RAM.

### 4.3 Signing

Input: M (32 B); in test mode also `rnd_seed` (32 B) (section 6.1). Randomness `rand(n)`: the TRNG
(`cx_trng_get_random_data`) in device mode, the test DRBG in test mode.

```
1. s = popcount(bitmap); if s ≥ 1024 or count ≥ 1024: REFUSE ("key exhausted: rotate to epoch+1").
2. opt_rand = rand(16); R0 = PRF_msg(SK.prf, opt_rand, M).                         (1 perm)
3. for t = 0, 1, 2, ... (t < 2^24, else ERROR):
       R = (R0 + t) mod 2^128, R0 and R read as 16-byte big-endian integers   # no PRF per attempt
       D = H_msg(R, PK.seed, PK.root, M); (idx, s_0..s_16) from D                  (1 perm)
       r = rank of idx in the kept table, or continue if idx is not kept
       if bit r of the bitmap is 0: accept (fresh leaf); break
       [never-reuse build: continue]
       coin: repeat { u = rand(3) as a 24-bit big-endian integer } until u < 2^24 − s
             if u < 2048 − s:
                 if tag slot r is all zero: continue      # used, but no record of what it signed: never reused (4.6)
                 accept (reused leaf); break
       continue
4. (attempt count t + 1 is never output, logged or sent.)
5. STATE WRITE: if the leaf is fresh, set bit r, count = s + 1, write the state page now,
   before any further work; a reused leaf leaves the state unchanged.
6. FORS: build the 17 trees of instance idx (secrets by the layout, leaves, nodes), keep the 17
   openings and roots; P = T_k(roots).                                              (43,506 perms)
7. WOTS+C: least c ≥ 0 with Σ digits(Enc(c)) = 127 (c < 2^24, else ERROR); secrets; chain i
   walked x_i steps from sk_i, counting the steps actually taken.        (c + 1, 32, 127 perms)
8. Path: for z = 0..23 the node (z, (idx >> z) XOR 1): z ≥ 12 from the level cache; z < 12 by
   val() of 3.3 over the kept leaves in its range (binary search) and the leaf cache.  (12 + rebuild)
9. Fault checks 1 to 3 (4.4).
10. LEAF TAG (4.6, check 4): tag = Tag(idx, P, c) from the signature buffer. Slot r empty: write
    the tag, read it back (a reused leaf with an empty slot is a FAULT). Slot r filled: it must
    equal the tag, else FAULT and nothing is released.
11. Release R ‖ FORS ‖ BE32(c) ‖ chains ‖ path.
```

The acceptance rule, exactly. A used leaf is accepted with probability β(s) = (2^11 − s)/(2^24 − s),
s = popcount of the bitmap at the start of the signature. The draw u is uniform over
[0, 2^24 − s) by rejection (the rejection probability is s/2^24 ≤ 2^−14 per draw), so
P(u < 2^11 − s) = β(s) exactly, with integer comparisons only. With this rule an attempt succeeds
with probability p_s = (2^11 − s)/2^24 + (s/2^24)·β(s) = (2^11 − s)/(2^24 − s), and the accepted leaf is
a used one with probability s/2^24, the rate of a full 2^24-leaf stateless tree: the index
transcript has the full-tree law (REPORT.md 4.2, verdict PR1/PR2, three independent checks).
Requirements from there: K uniform and hidden (3.2), a secret coin (TRNG), a hidden attempt
count, refusal at the cap (step 1). **What "hidden attempt count" means here, exactly.** R = R0 + t
with R0 a secret uniform PRF output reveals nothing about t **to a party that sees only signatures**
(a chain observer, a verifier). The connected host is not such a party: it times the device, and the
grind takes about one permutation per attempt, so the host learns t to within its timing resolution,
and with t it has R0 = R − (t − 1) and every index the grind rejected (none of them a fresh kept
leaf). The device-mode restrictions of 4.7 remove the exact channels (step counts at a host-chosen
budget, permutation totals); the timing channel to the host remains and is accepted (REPORT.md 7).

**A used leaf without a tag** (4.6) is skipped even when the coin accepts it. In normal operation
such leaves are only the phantoms left by an aborted or interrupted signature; each one lowers the
reuse probability of an attempt by 1/2^24 × β(s), so with p phantoms the index law is within
p × β(s)/2^24 ≤ p × 2^−37 per signature of the full-tree law. After a test-mode preload every
preloaded leaf is tagless, so a test build at a preloaded state never reuses a preloaded leaf: its
grind statistics equal the rule's (the coin is still drawn), its repeat rate does not. Never-reuse build switch `LS_NEVER_REUSE=1`: p_s = (2^11 − s)/2^24; it removes the coin
as a fault target at a privacy distance of 0.031 at the cap (REPORT-PHASE2 7, "Refuting 0.37").

Reuse and the one-time key. **Without faults**, a reused leaf has the same FORS instance, hence the
same P, the same least counter and the same WOTS+C signature; only FORS is used a second time, which
the lifetime bound counts (REPORT.md 4.1). **With one fault this does not hold by itself** (reviews
R1, R2): a fault in a FORS secret, a FORS node, T_k or the 16 bytes handed to the counter search
gives another P', and a counter search that misses the least counter gives another codeword for the
same P; either way the one-time key signs a second codeword, the signature is valid, and checks 1
to 3 of 4.4 cannot see it (the verifier recomputes P' from the released openings). Two codewords
under one WOTS+C key bring a forgery down to about 2^50 to 2^60 hashes (review-crypto.md R1). The
leaf tag (4.6) is what makes "one codeword per one-time key" hold under such faults: a signature on
a used leaf is released only if it carries the codeword recorded at that leaf's first release.

### 4.4 Fault checks (before release)

1. Digit-sum re-check, **on the chain steps actually walked**. The chain loop increments a counter
   next to each hash call (`ls_th16_chain_walked` in the firmware, `chain_walked` in the reference),
   so the count is the number of F calls executed, not the digit that was asked for. Required: for
   every chain i the count equals x_i (≤ 3), and the 64 counts sum to 127. A digit changed after
   the search, or a chain that stopped early, fails here and the chain values are wiped. (0 perms)
2. Digest re-check: recompute `H_msg(R, …)` from the R placed in the signature buffer; its idx and
   s_c must equal the ones used, idx must be kept, and bit r must be set in the stored state. (1 perm)
3. Verify before release: run 2.7 on the signature buffer against the stored PK. (289 perms)
4. The leaf tag (4.6), computed from the P that check 3 recomputed out of the signature buffer and
   from the counter in the signature buffer. (1 perm)

On any failure: return an error, release nothing, keep the state as written. Checks 1 to 3 are the
"minimal" countermeasures of REPORT-PHASE2 7 (verify-before-release and the target-sum re-check);
the redundant index is check 2. Cost 291 permutations.

What each one sees. Check 3 catches any fault that leaves the signature invalid: a wrong path node,
a wrong chain value above the released position, a wrong opening. It does **not** catch a fault that
is consistent with itself: a faulted FORS tree or T_k (the verifier recomputes the same faulted P),
or a non-least counter (any admissible counter verifies). Those are harmless on a leaf that is
signed once and fatal on a leaf that is signed twice; check 4 covers exactly them. A fault on the
**first** signature of a leaf is released (it is a valid signature of the message) and its tag
records the faulted codeword, so the honest codeword of that leaf can never follow it.

### 4.5 Slicing of signing (≤ ~11,600 permutations per APDU)

The signing state (R0, t, idx, r, FORS openings, roots, c, the signature buffer) stays in RAM between
APDUs; an abort discards it (after step 5 the bit stays set: a phantom entry, which leaks nothing,
REPORT.md 4.2 item 3). Suggested cuts: grind 11,000 attempts per APDU; FORS 4 trees per APDU
(10,236 perms); counter search 11,000 tries per APDU; one final APDU for secrets, chains, path and
checks (at most 32 + 127 + 69 + 290 = 518 for the vector key). Expected APDUs at s = 1,023: about 2 + 5 + 1.4 + 1 ≈ 10.

### 4.6 The leaf tag

```
Tag(idx, P, c) = first 8 bytes of Keccak256("leanSPHINCS-ledger-leaf-tag" ‖ PK.seed ‖ BE32(idx) ‖ P ‖ BE32(c)),
                 then byte 0 := byte 0 OR 0x01                                   (67 bytes hashed, 1 perm)
```

P is the FORS public key (16 B) and c the WOTS+C counter: together with idx they fix the codeword
the one-time key of leaf idx signs (the digits of Enc(c) over P). The tag string differs from every
other call's first bytes and the input length (67) from every other call's, so the tag is
domain-separated; PK.seed binds it to the key. Forcing the low bit makes a tag never all zero: an
all-zero slot means "no tag". The tag is public information (P and c are in the signature); it is
stored to be compared, not to be hidden. Unit vector: `units.leaf_tag`.

Storage: slot r (8 bytes at offset 171,520 + 8 r) for the kept leaf of rank r. Key generation
(phase C) and a test-mode preload write the whole region to zero.

Rule. At step 10 of 4.3, after checks 1 to 3 passed, with P and c taken from the signature buffer:

| stored slot r | grind said | action |
|---|---|---|
| all zero | fresh leaf | write Tag into the slot, read it back, compare; then release |
| all zero | reused leaf | FAULT (the grind saw a tag, see below), nothing released |
| equal to Tag | either | release |
| anything else | either | FAULT, nothing released: this one-time key has signed another codeword |

The decision is taken on the stored slot, not on the grind's fresh / reused flag, so a fault on the
bitmap test or on the coin cannot turn a second, different signature into a "first" one. In the grind
(4.3 step 3) a used leaf that the coin accepts is taken only if its slot is not all zero; otherwise
the grind moves on. So a used leaf with no tag is never signed again.

Write order of one signature, and what a power cut (or an abort by the host) at each point leaves:

| # | event | storage after it | a cut right after leaves |
|---|---|---|---|
| 0 | grind (RAM only) | unchanged | nothing: no leaf used |
| 1 | STATE WRITE at acceptance (fresh leaf only): bit r, count + 1, check word | bit r set | a used leaf **without a tag** (a phantom): never signed again; it costs one of the 1,024 uses |
| 2 | FORS, counter search, chains, path, checks 1 to 3 (RAM only) | bit r set, slot r empty | the same phantom |
| 3 | TAG WRITE (fresh leaf only), read back | bit r set, slot r = Tag | a used leaf with its tag; the signature was not released; a later reuse of this leaf releases the same codeword |
| 4 | release (GET_SIG) | the same | |

A cut **inside** write 1 leaves a torn state page: refused at load (4.1), signing stops; whether the
device can leave such a page is unknown here (section 9). A cut **inside** write 3 can leave slot r,
and (the flash page being rewritten whole) the other 63 slots of its page, with arbitrary content:
a slot that reads all zero makes its leaf a phantom, any other wrong content makes every later
signature on that leaf a FAULT. Both directions refuse; neither can release a second codeword
(a damaged slot equals the tag of a different codeword with probability 2^−63). A reused leaf
writes nothing (no state write, no tag write).

The never-reuse build switch (`LS_NEVER_REUSE=1`) stays: with it a used leaf is never accepted, no
coin is drawn and no tag is ever compared (tags are still written).

Cost: 1 permutation per signature, 2 page writes per signature on a fresh leaf (state, tag) instead
of 1, 16,384 bytes of flash, one 16 KB zero write at key generation.

### 4.7 Device-mode restrictions

A device-mode build (the default build, 6.1):

- returns **no signing statistics**: the sign status is one byte (more / done), GET_STATS is
  refused, the key-generation status carries the progress (next kept leaf) but no permutation count
  (the tree's total depends on the kept set);
- takes **no step budget from the host**: a SIGN or KEYGEN step carries no data and runs the
  device's own slice of 11,600 permutations. (With a host budget of 1 every grind attempt was one
  APDU, so the step count gave t exactly, and every kept leaf's tree work at key generation was one
  APDU, which shows the gaps between kept leaves.)
- accepts no seed, no randomness and no state from the host;
- its BENCH command returns no byte read from flash and writes only its own scratch pages.

**Residual leak to the host (accepted, not fixed):** the duration of each step and the number of
steps. A step that ends the grind early, the number of grind steps (t ≈ 11,600 per full step) and
the duration of the last grind step give the host t to within its timing resolution (about one
attempt per 172 µs at the reference rate, modelled), hence R0 and the rejected indices as in 4.3;
the duration of the final step gives the path cost (12 + rebuild), a K-dependent quantity. Nothing
of this reaches a party that only sees signatures. Constant-time padding of the grind is not
possible (its length is the secret) and is not attempted.

## 5. Permutation counts per phase

### 5.1 Key generation (counted on the vector key; expected from the hypergeometric law)

| phase | counted (vector key) | expected | note |
|---|---:|---:|---|
| seed', PK.seed, SK.prf | 3 | 3 | |
| kept set | 205 | 205 (206 with P ≈ 3 × 10⁻⁴) | |
| leaves | 475,136 | 475,136 | 2,048 × (32 secrets + 192 steps + 8 for T_v); layout 1: +65,536 |
| real nodes | 26,843 | 26,849.7 | non-empty nodes, levels 1..24 |
| surrogates | 24,796 | 24,802.7 | = nodes + 1 − 2,048 (identity holds exactly) |
| tree total | 526,983 | 526,996 | 90.9 s at 5.8 K/s [modelled] |
| re-check of the stored caches (phase V) | 51,639 | 51,652.4 | = real nodes + surrogates; 8.9 s [modelled] |
| **total** | **578,622** | 578,648 | 99.8 s at 5.8 K/s [modelled]; layout 1: +65,536 (the layout-1 vector key counts 644,314; 111.1 s) |

Campaign model (`check_pick.keygen`, P99r): 526,788, which is the same tree part (526,775 expected
here without phase A) and omits phase A (208 perms). Agreement within 0.04 %.

### 5.2 Signing at state count s (layout 2)

| phase | perms | distribution |
|---|---:|---|
| PRF_msg | 1 | fixed |
| grind | G | geometric on {1, 2, …} with p_s = (2,048 − s)/(2^24 − s): mean 1/p_s; quantile q at ⌈ln(1 − q)/ln(1 − p_s)⌉ |
| FORS | 43,506 | fixed: 17 × (512 PRF2 + 1,024 leaves + 1,023 nodes) + 3 (layout 1: 52,210) |
| counter search | C | c + 1 tries; geometric with α = 1.0248 × 10⁻⁴: mean 9,758.0, median 6,764, p99 44,935 |
| WOTS+C secrets | 32 | fixed (layout 1: 64) |
| chains | 127 | fixed (Σ x_i = T) |
| path | 12 + rebuild | per leaf, key-dependent: vector key mean 21.2, max 69 |
| digest re-check | 1 | fixed |
| verify | 289 | fixed |
| leaf tag | 1 | fixed (4.6) |
| test DRBG | ≥ 1 | test mode only, not part of the device count |

| s | grind mean | grind p99 | total mean | p50 / p95 / p99 / p99.9 | mean / p99 at 5.8 K/s [modelled] |
|---:|---:|---:|---:|---|---|
| 0 | 8,192.0 | 37,724 | 61,928 | 59,016 / 86,647 / 103,829 / 127,491 | 10.7 s / 17.9 s |
| 512 | 10,922.3 | 50,297 | 64,658 | 61,320 / 93,074 / 112,749 / 139,762 | 11.1 s / 19.4 s |
| 1,023 | 16,367.0 | 75,371 | 70,103 | 65,592 / 107,118 / 133,953 / 171,827 | 12.1 s / 23.1 s |

(`checks/sign_law.json`: exact geometric laws convolved, path at its mean; at s = 1,023,
P(T > 35 s at 5.8 K/s) = 1.5 × 10⁻⁴ [modelled]; `sign_law.json` was computed before the tag: the
table adds its one fixed permutation to every figure.) Fixed part: 43,978. Never-reuse build: grind mean
2^24/(2,048 − s), 16,368.0 at s = 1,023.

### 5.3 Reconciliation with the campaign's model (70.8 K per signature)

`check_pick.sign_dist` for P99r gives mean 70,827 and p99 134,728 (23.2 s) at s = 1,024 with a
1,035-permutation path. This spec at s = 1,023 (the last state that signs; 1,024 refuses): 70,103.

| item | model | this spec | difference |
|---|---:|---:|---:|
| PRF_msg + digest-size term | 1 + 1 | 1 | −1 (the model's `ceil((h + ka)/256)` term; the H_msg call is the grind's first attempt) |
| grind mean | 16,383 (s = 1,024) | 16,367.0 (s = 1,023) | −16 |
| FORS | 43,486 + 4 | 43,506 | +16 (the model counts 1,022 nodes per tree and 4 for T_k: there are 1,023 and T_k is 3) |
| counter | 9,758 | 9,758 | 0 |
| secrets + chains | 32 + 127 | 32 + 127 | 0 |
| path | 1,035 | 21.2 | −1,014 (cache of 4.1) |
| fault checks and leaf tag | 0 | 291 | +291 |
| **mean** | **70,827** | **70,103** | **−724** |

The model's p99 (134,728) and this one (133,953) differ by the same fixed offset. Key generation:
the model has no re-check; with it the key generation is 578,622 permutations, 99.8 s [modelled],
against the 180 s budget. Phase 2's
"+421" for the countermeasures was 283 (P99a verify) + 138 (redundant index, coin and S-write);
here it is 289 + 1, the coin and the state write being checked by re-reading the state (check 2).

### 5.4 Layout 3 (eight secrets per PRF call)

Counted on the layout-3 vector key (`vectors_layout3.json`), expected as in 5.1 and 5.2:

| | layout 2 | layout 3 | saved |
|---|---:|---:|---:|
| FORS secrets per signature | 17 × 512 = 8,704 | 17 × 128 = 2,176 | 6,528 |
| FORS in all | 43,506 | 36,978 | 6,528 |
| WOTS+C secrets per signature | 32 | 8 | 24 |
| fixed part of a signature | 43,978 | 37,426 | 6,552 |
| mean signature at s = 1,023 | 70,103 | 63,551 | 6,552 (9.3 %) |
| p50 / p95 / p99 / p99.9 at s = 1,023 | 65,592 / 107,118 / 133,953 / 171,827 | 59,040 / 100,566 / 127,401 / 165,275 | 6,552 |
| mean signature at s = 0 | 61,928 | 55,376 | 6,552 |
| a kept leaf at key generation | 32 + 192 + 8 = 232 | 8 + 192 + 8 = 208 | 24 |
| key generation, leaves | 475,136 | 425,984 | 49,152 |
| key generation, total (expected) | 578,648 | 529,496 | 49,152 (8.5 %) |
| key generation, counted on the vector key of the layout | 578,622 | 528,874 | (another kept set: 26,694 nodes, 24,647 surrogates) |
| key-generation slices of 11,600 (tree + re-check) | 46 + 5 | 42 + 5 | 4 |
| FORS trees per slice of 11,600 | 4 (10,236) | 5 (10,875) | |

The grind and the counter search are unchanged (they are verifier-visible hashes). Seconds at the
rates measured on the device: `notes/ledger-poc/keccak-opt2.md`.

## 6. Test mode and the vectors

### 6.1 Test mode and device mode

Two builds, chosen at compile time, with different app names so that they cannot be mistaken on
the device or by the host:

| | device mode (**the default build**) | test build (`LS_TEST_MODE=1`) |
|---|---|---|
| app name | `leanSPHINCS PoC` | `leanSPHINCS TEST` |
| seed | 32 bytes from the device's random generator at KEYGEN; a host seed is refused | from the host; **a key from the device's random generator is refused**, so every test key is a known-seed key |
| signing randomness | the device's | the test DRBG below when the host gives `rnd_seed`, else the device's |
| state preload, statistics, step budget | refused (4.7) | available |
| header mode byte (4.1) | 0x44 | 0x54 |

Each build loads only a key whose header carries its own mode byte. The mode is not part of enc
(3.1): listed as open in section 9.

In the test build the host supplies the 32-byte seed and the epoch at key generation, and a 32-byte
`rnd_seed` with a SIGN. The device then draws its randomness from the DRBG

```
stream = Keccak256(TAG || rnd_seed || BE32(0)) || Keccak256(TAG || rnd_seed || BE32(1)) || ...
TAG = "leanSPHINCS-ledger-test-rng" (27 bytes)
```

consumed in order without gaps: the first 16 bytes are opt_rand, then 3 bytes per coin draw in the
order the grind makes them (a draw may straddle two blocks). Nothing else is random. In device mode
the same calls read the TRNG. A test build must never hold a real key: it lets the host choose R0
and the coins and set the state.

### 6.2 Vectors (`vectors/leansphincs-p99r/vectors.json`)

- **key**: seed, epoch, layout, enc, seed', PK.seed, SK.prf, PK, kept blocks, first and last 8 kept
  indices, `kept_table_keccak` (full table in `kept_table.hex`), `leaf_values_keccak`,
  `cache_keccak` and per-level hashes, key-generation counts per phase and slices.
- **signatures** (10, layout 2; i = 0..7 in this order, then the two below), messages `M_i[j] = 7j + 3 + 29i mod 256`, `rnd_seed_i = Keccak256("leanSPHINCS-ledger-vector-rnd" ‖ BE32(i))`:
  `s0`, `s1`, `s2` (one chain of states from 0), `s512`, `s512_never_reuse` (never-reuse build),
  `s1023b` (preloaded 1,023), `s1022` (preloaded) then `s1023` (continuing);
  `s1023_tagless_skip` (preloaded 1,023, message M_8, rnd_seed = Keccak256("…vector-rnd" ‖ BE32(58,566)),
  the inputs of the former `s1023_reuse`): the grind meets a used leaf, the coin accepts it
  (u < 1,025), the leaf has **no tag** (it was preloaded), so it is skipped and the grind goes on to
  a fresh leaf; and `s1023_reuse_tagged` (the state and tags after `s1022`, message M_9, rnd_seed =
  Keccak256("…vector-rnd" ‖ BE32(15,146,760)), the least such seed, `checks/find_reuse_tagged.py`):
  the first kept leaf the grind meets is the one `s1022` signed, the coin accepts it, **its tag
  matches**, and the signature is released with the counter and chain values of `s1022`; state and
  tags unchanged. Preload of s bits: ranks `(1021 r + 7) mod 2048`, r = 0..s−1; a preload clears
  every tag. Each gives the state before and after (hex), the non-empty tag slots before and after
  (`{rank: hex}`), the state page after (286 bytes), the signature, and a trace: opt_rand, R0, R,
  attempts, kept hits, used hits, coin draws, reused, tagless skips, digest, idx, rank, the 17 FORS
  leaves and roots, P, the counter, the 64 digits, the leaf value, the 24 path nodes, the tag, and
  the permutation count per phase.
- **refused** (2): the inputs of `s1023_reuse_tagged` with one fault each, both refused with
  "tag mismatch" although the withheld signature verifies (its Keccak-256 is given):
  `s1023_reuse_fors_fault` (bit 0 of byte 0 of the secret of FORS tree 0, leaf = opened leaf XOR
  0x3FF, flipped: another P, signed by the same one-time key) and `s1023_reuse_skip_counter` (the
  counter search takes the second admissible counter). State and tags stay as they were.
- **refusal**: the state after `s1023` (count 1,024) and the result REFUSED.
- **layout_one_prf**: the layout-1 key and one signature.
- **`vectors_layout3.json`** (a second file with the same fields; `leansphincs_ref.py vectors3`,
  re-derived by `check3`): the vector seed at layout 3 (enc byte 3, another seed', kept set and
  public key), the eight planned signatures `s0` .. `s1023` at the same messages and test
  randomness, the refusal at the cap, and unit vectors of PRF8 (the whole 128-byte output of one
  WOTS and one FORS group, and of the empty input). The searched reuse vectors are layout 2's only
  (their seeds were searched on its kept set). `kept_table_layout3.hex`,
  `expected_counts_layout3.json`, `checks/verify_inputs_layout3.txt` (8 signatures, 5 corrupted).
- **units**: an address, Keccak256(""), coin draws for s = 0, 1, 512, 1,023 from one DRBG, a leaf
  tag, two state pages, FNV-1a-32 of "abc".
- **key**: also the re-check's slices and `header_root_check`.
- `checks/verify_inputs.txt`: every signature plus five corrupted ones, for any verifier.

## 7. Decisions (where PHASE3-LEDGER.md was not byte-exact)

| id | decision | reason |
|---|---|---|
| D1 | seed' feeds leanVM's `expand_key` unchanged (SK.seed = seed') | keeps the oracle's derivation; layout 1 with K = first 2^11 is then leanVM's signer, which gives a byte-for-byte cross-check (8.3) |
| D2 | enc is the 20-byte string of 3.1, including the secret layout and the epoch | "every key-shaping parameter" (REPORT 4.2 item 2); the layouts then give unrelated keys |
| D3 | signer-only address types 9, 10, 11; surrogates keep leanVM's type 8 with j in word 3 | domain separation by the type word, the mechanism of all other calls; type 8 equals leanVM's for its contiguous case |
| D4 | kept set by 24-bit fields of PRF2 blocks, first occurrences, sorted (3.2) | exact uniformity with no modular reduction; 205 perms; bounded 8 KB RAM |
| D5 | secret layout 2 (two per PRF): the default of apps 0.1 to 0.2.x and of the main vectors; since 0.3.0 a build option beside the default layout 3 (D20) | −8,736 perms per signature, −65,536 per key against layout 1; the campaign's timing model assumes it; layout 1 stays as the oracle-identical option |
| D20 | secret layout 3: eight secrets from the first 128 bytes of one sponge output block (PRF8), address types 12 and 13, enc byte 3 (3.4) | −6,552 perms per signature and −49,152 per key against layout 2; one squeeze of Keccak[c = 512] within its rate, so the sponge's indifferentiability bound applies unchanged; **the default since app 0.3.0** (Makefile, both build modes): the device confirmed the gain on 2026-11-12 (app 0.2.2, second version: key generation 90.8 s, 50 signatures in 11.29 s mean, 5,957 permutations/s, all verified; layout 2 on 2026-11-11: 102.3 s and 11.91 s), so the device's key and signatures now use it; layout 2 stays buildable |
| D6 | flash cache = all kept leaf values + levels 12..23 whole (163,808 B), not the model's 1,024-node plan | path 21 perms on average instead of ≈ 1,035; 171.5 KB of the 400 KB window |
| D7 | R_t = R0 + t mod 2^128 (big-endian), R0 = PRF_msg(SK.prf, opt_rand, M) once | "varied arithmetically", one perm per attempt; R reveals nothing about t to a party that sees only signatures, since R0 is secret and uniform (the host, which times the device, is another matter: 4.3, 4.7) |
| D8 | coin by rejection on 24-bit draws, accept iff u < 2^11 − s | exact β(s), integer only |
| D9 | the state is written at acceptance, before FORS (not only "before release") | no window where a leaf is in use but unrecorded; an aborted signature leaves a phantom entry, which costs lifetime and leaks nothing |
| D10 | refuse when s ≥ 1,024 at the start; s counts distinct used leaves (reuses do not count) | the cap of REPORT 4.2 item 5; the last signature is made at s = 1,023, so at most 1,024 distinct leaves per key. The stored count is written with the bitmap and equals its popcount: it is a consistency field, **not an independent check** (a monotonic counter outside the page would be one; not implemented, section 9) |
| D11 | fault checks = digit-sum re-check on the walked steps + digest re-check + verify + leaf tag (291 perms) | REPORT-PHASE2 7 minimal set, plus the tag for the faults that set cannot see (4.4) |
| D12 | grind ceiling 2^24 attempts, counter ceiling 2^24 tries: error | never reached in practice (P ≤ e^−1025 at s = 1,023, and e^−1719); bounds the APDU loop |
| D13 | test DRBG of 6.1, preload rule of 6.2 | determinism of the vectors |
| D14 | the device-mode seed source is left to the firmware (32 bytes) | not verifier- or vector-visible; see 9. In the PoC it is 32 bytes of the device's random generator, stored only in the app's flash: **uninstalling or updating the app loses the key with no backup** (and, for the same reason, a seed restore cannot bring back a key with a fresh state) |
| D15 | a per-leaf tag Tag(idx, P, c) of 8 bytes, written before the first release, compared on every later signature of the leaf; a used leaf without a tag is never reused (4.6) | reviews R1, R2: one fault plus one reuse gave two codewords under one WOTS+C key; the privacy acceptance rule stays as designed |
| D16 | state page with a magic, PK.root and a check word; header root checked at load; the tree re-checked from the stored caches before the key is usable (4.1, 4.2) | reviews R5 / F1 (a page of zeros was a valid empty state), R6 (damaged cache or header not seen until a leaf was burnt) |
| D17 | device mode is the default build; the test build has another app name, refuses a key from the device's random generator, and the mode is recorded in the header; enc unchanged (3.1, 6.1) | review R4; the key-derivation encoding is left as it was on purpose (open item) |
| D18 | device mode: no signing statistics, no host-chosen budget (4.7) | reviews R3, F4, F5; the timing leak to the host stays and is stated |
| D19 | the epoch never wraps: no rotation from 2^32 − 1 (3.1) | review R8.8 |

## 8. Cross-checks (`vectors/leansphincs-p99r/checks/`)

1. **Reference self-test**: `python3 -I host/leansphincs_ref.py selftest`: digest split against a
   bit-by-bit reading; the stack key generation equals the recursive definition; cached nodes equal
   their recursive values; sign, verify, a corrupted signature fails, refusal at 1,024. It also
   passed with the pure-Python Keccak fallback (2 min 43 s).
2. **leanVM verifier at P99r** (Rust, a clone `refs/leanVM-p99r-ledger` of `refs/leanVM-p99a` at
   e2f3f065 with `params.rs` regenerated for v2-P99r; `crates/signatures/tests/ledger_p99r.rs`):
   all 11 vector signatures (10 layout 2, 1 layout 1) accepted, all 5 corrupted ones rejected (`rust_verify.log`).
3. **leanVM signer, byte for byte**: leanVM's `sign` with SK.seed = the vector seed pattern, and this
   reference with layout 1, K = {0..2,047} and leanVM's grind (`rustcompat`): identical public key
   and identical 4,420-byte signature (`compat_leanvm.txt`, `compat_python.txt`). This checks every
   shared hash, the address layouts, the digest split, FORS, WOTS+C, the tree and the surrogates.
4. **EVM verifier** (`refs/SPHINCs-ls-ledger`, a copy of `refs/SPHINCs-ls` with
   `test/LedgerP99rVectors.t.sol` and fixtures from `checks/make_evm_fixtures.py`): both builds
   (straight-line and compact) accept the 10 + 4 signatures and reject a flip in every 16-byte field,
   the named corruptions and 256 fuzzed byte flips (10 of 10 tests pass, `evm_verify.log`); mean
   verify gas 42,259 (straight-line), 44,044 (compact), as in `notes/phase2b/evm-verifier.md`.
5. **Grind and acceptance statistics** (`simulate.json`, `simulate.log`): section 8.1.

### 8.1 The 2,000-signature simulation

2,000 signatures on the vector key at test randomness, the state frozen at s (only PRF_msg, the
grind and the acceptance rule run; the rest does not change the law):

| s | mean attempts (expected) | z | χ² (9 df, 1 % critical 21.7) | repeats (expected) | used-leaf hits (expected) |
|---:|---|---:|---:|---|---|
| 0 | 8,041.3 (8,192.0) | −0.82 | 10.94 | 0 (0) | 0 (0) |
| 1,023 | 16,089.4 (16,367.0) | −0.76 | 4.34 | 0 (0.12) | 1,990 (1,996.0) |
| 1,023, never-reuse | 16,089.4 (16,368.0) | −0.76 | 4.35 | 0 (0) | 1,990 (1,996.1) |

The never-reuse row uses the same randomness as the row above it, and no coin accepted there, so
the attempt counts coincide. The repeat rate s/2^24 = 6.1 × 10⁻⁵ is too small to measure with 2,000 signatures (0.12 expected,
0 seen, consistent). The rule is therefore also run at toy size with the same `coin` function
(h = 8, b = 6, 10,000 signatures each, indices uniform from the DRBG): s = 31: 1,218 repeats
(expected 1,210.9, rate s/2^h), mean attempts 6.71 (6.82); s = 63: 2,495 (2,460.9, z = +0.8), mean
194.4 (193.0); s = 0: no repeats, mean 3.97 (4.00). χ² of the attempts against the geometric law
pass at 1 % in every case (the s = 31 toy at 14.4 with 7 df, p ≈ 0.045).

## 9. Open items

- **The build mode is not in the key-derivation encoding** (3.1): a test build and a device build
  derive the same key from the same seed. Mitigated by the header's mode byte, the app names and the
  seed sources (6.1); adding the mode to enc changes every key and vector and was left out on purpose.
- The device-mode seed source (BIP32 node or os seed derivation) and its tag: the firmware's choice;
  it must be 32 bytes and never leave the device. Today: device random bytes kept in the app's flash,
  lost with the app (D14).
- State on reinstall or seed restore (M5): open by design; this spec only fixes that the state page
  is written at acceptance and that the count is the bitmap's popcount.
- **Rollback of the state or tag pages** to an older valid content (physical access), and a hardware
  monotonic counter mirroring `count` (REPORT 4.2 item 5): not implemented. Two alternating state
  pages with a sequence number would also survive a torn state write instead of refusing after it.
- **What a power cut inside an NVM page write leaves on the device** (zeros, 0xFF, a mix; whether
  the write is atomic): unknown here. The formats above refuse every such page, but a torn state
  page makes the key unusable; M4 and a signing-cut test on a device decide how likely that is.
- **Timing to the host** (4.7): the attempt count and the path cost are visible to whoever times the
  device. Accepted.
- Fault model: the tag covers one fault in the FORS or counter computation plus any reuse. Not
  covered: two faults in one signature that also defeat the tag comparison; a fault that makes the
  tag write land in another slot; faults during key generation after the re-check.
- No on-device confirmation: KEYGEN begin and RESET destroy the current key at once.
- Timing: every second here is modelled at 5.8 K/s; M0 to M4 measure it.
