#!/usr/bin/env python3
"""Python reference of the Ledger signer for leanSPHINCS P99r (ledger-poc/SPEC.md, layout version 1).

P99r = `24|fors|a10|k17|w4|T127|b11`: one XMSS tree of height 24, plain FORS with k = 17 trees of
height a = 10, WOTS+C with v = 64 chains of length 4 (2-bit digits) and target sum T = 127, n = 16,
Keccak-256 (Ethereum's padding). The verifier-visible format is leanVM's ported leanSPHINCS
(refs/leanVM-p99a, crates/signatures/src/lean_sphincs/, shape v2-P99r); the signer profile (pruned
key of 2^11 secret uniform leaves, surrogates, seed', state bitmap, acceptance rule, cap 1,024,
hedged randomizer, fault checks, secret layouts, test mode) is SPEC.md's.

Every hash call goes through `KeccakCounter.h`, which counts Keccak-f[1600] permutations
(len // 136 + 1 per call) per phase.

    python3 -I host/leansphincs_ref.py selftest                  # internal checks (about 30 s)
    python3 -I host/leansphincs_ref.py vectors OUTDIR            # write the known-answer vectors
    python3 -I host/leansphincs_ref.py check OUTDIR              # re-derive every vector and compare
    python3 -I host/leansphincs_ref.py simulate OUTDIR [n]       # grind / acceptance statistics
    python3 -I host/leansphincs_ref.py rustcompat SEEDHEX MSGHEX # leanVM's own signer, for the oracle

Dependency: pycryptodome (Crypto.Hash.keccak); a slow pure-Python Keccak is the fallback.
"""

from __future__ import annotations

import bisect
import json
import math
import os
import struct
import sys
from fractions import Fraction

_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
_M64 = (1 << 64) - 1
RATE = 136                  # Keccak[c = 512]: Keccak-256's sponge


def _f(a):
    """Keccak-f[1600] on 25 lanes (pure Python; the definition every other path is checked against)."""
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M64) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                r = _RHO[x + 5 * y]
                v = a[x + 5 * y]
                b[y + 5 * ((2 * x + 3 * y) % 5)] = ((v << r) | (v >> (64 - r))) & _M64 if r else v
        a = [b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        a[0] ^= rc
    return a


def _sponge_py(data: bytes, out_len: int) -> bytes:
    """The Keccak[c = 512] sponge with Keccak's original padding (0x01 .. 0x80), rate 136 bytes:
    absorb `data`, then squeeze `out_len` bytes (a permutation between two 136-byte output blocks).
    out_len = 32 is Keccak-256."""
    m = bytearray(data) + b"\x01" + bytes((-len(data) - 1) % RATE)
    m[-1] |= 0x80
    s = [0] * 25
    for off in range(0, len(m), RATE):
        for i in range(RATE // 8):
            s[i] ^= int.from_bytes(m[off + 8 * i: off + 8 * i + 8], "little")
        s = _f(s)
    out = b"".join(x.to_bytes(8, "little") for x in s[:RATE // 8])
    while len(out) < out_len:
        s = _f(s)
        out += b"".join(x.to_bytes(8, "little") for x in s[:RATE // 8])
    return out[:out_len]


try:
    try:
        from Crypto.Hash import keccak as _keccak
    except ImportError:  # `python3 -I` hides the user site, where `pip install --user` puts it
        import site
        sys.path.append(site.getusersitepackages())
        from Crypto.Hash import keccak as _keccak

    def keccak256(data: bytes) -> bytes:
        return _keccak.new(digest_bits=256, data=data).digest()
except ImportError:  # pragma: no cover - slow fallback, same function
    def keccak256(data: bytes) -> bytes:
        return _sponge_py(data, 32)


def _make_squeeze():
    """keccak_squeeze(data, n): the first n bytes (n <= 136: one permutation for data < 136 bytes) of
    the Keccak[c = 512] sponge output with the 0x01 padding, of which Keccak-256 is the first 32.
    pycryptodome has no public entry for it: its SHAKE256 object is the same sponge (rate 136) with
    the padding byte 0x1F kept in an attribute; with that attribute set to 0x01 it is this function.
    That use of an internal is checked here against the pure-Python sponge, which is the fallback."""
    try:
        from Crypto.Hash import SHAKE256 as _shake

        def fast(data: bytes, n: int) -> bytes:
            h = _shake.new()
            h._padding = 0x01
            h.update(data)
            return h.read(n)

        probe = bytes(range(80))
        if (fast(probe, 128) == _sponge_py(probe, 128) and fast(b"", 32) == keccak256(b"")
                and fast(probe, 32) == keccak256(probe)):
            return fast
    except Exception:  # pragma: no cover
        pass
    return _sponge_py  # pragma: no cover


keccak_squeeze = _make_squeeze()


# ---------------------------------------------------------------------------------------------
# Parameters (SPEC.md section 1). Verifier-visible ones are leanVM's params.rs for shape v2-P99r.
N = 16                      # bytes of every hash value
H = 24                      # tree height (one layer)
K = 17                      # FORS trees
A = 10                      # FORS tree height
V = 64                      # WOTS+C chains
WBITS = 2                   # bits per digit
CHAIN_LEN = 4               # 2^WBITS
T = 127                     # target sum
MD_BYTES = 22               # ceil(K*A/8)
LEAF_BYTES = 3              # max(ceil(H/8), LEAF_INDEX_BYTES_MIN = 3)
DIGEST_BYTES = MD_BYTES + LEAF_BYTES  # 25, one H_msg call
SIG_SIZE = N + K * (A + 1) * N + 4 + V * N + H * N
assert SIG_SIZE == 4420
VERIFY_PERMS = 1 + K * (1 + A) + 3 + 1 + (V * (CHAIN_LEN - 1) - T) + 8 + H
assert VERIFY_PERMS == 289
# Signer profile (SPEC.md section 3).
B = 11                      # log2 of the kept leaves
KEPT = 1 << B               # 2,048
CAP = 1024                  # refuse to sign when popcount(state) >= CAP
CACHE_LEVEL = 12            # levels CACHE_LEVEL..H-1 of the tree are cached whole in flash
MAX_ATTEMPTS = 1 << 24      # grind ceiling (never reached: P = (1 - 2^-13)^(2^24) ~ e^-2048)
SEED_TAG = b"leanSPHINCS"   # leanVM mod.rs:42
LEDGER_TAG = b"leanSPHINCS-ledger-v1"
TEST_RNG_TAG = b"leanSPHINCS-ledger-test-rng"
LEAF_TAG = b"leanSPHINCS-ledger-leaf-tag"   # SPEC 4.6, 27 bytes
TAG_BYTES = 8               # per kept leaf: what its one-time key signed (SPEC 4.6)
NO_TAG = bytes(TAG_BYTES)   # an all-zero slot: no tag stored
STATE_MAGIC = b"LSS1"       # SPEC 4.1, the state page
EPOCH_MAX = 0xFFFFFFFF      # the last epoch: no rotation from it (SPEC 3.1)
LAYOUT_ONE_PRF, LAYOUT_TWO_PER_PRF, LAYOUT_EIGHT_PER_PRF = 1, 2, 3
PRF8_BYTES = 128            # layout 3: eight 16-byte secrets from one permutation (SPEC 3.4)
DEFAULT_LAYOUT = LAYOUT_TWO_PER_PRF

# Address types: leanVM hash.rs:20-30 (0..8); 9..13 are this profile's, signer only.
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF, WOTS_ENC, PRUNED_NODE = range(9)
KEPT_SET, WOTS_PRF2, FORS_PRF2 = 9, 10, 11
WOTS_PRF8, FORS_PRF8 = 12, 13   # layout 3 (SPEC 3.4)

PHASES = ("keygen_seed", "keygen_kept", "keygen_leaves", "keygen_nodes", "keygen_surrogates",
          "prf_msg", "grind", "fors", "wots_counter", "wots_secrets", "wots_chains", "path",
          "check_digest", "check_verify", "verify", "test_rng", "tag", "keygen_recheck", "other")


class KeccakCounter:
    """Keccak-256 with a permutation counter per phase (len // 136 + 1 permutations a call)."""

    def __init__(self):
        self.phase = "other"
        self.counts = {p: 0 for p in PHASES}

    def h(self, data: bytes) -> bytes:
        self.counts[self.phase] += len(data) // 136 + 1
        return keccak256(data)

    def squeeze(self, data: bytes, n: int) -> bytes:
        """The first n <= 136 bytes of the sponge output (PRF8, SPEC 2.2): the same permutations."""
        assert n <= RATE
        self.counts[self.phase] += len(data) // 136 + 1
        return keccak_squeeze(data, n)

    def reset(self):
        self.counts = {p: 0 for p in PHASES}

    def snapshot(self):
        return {p: c for p, c in self.counts.items() if c}


KC = KeccakCounter()


def be32(x: int) -> bytes:
    return struct.pack(">I", x)


def adrs(typ: int, w1: int = 0, w2: int = 0, w3: int = 0) -> bytes:
    """FIPS 205 address (leanVM hash.rs:44-82): layer 0 (bytes 0..4), tree 0 (4..16, the first four
    always zero, then a u64), type (16..20), key pair (20..24), chain / tree height (24..28),
    hash / tree index (28..32), all big-endian. P99r has one layer and one tree, so 0..16 are zero."""
    return bytes(16) + struct.pack(">IIII", typ, w1, w2, w3)


class Key:
    """The device's key: seed, epoch, layout, the derived values, the kept table and the flash cache."""

    def __init__(self, seed: bytes, epoch: int, layout: int = DEFAULT_LAYOUT, kept_override=None):
        assert len(seed) == 32 and 0 <= epoch < 1 << 32 and layout in (1, 2, 3)
        self.seed, self.epoch, self.layout = seed, epoch, layout
        KC.phase = "keygen_seed"
        self.enc = encode_params(layout, epoch)
        self.seed_prime = KC.h(LEDGER_TAG + self.enc + seed)                       # SPEC 3.1
        self.pk_seed = KC.h(SEED_TAG + self.seed_prime + b"\x00")[:N]             # hash.rs:155-170
        self.sk_prf = KC.h(SEED_TAG + self.seed_prime + b"\x01")
        self.sk_seed = self.seed_prime
        KC.phase = "keygen_kept"
        self.kept = sorted(kept_override) if kept_override is not None else derive_kept(self)
        self.root = None
        self.leafvals = None   # rank -> 16 bytes
        self.cache = None      # level z (CACHE_LEVEL..H-1) -> list of 2^(H-z) entries (bytes or None)

    def prf(self, a: bytes) -> bytes:
        """PRF(PK.seed, SK.seed, ADRS) = Trunc_16(Keccak(PK.seed | ADRS | SK.seed)) (hash.rs:97-100)."""
        return KC.h(self.pk_seed + a + self.sk_seed)[:N]

    def prf2(self, a: bytes) -> bytes:
        """The same input, the whole 32-byte output (two values)."""
        return KC.h(self.pk_seed + a + self.sk_seed)

    def prf8(self, a: bytes) -> bytes:
        """PRF8 (SPEC 2.2, layout 3): the same 80-byte input, the first 128 bytes of the sponge's
        output block (one permutation; Keccak-256 of the input is its first 32 bytes)."""
        return KC.squeeze(self.pk_seed + a + self.sk_seed, PRF8_BYTES)

    def pk_bytes(self) -> bytes:
        return self.pk_seed + self.root

    def rank(self, idx: int):
        r = bisect.bisect_left(self.kept, idx)
        return r if r < KEPT and self.kept[r] == idx else None


def encode_params(layout: int, epoch: int) -> bytes:
    """enc(...) of SPEC 3.1: 20 bytes."""
    return bytes([1,            # layout version of this profile
                  0,            # FTS kind: 0 = plain FORS
                  N, H, 1,      # n, h, d (layers)
                  K, A, V, WBITS]) + struct.pack(">H", T) + bytes([
                  DIGEST_BYTES, 1,  # digest bytes, digest layout 1 = leanVM H_msg (md | leaf)
                  B, 1,             # kept bits, kept-set layout 1 = SPEC 3.3
                  layout]) + be32(epoch)


def derive_kept(key: Key) -> list:
    """SPEC 3.3: 24-bit big-endian values from PRF2 blocks of type KEPT_SET, first occurrences kept,
    until 2,048 distinct; then sorted."""
    seen, out, c = set(), [], 0
    while len(out) < KEPT:
        blk = key.prf2(adrs(KEPT_SET, 0, 0, c))
        for i in range(10):
            x = int.from_bytes(blk[3 * i:3 * i + 3], "big")
            if x not in seen:
                seen.add(x)
                out.append(x)
                if len(out) == KEPT:
                    break
        c += 1
    key.kept_blocks = c
    return sorted(out)


# --- WOTS+C (leanVM wots.rs) ------------------------------------------------------------------

def th(pk_seed: bytes, a: bytes, m: bytes) -> bytes:
    """F, H, T_l: Trunc_16(Keccak(PK.seed | ADRS | M)) (hash.rs:88-90)."""
    return KC.h(pk_seed + a + m)[:N]


def wots_secrets(key: Key, leaf: int) -> list:
    if key.layout == LAYOUT_ONE_PRF:  # wots.rs:47-51
        return [key.prf(adrs(WOTS_PRF, leaf, i)) for i in range(V)]
    out = []
    if key.layout == LAYOUT_EIGHT_PER_PRF:  # SPEC 3.4, layout 3
        for g in range(V // 8):
            o = key.prf8(adrs(WOTS_PRF8, leaf, g))
            out += [o[N * i:N * i + N] for i in range(8)]
        return out
    for j in range(V // 2):
        o = key.prf2(adrs(WOTS_PRF2, leaf, j))
        out += [o[:N], o[N:]]
    return out


def chain_walked(pk_seed: bytes, leaf: int, i: int, start: int, steps: int, value: bytes):
    """wots.rs:55-61: step from position f has hash address f. Returns (value, walked): `walked`
    is incremented next to each hash call, so it is the number of steps actually executed
    (SPEC 4.4 check 1), not the number asked for."""
    assert start + steps < CHAIN_LEN
    walked = 0
    for f in range(start, start + steps):
        value = th(pk_seed, adrs(WOTS_HASH, leaf, i, f), value)
        walked += 1
    return value, walked


def chain(pk_seed: bytes, leaf: int, i: int, start: int, steps: int, value: bytes) -> bytes:
    return chain_walked(pk_seed, leaf, i, start, steps, value)[0]


def wots_leaf_hash(pk_seed: bytes, leaf: int, ends: list) -> bytes:
    return th(pk_seed, adrs(WOTS_PK, leaf), b"".join(ends))  # wots.rs:64-66


def digits_of(d16: bytes) -> list:
    """base_2b(D, 2, 64): MSB first (wots.rs:83-87)."""
    x = int.from_bytes(d16, "big")
    return [(x >> (WBITS * (V - 1 - i))) & (CHAIN_LEN - 1) for i in range(V)]


def encode(pk_seed: bytes, leaf: int, m: bytes, c: int):
    """Enc: Trunc_16(Keccak(PK.seed | ADRS(WOTS_ENC, leaf) | M | BE32(c))) as digits, if they sum to T."""
    x = digits_of(th(pk_seed, adrs(WOTS_ENC, leaf), m + be32(c)))
    return x if sum(x) == T else None


def wots_public_leaf(key: Key, leaf: int) -> bytes:
    sec = wots_secrets(key, leaf)
    return wots_leaf_hash(key.pk_seed, leaf, [chain(key.pk_seed, leaf, i, 0, CHAIN_LEN - 1, sec[i]) for i in range(V)])


# --- the tree: real nodes, surrogates (SPEC 2.5, 3.4) -------------------------------------------

def node(pk_seed: bytes, z: int, j: int, left: bytes, right: bytes) -> bytes:
    return th(pk_seed, adrs(TREE, 0, z, j), left + right)  # scheme.rs:262-269


def surrogate(key: Key, z: int, j: int) -> bytes:
    """A node with no kept leaf below it: PRF of type PRUNED_NODE (scheme.rs:303-310, index j)."""
    return key.prf(adrs(PRUNED_NODE, 0, z, j))


def kept_range(key: Key, z: int, j: int):
    lo = bisect.bisect_left(key.kept, j << z)
    hi = bisect.bisect_left(key.kept, (j + 1) << z)
    return lo, hi


def sparse_value(key: Key, z: int, j: int) -> bytes:
    """The value of node (z, j) from the cached leaf values (recursive definition, SPEC 3.4)."""
    lo, hi = kept_range(key, z, j)
    if lo == hi:
        return surrogate(key, z, j)
    if z == 0:
        return key.leafvals[lo]
    return node(key.pk_seed, z, j, sparse_value(key, z - 1, 2 * j), sparse_value(key, z - 1, 2 * j + 1))


def keygen(key: Key) -> dict:
    """SPEC 4.2: kept leaves in increasing order, a stack of at most H nodes; every node at a level
    >= CACHE_LEVEL that is ever read (non-empty, or an empty child of a non-empty node) goes to the
    flash cache. Returns the work log (slices)."""
    key.leafvals = []
    key.cache = {z: [None] * (1 << (H - z)) for z in range(CACHE_LEVEL, H)}
    stack = []  # (z, j, value), z strictly decreasing from bottom to top
    slices, budget, used = [], 11_600, 0
    t0 = sum(KC.counts.values())

    def emit(z, j, val):
        if CACHE_LEVEL <= z < H:
            key.cache[z][j] = val

    for r, x in enumerate(key.kept):
        before = sum(KC.counts.values())
        KC.phase = "keygen_leaves"
        lv = wots_public_leaf(key, x)
        key.leafvals.append(lv)
        nxt = key.kept[r + 1] if r + 1 < KEPT else None
        top = H if nxt is None else (x ^ nxt).bit_length()  # level of the lowest common ancestor
        z, j, val = 0, x, lv
        while z < top:  # (z, j) is complete; its parent (z+1, j>>1) is complete iff z+1 < top or z+1 == H
            if z + 1 == top and nxt is not None:
                break  # (z, j) is the LCA's left child: wait for its right child
            if j & 1:
                if stack and stack[-1][0] == z and stack[-1][1] == j - 1:
                    left = stack.pop()[2]
                else:
                    KC.phase = "keygen_surrogates"
                    left = surrogate(key, z, j - 1)
                    emit(z, j - 1, left)
                right = val
            else:
                left = val
                KC.phase = "keygen_surrogates"
                right = surrogate(key, z, j + 1)
                emit(z, j + 1, right)
            emit(z, j, val)
            KC.phase = "keygen_nodes"
            z, j = z + 1, j >> 1
            val = node(key.pk_seed, z, j, left, right)
        if nxt is None:
            assert z == H and j == 0
            key.root = val
        else:
            emit(z, j, val)
            stack.append((z, j, val))
        assert len(stack) <= H
        cost = sum(KC.counts.values()) - before
        if used + cost > budget:
            slices.append(used)
            used = 0
        used += cost
    slices.append(used)
    return {"slices": len(slices), "max_slice": max(slices), "keygen_tree_perms": sum(KC.counts.values()) - t0}


def keygen_recheck(key: Key, root=None) -> dict:
    """SPEC 4.2 phase V: the tree again from what is STORED (kept table, leaf cache), comparing
    every node of levels >= CACHE_LEVEL with its stored slot and the root with the one phase B
    found. No WOTS+C key is rebuilt: nodes + surrogates permutations. Raises FaultDetected."""
    root = key.root if root is None else root
    stack, slices, budget, used = [], [], 11_600, 0
    t0 = sum(KC.counts.values())

    def same(z, j, val):
        if CACHE_LEVEL <= z < H and key.cache[z][j] != val:
            raise FaultDetected(f"key generation re-check: level {z} slot {j} differs from the stored one")

    for r, x in enumerate(key.kept):
        before = sum(KC.counts.values())
        KC.phase = "keygen_recheck"
        nxt = key.kept[r + 1] if r + 1 < KEPT else None
        top = H if nxt is None else (x ^ nxt).bit_length()
        z, j, val = 0, x, key.leafvals[r]
        while z < top:
            if z + 1 == top and nxt is not None:
                break
            if j & 1:
                if stack and stack[-1][0] == z and stack[-1][1] == j - 1:
                    left = stack.pop()[2]
                else:
                    left = surrogate(key, z, j - 1)
                    same(z, j - 1, left)
                right = val
            else:
                left = val
                right = surrogate(key, z, j + 1)
                same(z, j + 1, right)
            same(z, j, val)
            z, j = z + 1, j >> 1
            val = node(key.pk_seed, z, j, left, right)
        if nxt is None:
            if val != root:
                raise FaultDetected("key generation re-check: the root from the stored caches differs")
        else:
            same(z, j, val)
            stack.append((z, j, val))
        cost = sum(KC.counts.values()) - before
        if used + cost > budget:
            slices.append(used)
            used = 0
        used += cost
    slices.append(used)
    return {"recheck_slices": len(slices), "recheck_max_slice": max(slices), "recheck_slice_list": slices,
            "keygen_recheck_perms": sum(KC.counts.values()) - t0}


def header_root_ok(key: Key, root: bytes) -> bool:
    """SPEC 4.1, the check at load: the stored root must be H over the two stored level-23 nodes
    (1 permutation)."""
    return node(key.pk_seed, H, 0, key.cache[H - 1][0], key.cache[H - 1][1]) == root


# --- FORS (leanVM fors.rs) --------------------------------------------------------------------

def fors_node_adrs(idx: int, c: int, z: int, j: int) -> bytes:
    return adrs(FORS_TREE, idx, z, (c << (A - z)) + j)  # fors.rs:33-38


def fors_tree_secrets(key: Key, idx: int, c: int) -> list:
    if key.layout == LAYOUT_ONE_PRF:  # fors.rs:40-44
        return [key.prf(adrs(FORS_PRF, idx, 0, (c << A) + s)) for s in range(1 << A)]
    out = []
    if key.layout == LAYOUT_EIGHT_PER_PRF:  # SPEC 3.4, layout 3
        for g in range(1 << (A - 3)):
            o = key.prf8(adrs(FORS_PRF8, idx, 0, (c << (A - 3)) + g))
            out += [o[N * i:N * i + N] for i in range(8)]
        return out
    for p in range(1 << (A - 1)):
        o = key.prf2(adrs(FORS_PRF2, idx, 0, (c << (A - 1)) + p))
        out += [o[:N], o[N:]]
    return out


def fors_open(key: Key, idx: int, leaves: list, fault=None):
    """`fault` (tests only): (tree, leaf): bit 0 of the first byte of that FORS secret is flipped,
    the model of one fault in one PRF output (review R1)."""
    roots, opening = [], []
    for c in range(K):
        sec = fors_tree_secrets(key, idx, c)
        if fault is not None and fault[0] == c:
            sec[fault[1]] = bytes([sec[fault[1]][0] ^ 1]) + sec[fault[1]][1:]
        level = [th(key.pk_seed, fors_node_adrs(idx, c, 0, s), sec[s]) for s in range(1 << A)]
        s = leaves[c]
        path = []
        for z in range(1, A + 1):
            path.append(level[(s >> (z - 1)) ^ 1])
            level = [th(key.pk_seed, fors_node_adrs(idx, c, z, j), level[2 * j] + level[2 * j + 1])
                     for j in range(len(level) // 2)]
        roots.append(level[0])
        opening.append(sec[s] + b"".join(path))
    pk = th(key.pk_seed, adrs(FORS_ROOTS, idx), b"".join(roots))  # fors.rs:57-59
    return pk, roots, b"".join(opening)


# --- message, digest ---------------------------------------------------------------------------

def prf_msg(sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
    """hash.rs:104-127: Trunc_16(Keccak(SK.prf | opt_rand | 0x00 | len(ctx) | ctx | M)), ctx = SEED_TAG."""
    framed = b"\x00" + bytes([len(SEED_TAG)]) + SEED_TAG + m
    return KC.h(sk_prf + opt_rand + framed)[:N]


def h_msg(r: bytes, pk_seed: bytes, root: bytes, m: bytes) -> bytes:
    """hash.rs:129-142 with DIGEST_CALLS = 1: Keccak(R | PK.seed | PK.root | M | BE32(0)), 32 bytes."""
    return KC.h(r + pk_seed + root + m + be32(0))


def digest_fields(d: bytes):
    """scheme.rs:225-232: FORS leaf c = bits 10c..10c+9 MSB first; idx = BE24(d[22..25])."""
    bits = int.from_bytes(d[:MD_BYTES], "big")
    leaves = [(bits >> (MD_BYTES * 8 - A * (c + 1))) & ((1 << A) - 1) for c in range(K)]
    idx = int.from_bytes(d[MD_BYTES:DIGEST_BYTES], "big") & ((1 << H) - 1)
    return idx, leaves


def add128(r0: bytes, t: int) -> bytes:
    return ((int.from_bytes(r0, "big") + t) % (1 << 128)).to_bytes(N, "big")


# --- randomness: device TRNG or the test DRBG (SPEC 3.9) --------------------------------------

class Rng:
    def __init__(self, test_seed: bytes | None):
        self.test_seed, self.j, self.buf, self.used = test_seed, 0, b"", 0

    def bytes(self, n: int) -> bytes:
        if self.test_seed is None:
            self.used += n
            return os.urandom(n)
        while len(self.buf) < n:
            saved, KC.phase = KC.phase, "test_rng"
            self.buf += KC.h(TEST_RNG_TAG + self.test_seed + be32(self.j))
            KC.phase = saved
            self.j += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        self.used += n
        return out


def coin(rng: Rng, s: int, h: int = H, b: int = B):
    """Accept a used kept leaf with probability (2^b - s) / (2^h - s), exactly: draw u uniform in
    [0, 2^h - s) by rejection from h-bit big-endian draws, accept iff u < 2^b - s. Returns (accept, draws)."""
    nbytes = (h + 7) // 8
    bound, draws = (1 << h) - s, 0
    while True:
        u = int.from_bytes(rng.bytes(nbytes), "big") & ((1 << h) - 1)
        draws += 1
        if u < bound:
            return u < (1 << b) - s, draws


# --- the leaf tag and the state page (SPEC 4.6, 4.1) -------------------------------------------

def leaf_tag(pk_seed: bytes, idx: int, fors_pk: bytes, counter: int) -> bytes:
    """What the one-time key of leaf idx signed: the FORS public key P and the WOTS+C counter.
    Trunc8(Keccak("leanSPHINCS-ledger-leaf-tag" | PK.seed | BE32(idx) | P | BE32(c))) with the low
    bit of the first byte set, so that a tag is never the all-zero "no tag" slot. 67 bytes, 1 perm."""
    t = bytearray(KC.h(LEAF_TAG + pk_seed + be32(idx) + fors_pk + be32(counter))[:TAG_BYTES])
    t[0] |= 1
    return bytes(t)


def new_tags() -> bytearray:
    """The tag store: 2,048 slots of 8 bytes by rank, all zero (no tag)."""
    return bytearray(KEPT * TAG_BYTES)


def tag_get(tags, rank: int) -> bytes:
    return bytes(tags[TAG_BYTES * rank: TAG_BYTES * rank + TAG_BYTES])


def tags_dict(tags) -> dict:
    """The non-empty slots, {rank: hex}, for the vectors."""
    return {str(r): tag_get(tags, r).hex() for r in range(KEPT) if tag_get(tags, r) != NO_TAG}


def tags_from_dict(d: dict) -> bytearray:
    tags = new_tags()
    for r, h in d.items():
        tags[TAG_BYTES * int(r): TAG_BYTES * int(r) + TAG_BYTES] = bytes.fromhex(h)
    return tags


def fnv1a(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def state_page(bitmap: bytes, epoch: int, root: bytes) -> bytes:
    """SPEC 4.1: bitmap(256) | count BE16 | epoch BE32 | "LSS1" | PK.root(16) | FNV-1a BE32 of all
    the bytes before it (286 bytes; the rest of the 512-byte page is zero)."""
    assert len(bitmap) == KEPT // 8 and len(root) == N
    body = bytes(bitmap) + struct.pack(">HI", popcount(bitmap), epoch) + STATE_MAGIC + root
    return body + be32(fnv1a(body))


def state_page_ok(page: bytes, epoch: int, root: bytes) -> bool:
    """What the device requires at load, else signing is refused."""
    body, check = page[:282], page[282:286]
    bitmap = body[:256]
    return (len(page) >= 286 and body[262:266] == STATE_MAGIC and be32(fnv1a(body)) == check
            and struct.unpack(">HI", body[256:262]) == (popcount(bitmap), epoch) and body[266:282] == root)


# --- signing (SPEC 4.3) ------------------------------------------------------------------------

class Refused(Exception):
    pass


class FaultDetected(Exception):
    pass


def popcount(bitmap: bytearray) -> int:
    return sum(bin(x).count("1") for x in bitmap)


def get_bit(bitmap, r):
    return (bitmap[r >> 3] >> (r & 7)) & 1


def set_bit(bitmap, r):
    bitmap[r >> 3] |= 1 << (r & 7)


def path_nodes(key: Key, idx: int) -> list:
    out = []
    for z in range(H):
        j = (idx >> z) ^ 1
        if z >= CACHE_LEVEL:
            v = key.cache[z][j]
            assert v is not None, (z, j)
            out.append(v)
        else:
            out.append(sparse_value(key, z, j))
    return out


def sign(key: Key, m: bytes, state: bytearray, rng: Rng, never_reuse: bool = False, trace: dict | None = None,
         tags: bytearray | None = None, fault: dict | None = None):
    """Returns the 4,420-byte signature, updates `state` (the 256-byte bitmap) and `tags` (the
    tag store, SPEC 4.6; None = an empty one, as after a preload) in place. `trace` receives the
    intermediate values and the counts, also when the signature is refused (FaultDetected).
    `fault` (tests only): {"fors_secret": [tree, leaf XOR mask]} flips one bit of the secret of
    leaf (opened leaf XOR mask) of that tree; {"skip_counter": True} makes the counter search miss
    the least admissible counter."""
    assert len(m) == 32 and len(state) == KEPT // 8
    tags = new_tags() if tags is None else tags
    fault = fault or {}
    KC.reset()
    s = popcount(state)
    if s >= CAP:
        raise Refused(f"state count {s} >= {CAP}: rotate to epoch {key.epoch + 1}")
    opt_rand = rng.bytes(N)
    KC.phase = "prf_msg"
    r0 = prf_msg(key.sk_prf, opt_rand, m)
    KC.phase = "grind"
    attempts = hits = used_hits = coin_draws = tagless_skips = 0
    while True:
        if attempts == MAX_ATTEMPTS:
            raise FaultDetected("grind ceiling")
        r = add128(r0, attempts)
        attempts += 1
        d = h_msg(r, key.pk_seed, key.root, m)
        idx, leaves = digest_fields(d)
        rank = key.rank(idx)
        if rank is None:
            continue
        hits += 1
        if not get_bit(state, rank):
            reused = False
            break
        used_hits += 1
        if never_reuse:
            continue
        ok, nd = coin(rng, s)
        coin_draws += nd
        if ok:
            if tag_get(tags, rank) == NO_TAG:
                tagless_skips += 1   # used, but nothing recorded about what it signed: never reused
                continue
            reused = True
            break
    # state write before anything that depends on the leaf (SPEC 4.3 step 5)
    state_before = bytes(state)
    if not reused:
        set_bit(state, rank)
    KC.phase = "fors"
    ff = fault.get("fors_secret")
    fors_pk, roots, fors_sig = fors_open(key, idx, leaves, None if ff is None else (ff[0], leaves[ff[0]] ^ ff[1]))
    KC.phase = "wots_counter"
    c, skip = 0, bool(fault.get("skip_counter"))
    while True:
        x = encode(key.pk_seed, idx, fors_pk, c)
        if x is not None:
            if not skip:
                break
            skip = False
        c += 1
    KC.phase = "wots_secrets"
    sec = wots_secrets(key, idx)
    KC.phase = "wots_chains"
    steps_walked = []
    wsig = []
    for i in range(V):
        v, walked = chain_walked(key.pk_seed, idx, i, 0, x[i], sec[i])
        wsig.append(v)
        steps_walked.append(walked)
    KC.phase = "path"
    path = path_nodes(key, idx)
    sig = r + fors_sig + be32(c) + b"".join(wsig) + b"".join(path)
    assert len(sig) == SIG_SIZE
    info = {
        "state_count_before": s, "state_count_after": popcount(state),
        "state_before_hash": keccak256(state_before).hex(), "state_after_hash": keccak256(bytes(state)).hex(),
        "opt_rand": opt_rand.hex(), "R0": r0.hex(), "R": r.hex(), "attempts": attempts,
        "kept_hits": hits, "used_hits": used_hits, "coin_draws": coin_draws, "reused_leaf": reused,
        "tagless_skips": tagless_skips,
        "digest": d[:DIGEST_BYTES].hex(), "digest_full32": d.hex(), "idx": idx, "rank": rank,
        "fors_leaves": leaves, "fors_roots": [x_.hex() for x_ in roots], "fors_pk": fors_pk.hex(),
        "wots_counter": c, "wots_digits": x, "wots_digit_sum": sum(x),
        "wots_leaf": key.leafvals[rank].hex(), "path": [p.hex() for p in path],
    }

    def finish_trace(**more):
        if trace is not None:
            trace.update(info)
            trace.update(more)
            trace.update({"perms": KC.snapshot(), "rng_bytes_used": rng.used})

    try:
        # fault checks (SPEC 4.4)
        if sum(steps_walked) != T or steps_walked != x:
            raise FaultDetected("digit sum")
        KC.phase = "check_digest"
        idx2, leaves2 = digest_fields(h_msg(r, key.pk_seed, key.root, m))
        if idx2 != idx or leaves2 != leaves or key.rank(idx2) != rank or not get_bit(state, rank):
            raise FaultDetected("digest recheck")
        KC.phase = "check_verify"
        if not verify(key.pk_bytes(), m, sig, count_phase="check_verify"):
            raise FaultDetected("verify before release")
        # check 4, the leaf tag (SPEC 4.6): the decision is taken on the STORED slot
        KC.phase = "tag"
        tag = leaf_tag(key.pk_seed, idx, fors_pk, c)
        stored = tag_get(tags, rank)
        info.update({"tag": tag.hex(), "tag_stored_before": stored.hex()})
        if stored == NO_TAG:
            if reused:
                raise FaultDetected("tag missing on a reused leaf")
            tags[TAG_BYTES * rank: TAG_BYTES * rank + TAG_BYTES] = tag      # written before release
            if tag_get(tags, rank) != tag:
                raise FaultDetected("tag read-back")
        elif stored != tag:
            raise FaultDetected("tag mismatch")
    except FaultDetected as e:
        finish_trace(result="FAULT", reason=str(e), withheld_signature=sig.hex())
        raise
    finish_trace()
    return sig


def verify(pk: bytes, m: bytes, sig: bytes, count_phase: str = "verify") -> bool:
    """leanVM scheme.rs:416-436 for P99r (one layer)."""
    saved, KC.phase = KC.phase, count_phase
    try:
        if len(pk) != 2 * N or len(sig) != SIG_SIZE:
            return False
        pk_seed, root = pk[:N], pk[N:]
        r = sig[:N]
        idx, leaves = digest_fields(h_msg(r, pk_seed, root, m))
        at = N
        roots = []
        for c in range(K):
            sec = sig[at:at + N]
            path = [sig[at + N * (1 + z): at + N * (2 + z)] for z in range(A)]
            at += N * (A + 1)
            s = leaves[c]
            cur = th(pk_seed, fors_node_adrs(idx, c, 0, s), sec)
            for z in range(A):
                pair = cur + path[z] if (s >> z) & 1 == 0 else path[z] + cur
                cur = th(pk_seed, fors_node_adrs(idx, c, z + 1, s >> (z + 1)), pair)
            roots.append(cur)
        fors_pk = th(pk_seed, adrs(FORS_ROOTS, idx), b"".join(roots))
        ctr = struct.unpack(">I", sig[at:at + 4])[0]
        at += 4
        x = encode(pk_seed, idx, fors_pk, ctr)
        if x is None:
            return False
        ends = []
        for i in range(V):
            ends.append(chain(pk_seed, idx, i, x[i], CHAIN_LEN - 1 - x[i], sig[at:at + N]))
            at += N
        cur = wots_leaf_hash(pk_seed, idx, ends)
        for z in range(H):
            sib = sig[at:at + N]
            at += N
            pair = cur + sib if (idx >> z) & 1 == 0 else sib + cur
            cur = node(pk_seed, z + 1, idx >> (z + 1), pair[:N], pair[N:])
        return cur == root
    finally:
        KC.phase = saved


def preload(s: int) -> bytearray:
    """Deterministic state with s bits set (SPEC 6): ranks (1021 r + 7) mod 2048, r < s."""
    st = bytearray(KEPT // 8)
    for r in range(s):
        set_bit(st, (1021 * r + 7) % KEPT)
    return st


# --- flash image (SPEC 4.2) --------------------------------------------------------------------

def kept_table_bytes(key: Key) -> bytes:
    return b"".join(x.to_bytes(3, "big") for x in key.kept)


def cache_bytes(key: Key) -> bytes:
    out = b"".join(key.leafvals)
    for z in range(CACHE_LEVEL, H):
        out += b"".join(v if v is not None else bytes(N) for v in key.cache[z])
    return out


def make_key(seed: bytes, epoch: int, layout: int = DEFAULT_LAYOUT, kept_override=None):
    KC.reset()
    key = Key(seed, epoch, layout, kept_override)
    info = keygen(key)
    info.update(keygen_recheck(key))
    info["perms"] = KC.snapshot()
    info["perms_total"] = sum(KC.counts.values())
    return key, info


# --- leanVM's own signer, for the byte-exact oracle comparison (scheme.rs:348-399) ------------

def sign_rust_compat(key: Key, m: bytes) -> bytes:
    """leanVM's test signer: kept = the first 2^11 leaves (`kept_override=range(2048)`), one PRF per
    secret, R = PRF_msg(SK.prf, PK.seed XOR LE64(attempt), M) until idx < 2^11. Not the device's
    signer: only here so the shared parts (FORS, WOTS+C, tree, surrogates) can be compared with
    leanVM byte for byte."""
    assert key.kept == list(range(KEPT)) and key.layout == LAYOUT_ONE_PRF
    attempt = 0
    while True:
        opt = bytes(a ^ b for a, b in zip(key.pk_seed, attempt.to_bytes(8, "little") + bytes(8)))
        r = prf_msg(key.sk_prf, opt, m)
        d = h_msg(r, key.pk_seed, key.root, m)
        idx, leaves = digest_fields(d)
        if idx >> B == 0:
            break
        attempt += 1
    fors_pk, _, fors_sig = fors_open(key, idx, leaves)
    c = 0
    while (x := encode(key.pk_seed, idx, fors_pk, c)) is None:
        c += 1
    sec = wots_secrets(key, idx)
    wsig = [chain(key.pk_seed, idx, i, 0, x[i], sec[i]) for i in range(V)]
    return r + fors_sig + be32(c) + b"".join(wsig) + b"".join(path_nodes(key, idx))


# --- exact distributions (SPEC 5) ---------------------------------------------------------------

def wots_alpha() -> Fraction:
    poly = [1]
    for _ in range(V):
        new = [0] * (len(poly) + CHAIN_LEN - 1)
        for i, cf in enumerate(poly):
            for d in range(CHAIN_LEN):
                new[i + d] += cf
        poly = new
    return Fraction(poly[T], CHAIN_LEN ** V)


def grind_p(s: int) -> Fraction:
    return Fraction(KEPT - s, (1 << H) - s)


def geom_quantile(p: float, q: float) -> int:
    return math.ceil(math.log(1 - q) / math.log(1 - p))


# --- vectors -----------------------------------------------------------------------------------

VEC_SEED = bytes((37 * i + 11) % 256 for i in range(32))   # leanVM known_answer.rs seed pattern
VEC_EPOCH = 0
# least i with a used-leaf acceptance at preload(1023), message vec_message(8), rnd vec_rnd(10000 + i)
# (found by vectors/leansphincs-p99r/checks/find_reuse.py). The leaf it meets was preloaded, so it
# has no tag: since the tag rule (SPEC 4.6) this is the vector `s1023_tagless_skip`.
REUSE_INDEX = 48566
# least i such that, after `s1022`, vec_message(9) with vec_rnd(20000 + i) meets the leaf s1022
# signed (which has a tag) first and the coin accepts it (checks/find_reuse_tagged.py)
REUSE_TAGGED_INDEX = 15126760
FAULT_FORS = [0, 0x3FF]     # the refused vectors' fault: tree 0, the leaf opposite the opened one


def vec_message(i: int) -> bytes:
    return bytes((7 * j + 3 + 29 * i) % 256 for j in range(32))


def vec_rnd(i: int) -> bytes:
    return keccak256(b"leanSPHINCS-ledger-vector-rnd" + be32(i))


def make_vectors(outdir: str):
    os.makedirs(outdir, exist_ok=True)
    key, kinfo = make_key(VEC_SEED, VEC_EPOCH)
    kt, cb = kept_table_bytes(key), cache_bytes(key)
    keyj = {
        "seed": VEC_SEED.hex(), "epoch": VEC_EPOCH, "layout": key.layout, "enc": key.enc.hex(),
        "seed_prime": key.seed_prime.hex(), "pk_seed": key.pk_seed.hex(), "sk_prf": key.sk_prf.hex(),
        "pk_root": key.root.hex(), "public_key": key.pk_bytes().hex(),
        "kept_blocks": key.kept_blocks, "kept_first8": key.kept[:8], "kept_last8": key.kept[-8:],
        "kept_table_keccak": keccak256(kt).hex(), "kept_table_len": len(kt),
        "leaf_values_keccak": keccak256(b"".join(key.leafvals)).hex(),
        "cache_keccak": keccak256(cb).hex(), "cache_len": len(cb),
        "cache_level_keccak": {str(z): keccak256(cb[KEPT * N + N * ((1 << (H - CACHE_LEVEL + 1)) - (1 << (H - z + 1))):
                                                    KEPT * N + N * ((1 << (H - CACHE_LEVEL + 1)) - (1 << (H - z)))]).hex()
                               for z in range(CACHE_LEVEL, H)},
        "first_leaf_value": key.leafvals[0].hex(),
        "keygen_perms": kinfo["perms"], "keygen_perms_total": kinfo["perms_total"],
        "keygen_slices_at_11600": kinfo["slices"], "keygen_max_slice": kinfo["max_slice"],
        "keygen_recheck_slices_at_11600": kinfo["recheck_slices"], "keygen_recheck_max_slice": kinfo["recheck_max_slice"],
        "keygen_recheck_slice_list": kinfo["recheck_slice_list"],
        "header_root_check": header_root_ok(key, key.root),
    }
    with open(os.path.join(outdir, "kept_table.hex"), "w") as f:
        f.write(kt.hex() + "\n")
    sigs, refused = [], []
    plan = [  # (name, preload s or None = continue, layout, never_reuse)
        ("s0", 0), ("s1", None), ("s2", None), ("s512", 512), ("s512_never_reuse", 512),
        ("s1023b", 1023), ("s1022", 1022), ("s1023", None),
    ]

    def entry(name, msg, rnd, before, tags_before, state, tags, sig, tr, never_reuse=False, note=None):
        e = {"name": name, "message": msg.hex(), "test_rnd_seed": rnd.hex(), "never_reuse": never_reuse,
             "state_before": before.hex(), "state_after": bytes(state).hex(),
             "tags_before": tags_before, "tags_after": tags_dict(tags),
             "state_page_after": state_page(state, key.epoch, key.root).hex(),
             "signature": sig.hex(), "trace": tr}
        if note:
            e["note"] = note
        return e

    state = tags = None
    after_s1022 = None
    for i, (name, pre) in enumerate(plan):
        if pre is not None:  # a preload sets bits only: the preloaded leaves have no tag
            state, tags = preload(pre), new_tags()
        before, tb = bytes(state), tags_dict(tags)
        tr = {}
        rnd = vec_rnd(i)
        sig = sign(key, vec_message(i), state, Rng(rnd), never_reuse=name.endswith("never_reuse"), trace=tr, tags=tags)
        sigs.append(entry(name, vec_message(i), rnd, before, tb, state, tags, sig, tr, name.endswith("never_reuse")))
        if name == "s1022":
            after_s1022 = (bytes(state), bytes(tags))
        print(f"  {name}: attempts {tr['attempts']} counter {tr['wots_counter']} perms "
              f"{sum(v for k, v in tr['perms'].items() if k != 'test_rng')}", file=sys.stderr)
    refusal_state = bytes(state)
    try:
        sign(key, vec_message(99), state, Rng(vec_rnd(99)), tags=tags)
        raise AssertionError("expected a refusal")
    except Refused as e:
        refusal = {"state": refusal_state.hex(), "state_count": popcount(bytearray(refusal_state)),
                   "message": vec_message(99).hex(), "test_rnd_seed": vec_rnd(99).hex(), "result": "REFUSED",
                   "reason": str(e), "state_after": bytes(state).hex()}
    # A used leaf WITHOUT a tag (preloaded, or left by a cut between the state write and the tag
    # write): the coin accepts it, the grind moves on (same inputs as the former `s1023_reuse`).
    st, tg = preload(1023), new_tags()
    before, tr = bytes(st), {}
    rnd = vec_rnd(10000 + REUSE_INDEX)
    sig = sign(key, vec_message(8), st, Rng(rnd), trace=tr, tags=tg)
    assert tr["tagless_skips"] == 1 and not tr["reused_leaf"] and popcount(st) == 1024
    sigs.append(entry("s1023_tagless_skip", vec_message(8), rnd, before, {}, st, tg, sig, tr,
                      note="the coin accepts a used leaf that has no tag: it is skipped, the grind goes on to a fresh leaf"))
    print(f"  s1023_tagless_skip: attempts {tr['attempts']} used_hits {tr['used_hits']}", file=sys.stderr)
    # A reused leaf whose tag matches: after s1022, the coin accepts the leaf s1022 signed.
    msg, rnd = vec_message(9), vec_rnd(20000 + REUSE_TAGGED_INDEX)
    st, tg = bytearray(after_s1022[0]), bytearray(after_s1022[1])
    before, tb, tr = bytes(st), tags_dict(tg), {}
    sig = sign(key, msg, st, Rng(rnd), trace=tr, tags=tg)
    s1022 = next(v for v in sigs if v["name"] == "s1022")
    assert tr["reused_leaf"] and bytes(st) == before and bytes(tg) == after_s1022[1] and tr["rank"] == s1022["trace"]["rank"]
    assert tr["fors_pk"] == s1022["trace"]["fors_pk"] and tr["wots_counter"] == s1022["trace"]["wots_counter"]
    sigs.append(entry("s1023_reuse_tagged", msg, rnd, before, tb, st, tg, sig, tr,
                      note="after s1022: the coin accepts the leaf s1022 signed, its tag matches, the signature is "
                           "released with the same counter and chain values; state and tags unchanged"))
    print(f"  s1023_reuse_tagged: attempts {tr['attempts']} rank {tr['rank']}", file=sys.stderr)
    # The same reuse with one fault: refused by the tag (the withheld signature would verify).
    for name, fault, what in (
            ("s1023_reuse_fors_fault", {"fors_secret": FAULT_FORS},
             "one bit flipped in one FORS secret of a leaf that is not opened: another FORS public key, signed "
             "by the same one-time key; the first three checks pass"),
            ("s1023_reuse_skip_counter", {"skip_counter": True},
             "the counter search misses the least admissible counter: a second codeword for the same FORS "
             "public key; the first three checks pass")):
        st, tg, tr = bytearray(after_s1022[0]), bytearray(after_s1022[1]), {}
        try:
            sign(key, msg, st, Rng(rnd), trace=tr, tags=tg, fault=fault)
            raise AssertionError("expected a fault")
        except FaultDetected as e:
            assert str(e) == "tag mismatch" and bytes(st) == after_s1022[0] and bytes(tg) == after_s1022[1]
        withheld = bytes.fromhex(tr.pop("withheld_signature"))
        assert verify(key.pk_bytes(), msg, withheld) and withheld != sig
        refused.append({"name": name, "after": "s1022", "message": msg.hex(), "test_rnd_seed": rnd.hex(),
                        "fault": fault, "fault_meaning": what, "state_before": after_s1022[0].hex(),
                        "tags_before": tags_dict(after_s1022[1]), "result": "FAULT", "reason": "tag mismatch",
                        "state_after": bytes(st).hex(), "tags_after": tags_dict(tg),
                        "withheld_signature_verifies": True,
                        "withheld_signature_keccak": keccak256(withheld).hex(), "trace": tr})
        print(f"  {name}: refused ({tr['reason']}), tag {tr['tag']} stored {tr['tag_stored_before']}", file=sys.stderr)
    # the one-PRF layout: a second key, one signature at s = 0
    key1, kinfo1 = make_key(VEC_SEED, VEC_EPOCH, LAYOUT_ONE_PRF)
    st1 = preload(0)
    tr1 = {}
    tg1 = new_tags()
    sig1 = sign(key1, vec_message(0), st1, Rng(vec_rnd(0)), trace=tr1, tags=tg1)
    one = {"key": {"layout": 1, "enc": key1.enc.hex(), "seed_prime": key1.seed_prime.hex(),
                   "public_key": key1.pk_bytes().hex(), "kept_table_keccak": keccak256(kept_table_bytes(key1)).hex(),
                   "cache_keccak": keccak256(cache_bytes(key1)).hex(), "keygen_perms": kinfo1["perms"],
                   "keygen_perms_total": kinfo1["perms_total"]},
           "signature": {"name": "layout1_s0", "message": vec_message(0).hex(), "test_rnd_seed": vec_rnd(0).hex(),
                         "state_before": preload(0).hex(), "state_after": bytes(st1).hex(),
                         "tags_before": {}, "tags_after": tags_dict(tg1),
                         "signature": sig1.hex(), "trace": tr1}}
    # unit vectors: address, PRF_msg, coin
    units = {
        "adrs_fors_tree_idx5_c3_z2_j7": adrs(FORS_TREE, 5, 2, (3 << (A - 2)) + 7).hex(),
        "keccak256_empty": keccak256(b"").hex(),
        "coin_draws": [],
    }
    rng = Rng(vec_rnd(1000))
    for s in (0, 1, 512, 1023):
        acc, nd = coin(rng, s)
        units["coin_draws"].append({"s": s, "accept": acc, "draws": nd})
    units["coin_rng_seed"] = vec_rnd(1000).hex()
    units["coin_rng_stream_first32"] = keccak256(TEST_RNG_TAG + vec_rnd(1000) + be32(0)).hex()
    units["leaf_tag"] = {"pk_seed": key.pk_seed.hex(), "idx": 5, "fors_pk": bytes(range(16)).hex(), "counter": 77,
                         "tag": leaf_tag(key.pk_seed, 5, bytes(range(16)), 77).hex()}
    units["state_page_empty"] = state_page(preload(0), key.epoch, key.root).hex()
    units["state_page_preload_3"] = state_page(preload(3), key.epoch, key.root).hex()
    units["fnv1a_abc"] = fnv1a(b"abc")
    out = {"scheme": "leanSPHINCS P99r 24|fors|a10|k17|w4|T127|b11, Ledger signer profile v1 (SPEC.md)",
           "key": keyj, "signatures": sigs, "refused": refused, "refusal": refusal, "layout_one_prf": one,
           "units": units}
    with open(os.path.join(outdir, "vectors.json"), "w") as f:
        json.dump(out, f, indent=1)
    # verifier inputs: pk msg sig expect
    with open(os.path.join(outdir, "checks", "verify_inputs.txt"), "w") as f:
        for v in sigs:
            f.write(f"{key.pk_bytes().hex()} {v['message']} {v['signature']} 1\n")
        f.write(f"{key1.pk_bytes().hex()} {one['signature']['message']} {one['signature']['signature']} 1\n")
        for at in (0, N + 5, N + K * (A + 1) * N + 2, N + K * (A + 1) * N + 4 + 7, SIG_SIZE - 1):
            bad = bytearray(bytes.fromhex(sigs[0]["signature"]))
            bad[at] ^= 0x04
            f.write(f"{key.pk_bytes().hex()} {sigs[0]['message']} {bad.hex()} 0\n")
    return out


def make_vectors_layout3(outdir: str):
    """vectors_layout3.json: the vector seed with secret layout 3 (another enc, so another seed',
    kept set and public key), the eight planned signatures of make_vectors at the same messages and
    test randomness, and the refusal at the cap. Same fields as vectors.json. (The searched reuse
    vectors of layout 2 depend on its kept set and are not repeated here.)"""
    os.makedirs(os.path.join(outdir, "checks"), exist_ok=True)
    key, kinfo = make_key(VEC_SEED, VEC_EPOCH, LAYOUT_EIGHT_PER_PRF)
    kt, cb = kept_table_bytes(key), cache_bytes(key)
    keyj = {
        "seed": VEC_SEED.hex(), "epoch": VEC_EPOCH, "layout": key.layout, "enc": key.enc.hex(),
        "seed_prime": key.seed_prime.hex(), "pk_seed": key.pk_seed.hex(), "sk_prf": key.sk_prf.hex(),
        "pk_root": key.root.hex(), "public_key": key.pk_bytes().hex(),
        "kept_blocks": key.kept_blocks, "kept_first8": key.kept[:8], "kept_last8": key.kept[-8:],
        "kept_table_keccak": keccak256(kt).hex(), "kept_table_len": len(kt),
        "leaf_values_keccak": keccak256(b"".join(key.leafvals)).hex(),
        "cache_keccak": keccak256(cb).hex(), "cache_len": len(cb),
        "cache_level_keccak": {str(z): keccak256(cb[KEPT * N + N * ((1 << (H - CACHE_LEVEL + 1)) - (1 << (H - z + 1))):
                                                    KEPT * N + N * ((1 << (H - CACHE_LEVEL + 1)) - (1 << (H - z)))]).hex()
                               for z in range(CACHE_LEVEL, H)},
        "first_leaf_value": key.leafvals[0].hex(),
        "keygen_perms": kinfo["perms"], "keygen_perms_total": kinfo["perms_total"],
        "keygen_slices_at_11600": kinfo["slices"], "keygen_max_slice": kinfo["max_slice"],
        "keygen_recheck_slices_at_11600": kinfo["recheck_slices"], "keygen_recheck_max_slice": kinfo["recheck_max_slice"],
        "keygen_recheck_slice_list": kinfo["recheck_slice_list"],
        "header_root_check": header_root_ok(key, key.root),
    }
    # unit vectors of PRF8: the whole 128-byte output of one WOTS and one FORS group
    KC.phase = "other"
    units = {
        "prf8_wots_idx5_group3": {"adrs": adrs(WOTS_PRF8, 5, 3).hex(), "out": key.prf8(adrs(WOTS_PRF8, 5, 3)).hex()},
        "prf8_fors_idx5_tree3_group7": {"adrs": adrs(FORS_PRF8, 5, 0, (3 << (A - 3)) + 7).hex(),
                                        "out": key.prf8(adrs(FORS_PRF8, 5, 0, (3 << (A - 3)) + 7)).hex()},
        "keccak_squeeze128_empty": keccak_squeeze(b"", PRF8_BYTES).hex(),
    }
    sigs = []
    plan = [("s0", 0), ("s1", None), ("s2", None), ("s512", 512), ("s512_never_reuse", 512),
            ("s1023b", 1023), ("s1022", 1022), ("s1023", None)]
    state = tags = None
    for i, (name, pre) in enumerate(plan):
        if pre is not None:
            state, tags = preload(pre), new_tags()
        before, tb = bytes(state), tags_dict(tags)
        tr = {}
        rnd = vec_rnd(i)
        nr = name.endswith("never_reuse")
        sig = sign(key, vec_message(i), state, Rng(rnd), never_reuse=nr, trace=tr, tags=tags)
        assert verify(key.pk_bytes(), vec_message(i), sig)
        sigs.append({"name": name, "message": vec_message(i).hex(), "test_rnd_seed": rnd.hex(), "never_reuse": nr,
                     "state_before": before.hex(), "state_after": bytes(state).hex(),
                     "tags_before": tb, "tags_after": tags_dict(tags),
                     "state_page_after": state_page(state, key.epoch, key.root).hex(),
                     "signature": sig.hex(), "trace": tr})
        print(f"  layout 3 {name}: attempts {tr['attempts']} counter {tr['wots_counter']} perms "
              f"{sum(v for k, v in tr['perms'].items() if k != 'test_rng')}", file=sys.stderr)
    refusal_state = bytes(state)
    try:
        sign(key, vec_message(99), state, Rng(vec_rnd(99)), tags=tags)
        raise AssertionError("expected a refusal")
    except Refused as e:
        refusal = {"state": refusal_state.hex(), "state_count": popcount(bytearray(refusal_state)),
                   "message": vec_message(99).hex(), "test_rnd_seed": vec_rnd(99).hex(), "result": "REFUSED",
                   "reason": str(e), "state_after": bytes(state).hex()}
    out = {"scheme": "leanSPHINCS P99r 24|fors|a10|k17|w4|T127|b11, Ledger signer profile v1 (SPEC.md), "
                     "secret layout 3 (eight secrets per PRF call)",
           "key": keyj, "signatures": sigs, "refused": [], "refusal": refusal, "units": units}
    with open(os.path.join(outdir, "vectors_layout3.json"), "w") as f:
        json.dump(out, f, indent=1)
    with open(os.path.join(outdir, "kept_table_layout3.hex"), "w") as f:
        f.write(kt.hex() + "\n")
    with open(os.path.join(outdir, "checks", "verify_inputs_layout3.txt"), "w") as f:
        for v in sigs:
            f.write(f"{key.pk_bytes().hex()} {v['message']} {v['signature']} 1\n")
        for at in (0, N + 5, N + K * (A + 1) * N + 2, N + K * (A + 1) * N + 4 + 7, SIG_SIZE - 1):
            bad = bytearray(bytes.fromhex(sigs[0]["signature"]))
            bad[at] ^= 0x04
            f.write(f"{key.pk_bytes().hex()} {sigs[0]['message']} {bad.hex()} 0\n")
    return out


def check_vectors(outdir: str, name: str = "vectors.json") -> bool:
    with open(os.path.join(outdir, name)) as f:
        want = json.load(f)
    key, _ = make_key(bytes.fromhex(want["key"]["seed"]), want["key"]["epoch"], want["key"]["layout"])
    ok = key.pk_bytes().hex() == want["key"]["public_key"]
    ok &= keccak256(cache_bytes(key)).hex() == want["key"]["cache_keccak"]
    ok &= keccak256(kept_table_bytes(key)).hex() == want["key"]["kept_table_keccak"]
    for v in want["signatures"]:
        st = bytearray(bytes.fromhex(v["state_before"]))
        tg = tags_from_dict(v["tags_before"])
        sig = sign(key, bytes.fromhex(v["message"]), st, Rng(bytes.fromhex(v["test_rnd_seed"])),
                   never_reuse=v["never_reuse"], tags=tg)
        good = sig.hex() == v["signature"] and st.hex() == v["state_after"] and tags_dict(tg) == v["tags_after"]
        good &= state_page(st, key.epoch, key.root).hex() == v["state_page_after"]
        good &= verify(key.pk_bytes(), bytes.fromhex(v["message"]), sig)
        print(f"  {v['name']}: {'OK' if good else 'MISMATCH'}")
        ok &= good
    for v in want["refused"]:
        st = bytearray(bytes.fromhex(v["state_before"]))
        tg = tags_from_dict(v["tags_before"])
        tr = {}
        try:
            sign(key, bytes.fromhex(v["message"]), st, Rng(bytes.fromhex(v["test_rnd_seed"])), tags=tg,
                 fault=v["fault"], trace=tr)
            good = False
        except FaultDetected as e:
            w = bytes.fromhex(tr["withheld_signature"])
            good = (str(e) == v["reason"] and st.hex() == v["state_after"] and tags_dict(tg) == v["tags_after"]
                    and keccak256(w).hex() == v["withheld_signature_keccak"]
                    and verify(key.pk_bytes(), bytes.fromhex(v["message"]), w))
        print(f"  {v['name']}: {'refused, OK' if good else 'MISMATCH'}")
        ok &= good
    try:
        sign(key, bytes.fromhex(want["refusal"]["message"]), bytearray(bytes.fromhex(want["refusal"]["state"])),
             Rng(bytes.fromhex(want["refusal"]["test_rnd_seed"])))
        ok = False
    except Refused:
        print("  refusal at the cap: OK")
    return bool(ok)


# --- simulation (SPEC 5.3): the grind and the acceptance rule only ---------------------------

def _sim_worker(args):
    seed_hex, s, start, n, never_reuse = args
    key = _SIM_KEYS[(seed_hex, never_reuse)]
    state = preload(s)
    out = []
    for i in range(start, start + n):
        rng = Rng(keccak256(b"leanSPHINCS-ledger-sim" + be32(s) + be32(i)))
        r0 = prf_msg(key.sk_prf, rng.bytes(N), b"\x00" * 31 + bytes([i & 255]))
        m = keccak256(b"sim-msg" + be32(i))
        attempts = used_hits = draws = 0
        while True:
            r = add128(r0, attempts)
            attempts += 1
            idx, _ = digest_fields(keccak256(r + key.pk_seed + key.root + m + be32(0)))
            rank = key.rank(idx)
            if rank is None:
                continue
            if not get_bit(state, rank):
                out.append((attempts, 0, used_hits, draws))
                break
            used_hits += 1
            if never_reuse:
                continue
            acc, nd = coin(rng, s)
            draws += nd
            if acc:
                out.append((attempts, 1, used_hits, draws))
                break
    return out


_SIM_KEYS = {}


def toy_acceptance(n: int, h: int, b: int, s: int, seed: bytes):
    """The acceptance rule at toy size (indices uniform from the test DRBG): returns
    (attempts list, repeats)."""
    rng = Rng(seed)
    kept = sorted(set(range(0, 1 << h, 1 << (h - b))))  # any fixed set of 2^b: the law does not depend on it
    used = set(kept[:s])
    att, rep = [], 0
    for _ in range(n):
        a = 0
        while True:
            a += 1
            idx = int.from_bytes(rng.bytes(4), "big") & ((1 << h) - 1)
            if idx not in kept_set_cache(kept):
                continue
            if idx not in used:
                break
            acc, _ = coin(rng, s, h, b)
            if acc:
                rep += 1
                break
        att.append(a)
    return att, rep


_KS = {}


def kept_set_cache(kept):
    k = id(kept)
    if k not in _KS:
        _KS[k] = set(kept)
    return _KS[k]


def chi2_geom(att: list, p: float, bins: int = 10):
    """Pearson chi-square of attempts against Geom(p) on `bins` equiprobable-ish bins."""
    edges = sorted(set(geom_quantile(p, q / bins) for q in range(1, bins)))  # distinct edges only
    bins = len(edges) + 1
    cdf = lambda x: 1 - (1 - p) ** x  # P(A <= x)
    probs, lo = [], 0
    for e in edges + [None]:
        hi_c = 1.0 if e is None else cdf(e)
        probs.append(hi_c - lo)
        lo = hi_c
    counts = [0] * bins
    for a in att:
        counts[bisect.bisect_left(edges, a)] += 1
    n = len(att)
    chi2 = sum((c - n * q) ** 2 / (n * q) for c, q in zip(counts, probs))
    return chi2, counts, [round(n * q, 1) for q in probs]


def simulate(outdir: str, n: int = 2000):
    import multiprocessing as mp
    key, _ = make_key(VEC_SEED, VEC_EPOCH)
    seed_hex = VEC_SEED.hex()
    _SIM_KEYS[(seed_hex, False)] = key
    _SIM_KEYS[(seed_hex, True)] = key
    res = {"n": n, "note": "state frozen at s for every simulated signature; only PRF_msg, the grind and the "
                          "acceptance rule run (FORS / WOTS+C / path do not change the law)."}
    workers = min(32, os.cpu_count() or 1)
    for s, nr in ((0, False), (1023, False), (1023, True)):
        chunk = (n + workers - 1) // workers
        jobs = [(seed_hex, s, st, min(chunk, n - st), nr) for st in range(0, n, chunk)]
        with mp.get_context("fork").Pool(workers) as pool:
            rows = [x for part in pool.map(_sim_worker, jobs) for x in part]
        att = [r[0] for r in rows]
        reps = sum(r[1] for r in rows)
        used_hits = sum(r[2] for r in rows)
        p = float(grind_p(s)) if not nr else (KEPT - s) / (1 << H)
        mean = sum(att) / len(att)
        sd_mean = math.sqrt((1 - p) / p ** 2 / len(att))
        chi2, counts, expect = chi2_geom(att, p)
        srt = sorted(att)
        q = lambda f: srt[min(len(srt) - 1, int(f * len(srt)))]
        exp_rep = n * s / (1 << H) if not nr else 0.0
        exp_used_hits = n * (s / (1 << H)) / p
        res[f"s{s}{'_never_reuse' if nr else ''}"] = {
            "s": s, "never_reuse": nr, "p_attempt": p, "mean_attempts": mean, "expected_mean": 1 / p,
            "z_mean": (mean - 1 / p) / sd_mean, "median": q(0.5), "expected_median": geom_quantile(p, 0.5),
            "p99": q(0.99), "expected_p99": geom_quantile(p, 0.99), "chi2_10bins": chi2, "chi2_df": 9,
            "chi2_crit_0.01": 21.67, "bin_counts": counts, "bin_expected": expect,
            "repeats": reps, "expected_repeats": exp_rep,
            "used_hits": used_hits, "expected_used_hits": exp_used_hits,
        }
        print(f"  s={s} never_reuse={nr}: mean {mean:.1f} (exp {1 / p:.1f}, z {(mean - 1 / p) / sd_mean:+.2f}) "
              f"chi2 {chi2:.2f}/9 repeats {reps} (exp {exp_rep:.3f}) used_hits {used_hits} (exp {exp_used_hits:.1f})",
              file=sys.stderr)
    # toy scale: the repeat rate is measurable
    toy = {}
    for (h, b, s) in ((8, 6, 0), (8, 6, 31), (8, 6, 63)):
        att, rep = toy_acceptance(n * 5, h, b, s, keccak256(b"toy" + bytes([h, b, s])))
        p = (2 ** b - s) / (2 ** h - s)
        nn = len(att)
        exp_rep = nn * s / 2 ** h
        sd_rep = math.sqrt(nn * (s / 2 ** h) * (1 - s / 2 ** h))
        chi2, counts, expect = chi2_geom(att, p, 8)
        toy[f"h{h}_b{b}_s{s}"] = {"n": nn, "mean_attempts": sum(att) / nn, "expected_mean": 1 / p,
                                  "repeats": rep, "expected_repeats": exp_rep,
                                  "z_repeats": (rep - exp_rep) / sd_rep if sd_rep else 0.0,
                                  "chi2": chi2, "chi2_df": len(counts) - 1}
        print(f"  toy h={h} b={b} s={s}: repeats {rep} (exp {exp_rep:.1f}) mean {sum(att) / nn:.2f} "
              f"(exp {1 / p:.2f}) chi2 {chi2:.2f}/{len(counts) - 1}", file=sys.stderr)
    res["toy"] = toy
    with open(os.path.join(outdir, "checks", "simulate.json"), "w") as f:
        json.dump(res, f, indent=1)
    return res


# --- expected counts (SPEC 5) ------------------------------------------------------------------

def expected_counts(layout: int = DEFAULT_LAYOUT) -> dict:
    alpha = wots_alpha()
    fors_sec = K * (1 << (A - {1: 0, 2: 1, 3: 3}[layout]))
    fors = fors_sec + K * (1 << A) + K * ((1 << A) - 1) + 3
    wsec = V // {1: 1, 2: 2, 3: 8}[layout]
    out = {"alpha": float(alpha), "alpha_exact": f"{alpha.numerator}/{alpha.denominator}",
           "wots_counter_mean": float(1 / alpha), "fors": fors, "wots_secrets": wsec,
           "wots_chains": T, "prf_msg": 1, "check": 1 + VERIFY_PERMS}
    for s in (0, 1, 2, 512, 1022, 1023):
        g = 1 / grind_p(s)
        out[f"grind_mean_s{s}"] = float(g)
        out[f"grind_p99_s{s}"] = geom_quantile(float(grind_p(s)), 0.99)
    return out


def selftest():
    import time
    t = time.time()
    # 1. digest_fields agrees with a bit-by-bit reading (scheme.rs:226-227)
    d = keccak256(b"x")
    bit = lambda p: (d[p // 8] >> (7 - p % 8)) & 1
    idx, leaves = digest_fields(d)
    assert leaves == [sum(bit(A * c + j) << (A - 1 - j) for j in range(A)) for c in range(K)]
    assert idx == (d[22] << 16 | d[23] << 8 | d[24])
    # 2. keygen root == the recursive definition, small key: kept override, both layouts
    key, info = make_key(VEC_SEED, 7)
    KC.phase = "other"
    assert sparse_value(key, H, 0) == key.root, "stack keygen != recursive definition"
    # every cached node a path can read is set, and equals the recursive value (spot check)
    for x in key.kept[:40]:
        for z in range(CACHE_LEVEL, CACHE_LEVEL + 3):
            j = (x >> z) ^ 1
            assert key.cache[z][j] == sparse_value(key, z, j)
        for z in range(CACHE_LEVEL, H):
            assert key.cache[z][(x >> z) ^ 1] is not None
    print(f"  kept-set PRF blocks {key.kept_blocks}; keygen phases {info['perms']}")
    print(f"selftest keygen: {info['perms_total']} perms, slices {info['slices']}, {time.time() - t:.1f} s")
    st = preload(3)
    tr = {}
    sig = sign(key, vec_message(5), st, Rng(b"\x01" * 32), trace=tr)
    assert verify(key.pk_bytes(), vec_message(5), sig)
    bad = bytearray(sig)
    bad[100] ^= 1
    assert not verify(key.pk_bytes(), vec_message(5), bytes(bad))
    assert popcount(st) in (3, 4)
    try:
        sign(key, vec_message(5), preload(CAP), Rng(b"\x02" * 32))
        raise AssertionError
    except Refused:
        pass
    print(f"selftest sign: attempts {tr['attempts']} perms {tr['perms']}, {time.time() - t:.1f} s")
    # the key-generation re-check and the header-root check see a damaged cache
    assert header_root_ok(key, key.root)
    z, j = CACHE_LEVEL + 1, next(i for i, v in enumerate(key.cache[CACHE_LEVEL + 1]) if v is not None)
    good = key.cache[z][j]
    key.cache[z][j] = bytes([good[0] ^ 1]) + good[1:]
    try:
        keygen_recheck(key)
        raise AssertionError("re-check missed a damaged level slot")
    except FaultDetected:
        key.cache[z][j] = good
    key.leafvals[7] = bytes(N)
    try:
        keygen_recheck(key)
        raise AssertionError("re-check missed a damaged leaf value")
    except FaultDetected:
        key.leafvals[7] = wots_public_leaf(key, key.kept[7])
    keygen_recheck(key)
    assert not header_root_ok(key, bytes([key.root[0] ^ 1]) + key.root[1:])
    # the state page: an all-zero, an erased and a torn page are refused
    pg = state_page(st, key.epoch, key.root)
    assert state_page_ok(pg, key.epoch, key.root) and len(pg) == 286
    assert not state_page_ok(bytes(512), key.epoch, key.root) and not state_page_ok(b"\xff" * 512, key.epoch, key.root)
    assert not state_page_ok(pg[:100] + bytes(186), key.epoch, key.root)
    assert not state_page_ok(pg, key.epoch + 1, key.root)
    for i in (0, 255, 256, 258, 262, 266, 282, 285):
        assert not state_page_ok(pg[:i] + bytes([pg[i] ^ 0x10]) + pg[i + 1:], key.epoch, key.root), i
    # the tag (SPEC 4.6): first signature writes it; a used leaf without one is never reused; a
    # reuse must match; a faulted reuse is refused although the signature would verify
    st, tg = preload(0), new_tags()
    tr = {}
    m1 = vec_message(21)
    sig = sign(key, m1, st, Rng(b"\x03" * 32), trace=tr, tags=tg)
    rank, idx = tr["rank"], tr["idx"]
    assert tag_get(tg, rank) == bytes.fromhex(tr["tag"]) != NO_TAG and tr["perms"]["tag"] == 1 and tr["tag"][1] in "13579bdf"
    # a fault on the FIRST signature of a leaf is released (it verifies) and its tag recorded: an
    # honest signature of that leaf would later be refused, so the key still signs one codeword
    st, tg = preload(0), new_tags()
    tr4 = {}
    sign(key, m1, st, Rng(b"\x03" * 32), trace=tr4, tags=tg, fault={"skip_counter": True})
    assert tr4["rank"] == rank and tr4["wots_counter"] > tr["wots_counter"] and tag_get(tg, rank) != bytes.fromhex(tr["tag"])
    # (the reuse of a tagged leaf, released when the tag matches and refused under a FORS or a
    # counter fault, needs a searched input: vectors s1023_reuse_tagged, s1023_reuse_fors_fault,
    # s1023_reuse_skip_counter, made and asserted by `vectors`, re-derived by `check`)
    assert chain_walked(key.pk_seed, 1, 2, 0, 3, bytes(N))[1] == 3 and chain_walked(key.pk_seed, 1, 2, 1, 0, bytes(N))[1] == 0
    # layout 3 (SPEC 3.4): PRF8 is the sponge's first 128 output bytes (pure-Python definition), its
    # first 32 bytes are Keccak-256 of the same input; the three layouts give unrelated keys; a
    # layout-3 key generates, signs, verifies; its counts are layout 2's minus the saved PRF calls
    probe = key.pk_seed + adrs(FORS_PRF8, 9, 0, 77) + key.sk_seed
    assert keccak_squeeze(probe, PRF8_BYTES) == _sponge_py(probe, PRF8_BYTES) and len(probe) == 80
    assert keccak_squeeze(probe, 32) == keccak256(probe) and _sponge_py(b"abc", 32) == keccak256(b"abc")
    key3, info3 = make_key(VEC_SEED, 7, LAYOUT_EIGHT_PER_PRF)
    key1 = Key(VEC_SEED, 7, LAYOUT_ONE_PRF)
    assert len({key.seed_prime, key3.seed_prime, key1.seed_prime}) == 3 and key3.enc[15] == 3
    assert key3.pk_seed != key.pk_seed and key3.kept != key.kept
    KC.phase = "other"
    assert sparse_value(key3, H, 0) == key3.root
    s3 = fors_tree_secrets(key3, 5, 3)
    assert len(s3) == 1 << A and len(set(s3)) == 1 << A and len(set(wots_secrets(key3, 5))) == V
    assert s3[8 * 7 + 2] == key3.prf8(adrs(FORS_PRF8, 5, 0, (3 << (A - 3)) + 7))[32:48]
    assert info3["perms"]["keygen_leaves"] == KEPT * (V // 8 + V * (CHAIN_LEN - 1) + 8)
    st3, tr3 = preload(3), {}
    sig3 = sign(key3, vec_message(5), st3, Rng(b"\x01" * 32), trace=tr3)
    assert verify(key3.pk_bytes(), vec_message(5), sig3) and not verify(key.pk_bytes(), vec_message(5), sig3)
    assert tr3["perms"]["fors"] == K * ((1 << (A - 3)) + (2 << A) - 1) + 3 == 36978 and tr3["perms"]["wots_secrets"] == 8
    print(f"selftest layout 3: keygen {info3['perms_total']} perms, sign perms {tr3['perms']}, {time.time() - t:.1f} s")
    print(f"selftest tag, state page, re-check: OK, {time.time() - t:.1f} s")
    print("selftest OK")


def main(argv):
    if not argv or argv[0] == "selftest":
        selftest()
    elif argv[0] == "vectors":
        out = argv[1]
        os.makedirs(os.path.join(out, "checks"), exist_ok=True)
        make_vectors(out)
        with open(os.path.join(out, "expected_counts.json"), "w") as f:
            json.dump({"layout2": expected_counts(2), "layout1": expected_counts(1)}, f, indent=1)
    elif argv[0] == "vectors3":   # layout 3: vectors_layout3.json, checks/verify_inputs_layout3.txt
        make_vectors_layout3(argv[1])
        with open(os.path.join(argv[1], "expected_counts_layout3.json"), "w") as f:
            json.dump({"layout3": expected_counts(3)}, f, indent=1)
    elif argv[0] == "check3":
        ok = check_vectors(argv[1], "vectors_layout3.json")
        print("layout-3 vectors", "OK" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif argv[0] == "check":
        ok = check_vectors(argv[1])
        print("vectors", "OK" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif argv[0] == "simulate":
        simulate(argv[1], int(argv[2]) if len(argv) > 2 else 2000)
    elif argv[0] == "rustcompat":
        seed_prime = bytes.fromhex(argv[1])
        m = bytes.fromhex(argv[2])
        # the oracle's key is expand_key(seed'): emulate by a Key whose seed' is given
        key = Key.__new__(Key)
        key.seed, key.epoch, key.layout = b"", 0, LAYOUT_ONE_PRF
        key.seed_prime = key.sk_seed = seed_prime
        key.pk_seed = keccak256(SEED_TAG + seed_prime + b"\x00")[:N]
        key.sk_prf = keccak256(SEED_TAG + seed_prime + b"\x01")
        key.kept = list(range(KEPT))
        keygen(key)
        sig = sign_rust_compat(key, m)
        print(key.pk_bytes().hex())
        print(sig.hex())
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
