"""Reference signer and verifier of leanSphincs, the final parameter set: the compatibility oracle of the
Ledger port (ledger-app-final).

Copied verbatim from lean-sphincs evm/gen.py (class Scheme and the helpers above it) at commit
3219d4a60eff6f85cf652e95063f60d66f98b703; only the import of scripts/scheme.py is replaced by the one
constant Scheme reads (MESSAGE = 36) and `params()` below restates configs(): n = 18, layers (bottom first)
6, 6, 22, WOTS+C 36 chains of 16 (w = 4) with target sum 340, FORS 18 x 9, the top layer's kept subtree of
height 9. Do not edit the copied part: regenerate it from lean-sphincs if the scheme changes.
"""
from Crypto.Hash import SHAKE256, keccak

class scheme:                       # the constants of scripts/scheme.py that Scheme uses
    MESSAGE = 36

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF, WOTS_ENC, SURROGATE, KEYGEN = 0, 1, 2, 3, 4, 5, 6, 7, 11, 12


def H(data):
    return keccak.new(digest_bits=256, data=data).digest()


FRAME = b"\x00\x0b" + b"leanSPHINCS"   # SLH-DSA's pure framing of m under the tag: M' = 0x00 || 11 || tag || m


def adrs(layer, tree, typ, keypair=0, word2=0, word3=0):
    return (layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + typ.to_bytes(4, "big")
            + keypair.to_bytes(4, "big") + word2.to_bytes(4, "big") + word3.to_bytes(4, "big"))


def prf(P, address, seed, length):
    """The signer's derivation of secrets: SHAKE256(P || ADRS || SK.seed), `length` bytes, at most the 136 of one
    Keccak-f permutation."""
    assert length <= 136
    return SHAKE256.new(P + address + seed).read(length)


def th(P, address, payload):
    """The tweakable hash, truncated to n bytes: the length of P."""
    return H(P + address + payload)[:len(P)]


class Scheme:
    """layers: the layer heights, bottom first; kept: the height of the top layer's kept subtree; n: the bytes
    of a hash value."""

    def __init__(self, name, layers, w, T, k, a, kept=None, note="", n=16):
        assert w in (2, 3, 4, 5) and n in (16, 18, 20, 24)
        self.name, self.layers, self.w, self.T, self.k, self.a, self.note = name, layers, w, T, k, a, note
        self.n = n
        self.per = 136 // n                     # secrets per derivation: what one permutation of SHAKE256 gives
        self.d, self.c, self.v = len(layers), 1 << w, -(-8 * n // w)   # the fewest chains that encode 8n bits
        self.h, self.h0, self.top = sum(layers), layers[0], layers[-1]
        self.kept = self.top if kept is None else kept
        self.tb, self.lb = -(-(self.h - self.h0) // 8), -(-self.h0 // 8)
        self.calls = 1                          # the digest is one call: its fields fit in 32 bytes
        assert 8 * (self.tb + self.lb) + k * a <= 256
        self.sig_size = n + k * (a + 1) * n + sum(4 + n * self.v + n * hl for hl in layers)

    def below(self, layer):
        return sum(self.layers[:layer])

    # WOTS+C
    def wots_secrets(self, layer, tree, leaf):
        """The chain starts of a one-time key, `self.per` of them per derivation: the call of a group has the
        address of its first chain."""
        n, per, out = self.n, self.per, []
        for g in range(0, self.v, per):
            o = prf(self.P, adrs(layer, tree, WOTS_PRF, leaf, g), self.seed, per * n)
            out += [o[n * i:n * (i + 1)] for i in range(per)]
        return out[:self.v]

    def chain(self, layer, tree, leaf, i, start, steps, value):
        prefix = self.P + adrs(layer, tree, WOTS_HASH, leaf, i)[:-4]
        for j in range(start, start + steps):
            value = H(prefix + j.to_bytes(4, "big") + value)[:self.n]
        return value

    def wots_leaf(self, layer, tree, leaf):
        secrets = self.wots_secrets(layer, tree, leaf)
        ends = b"".join(self.chain(layer, tree, leaf, i, 0, self.c - 1, secrets[i]) for i in range(self.v))
        return th(self.P, adrs(layer, tree, WOTS_PK, leaf), ends)

    def digits(self, h32):
        bits = int.from_bytes(h32, "big")
        return [(bits >> (256 - self.w * (i + 1))) & (self.c - 1) for i in range(self.v)]

    def codeword(self, h32):
        x = self.digits(h32)
        return x if sum(x) == self.T else None

    def wots_sign(self, layer, tree, leaf, message, total=None):
        """`total`: the sum of the digits signed, the target sum unless a test asks for a signature to reject."""
        counter, prefix = 0, self.P + adrs(layer, tree, WOTS_ENC, leaf) + message
        while sum(x := self.digits(H(prefix + counter.to_bytes(4, "big")))) != (self.T if total is None else total):
            counter += 1
        secrets = self.wots_secrets(layer, tree, leaf)
        return counter.to_bytes(4, "big") + b"".join(
            self.chain(layer, tree, leaf, i, 0, x[i], secrets[i]) for i in range(self.v))

    def levels(self, layer, tree, leaves, first=0):
        out = [leaves]
        for level in range(1, len(leaves).bit_length()):
            below, f = out[-1], first >> level
            out.append([th(self.P, adrs(layer, tree, TREE, 0, level, f + j), below[2 * j] + below[2 * j + 1])
                        for j in range(len(below) // 2)])
        return out

    # FORS
    def fors(self, tree, keypair, leaves):
        a, roots, opening = self.a, [], b""
        for c, s in enumerate(leaves):
            secrets = []                        # `self.per` leaf secrets per derivation, tree by tree: the call
            for g in range(0, 1 << a, self.per):    # of a group has the address of its first leaf
                o = prf(self.P, adrs(0, tree, FORS_PRF, keypair, 0, (c << a) + g), self.seed, self.per * self.n)
                secrets += [o[self.n * i:self.n * (i + 1)] for i in range(self.per)]
            secrets = secrets[:1 << a]
            lv = [[th(self.P, adrs(0, tree, FORS_TREE, keypair, 0, (c << a) + j), secrets[j]) for j in range(1 << a)]]
            for z in range(1, a + 1):
                below = lv[-1]
                lv.append([th(self.P, adrs(0, tree, FORS_TREE, keypair, z, (c << (a - z)) + j),
                              below[2 * j] + below[2 * j + 1]) for j in range(len(below) // 2)])
            roots.append(lv[a][0])
            opening += secrets[s] + b"".join(lv[z][(s >> z) ^ 1] for z in range(a))
        return th(self.P, adrs(0, tree, FORS_ROOTS, keypair), b"".join(roots)), opening

    # the digest: FIPS 205's H_msg layout, R || P || root || M' with M' = 0x00 || 11 || "leanSPHINCS" || m, 3n + 49 bytes
    def digest(self, P, root, m, R):
        assert len(m) == scheme.MESSAGE
        return H(R + P + root + FRAME + m)

    def fields(self, D):
        tb, lb, o = self.tb, self.lb, 8 * (self.tb + self.lb)
        tree = int.from_bytes(D[:tb], "big") & ((1 << (self.h - self.h0)) - 1) if tb else 0
        leaf = int.from_bytes(D[tb:tb + lb], "big") & ((1 << self.h0) - 1)
        bits, total = int.from_bytes(D, "big"), 8 * len(D)
        leaves = [(bits >> (total - o - self.a * (c + 1))) & ((1 << self.a) - 1) for c in range(self.k)]
        return (tree << self.h0) | leaf, leaves

    # Gen, Sign, Ver
    def keygen(self, seed):
        # P and SK.prf: SHAKE256(T || ADRS(type 12) || S), T the tag padded to n bytes in P's slot, 50 bytes read
        keys = prf(b"leanSPHINCS".ljust(self.n, b"\0"), adrs(0, 0, KEYGEN), seed, self.n + 32)
        self.seed, self.P, self.prf = seed, keys[:self.n], keys[self.n:]
        t, b, top = self.top, self.kept, self.d - 1
        # the kept subtree: the first 2^b leaves of the top layer, 0 ... 2^b - 1
        self.start = 0
        self.top_levels = self.levels(top, 0, [self.wots_leaf(top, 0, self.start + j) for j in range(1 << b)], self.start)
        node, self.surrogates = self.top_levels[b][0], []
        for level in range(b, t):
            surrogate = th(self.P, adrs(0, 0, SURROGATE, 0, level), seed)
            self.surrogates.append(surrogate)
            j = self.start >> level
            left, right = (node, surrogate) if j & 1 == 0 else (surrogate, node)
            node = th(self.P, adrs(top, 0, TREE, 0, level + 1, j >> 1), left + right)
        self.root = node
        return self.P + self.root

    def sign(self, m, off_sum=0, root=None):
        """For the tests, signatures to reject. `off_sum`: the bottom layer is signed at the sum T + off_sum (-1: one
        below the target; 1: one above, the direction of a forgery), which only the sum check rejects. `root`: the digest takes this root, so the signature is one of the key (P, root),
        which only the comparison with the root rejects."""
        # the randomizer: one PRF_msg call, SK.prf || P || M' with M' = 0x00 || 11 || "leanSPHINCS" || m, 49 bytes
        # (FIPS 205's pure framing, the tag as context), n + 81 bytes in all; its first n bytes are the base R0, its other 32 - n bytes the step,
        # with its lowest bit set; the walk R0, R0 + step, ... (little-endian, mod 2^8n) until the index lands in
        # the kept subtree (formal/FORS/Scheme.lean: deriveRandomizer, walkStep, signDigestLoop)
        out = H(self.prf + self.P + FRAME + m)
        n, below_top = self.n, self.below(self.d - 1)
        R0, step = int.from_bytes(out[:n], "little"), int.from_bytes(out[n:32], "little") | 1
        i = 0
        while True:
            R = ((R0 + i * step) % (1 << (8 * n))).to_bytes(n, "little")
            idx, leaves = self.fields(self.digest(self.P, root or self.root, m, R))
            if (idx >> below_top) >> self.kept == self.start >> self.kept:
                break
            i += 1
        self.last_index = idx                   # for the tests: the index the signature lands on
        message, opening = self.fors(idx >> self.h0, idx & ((1 << self.h0) - 1), leaves)
        sig = R + opening
        for layer, height in enumerate(self.layers):
            e = idx >> self.below(layer)
            tree, leaf = e >> height, e & ((1 << height) - 1)
            sig += self.wots_sign(layer, tree, leaf, message, self.T + off_sum if off_sum and layer == 0 else None)
            if layer == self.d - 1:
                local = leaf - self.start
                path = [self.top_levels[z][(local >> z) ^ 1] if z < self.kept else self.surrogates[z - self.kept]
                        for z in range(height)]
                message = self.root
            else:
                lv = self.levels(layer, tree, [self.wots_leaf(layer, tree, j) for j in range(1 << height)])
                path, message = [lv[z][(leaf >> z) ^ 1] for z in range(height)], lv[height][0]
            sig += b"".join(path)
        assert len(sig) == self.sig_size
        return sig

    def verify(self, pk, m, sig):
        """The reference verifier; also returns the number of hash calls. `pk` is P || root, 2n bytes."""
        n = self.n
        if len(sig) != self.sig_size or len(pk) != 2 * n:
            return False, 0
        P, root, at, calls = pk[:n], pk[n:], n, self.calls
        idx, leaves = self.fields(self.digest(P, root, m, sig[:n]))
        tree, keypair, roots = idx >> self.h0, idx & ((1 << self.h0) - 1), []
        for c, s in enumerate(leaves):
            node = th(P, adrs(0, tree, FORS_TREE, keypair, 0, (c << self.a) + s), sig[at:at + n])
            for z in range(1, self.a + 1):
                sibling = sig[at + n * z:at + n * z + n]
                left, right = (node, sibling) if (s >> (z - 1)) & 1 == 0 else (sibling, node)
                node = th(P, adrs(0, tree, FORS_TREE, keypair, z, (c << (self.a - z)) + (s >> z)), left + right)
            roots.append(node)
            at += n * (self.a + 1)
            calls += self.a + 1
        message = th(P, adrs(0, tree, FORS_ROOTS, keypair), b"".join(roots))
        calls += 1
        for layer, height in enumerate(self.layers):
            e = idx >> self.below(layer)
            tree, leaf = e >> height, e & ((1 << height) - 1)
            x = self.codeword(H(P + adrs(layer, tree, WOTS_ENC, leaf) + message + sig[at:at + 4]))
            self.last_codeword = x              # for the tests: the digits this signature was checked at
            if x is None:
                return False, calls
            at += 4
            ends = b""
            for i in range(self.v):
                value, prefix = sig[at:at + n], P + adrs(layer, tree, WOTS_HASH, leaf, i)[:-4]
                for j in range(x[i], self.c - 1):
                    value = H(prefix + j.to_bytes(4, "big") + value)[:n]
                ends += value
                at += n
            node = th(P, adrs(layer, tree, WOTS_PK, leaf), ends)
            calls += 2 + self.v * (self.c - 1) - self.T
            for level in range(height):
                sibling = sig[at:at + n]
                left, right = (node, sibling) if (leaf >> level) & 1 == 0 else (sibling, node)
                node = th(P, adrs(layer, tree, TREE, 0, level + 1, leaf >> (level + 1)), left + right)
                at += n
            calls += height
            message = node
        return message == root, calls



def params():
    """scripts/scheme.py's set as evm/gen.py's configs() builds it (3219d4a): N 18, LAYERS (22, 6, 6) top first,
    CHAINS 36 of CHAIN_LENGTH 16, TARGET_SUM 340, FORS 18 x 9, DEVICES[0].kept 9."""
    s = Scheme("LeanSphincs", [6, 6, 22], 4, 340, 18, 9, kept=9, n=18)
    assert (s.v, s.c, s.per, s.sig_size) == (36, 16, 7, 5826)
    return s
