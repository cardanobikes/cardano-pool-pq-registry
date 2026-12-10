#!/usr/bin/env python3
"""pqreg: commit a Cardano stake pool to a post-quantum key, signed by the pool's cold key.

One file, Python 3.8+, standard library only, so it can be read and carried to an air-gapped machine.
SPEC.md has the format and the rules; README.md has the commands. Experimental: not a CIP.

  keygen   make a post-quantum key (SLH-DSA-SHA2-128s or HSS/LMS)
  pool-id  pool id of a cold verification key file
  new      first registration of a pool: writes the metadata and prints what the cold key must sign
  update   replace the registered key: signed by the cold key and by the key being replaced
  message  print the bytes the cold key must sign for a registration file
  cold     add the cold key's signature (from a key file, or one made elsewhere)
  verify   check registrations one by one
  resolve  apply registrations in chain order and print each pool's current key
  scan     fetch every registration from Koios, then resolve
  selftest known-answer checks of the signature code on this machine
"""
import argparse, hashlib, hmac, json, os, sys

# ---------------------------------------------------------------- deterministic CBOR
def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << 8 * size:
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("integer too large for CBOR")

def enc(v):
    """RFC 8949 section 4.2.1: shortest heads, definite lengths, map keys in bytewise order."""
    if type(v) is int:
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if type(v) is bytes:
        return _head(2, len(v)) + v
    if type(v) is str:
        b = v.encode()
        return _head(3, len(b)) + b
    if type(v) is list:
        return _head(4, len(v)) + b"".join(enc(x) for x in v)
    if type(v) is dict:
        return _head(5, len(v)) + b"".join(k + x for k, x in sorted((enc(k), enc(x)) for k, x in v.items()))
    raise TypeError("no CBOR encoding for %r" % type(v))

class Tag:
    def __init__(self, tag, value): self.tag, self.value = tag, value

class Pairs:
    """A CBOR map that is not a plain dict: a repeated key, or a key that is not an int, bytes or text."""
    def __init__(self, pairs): self.pairs = pairs

def dec(b):
    v, i = _dec(b, 0)
    if i != len(b):
        raise ValueError("trailing bytes after the CBOR item")
    return v

def _dec(b, i):
    major, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai <= 27:
        size = 1 << (ai - 24)
        if i + size > len(b):
            raise ValueError("truncated CBOR")
        n = int.from_bytes(b[i:i + size], "big")
        i += size
    elif ai == 31 and major in (2, 3, 4, 5):
        n = None
    else:
        raise ValueError("malformed CBOR")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if n is None:
            parts = []
            while b[i] != 0xff:
                part, i = _dec(b, i)
                if type(part) is not (bytes if major == 2 else str):
                    raise ValueError("malformed CBOR string")
                parts.append(part)
            return (b"".join(parts) if major == 2 else "".join(parts)), i + 1
        if i + n > len(b):
            raise ValueError("truncated CBOR")
        raw = bytes(b[i:i + n])
        return (raw if major == 2 else raw.decode()), i + n
    if major == 4:
        xs = []
        while (b[i] != 0xff) if n is None else (len(xs) < n):
            x, i = _dec(b, i)
            xs.append(x)
        return xs, (i + 1 if n is None else i)
    if major == 5:
        pairs = []
        while (b[i] != 0xff) if n is None else (len(pairs) < n):
            k, i = _dec(b, i)
            v, i = _dec(b, i)
            pairs.append((k, v))
        i = i + 1 if n is None else i
        if all(type(k) in (int, bytes, str) for k, _ in pairs):
            d = dict(pairs)
            if len(d) == len(pairs):
                return d, i
        return Pairs(pairs), i
    if major == 6:
        v, i = _dec(b, i)
        return Tag(n, v), i
    if ai in (20, 21, 22):
        return {20: False, 21: True, 22: None}[ai], i
    raise ValueError("unsupported CBOR value")

def to_json(v):
    """Metadata as cardano-cli's --metadata-json-file (no schema) reads it, and as explorers show it."""
    if type(v) is bytes:
        return "0x" + v.hex()
    if type(v) is list:
        return [to_json(x) for x in v]
    if type(v) is dict:
        return {str(k): to_json(x) for k, x in v.items()}
    return v

def from_json(j):
    if type(j) is str:
        if j.startswith("0x") and len(j) % 2 == 0:
            try:
                return bytes.fromhex(j[2:])
            except ValueError:
                pass
        return j
    if type(j) is list:
        return [from_json(x) for x in j]
    if type(j) is dict:
        return {(int(k) if k.lstrip("-").isdigit() else k): from_json(x) for k, x in j.items()}
    return j

def blake2b(b, size):
    return hashlib.blake2b(b, digest_size=size).digest()

# ---------------------------------------------------------------- Ed25519 (RFC 8032), for the cold key
P25519 = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, P25519 - 2, P25519) % P25519
_SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)

def _recover_x(y, sign):
    if y >= P25519:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, P25519 - 2, P25519) % P25519
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P25519 + 3) // 8, P25519)
    if (x * x - x2) % P25519:
        x = x * _SQRT_M1 % P25519
    if (x * x - x2) % P25519:
        return None
    return P25519 - x if (x & 1) != sign else x

def _pt_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P25519
    b = (p[1] + p[0]) * (q[1] + q[0]) % P25519
    c = 2 * p[3] * q[3] * _D % P25519
    d = 2 * p[2] * q[2] % P25519
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P25519, g * h % P25519, f * g % P25519, e * h % P25519)

def _pt_mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _pt_add(q, p)
        p = _pt_add(p, p)
        s >>= 1
    return q

def _pt_enc(p):
    zi = pow(p[2], P25519 - 2, P25519)
    x, y = p[0] * zi % P25519, p[1] * zi % P25519
    return (y | (x & 1) << 255).to_bytes(32, "little")

def _pt_dec(s):
    """A point from its canonical 32-byte encoding, else None."""
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P25519)

_GY = 4 * pow(5, P25519 - 2, P25519) % P25519
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % P25519)
_Y8 = 2707385501144840649318225287225658788936804267575313519463743609750303402022  # y of a point of order 8
_SMALL_Y = {0, 1, _Y8, P25519 - _Y8, P25519 - 1, P25519, P25519 + 1}

def _small_order(s):
    """libsodium's ge25519_has_small_order: the 32 bytes, sign bit aside, name a point of order 1, 2, 4 or 8."""
    return int.from_bytes(s, "little") & ((1 << 255) - 1) in _SMALL_Y

def _ed_expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | 1 << 254
    return a, h[32:]

def ed25519_public(seed):
    return _pt_enc(_pt_mul(_ed_expand(seed)[0], _G))

def ed25519_sign(seed, msg):
    a, prefix = _ed_expand(seed)
    A = _pt_enc(_pt_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ORDER
    R = _pt_enc(_pt_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % ORDER
    return R + ((r + k * a) % ORDER).to_bytes(32, "little")

def ed25519_verify(pk, msg, sig):
    """The checks cardano-node (libsodium) applies to a key witness: S below the group order, the key
    canonical, neither the key nor R of small order, and [S]B - [k]A encoding to exactly R."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    S = int.from_bytes(sig[32:], "little")
    A = _pt_dec(pk)
    if S >= ORDER or A is None or _small_order(pk) or _small_order(sig[:32]):
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % ORDER
    neg_A = (P25519 - A[0], A[1], 1, P25519 - A[3])
    return _pt_enc(_pt_add(_pt_mul(S, _G), _pt_mul(k, neg_A))) == sig[:32]

# ---------------------------------------------------------------- HSS/LMS (RFC 8554, NIST SP 800-208)
LMS_H = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}                                  # LMS_SHA256_M32_H*: type -> height
OTS_W = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}     # LMOTS_SHA256_N32_W*: type -> w, p, ls
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"
LMS_TYPE, OTS_TYPE = 6, 3          # what this tool signs with: H10 / W4, the set the Plutus verifier accepts
LMS_LEAVES = 1 << LMS_H[LMS_TYPE]

def _sha256(b):
    return hashlib.sha256(b).digest()

def _u32(x):
    return x.to_bytes(4, "big")

def _lmots_digits(Q, w, ls):
    """coef(Q || Cksm(Q), i, w) for every i (RFC 8554 sections 3.1.3 and 4.4)."""
    def split(s):
        return [(byte >> (8 - w * (j + 1))) & ((1 << w) - 1) for byte in s for j in range(8 // w)]
    d = split(Q)
    c = (sum((1 << w) - 1 - x for x in d) << ls) & 0xffff
    return d + split(c.to_bytes(2, "big"))

def _lmots_chain(I, q4, i, x, start, end):
    pre = I + q4 + i.to_bytes(2, "big")
    for j in range(start, end):
        x = _sha256(pre + bytes([j]) + x)
    return x

def _lms_verify_one(pub, msg, sig):
    """One LMS signature under one LMS public key (RFC 8554 algorithm 6a): the leaf number, or None."""
    if len(pub) != 56 or len(sig) < 8:
        return None
    lms_type, ots_type = int.from_bytes(pub[:4], "big"), int.from_bytes(pub[4:8], "big")
    if lms_type not in LMS_H or ots_type not in OTS_W:
        return None
    h, (w, p, ls) = LMS_H[lms_type], OTS_W[ots_type]
    if len(sig) != 12 + 32 * (p + 1) + 32 * h:
        return None
    if sig[4:8] != pub[4:8] or sig[40 + 32 * p:44 + 32 * p] != pub[:4]:
        return None
    I, root, q4 = pub[8:24], pub[24:], sig[:4]
    q = int.from_bytes(q4, "big")
    if q >> h:
        return None
    C, y, path = sig[8:40], sig[40:40 + 32 * p], sig[44 + 32 * p:]
    a = _lmots_digits(_sha256(I + q4 + D_MESG + C + msg), w, ls)
    top = (1 << w) - 1
    zs = b"".join(_lmots_chain(I, q4, i, y[32 * i:32 * i + 32], a[i], top) for i in range(p))
    r = (1 << h) + q
    node = _sha256(I + _u32(r) + D_LEAF + _sha256(I + q4 + D_PBLC + zs))
    for k in range(h):
        sib = path[32 * k:32 * k + 32]
        node = _sha256(I + _u32(r >> 1) + D_INTR + (sib + node if r & 1 else node + sib))
        r >>= 1
    return q if node == root else None

def _lms_sig_len(b):
    """Length of the LMS signature that starts b, read from its type fields; None if they are unknown."""
    if len(b) < 8 or int.from_bytes(b[4:8], "big") not in OTS_W:
        return None
    p = OTS_W[int.from_bytes(b[4:8], "big")][1]
    t = int.from_bytes(b[40 + 32 * p:44 + 32 * p], "big") if len(b) >= 44 + 32 * p else None
    return 12 + 32 * (p + 1) + 32 * LMS_H[t] if t in LMS_H else None

def hss_key_ok(pk):
    return (len(pk) == 60 and 1 <= int.from_bytes(pk[:4], "big") <= 8
            and int.from_bytes(pk[4:8], "big") in LMS_H and int.from_bytes(pk[8:12], "big") in OTS_W)

def hss_verify(pk, msg, sig):
    """RFC 8554 section 6.3. True or False."""
    if not hss_key_ok(pk) or len(sig) < 4:
        return False
    levels, key, rest = int.from_bytes(pk[:4], "big"), pk[4:], sig[4:]
    if int.from_bytes(sig[:4], "big") != levels - 1:
        return False
    for _ in range(levels - 1):                  # each upper tree signs the public key of the tree below it
        n = _lms_sig_len(rest)
        if n is None or len(rest) < n + 56:
            return False
        s, child, rest = rest[:n], rest[n:n + 56], rest[n + 56:]
        if _lms_verify_one(key, child, s) is None:
            return False
        key = child
    return _lms_verify_one(key, msg, rest) is not None

def lms_ots_secret(I, q4, i, seed):
    """RFC 8554 appendix A: x_q[i] = H(I || q || i || 0xff || SEED)."""
    return _sha256(I + q4 + i.to_bytes(2, "big") + b"\xff" + seed)

def lms_tree(I, seed):
    """T[1..2047] of an H10 / W4 tree (RFC 8554 section 5.3). About a million hashes."""
    p = OTS_W[OTS_TYPE][1]
    T = [b""] * (2 * LMS_LEAVES)
    for q in range(LMS_LEAVES):
        q4 = _u32(q)
        ends = b"".join(_lmots_chain(I, q4, i, lms_ots_secret(I, q4, i, seed), 0, 15) for i in range(p))
        T[LMS_LEAVES + q] = _sha256(I + _u32(LMS_LEAVES + q) + D_LEAF + _sha256(I + q4 + D_PBLC + ends))
    for r in range(LMS_LEAVES - 1, 0, -1):
        T[r] = _sha256(I + _u32(r) + D_INTR + T[2 * r] + T[2 * r + 1])
    return T

def lms_public(I, root):
    return _u32(1) + _u32(LMS_TYPE) + _u32(OTS_TYPE) + I + root

def lms_sign(I, seed, T, q, msg):
    """HSS signature with one level: 2,512 bytes. Leaf q must never sign two different messages."""
    if not 0 <= q < LMS_LEAVES:
        raise ValueError("leaf out of range")
    w, p, ls = OTS_W[OTS_TYPE]
    q4 = _u32(q)
    C = _sha256(I + q4 + b"\xff\xfd\xff" + seed)          # the randomizer, derived like a one-time key
    a = _lmots_digits(_sha256(I + q4 + D_MESG + C + msg), w, ls)
    ys = b"".join(_lmots_chain(I, q4, i, lms_ots_secret(I, q4, i, seed), 0, a[i]) for i in range(p))
    path = b"".join(T[((LMS_LEAVES + q) >> k) ^ 1] for k in range(LMS_H[LMS_TYPE]))
    return _u32(0) + q4 + _u32(OTS_TYPE) + C + ys + _u32(LMS_TYPE) + path

# ---------------------------------------------------------------- SLH-DSA-SHA2-128s (FIPS 205)
SN, SD, SHP, SA, SK, SLEN = 16, 7, 9, 12, 14, 35          # n, d, h', a, k, len  (h = d * h' = 63)
A_WOTS_HASH, A_WOTS_PK, A_TREE, A_FORS_TREE, A_FORS_ROOTS, A_WOTS_PRF, A_FORS_PRF = range(7)
_XMSS_LEN = (SLEN + SHP) * SN                              # one XMSS signature: 704 bytes
_FORS_LEN = SK * (SA + 1) * SN                             # the FORS signature: 2,912 bytes
SLH_SIG_LEN = SN + _FORS_LEN + SD * _XMSS_LEN              # 7,856 bytes
_J4 = [j.to_bytes(4, "big") for j in range(16)]

def _adrs(layer, tree, kind, w1=0, w2=0, w3=0):
    """The 22-byte compressed address ADRSc (FIPS 205 section 11.2)."""
    return (bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind])
            + w1.to_bytes(4, "big") + w2.to_bytes(4, "big") + w3.to_bytes(4, "big"))

def _wots_digits(m):
    """The 32 base-16 digits of a 16-byte value and its 3 checksum digits (FIPS 205 algorithm 7)."""
    d = [x for b in m for x in (b >> 4, b & 15)]
    c = sum(15 - x for x in d) << 4
    return d + [c >> 12 & 15, c >> 8 & 15, c >> 4 & 15]

class _Slh:
    """The hash functions for one PK.seed: F, H, T_l and PRF all start SHA-256(PK.seed || 48 zero bytes || ADRSc ...)."""
    def __init__(self, pk_seed, sk_seed=None):
        self.mid, self.sk_seed = hashlib.sha256(pk_seed + bytes(48)), sk_seed

    def th(self, adrs, data):
        h = self.mid.copy()
        h.update(adrs + data)
        return h.digest()[:SN]

    def prf(self, adrs):
        return self.th(adrs, self.sk_seed)

    def chain(self, x, start, steps, layer, tree, kp, i):
        pre = _adrs(layer, tree, A_WOTS_HASH, kp, i)[:18]
        for j in range(start, start + steps):
            h = self.mid.copy()
            h.update(pre + _J4[j] + x)
            x = h.digest()[:SN]
        return x

    def wots_secret(self, layer, tree, kp, i):
        return self.prf(_adrs(layer, tree, A_WOTS_PRF, kp, i))

    def wots_pk(self, layer, tree, kp):
        ends = b"".join(self.chain(self.wots_secret(layer, tree, kp, i), 0, 15, layer, tree, kp, i) for i in range(SLEN))
        return self.th(_adrs(layer, tree, A_WOTS_PK, kp), ends)

    def xmss_tree(self, layer, tree):
        """Every node of one XMSS tree: levels[z][i], z = 0 (the 512 leaves) to 9 (the root)."""
        level = [self.wots_pk(layer, tree, i) for i in range(1 << SHP)]
        levels = [level]
        for z in range(1, SHP + 1):
            level = [self.th(_adrs(layer, tree, A_TREE, 0, z, i), level[2 * i] + level[2 * i + 1]) for i in range(len(level) // 2)]
            levels.append(level)
        return levels

    def xmss_sign(self, m, idx, layer, tree):
        """(XMSS signature of the 16-byte m by leaf idx, root of the tree): FIPS 205 algorithm 10."""
        levels, d = self.xmss_tree(layer, tree), _wots_digits(m)
        sig = b"".join(self.chain(self.wots_secret(layer, tree, idx, i), 0, d[i], layer, tree, idx, i) for i in range(SLEN))
        return sig + b"".join(levels[j][(idx >> j) ^ 1] for j in range(SHP)), levels[SHP][0]

    def xmss_root(self, idx, sig, m, layer, tree):
        """FIPS 205 algorithm 11: the root an XMSS signature leads to."""
        d = _wots_digits(m)
        ends = b"".join(self.chain(sig[SN * i:SN * i + SN], d[i], 15 - d[i], layer, tree, idx, i) for i in range(SLEN))
        node, auth = self.th(_adrs(layer, tree, A_WOTS_PK, idx), ends), sig[SLEN * SN:]
        for k in range(SHP):
            sib = auth[SN * k:SN * k + SN]
            node = self.th(_adrs(layer, tree, A_TREE, 0, k + 1, idx >> (k + 1)), sib + node if idx >> k & 1 else node + sib)
        return node

    def fors_sign(self, idxs, tree, kp):
        """FIPS 205 algorithm 16. Tree t's nodes at height z are numbered from t * 2^(a - z)."""
        out = []
        for t, i in enumerate(idxs):
            base = t << SA
            secrets = [self.prf(_adrs(0, tree, A_FORS_PRF, kp, 0, base + x)) for x in range(1 << SA)]
            level = [self.th(_adrs(0, tree, A_FORS_TREE, kp, 0, base + x), secrets[x]) for x in range(1 << SA)]
            out.append(secrets[i])
            for z in range(SA):
                out.append(level[(i >> z) ^ 1])
                base >>= 1
                level = [self.th(_adrs(0, tree, A_FORS_TREE, kp, z + 1, base + x), level[2 * x] + level[2 * x + 1]) for x in range(len(level) // 2)]
        return b"".join(out)

    def fors_pk(self, sig, idxs, tree, kp):
        """FIPS 205 algorithm 17: the FORS public key a signature leads to."""
        roots = []
        for t, i in enumerate(idxs):
            part = sig[t * (SA + 1) * SN:(t + 1) * (SA + 1) * SN]
            node = self.th(_adrs(0, tree, A_FORS_TREE, kp, 0, (t << SA) + i), part[:SN])
            for j in range(SA):
                sib = part[SN * (j + 1):SN * (j + 2)]
                adrs = _adrs(0, tree, A_FORS_TREE, kp, j + 1, (t << (SA - j - 1)) + (i >> (j + 1)))
                node = self.th(adrs, sib + node if i >> j & 1 else node + sib)
            roots.append(node)
        return self.th(_adrs(0, tree, A_FORS_ROOTS, kp), b"".join(roots))

def _slh_digest(R, pk, m):
    """H_msg, split into the 14 FORS indices, the tree number and the leaf number (FIPS 205 algorithm 19, lines 6-12)."""
    d = _sha256(R + pk[:SN] + _sha256(R + pk + m) + bytes(4))[:30]        # MGF1-SHA-256, one block is enough
    v = int.from_bytes(d[:21], "big")
    idxs = [v >> SA * (SK - 1 - i) & ((1 << SA) - 1) for i in range(SK)]
    return idxs, int.from_bytes(d[21:28], "big") & ((1 << 54) - 1), int.from_bytes(d[28:30], "big") & 511

def slh_keygen(sk_seed, sk_prf, pk_seed):
    """FIPS 205 algorithm 18. The 64-byte private key SK.seed || SK.prf || PK.seed || PK.root; the public key is its second half."""
    return sk_seed + sk_prf + pk_seed + _Slh(pk_seed, sk_seed).xmss_tree(SD - 1, 0)[SHP][0]

def slh_sign(sk, msg, ctx=b"", addrnd=None):
    """FIPS 205 algorithm 22 (pure signing). addrnd None is the deterministic variant. About two million hashes."""
    if len(sk) != 64 or len(ctx) > 255:
        raise ValueError("bad SLH-DSA key or context")
    sk_seed, sk_prf, pk = sk[:16], sk[16:32], sk[32:]
    m = bytes([0, len(ctx)]) + ctx + msg
    R = hmac.new(sk_prf, (pk[:SN] if addrnd is None else addrnd) + m, hashlib.sha256).digest()[:SN]
    idxs, tree, leaf = _slh_digest(R, pk, m)
    s = _Slh(pk[:SN], sk_seed)
    fors = s.fors_sign(idxs, tree, leaf)
    out, node = [R, fors], s.fors_pk(fors, idxs, tree, leaf)
    for layer in range(SD):
        x, node = s.xmss_sign(node, leaf, layer, tree)
        out.append(x)
        leaf, tree = tree & 511, tree >> SHP
    if node != pk[SN:]:
        raise ValueError("the private key does not match its public key")
    return b"".join(out)

def slh_verify(pk, msg, sig, ctx=b""):
    """FIPS 205 algorithm 24 (pure verification)."""
    if len(pk) != 32 or len(sig) != SLH_SIG_LEN or len(ctx) > 255:
        return False
    m = bytes([0, len(ctx)]) + ctx + msg
    idxs, tree, leaf = _slh_digest(sig[:SN], pk, m)
    s = _Slh(pk[:SN])
    node, off = s.fors_pk(sig[SN:SN + _FORS_LEN], idxs, tree, leaf), SN + _FORS_LEN
    for layer in range(SD):
        node = s.xmss_root(leaf, sig[off:off + _XMSS_LEN], node, layer, tree)
        off, leaf, tree = off + _XMSS_LEN, tree & 511, tree >> SHP
    return node == pk[SN:]

# ---------------------------------------------------------------- the registry (SPEC.md)
LABEL, VERSION = 1617, 1
TAG_COLD = b"cardano-pool-pq-key/v1/cold"      # the cold key signs TAG_COLD || payload hash
TAG_OWN = b"cardano-pool-pq-key/v1/own"        # the registered key signs TAG_OWN || payload hash (proof of possession)
TAG_NEXT = b"cardano-pool-pq-key/v1/next"      # the replaced key signs TAG_NEXT || the new payload's hash
TAG_DERIVE = b"cardano-pool-pq-key/v1/derive/"
NETWORKS = {"mainnet": 764824073, "preprod": 1, "preview": 2}
KOIOS = {"mainnet": "https://api.koios.rest/api/v1", "preprod": "https://preprod.koios.rest/api/v1",
         "preview": "https://preview.koios.rest/api/v1"}
SLH, HSS = "SLH-DSA-SHA2-128s", "HSS-LMS"
ALGS = {
    SLH: (lambda k: len(k) == 32, slh_verify),       # key: PK.seed || PK.root; pure mode, empty context
    HSS: (hss_key_ok, hss_verify),                   # key: the RFC 8554 HSS public key, 60 bytes
}
MAX_TX = 16384

class Invalid(Exception):
    """This record is not a registration; resolvers skip it."""

def chunks(b):
    return [b[i:i + 64] for i in range(0, len(b), 64)]

def joined(v, what):
    if type(v) is not list or any(type(x) is not bytes for x in v):
        raise Invalid(what + " is not a list of byte strings")
    return b"".join(v)

def make_payload(magic, pool, seq, alg, key, prev=None):
    p = {0: VERSION, 1: magic, 2: pool, 3: seq, 4: alg, 5: blake2b(key, 32)}
    if prev is not None:
        p[6] = prev
    return p

def payload_hash(p):
    return blake2b(enc(p), 32)

def check_payload(p, magic):
    if type(p) is not dict:
        raise Invalid("the payload is not a map with distinct keys")
    if not set(p) <= {0, 1, 2, 3, 4, 5, 6} or not {0, 1, 2, 3, 4, 5} <= set(p):
        raise Invalid("the payload has a missing or unknown field")
    if p[0] != VERSION or type(p[0]) is not int:
        raise Invalid("not version 1")
    if type(p[1]) is not int or p[1] != magic:
        raise Invalid("made for another network (magic %r)" % (p[1],))
    if type(p[2]) is not bytes or len(p[2]) != 28:
        raise Invalid("the pool id is not 28 bytes")
    if type(p[3]) is not int or p[3] < 0:
        raise Invalid("the sequence number is not a non-negative integer")
    if type(p[4]) is not str or p[4] not in ALGS:
        raise Invalid("unknown algorithm %r" % (p[4],))
    if type(p[5]) is not bytes or len(p[5]) != 32:
        raise Invalid("the key hash is not 32 bytes")
    if (6 in p) != (p[3] > 0):
        raise Invalid("field 6 (previous payload hash) goes with sequence numbers above 0, and only with them")
    if 6 in p and (type(p[6]) is not bytes or len(p[6]) != 32):
        raise Invalid("the previous payload hash is not 32 bytes")

class Record:
    """A registration that passed the checks which need no history."""
    def __init__(self, rec, magic):
        if type(rec) is not dict or not set(rec) <= {1, 2, 3, 4, 5, 6} or not {1, 2} <= set(rec):
            raise Invalid("needs a payload (1) and a cold-key witness (2), and no fields besides 1 to 6")
        self.payload = p = rec[1]
        check_payload(p, magic)
        self.hash, self.pool, self.seq, self.alg = payload_hash(p), p[2], p[3], p[4]
        w = rec[2]
        if type(w) is not list or len(w) != 2 or any(type(x) is not bytes for x in w):
            raise Invalid("the witness is not [cold verification key, signature]")
        if blake2b(w[0], 28) != self.pool:
            raise Invalid("the witness key is not this pool's cold key")
        if not ed25519_verify(w[0], TAG_COLD + self.hash, w[1]):
            raise Invalid("the cold-key signature does not verify")
        key_ok, verify = ALGS[self.alg]
        self.key = self.proof = None
        if 3 in rec:
            self.key = joined(rec[3], "field 3")
            if not key_ok(self.key) or blake2b(self.key, 32) != p[5]:
                raise Invalid("field 3 is not the key the payload commits to")
        if 4 in rec:
            if self.key is None:
                raise Invalid("a proof of possession (4) needs the key (3)")
            if not verify(self.key, TAG_OWN + self.hash, joined(rec[4], "field 4")):
                raise Invalid("the proof of possession does not verify")
            self.proof = True
        if self.seq == 0 and (5 in rec or 6 in rec):
            raise Invalid("fields 5 and 6 belong to updates")
        if self.seq > 0 and 5 not in rec:
            raise Invalid("an update needs the previous key's signature (5)")
        self.next_sig = joined(rec[5], "field 5") if 5 in rec else None
        self.prev_key = joined(rec[6], "field 6") if 6 in rec else None

    def follows(self, cur):
        """Raise Invalid unless this record may replace cur, the pool's current registration."""
        if self.pool != cur.pool or self.seq != cur.seq + 1 or self.payload[6] != cur.hash:
            raise Invalid("does not continue the current registration (sequence %d)" % cur.seq)
        key_ok, verify = ALGS[cur.alg]
        prev_key = cur.key if self.prev_key is None else self.prev_key
        if prev_key is None:
            raise Invalid("the key being replaced was never published; the update must carry it (6)")
        if not key_ok(prev_key) or blake2b(prev_key, 32) != cur.payload[5]:
            raise Invalid("field 6 is not the key being replaced")
        if not verify(prev_key, TAG_NEXT + self.hash, self.next_sig):
            raise Invalid("the signature by the key being replaced does not verify")

def resolve(items, magic):
    """items: (where, metadata value under the label) in chain order. Returns (state, log):
    state maps a pool id to {"first": where, "at": where, "record": Record}; log lists every decision."""
    state, log = {}, []
    for where, rec in items:
        try:
            r = Record(rec, magic)
            cur = state.get(r.pool)
            if cur is None:
                if r.seq != 0:
                    raise Invalid("the pool has no registration yet, and this is not sequence 0")
                state[r.pool] = {"first": where, "at": where, "record": r}
            else:
                r.follows(cur["record"])
                cur.update(at=where, record=r)
            log.append((where, True, "pool %s sequence %d" % (r.pool.hex(), r.seq)))
        except Invalid as e:
            log.append((where, False, str(e)))
    return state, log

# ---------------------------------------------------------------- reading records and keys
BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def _polymod(values):
    gen, chk = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3), 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            if top >> i & 1:
                chk ^= gen[i]
    return chk

def _regroup(data, frm, to, pad):
    acc = bits = 0
    out = []
    for x in data:
        acc, bits = acc << frm | x, bits + frm
        while bits >= to:
            bits -= to
            out.append(acc >> bits & ((1 << to) - 1))
    if pad and bits:
        out.append(acc << (to - bits) & ((1 << to) - 1))
    elif not pad and (bits >= frm or acc & ((1 << bits) - 1)):
        raise ValueError("bad bech32 padding")
    return out

def bech32(hrp, data):
    d = _regroup(data, 8, 5, True)
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hx + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(BECH[x] for x in d + [pm >> 5 * (5 - i) & 31 for i in range(6)])

def bech32_decode(s):
    hrp, _, rest = s.lower().rpartition("1")
    d = [BECH.index(c) for c in rest]
    if not hrp or len(d) < 6 or _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d) != 1:
        raise ValueError("bad bech32 string")
    return hrp, bytes(_regroup(d[:-6], 5, 8, False))

def pool_arg(s):
    b = bech32_decode(s)[1] if s.startswith("pool1") else bytes.fromhex(s)
    if len(b) != 28:
        raise SystemExit("a pool id is 28 bytes (56 hex digits, or pool1...)")
    return b

def magic_arg(s):
    return NETWORKS[s] if s in NETWORKS else int(s)

def metadata_of_tx(tx):
    """The metadata map of a decoded transaction, in any of the three auxiliary-data shapes."""
    aux = tx[3] if type(tx) is list and len(tx) == 4 else None
    if isinstance(aux, Tag):
        aux = aux.value.get(0) if type(aux.value) is dict else None
    elif type(aux) is list:
        aux = aux[0] if aux else None
    return aux if type(aux) is dict else {}

def load(path):
    """The value under label 1617 from a registration file, a cardano-cli transaction file, or raw CBOR hex."""
    text = open(path).read().strip()
    try:
        j = json.loads(text)
    except ValueError:
        j = {"cborHex": text}
    if type(j) is dict and "cborHex" in j:
        try:
            v = dec(bytes.fromhex(j["cborHex"]))
        except (ValueError, IndexError):
            raise Invalid("not CBOR")
        md = metadata_of_tx(v) if type(v) is list else v
        if type(md) is not dict or LABEL not in md:
            raise Invalid("no metadata under label %d" % LABEL)
        return md[LABEL]
    if type(j) is dict and str(LABEL) in j:
        return from_json(j[str(LABEL)])
    raise Invalid("neither a registration file nor a transaction")

def save(path, rec):
    with open(path, "w") as f:
        json.dump({str(LABEL): to_json(rec)}, f, indent=1)
        f.write("\n")

def read_envelope(path, length):
    """The raw bytes of a cardano-cli key file (cborHex = 5820 || 32 bytes)."""
    j = json.load(open(path))
    raw = bytes.fromhex(j["cborHex"])
    if len(raw) != length + 2 or raw[:2] != bytes([0x58, length]):
        raise SystemExit("%s: expected a %d-byte key (%s)" % (path, length, j.get("type")))
    return raw[2:], j.get("type", "")

def write_secret(path, obj, replace=False):
    if not replace and os.path.exists(path):
        raise SystemExit("%s exists; not overwriting a key" % path)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)

class Key:
    """A post-quantum key file made by keygen."""
    def __init__(self, path):
        self.path, self.j = path, json.load(open(path))
        self.alg = self.j["alg"]
        self.public = bytes.fromhex(self.j["public"])

    def sign(self, msg):
        if self.alg == SLH:
            return slh_sign(bytes.fromhex(self.j["secret"]), msg)
        # LMS: a leaf signs one message, ever. The leaf is written to the key file before the signature leaves.
        I, seed, digest = bytes.fromhex(self.j["I"]), bytes.fromhex(self.j["seed"]), _sha256(msg).hex()
        used = self.j["signed"]
        q = next((int(k) for k, v in used.items() if v == digest), None)
        if q is None:
            q = self.j["next"]
            if q >= LMS_LEAVES:
                raise SystemExit("%s: all %d leaves are used" % (self.path, LMS_LEAVES))
            used[str(q)] = digest
            self.j["next"] = q + 1
            write_secret(self.path, self.j, replace=True)
        return lms_sign(I, seed, lms_tree(I, seed), q, msg)

def derive(alg, cold_seed):
    """Key material from the cold key's 32-byte seed. Whoever breaks Ed25519 learns the cold key's scalar,
    which is half of SHA-512(seed); the seed itself stays out of reach, and so does anything hashed from it."""
    return hashlib.shake_256(TAG_DERIVE + alg.encode() + b"\x00" + cold_seed).digest(48)

# ---------------------------------------------------------------- commands
def describe(rec, magic, cur=None):
    """Lines describing one record; raises Invalid if it is not a registration."""
    r = Record(rec, magic)
    lines = ["pool       %s  (%s)" % (r.pool.hex(), bech32("pool", r.pool)),
             "sequence   %d" % r.seq,
             "algorithm  %s" % r.alg,
             "key hash   %s" % r.payload[5].hex(),
             "key        %s" % (r.key.hex() if r.key else "not published"),
             "proof      %s" % ("the key signed this registration" if r.proof else "none"),
             "cold key   signature verifies"]
    if r.seq > 0:
        if cur is None:
            lines.append("update     not checked against the registration it replaces (give --prev)")
        else:
            r.follows(cur)
            lines.append("update     signed by the key it replaces (sequence %d)" % cur.seq)
    return r, lines

def cold_message(rec):
    return TAG_COLD + payload_hash(rec[1])

def tx_room(rec):
    """Bytes of metadata, and a note when a transaction cannot hold them."""
    n = len(enc({LABEL: rec}))
    return n, ("  TOO LARGE: a transaction holds %d bytes in all" % MAX_TX if n + 400 > MAX_TX else "")

def explain_signing(path, rec):
    msg = cold_message(rec).hex()
    print("The cold key must sign these %d bytes (\"%s\" then the payload hash):" % (len(msg) // 2, TAG_COLD.decode()))
    print("  " + msg)
    print("Either, where the cold key is:")
    print("  python3 pqreg.py cold %s --skey cold.skey" % path)
    print("or with cardano-signer, then add its output here:")
    print("  cardano-signer sign --data-hex %s --secret-key cold.skey" % msg)
    print("  python3 pqreg.py cold %s --signature SIGNATURE --vkey PUBLICKEY" % path)

def cmd_keygen(a):
    if a.alg not in ("slh", "lms"):
        raise SystemExit("algorithm: slh or lms")
    if a.from_cold and a.alg == "lms":
        raise SystemExit("--from-cold is for slh only: an LMS key restored from a seed forgets which leaves it has used")
    if a.from_cold:
        seed, kind = read_envelope(a.from_cold, 32)
        material, origin = derive(SLH, seed), "derived from the cold key in %s (%s)" % (os.path.basename(a.from_cold), kind)
    else:
        material, origin = os.urandom(48), "random"
    if a.alg == "slh":
        sk = slh_keygen(material[:16], material[16:32], material[32:])
        j = {"alg": SLH, "origin": origin, "public": sk[32:].hex(), "secret": sk.hex()}
    else:
        I, seed = material[:16], material[16:]
        j = {"alg": HSS, "origin": origin, "public": lms_public(I, lms_tree(I, seed)[1]).hex(),
             "I": I.hex(), "seed": seed.hex(), "next": 0, "signed": {}}
    write_secret(a.keyfile, j)
    print("%s key written to %s (mode 600)" % (j["alg"], a.keyfile))
    print("public key  %s" % j["public"])
    print("key hash    %s" % blake2b(bytes.fromhex(j["public"]), 32).hex())
    if a.from_cold:
        print("It can be made again from the cold key with the same command. Anyone holding the cold key file holds this key.")
    else:
        print("Back this file up like the cold key. If it is lost, the registration can never be updated.")
    if a.alg == "lms":
        print("LMS is stateful: %d signatures, and this file records which leaves are used. Never run two copies of it." % LMS_LEAVES)

def cmd_pool_id(a):
    vk, _ = read_envelope(a.vkey, 32)
    pid = blake2b(vk, 28)
    print(pid.hex())
    print(bech32("pool", pid))

def attach(rec, key, publish, prove):
    if publish:
        rec[3] = chunks(key.public)
    if publish and prove:
        rec[4] = chunks(key.sign(TAG_OWN + payload_hash(rec[1])))

def cmd_new(a):
    key = Key(a.key)
    rec = {1: make_payload(magic_arg(a.network), pool_arg(a.pool), 0, key.alg, key.public)}
    attach(rec, key, not a.commit_only, not a.no_proof)
    finish(a.out, rec)

def cmd_update(a):
    magic = magic_arg(a.network)
    try:
        cur = Record(load(a.prev), magic)
    except Invalid as e:
        raise SystemExit("%s: %s" % (a.prev, e))
    old, key = Key(a.prev_key), Key(a.key)
    if blake2b(old.public, 32) != cur.payload[5]:
        raise SystemExit("%s is not the key registered in %s" % (a.prev_key, a.prev))
    rec = {1: make_payload(magic, cur.pool, cur.seq + 1, key.alg, key.public, cur.hash)}
    rec[5] = chunks(old.sign(TAG_NEXT + payload_hash(rec[1])))
    if cur.key is None:
        rec[6] = chunks(old.public)
    attach(rec, key, not a.commit_only, not a.no_proof)
    finish(a.out, rec)

def finish(path, rec):
    save(path, rec)
    p = rec[1]
    signed = dict(rec)
    signed[2] = [bytes(32), bytes(64)]
    n, note = tx_room(signed)
    print("wrote %s: pool %s, sequence %d, %s, key hash %s" % (path, p[2].hex(), p[3], p[4], p[5].hex()))
    print("carries: %s; %d bytes of metadata once signed%s" % (", ".join(
        {3: "the key", 4: "proof of possession", 5: "the replaced key's signature", 6: "the replaced key"}[k]
        for k in sorted(rec) if k > 2) or "the commitment only", n, note))
    explain_signing(path, rec)

def must_load(path):
    try:
        return load(path)
    except Invalid as e:
        raise SystemExit("%s: %s" % (path, e))

def cmd_message(a):
    print(cold_message(must_load(a.file)).hex())

def cmd_cold(a):
    rec = must_load(a.file)
    msg = cold_message(rec)
    if a.skey:
        seed, kind = read_envelope(a.skey, 32)
        if "StakePool" not in kind:
            print("note: %s is a %s, not a stake pool cold key" % (a.skey, kind or "key of unknown type"), file=sys.stderr)
        vk, sig = ed25519_public(seed), ed25519_sign(seed, msg)
    elif a.signature and a.vkey:
        vk = read_envelope(a.vkey, 32)[0] if os.path.exists(a.vkey) else bytes.fromhex(a.vkey)
        sig = bytes.fromhex(a.signature)
    else:
        raise SystemExit("give --skey FILE, or --signature HEX and --vkey HEX-or-FILE")
    if blake2b(vk, 28) != rec[1][2]:
        raise SystemExit("that key's pool id is %s, the registration is for %s" % (blake2b(vk, 28).hex(), rec[1][2].hex()))
    if not ed25519_verify(vk, msg, sig):
        raise SystemExit("the signature does not verify over %s" % msg.hex())
    rec[2] = [vk, sig]
    save(a.file, rec)
    n, note = tx_room(rec)
    print("cold-key signature added to %s (%d bytes of metadata%s)" % (a.file, n, note))
    print("Submit it in any transaction:  --metadata-json-file %s" % a.file)

def cmd_verify(a):
    magic, bad = magic_arg(a.network), 0
    cur = None
    if a.prev:
        try:
            cur = Record(load(a.prev), magic)
        except Invalid as e:
            raise SystemExit("%s: %s" % (a.prev, e))
    for path in a.files:
        try:
            _, lines = describe(load(path), magic, cur)
            print("%s: a valid registration" % path)
            print("\n".join("  " + x for x in lines))
        except Invalid as e:
            bad += 1
            print("%s: NOT a registration: %s" % (path, e))
    sys.exit(1 if bad else 0)

def report(state, log, as_json, quiet=False):
    if as_json:
        print(json.dumps({"pools": [{
            "pool": pid.hex(), "pool_bech32": bech32("pool", pid), "sequence": s["record"].seq,
            "algorithm": s["record"].alg, "key_hash": s["record"].payload[5].hex(),
            "key": s["record"].key.hex() if s["record"].key else None, "proof": bool(s["record"].proof),
            "first": s["first"], "at": s["at"]} for pid, s in state.items()],
            "log": [{"where": w, "accepted": ok, "note": note} for w, ok, note in log]}, indent=1))
        return
    if not quiet:
        for w, ok, note in log:
            print("%-8s %s: %s" % ("accepted" if ok else "ignored", w, note))
    print("%d pool%s registered" % (len(state), "" if len(state) == 1 else "s"))
    for pid, s in state.items():
        r = s["record"]
        print("%s  %s" % (bech32("pool", pid), pid.hex()))
        print("  %s, sequence %d, key hash %s" % (r.alg, r.seq, r.payload[5].hex()))
        print("  key %s; proof of possession: %s" % (r.key.hex() if r.key else "not published", "yes" if r.proof else "no"))
        print("  first registered: %s; current since: %s" % (s["first"], s["at"]))

def cmd_resolve(a):
    items = []
    for path in a.files:
        try:
            items.append((path, load(path)))
        except Invalid:
            items.append((path, None))
    report(*resolve(items, magic_arg(a.network)), a.json)

def koios(base, path, body=None):
    import urllib.request
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"accept": "application/json", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

def cmd_scan(a):
    base = a.koios or KOIOS[a.network]
    hashes = [x["tx_hash"] for x in koios(base, "/tx_by_metalabel?_label=%d" % LABEL)]
    rows = []
    for i in range(0, len(hashes), 50):
        rows += koios(base, "/tx_info", {"_tx_hashes": hashes[i:i + 50], "_metadata": True})
    rows.sort(key=lambda x: (x["block_height"], x["tx_block_index"]))
    items = [("block %d tx %d (%s)" % (x["block_height"], x["tx_block_index"], x["tx_hash"]),
              from_json((x.get("metadata") or {}).get(str(LABEL))) ) for x in rows]
    report(*resolve(items, NETWORKS[a.network]), a.json)

def selftest(_=None):
    t = bytes(range(32))
    ok = [
        # RFC 8032 section 7.1, test 1
        ed25519_public(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")).hex()
        == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ed25519_sign(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), b"").hex()
        == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ]
    vk = ed25519_public(t)
    ok.append(ed25519_verify(vk, b"pqreg", ed25519_sign(t, b"pqreg")) and not ed25519_verify(vk, b"pqreh", ed25519_sign(t, b"pqreg")))
    sk = slh_keygen(t[:16], t[16:], bytes(range(32, 48)))
    sig = slh_sign(sk, b"pqreg")
    ok.append(_sha256(sk).hex() == SELFTEST["slh_sk"] and _sha256(sig).hex() == SELFTEST["slh_sig"])
    ok.append(slh_verify(sk[32:], b"pqreg", sig) and not slh_verify(sk[32:], b"pqreh", sig))
    I, T = t[:16], lms_tree(t[:16], t)
    pk, sig = lms_public(I, T[1]), lms_sign(I, t, T, 5, b"pqreg")
    ok.append(_sha256(pk).hex() == SELFTEST["lms_pk"] and _sha256(sig).hex() == SELFTEST["lms_sig"])
    ok.append(hss_verify(pk, b"pqreg", sig) and not hss_verify(pk, b"pqreh", sig))
    names = ["Ed25519 public key (RFC 8032)", "Ed25519 signature (RFC 8032)", "Ed25519 sign and verify",
             "SLH-DSA key and signature", "SLH-DSA sign and verify", "LMS key and signature", "LMS sign and verify"]
    for name, good in zip(names, ok):
        print("%-34s %s" % (name, "ok" if good else "FAILED"))
    if not all(ok):
        raise SystemExit("selftest FAILED: do not use this copy")
    print("selftest passed")

# sha256 of the values selftest makes from fixed seeds; tests/run.py checks them against other implementations
SELFTEST = {
    "slh_sk": "c6222658caa895a591af74d9f8c85d160962d253a782edf95875bbb3acee0a07",
    "slh_sig": "077856ccb66dc3160dfb04cd0704b2e0467de78db54512d644250d4852abba5d",
    "lms_pk": "abd3aeac77a5b8dedaacbf69f348236410f269d504ba11000f2427b1591bdd88",
    "lms_sig": "76bbada1310ac693f05abf8b92cec3c12d94d1e48bd00301cb8cbbc70c260818",
}

def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqreg.py", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    def cmd(name, fn, *args):
        p = sub.add_parser(name)
        for flags, kw in args:
            p.add_argument(*flags, **kw)
        p.set_defaults(fn=fn)
    net = (("--network",), dict(required=True, help="mainnet, preprod, preview, or a network magic"))
    flags = [(("--commit-only",), dict(action="store_true", help="publish only the hash of the key")),
             (("--no-proof",), dict(action="store_true", help="publish the key without a signature by it")),
             (("-o", "--out"), dict(required=True))]
    cmd("keygen", cmd_keygen, (("alg",), dict(help="slh or lms")), (("keyfile",), {}),
        (("--from-cold",), dict(metavar="COLD.skey", help="derive the key from the cold key (slh only)")))
    cmd("pool-id", cmd_pool_id, (("vkey",), dict(help="cold.vkey")))
    cmd("new", cmd_new, net, (("--pool",), dict(required=True)), (("--key",), dict(required=True)), *flags)
    cmd("update", cmd_update, net, (("--prev",), dict(required=True, help="the registration being replaced")),
        (("--prev-key",), dict(required=True, help="key file of the key being replaced")),
        (("--key",), dict(required=True, help="key file of the new key")), *flags)
    cmd("message", cmd_message, (("file",), {}))
    cmd("cold", cmd_cold, (("file",), {}), (("--skey",), {}), (("--signature",), {}), (("--vkey",), {}))
    cmd("verify", cmd_verify, net, (("--prev",), dict(help="for an update: the registration it replaces")),
        (("files",), dict(nargs="+")))
    cmd("resolve", cmd_resolve, net, (("--json",), dict(action="store_true")), (("files",), dict(nargs="+")))
    cmd("scan", cmd_scan, (("--network",), dict(required=True, choices=sorted(NETWORKS))),
        (("--koios",), dict(help="another Koios base URL")), (("--json",), dict(action="store_true")))
    cmd("selftest", selftest)
    a = ap.parse_args(argv)
    try:
        a.fn(a)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

if __name__ == "__main__":
    main()
