#!/usr/bin/env python3
"""The test suite. Standard library only. Run from the repository root: python3 tests/run.py
  --regen   also rebuild vectors/records.json and vectors/expected.json and check they come out unchanged"""
import hashlib, json, os, random, shutil, subprocess, sys, tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
import pqreg as q

V = os.path.join(ROOT, "vectors")
TOOL = [sys.executable, os.path.join(ROOT, "pqreg.py")]
done = []

def test(fn):
    fn()
    done.append(fn.__name__)
    print("ok  %s" % fn.__name__)
    return fn

def invalid(rec, magic=1):
    try:
        q.Record(rec, magic)
    except q.Invalid as e:
        return str(e)
    return None

RECORDS = json.load(open(os.path.join(V, "records.json")))
EXPECTED = json.load(open(os.path.join(V, "expected.json")))
REC = {n: q.from_json(r["record"]) for n, r in RECORDS["records"].items()}

# ---------------------------------------------------------------- the signature schemes
@test
def ed25519_rfc8032():
    # RFC 8032 section 7.1, tests 1 to 3: secret key, public key, message, signature
    for sk, pk, msg, sig in (
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ):
        sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
        assert q.ed25519_public(sk) == pk and q.ed25519_sign(sk, msg) == sig and q.ed25519_verify(pk, msg, sig)
        assert not q.ed25519_verify(pk, msg + b"\x00", sig)

@test
def ed25519_strictness():
    seed = hashlib.sha256(b"strict").digest()
    pk, msg = q.ed25519_public(seed), b"message"
    sig = q.ed25519_sign(seed, msg)
    S = int.from_bytes(sig[32:], "little")
    assert not q.ed25519_verify(pk, msg, sig[:32] + (S + q.ORDER).to_bytes(32, "little")), "S + L must be refused"
    for pos in range(64):
        bad = bytearray(sig)
        bad[pos] ^= 1
        assert not q.ed25519_verify(pk, msg, bytes(bad))
    # small-order keys and R: every signature with S = 0 and R = A "verifies" by the bare equation for such a key
    for y in sorted(q._SMALL_Y):
        enc = y.to_bytes(32, "little")
        assert q._small_order(enc)
        assert not q.ed25519_verify(enc, msg, enc + bytes(32))
        assert not q.ed25519_verify(pk, msg, enc + sig[32:])
    assert not q.ed25519_verify((q.P25519 + 3).to_bytes(32, "little"), msg, sig), "non-canonical key"
    assert not q.ed25519_verify(pk[:31], msg, sig) and not q.ed25519_verify(pk, msg, sig[:63])
    pt = q._pt_dec(q._Y8.to_bytes(32, "little"))              # the constant really is a point of order 8
    assert q._pt_enc(q._pt_mul(8, pt)) == q._pt_enc((0, 1, 1, 0)) != q._pt_enc(q._pt_mul(4, pt))

@test
def lms_rfc8554_appendix_f():
    v = json.load(open(os.path.join(V, "rfc8554-appendix-f.json")))
    for tc in ("tc1", "tc2"):                                 # both are two-level HSS signatures
        pk, msg, sig = (bytes.fromhex(v[tc + "_" + x]) for x in ("pk", "msg", "sig"))
        assert q.hss_key_ok(pk) and q.hss_verify(pk, msg, sig)
        assert not q.hss_verify(pk, msg + b"\x00", sig)
        assert not q.hss_verify(pk, msg, sig[:-1]) and not q.hss_verify(pk, msg, sig + b"\x00")
        rng = random.Random(tc)
        for pos in list(range(12)) + [rng.randrange(len(sig)) for _ in range(120)]:
            bad = bytearray(sig)
            bad[pos] ^= 1 << rng.randrange(8)
            assert not q.hss_verify(pk, msg, bytes(bad)), pos

@test
def lms_sign_and_verify():
    I, seed = hashlib.sha256(b"I").digest()[:16], hashlib.sha256(b"seed").digest()
    T = q.lms_tree(I, seed)
    pk = q.lms_public(I, T[1])
    assert len(pk) == 60 and pk[:12].hex() == "000000010000000600000003"
    for leaf in (0, 1, 513, 1023):
        sig = q.lms_sign(I, seed, T, leaf, b"m%d" % leaf)
        assert len(sig) == 2512 and q.hss_verify(pk, b"m%d" % leaf, sig)
        assert not q.hss_verify(pk, b"m", sig)
        assert int.from_bytes(sig[4:8], "big") == leaf
    for leaf in (-1, 1024):
        try:
            q.lms_sign(I, seed, T, leaf, b"m")
            raise AssertionError("leaf out of range accepted")
        except ValueError:
            pass
    for k in range(60):
        bad = bytearray(pk)
        bad[k] ^= 1
        assert not q.hss_verify(bytes(bad), b"m0", q.lms_sign(I, seed, T, 0, b"m0"))

@test
def slh_dsa_nist_acvp():
    for c in json.load(open(os.path.join(V, "slh-dsa-acvp.json")))["vectors"]:
        pk, sk, msg, sig = (bytes.fromhex(c[x]) for x in ("pk", "sk", "msg", "sig"))
        assert q.slh_keygen(sk[:16], sk[16:32], sk[32:48]) == sk and sk[32:] == pk, "key generation"
        assert q.slh_verify(pk, msg, sig) == c["valid"]
        if c["name"] == "acvp-siggen-159":
            assert q.slh_sign(sk, msg) == sig, "deterministic signing must reproduce the NIST signature"

@test
def slh_dsa_sign_and_verify():
    sk = q.slh_keygen(*(hashlib.sha256(x).digest()[:16] for x in (b"a", b"b", b"c")))
    pk, msg = sk[32:], b"message"
    sig = q.slh_sign(sk, msg)
    assert len(sig) == 7856 == q.SLH_SIG_LEN and q.slh_verify(pk, msg, sig)
    assert q.slh_sign(sk, msg) == sig, "deterministic"
    hedged = q.slh_sign(sk, msg, addrnd=bytes(16))
    assert hedged != sig and q.slh_verify(pk, msg, hedged)
    with_ctx = q.slh_sign(sk, msg, ctx=b"ctx")
    assert q.slh_verify(pk, msg, with_ctx, ctx=b"ctx") and not q.slh_verify(pk, msg, with_ctx)
    assert not q.slh_verify(pk, msg + b"\x00", sig) and not q.slh_verify(pk, msg, sig[:-1])
    rng = random.Random(205)
    for pos in list(range(20)) + [2927, 2928, 3631, 3632, 7855] + [rng.randrange(7856) for _ in range(60)]:
        bad = bytearray(sig)
        bad[pos] ^= 1 << rng.randrange(8)
        assert not q.slh_verify(pk, msg, bytes(bad)), pos
    for k in range(32):
        bad = bytearray(pk)
        bad[k] ^= 1
        assert not q.slh_verify(bytes(bad), msg, sig)
    try:
        q.slh_sign(sk[:48] + bytes(16), msg)
        raise AssertionError("a private key with the wrong root signed")
    except ValueError:
        pass

# ---------------------------------------------------------------- encodings
@test
def cbor_is_deterministic():
    assert q.enc({2: b"\x01", 1: [0], 0: "a"}) == q.enc({0: "a", 1: [0], 2: b"\x01"}) == bytes.fromhex("a3" "006161" "018100" "024101")
    assert q.enc([0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, -1, -25]).hex() == "8b00171818" "18ff" "190100" "19ffff" "1a00010000" "1affffffff" "1b0000000100000000" "20" "3818"
    assert q.enc({10: 1, 9: 2, 100: 3, 24: 4}).hex() == "a4" "0902" "0a01" "181804" "186403"
    for v in (0, 1, -1, b"", b"\x00" * 70, "", "SLH-DSA-SHA2-128s", [], [[b"a"], {1: 2}], {1: {2: [3]}}):
        assert q.dec(q.enc(v)) == v
    worked = RECORDS["worked"]["b0"]
    assert q.enc(REC["b0"][1]).hex() == worked["payload_cbor"] and q.payload_hash(REC["b0"][1]).hex() == worked["payload_hash"]
    assert (q.TAG_COLD + q.payload_hash(REC["b0"][1])).hex() == worked["cold_key_signs"]
    assert q.blake2b(q.enc(REC["b0"][1]), 32).hex() == hashlib.blake2b(bytes.fromhex(worked["payload_cbor"]), digest_size=32).hexdigest()

@test
def cbor_decoder_is_lenient_and_safe():
    rec = REC["b0"]
    plain = q.enc(rec)
    assert q.dec(plain) == rec
    # the same values as an indefinite-length map, keys out of order, an integer in a longer form than needed
    p = rec[1]
    odd = b"\xbf" + b"".join(q.enc(k) + q.enc(p[k]) for k in (5, 4, 2, 0)) + b"\x01\x18\x01" + b"\x03\x19\x00\x00" + b"\xff"
    assert q.dec(odd) == p and q.payload_hash(q.dec(odd)) == q.payload_hash(p), "the hash is over the re-encoded payload"
    chunked = b"\x5f" + q.enc(b"ab") + q.enc(b"cd") + b"\xff"
    assert q.dec(chunked) == b"abcd" and q.dec(b"\x9f\x01\x02\xff") == [1, 2]
    # a repeated key is not a map this registry reads
    twice = b"\xa2" + q.enc(1) + q.enc(p) + q.enc(1) + q.enc(p)
    assert isinstance(q.dec(twice), q.Pairs) and invalid(q.dec(twice)) is not None
    inner = b"\xa7" + q.enc(p)[1:] + q.enc(5) + q.enc(bytes(32))
    assert isinstance(q.dec(inner), q.Pairs)
    assert "payload is not a map" in invalid({1: q.dec(inner), 2: rec[2]})
    for junk in (b"", b"\x18", b"\x5f\x01\xff", b"\xa1\x01", b"\x1c", b"\x82\x01", b"\x01\x01"):
        try:
            q.dec(junk)
            raise AssertionError("decoded %r" % junk)
        except (ValueError, IndexError):
            pass

@test
def json_form_round_trips():
    for name, r in RECORDS["records"].items():
        rec = q.from_json(r["record"])
        assert q.to_json(rec) == r["record"], name
        assert q.from_json(json.loads(json.dumps(q.to_json(rec)))) == rec
        assert q.dec(q.enc(rec)) == rec
        for part in (rec.get(k, []) for k in (3, 4, 5, 6)):
            assert all(type(c) is bytes and len(c) <= 64 for c in part), "metadata strings hold 64 bytes at most"
    assert q.from_json({"1": "0x", "2": "0xzz", "3": "0x1", "-4": -5}) == {1: b"", 2: "0xzz", 3: "0x1", -4: -5}

@test
def bech32_pool_ids():
    pid = bytes.fromhex("17cd95ad18f93d8ce79323dfcfb8d2487b566046a8372da29f8b3bd1")
    s = q.bech32("pool", pid)
    assert q.bech32_decode(s) == ("pool", pid) and q.pool_arg(s) == pid == q.pool_arg(pid.hex())
    # a known pair from cardano-signer's documentation (a Calidus key id: one header byte, then a 28-byte hash)
    assert q.bech32("calidus", bytes.fromhex("a15f3053586a2d8ec767523b1d8482d97933bc0bcab57f619691903c47")) == \
        "calidus1590nq56cdgkca3m82ga3mpyzm9un80qte26h7cvkjxgrc3chqexdf"
    try:
        q.bech32_decode(s[:-1] + ("q" if s[-1] != "q" else "p"))
        raise AssertionError("bad checksum accepted")
    except ValueError:
        pass

# ---------------------------------------------------------------- records and chains
@test
def every_record_is_judged_as_expected():
    for name, r in RECORDS["records"].items():
        why = invalid(REC[name], r["network_magic"])
        if r["valid"]:
            assert why is None, (name, why)
        else:
            assert why is not None and r["why"] in why, (name, why)
    assert invalid(REC["other_network"], q.NETWORKS["mainnet"]) is None, "the same record is a registration on its own network"
    assert invalid(REC["a0"], q.NETWORKS["mainnet"]) is not None

@test
def chains_resolve_as_expected():
    for name, c in EXPECTED["chains"].items():
        state, log = q.resolve([(n, REC[n]) for n in c["order"]], 1)
        assert [ok for _, ok, _ in log] == c["accepted"], name
        got = {pid.hex(): {"sequence": s["record"].seq, "algorithm": s["record"].alg, "key_hash": s["record"].payload[5].hex(),
                           "key": s["record"].key.hex() if s["record"].key else None, "proof": bool(s["record"].proof),
                           "first": s["first"], "at": s["at"]} for pid, s in state.items()}
        assert got == c["pools"], name
    # the point of the rule: a later sequence-0 registration never displaces an earlier one, whoever signs it
    a = EXPECTED["chains"]["A_history"]["pools"]
    f = EXPECTED["chains"]["forger_first"]["pools"]
    (pool,) = a.keys()
    assert a[pool]["first"] == "a0" and f[pool]["first"] == "a0_forged" and f[pool]["key_hash"] != REC["a0"][1][5].hex()

@test
def any_changed_byte_breaks_a_record():
    """Flip one bit anywhere in the payload, the witness or an attached key or signature: never a registration again
    for the same pool with different contents, unless what changed is outside everything that is signed or hashed."""
    rng = random.Random(1617)
    for name in ("b0", "a1", "b1"):
        rec, n = REC[name], 0
        base = q.Record(rec, 1)
        for field in sorted(rec):
            if field == 1:
                for k in sorted(rec[1]):
                    v = rec[1][k]
                    for alt in ([v + 1] if type(v) is int else [v + "x"] if type(v) is str else
                                [v[:i] + bytes([v[i] ^ 1 << rng.randrange(8)]) + v[i + 1:] for i in range(len(v))]):
                        bad = dict(rec)
                        bad[1] = dict(rec[1])
                        bad[1][k] = alt
                        assert invalid(bad) is not None, (name, "payload", k)
                        n += 1
                continue
            flat = [(i, j) for i, c in enumerate(rec[field]) for j in range(len(c))]
            picks = flat if field in (2, 3, 6) else rng.sample(flat, 80)
            for i, j in picks:
                bad = dict(rec)
                bad[field] = list(rec[field])
                c = rec[field][i]
                bad[field][i] = c[:j] + bytes([c[j] ^ 1 << rng.randrange(8)]) + c[j + 1:]
                why = invalid(bad)
                if why is None:                            # only an update's own fields can pass the stand-alone checks
                    assert field in (5, 6) and base.seq > 0, (name, field, i, j)
                    prev = q.Record(REC["a0" if name == "a1" else "b0"], 1)
                    try:
                        q.Record(bad, 1).follows(prev)
                        raise AssertionError((name, field, i, j, "a changed update was accepted"))
                    except q.Invalid:
                        pass
                n += 1
        assert n > 150, name

@test
def updates_need_the_registered_key():
    a0, a1, b0, b1 = (q.Record(REC[n], 1) for n in ("a0", "a1", "b0", "b1"))
    a1.follows(a0)
    b1.follows(b0)
    for bad, cur, why in (("a1_wrong_next", a0, "does not verify"), ("a1_wrong_prev", a0, "does not continue"),
                          ("a2_skip", a0, "does not continue"), ("b1_no_old_key", b0, "never published"),
                          ("b1_other_old_key", b0, "not the key being replaced"), ("a0_forged", a0, "does not continue"),
                          ("a1", a1, "does not continue"), ("b1", a0, "does not continue")):
        try:
            q.Record(REC[bad], 1).follows(cur)
            raise AssertionError(bad)
        except q.Invalid as e:
            assert why in str(e), (bad, str(e))
    # the three signatures of a registration are over three different messages
    r = REC["a1"]
    ph = q.payload_hash(r[1])
    cold_vk, cold_sig = r[2]
    assert q.ed25519_verify(cold_vk, q.TAG_COLD + ph, cold_sig) and not q.ed25519_verify(cold_vk, ph, cold_sig)
    own, nxt, new_key, old_key = b"".join(r[4]), b"".join(r[5]), b"".join(r[3]), b"".join(REC["a0"][3])
    assert q.hss_verify(new_key, q.TAG_OWN + ph, own) and not q.hss_verify(new_key, q.TAG_NEXT + ph, own)
    assert q.slh_verify(old_key, q.TAG_NEXT + ph, nxt) and not q.slh_verify(old_key, q.TAG_OWN + ph, nxt)
    assert len({q.TAG_COLD, q.TAG_OWN, q.TAG_NEXT}) == 3 and len(q.TAG_COLD + ph) == 59

@test
def derived_key_matches_the_vectors():
    k = RECORDS["test_keys"]
    material = q.derive(q.SLH, bytes.fromhex(k["cold_A"]["seed"]))
    assert q.slh_keygen(material[:16], material[16:32], material[32:]).hex() == k["S1"]["secret"]
    assert q.derive(q.SLH, bytes(32)) != q.derive(q.HSS, bytes(32)) and len(material) == 48
    assert q.blake2b(bytes.fromhex(k["cold_A"]["vkey"]), 28).hex() == k["cold_A"]["pool"]

@test
def reads_transactions():
    rec = REC["b0"]
    md = {674: {"msg": ["hello"]}, q.LABEL: rec}
    body, wits = {0: [], 1: [], 2: 0}, {}
    shapes = {"conway": q.Tag(259, {0: md}), "allegra": [md, []], "shelley": md}
    def e(v):
        return b"\xd9\x01\x03" + q.enc(v.value) if isinstance(v, q.Tag) else q.enc(v)
    with tempfile.TemporaryDirectory() as d:
        for name, aux in shapes.items():
            tx = b"\x84" + q.enc(body) + q.enc(wits) + b"\xf5" + e(aux)
            path = os.path.join(d, name + ".tx")
            json.dump({"type": "Tx ConwayEra", "description": "", "cborHex": tx.hex()}, open(path, "w"))
            assert q.load(path) == rec, name
            open(path, "w").write(tx.hex())
            assert q.load(path) == rec, name
        path = os.path.join(d, "none.tx")
        json.dump({"type": "Tx ConwayEra", "cborHex": (b"\x84" + q.enc(body) + q.enc(wits) + b"\xf5\xf6").hex()}, open(path, "w"))
        try:
            q.load(path)
            raise AssertionError("no metadata, yet a record")
        except q.Invalid:
            pass

# ---------------------------------------------------------------- the command line
def run(args, cwd, ok=True):
    r = subprocess.run(TOOL + args, cwd=cwd, capture_output=True, text=True)
    assert (r.returncode == 0) == ok, (args, r.stdout, r.stderr)
    return r.stdout + r.stderr

def cold_files(d, name, label):
    seed = hashlib.sha256(label.encode()).digest()
    json.dump({"type": "StakePoolSigningKey_ed25519", "description": "Stake Pool Operator Signing Key", "cborHex": "5820" + seed.hex()},
              open(os.path.join(d, name + ".skey"), "w"))
    json.dump({"type": "StakePoolVerificationKey_ed25519", "description": "Stake Pool Operator Verification Key",
               "cborHex": "5820" + q.ed25519_public(seed).hex()}, open(os.path.join(d, name + ".vkey"), "w"))
    return seed

@test
def command_line_end_to_end():
    d = tempfile.mkdtemp()
    try:
        seed = cold_files(d, "cold", "cli cold")
        cold_files(d, "other", "cli other")
        pool = run(["pool-id", "cold.vkey"], d).split()[0]
        assert pool == q.blake2b(q.ed25519_public(seed), 28).hex()
        out = run(["keygen", "slh", "slh.key", "--from-cold", "cold.skey"], d)
        assert os.stat(os.path.join(d, "slh.key")).st_mode & 0o777 == 0o600
        first = json.load(open(os.path.join(d, "slh.key")))
        run(["keygen", "slh", "slh.key", "--from-cold", "cold.skey"], d, ok=False)                 # never overwrites a key
        run(["keygen", "slh", "again.key", "--from-cold", "cold.skey"], d)
        assert json.load(open(os.path.join(d, "again.key")))["secret"] == first["secret"], "the derived key is reproducible"
        run(["keygen", "slh", "random.key"], d)
        assert json.load(open(os.path.join(d, "random.key")))["secret"] != first["secret"]
        run(["keygen", "lms", "lms.key", "--from-cold", "cold.skey"], d, ok=False)
        run(["keygen", "lms", "lms.key"], d)

        out = run(["new", "--network", "preprod", "--pool", pool, "--key", "slh.key", "-o", "r0.json"], d)
        msg = run(["message", "r0.json"], d).strip()
        assert msg in out and bytes.fromhex(msg)[:27] == q.TAG_COLD
        run(["verify", "--network", "preprod", "r0.json"], d, ok=False)                              # not signed yet
        run(["cold", "r0.json", "--skey", "other.skey"], d, ok=False)                                # another pool's key
        run(["cold", "r0.json", "--skey", "cold.skey"], d)
        assert "valid registration" in run(["verify", "--network", "preprod", "r0.json"], d)
        run(["verify", "--network", "mainnet", "r0.json"], d, ok=False)

        # the cold signature can be made elsewhere (cardano-signer prints "signature publicKey") and added
        run(["new", "--network", "preprod", "--pool", q.bech32("pool", bytes.fromhex(pool)), "--key", "slh.key", "--commit-only", "-o", "c0.json"], d)
        m = bytes.fromhex(run(["message", "c0.json"], d).strip())
        sig, vk = q.ed25519_sign(seed, m).hex(), q.ed25519_public(seed).hex()
        run(["cold", "c0.json", "--signature", ("00" if sig[:2] != "00" else "01") + sig[2:], "--vkey", vk], d, ok=False)
        run(["cold", "c0.json", "--signature", sig, "--vkey", "cold.vkey"], d)
        assert "not published" in run(["verify", "--network", "preprod", "c0.json"], d)

        # update to LMS; LMS leaves are counted in the key file
        run(["update", "--network", "preprod", "--prev", "r0.json", "--prev-key", "lms.key", "--key", "lms.key", "-o", "x.json"], d, ok=False)
        run(["update", "--network", "preprod", "--prev", "r0.json", "--prev-key", "slh.key", "--key", "lms.key", "-o", "r1.json"], d)
        assert json.load(open(os.path.join(d, "lms.key")))["next"] == 1
        run(["update", "--network", "preprod", "--prev", "r0.json", "--prev-key", "slh.key", "--key", "lms.key", "-o", "r1.json"], d)
        assert json.load(open(os.path.join(d, "lms.key")))["next"] == 1, "the same message reuses its leaf"
        run(["cold", "r1.json", "--skey", "cold.skey"], d)
        assert "signed by the key it replaces" in run(["verify", "--network", "preprod", "--prev", "r0.json", "r1.json"], d)
        assert "not checked against" in run(["verify", "--network", "preprod", "r1.json"], d)
        run(["verify", "--network", "preprod", "--prev", "c0.json", "r1.json"], d, ok=False)
        run(["update", "--network", "preprod", "--prev", "r1.json", "--prev-key", "lms.key", "--key", "random.key", "--no-proof", "-o", "r2.json"], d)
        assert json.load(open(os.path.join(d, "lms.key")))["next"] == 2
        run(["cold", "r2.json", "--skey", "cold.skey"], d)

        # two SLH-DSA signatures do not fit one transaction, and the tool says so
        out = run(["update", "--network", "preprod", "--prev", "r2.json", "--prev-key", "random.key", "--key", "slh.key", "-o", "big.json"], d)
        assert "TOO LARGE" in out
        out = run(["update", "--network", "preprod", "--prev", "r2.json", "--prev-key", "random.key", "--key", "slh.key", "--no-proof", "-o", "r3.json"], d)
        assert "TOO LARGE" not in out
        run(["cold", "r3.json", "--skey", "cold.skey"], d)

        out = run(["resolve", "--network", "preprod", "--json", "r1.json", "r0.json", "c0.json", "r2.json", "r1.json", "r2.json", "r3.json", "slh.key"], d)
        j = json.loads(out)
        assert [x["accepted"] for x in j["log"]] == [False, True, False, False, True, True, True, False]
        (p,) = j["pools"]
        assert p["pool"] == pool and p["sequence"] == 3 and p["algorithm"] == q.SLH and p["key"] == first["public"] and not p["proof"]
        assert p["first"] == "r0.json" and p["at"] == "r3.json"
        assert "1 pool registered" in run(["resolve", "--network", "preprod", "r0.json"], d)
    finally:
        shutil.rmtree(d)

@test
def selftest_runs():
    assert "selftest passed" in run(["selftest"], ROOT)

if "--regen" in sys.argv:
    @test
    def vectors_regenerate_unchanged():
        before = [hashlib.sha256(open(os.path.join(V, f), "rb").read()).hexdigest() for f in ("records.json", "expected.json")]
        subprocess.run([sys.executable, os.path.join(ROOT, "tests", "make_vectors.py")], check=True, capture_output=True)
        after = [hashlib.sha256(open(os.path.join(V, f), "rb").read()).hexdigest() for f in ("records.json", "expected.json")]
        assert before == after

print("%d tests passed" % len(done))
