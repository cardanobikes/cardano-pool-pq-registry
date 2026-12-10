#!/usr/bin/env python3
"""Writes vectors/records.json and vectors/expected.json from fixed TEST keys. Every key here is public:
never use one for a pool. Run from the repository root: python3 tests/make_vectors.py
The output is deterministic, so a second run must leave both files unchanged."""
import hashlib, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pqreg as q

PREPROD, MAINNET = q.NETWORKS["preprod"], q.NETWORKS["mainnet"]

def h(label):
    return hashlib.sha256(("pqreg test vector " + label).encode()).digest()

class Cold:
    def __init__(self, label):
        self.seed = h("cold " + label)
        self.vkey = q.ed25519_public(self.seed)
        self.pool = q.blake2b(self.vkey, 28)
    def witness(self, payload, tag=q.TAG_COLD):
        return [self.vkey, q.ed25519_sign(self.seed, tag + q.payload_hash(payload))]

class Slh:
    alg = q.SLH
    def __init__(self, material):
        self.sk = q.slh_keygen(material[:16], material[16:32], material[32:48])
        self.public = self.sk[32:]
    def sign(self, msg):
        return q.slh_sign(self.sk, msg)

class Lms:
    alg = q.HSS
    def __init__(self, label):
        self.I, self.seed, self.leaf = h("lms I " + label)[:16], h("lms seed " + label), 0
        self.T = q.lms_tree(self.I, self.seed)
        self.public = q.lms_public(self.I, self.T[1])
    def sign(self, msg):
        self.leaf += 1                                  # every signature in this file gets its own leaf
        return q.lms_sign(self.I, self.seed, self.T, self.leaf - 1, msg)

A, B = Cold("A"), Cold("B")
S1 = Slh(q.derive(q.SLH, A.seed))                       # what keygen --from-cold makes for cold key A
S2 = Slh(h("slh 2") + h("slh 2b"))
L1, L2, L3 = Lms("1"), Lms("2"), Lms("3")

def record(cold, seq, key, prev=None, publish=True, prove=True, old=None, carry_old=False, magic=PREPROD):
    """A registration as the tool builds it. prev is the record being replaced, old the key that signs for it."""
    p = q.make_payload(magic, cold.pool, seq, key.alg, key.public, q.payload_hash(prev[1]) if prev else None)
    rec, ph = {1: p, 2: cold.witness(p)}, q.payload_hash(p)
    if publish:
        rec[3] = q.chunks(key.public)
    if publish and prove:
        rec[4] = q.chunks(key.sign(q.TAG_OWN + ph))
    if old:
        rec[5] = q.chunks(old.sign(q.TAG_NEXT + ph))
    if carry_old:
        rec[6] = q.chunks(old.public)
    return rec

def resign(rec, cold):
    rec[2] = cold.witness(rec[1])
    return rec

R = {}
def add(name, rec, note, valid=True, why="", magic=PREPROD):
    R[name] = {"network_magic": magic, "valid": valid, "why": why, "note": note, "record": q.to_json(rec)}
    return rec

# ---- pool A: a full history
a0 = add("a0", record(A, 0, S1), "first registration: SLH-DSA key derived from the cold key, published, with proof of possession")
a1 = add("a1", record(A, 1, L1, prev=a0, old=S1), "update to an LMS key, signed by the SLH-DSA key it replaces")
a2 = add("a2", record(A, 2, S2, prev=a1, old=L1, prove=False), "update back to SLH-DSA, key published without a proof")
add("a0_forged", record(A, 0, S2), "a second sequence-0 registration under the same cold key: what a forger of the cold key could make")
add("a1_wrong_next", record(A, 1, L3, prev=a0, old=S2), "an update signed by a key that is not the registered one")
add("a1_wrong_prev", record(A, 1, L3, prev=record(A, 0, S2, publish=False), old=S1),
    "an update whose payload names another previous payload than the current one")
add("a2_skip", record(A, 2, L3, prev=a0, old=S1), "an update that skips a sequence number")

# ---- pool B: a commitment first, the key shown only when it is replaced
b0 = add("b0", record(B, 0, L2, publish=False), "first registration: the hash of an LMS key and nothing else")
b1 = add("b1", record(B, 1, S2, prev=b0, old=L2, carry_old=True, prove=False), "update that carries the replaced key (6), since b0 never published it")
add("b1_no_old_key", record(B, 1, S2, prev=b0, old=L2, prove=False), "the same update without field 6: nothing to check the signature against")
x = record(B, 1, S2, prev=b0, old=L2, prove=False)
x[6] = q.chunks(L1.public)
add("b1_other_old_key", x, "field 6 holds a key other than the one b0 committed to")

# ---- records that are not registrations
def broken(name, rec, why, note, magic=PREPROD):
    add(name, rec, note, valid=False, why=why, magic=magic)

x = record(B, 0, L2, publish=False); x[2][1] = x[2][1][:10] + bytes([x[2][1][10] ^ 1]) + x[2][1][11:]
broken("bad_cold_signature", x, "cold-key signature does not verify", "one bit of the cold-key signature flipped")
x = record(B, 0, L2, publish=False); x[2] = [B.vkey, q.ed25519_sign(B.seed, q.payload_hash(x[1]))]
broken("cold_signature_without_tag", x, "cold-key signature does not verify", "the cold key signed the bare payload hash, without the tag")
x = record(B, 0, L2, publish=False); x[2] = A.witness(x[1])
broken("other_pools_cold_key", x, "not this pool's cold key", "pool B's payload, signed by pool A's cold key")
broken("other_network", record(B, 0, L2, publish=False, magic=MAINNET), "another network", "a mainnet registration read on preprod")
x = record(B, 0, L2); x[4] = q.chunks(L2.sign(q.TAG_NEXT + q.payload_hash(x[1])))
broken("proof_with_wrong_tag", x, "proof of possession does not verify", "the proof was signed under the update tag")
x = record(B, 0, L2); del x[3]
broken("proof_without_key", x, "needs the key", "field 4 without field 3")
x = record(B, 0, L2, prove=False); x[3] = q.chunks(L1.public)
broken("other_key", x, "not the key the payload commits to", "field 3 holds a key the payload does not commit to")
x = record(B, 0, L2, prove=False); x[3] = q.chunks(L2.public[:59])
broken("short_key", x, "not the key the payload commits to", "field 3 is one byte short")
p = q.make_payload(PREPROD, B.pool, 0, q.HSS, L2.public); p[4] = "ML-DSA-44"
broken("unknown_algorithm", {1: p, 2: B.witness(p)}, "unknown algorithm", "an algorithm version 1 does not define")
p = q.make_payload(PREPROD, B.pool, 0, q.HSS, L2.public); p[7] = 0
broken("extra_payload_field", {1: p, 2: B.witness(p)}, "missing or unknown field", "a payload field version 1 does not define")
x = record(B, 0, L2, publish=False); x[7] = [b""]
broken("extra_record_field", x, "no fields besides", "a record field version 1 does not define")
p = q.make_payload(PREPROD, B.pool, 0, q.HSS, L2.public); p[0] = 2
broken("version_2", {1: p, 2: B.witness(p)}, "not version 1", "payload version 2")
p = q.make_payload(PREPROD, B.pool, 0, q.HSS, L2.public, q.payload_hash(a0[1]))
broken("first_with_previous", {1: p, 2: B.witness(p)}, "field 6", "sequence 0 with a previous payload hash")
p = q.make_payload(PREPROD, B.pool, 1, q.HSS, L2.public)
broken("update_without_previous", {1: p, 2: B.witness(p), 5: q.chunks(L2.sign(q.TAG_NEXT + q.payload_hash(p)))}, "field 6", "sequence 1 without a previous payload hash")
x = record(A, 1, L3, prev=a0, publish=False)
broken("update_without_signature", x, "needs the previous key's signature", "an update with no field 5")
x = record(B, 0, L2, publish=False); x[5] = q.chunks(L2.sign(q.TAG_NEXT + q.payload_hash(x[1])))
broken("first_with_update_field", x, "belong to updates", "sequence 0 carrying field 5")
p = q.make_payload(PREPROD, B.pool[:27], 0, q.HSS, L2.public)
broken("short_pool_id", {1: p, 2: B.witness(p)}, "pool id is not 28 bytes", "a 27-byte pool id")
p = q.make_payload(PREPROD, B.pool, 0, q.HSS, L2.public); p[5] = p[5][:31]
broken("short_key_hash", {1: p, 2: B.witness(p)}, "key hash is not 32 bytes", "a 31-byte key hash")
x = record(B, 0, L2, publish=False); x[2] = x[2] + [b""]
broken("three_part_witness", x, "witness is not", "a witness with three items")
x = record(B, 0, L2, publish=False); del x[2]
broken("no_witness", x, "needs a payload", "no cold-key witness")

# ---- chains: records in chain order, and what a resolver must conclude
def chain(names, magic=PREPROD):
    state, log = q.resolve([(n, q.from_json(R[n]["record"])) for n in names], magic)
    return {"order": names, "accepted": [ok for _, ok, _ in log], "pools": {
        pid.hex(): {"sequence": s["record"].seq, "algorithm": s["record"].alg, "key_hash": s["record"].payload[5].hex(),
                    "key": s["record"].key.hex() if s["record"].key else None, "proof": bool(s["record"].proof),
                    "first": s["first"], "at": s["at"]} for pid, s in state.items()}}

CHAINS = {
    "A_history": chain(["a0", "a0_forged", "a1_wrong_next", "a1_wrong_prev", "a2_skip", "update_without_signature",
                        "a1", "a0", "a0_forged", "a2", "a1", "a2"]),
    "B_commit_then_reveal": chain(["b1", "b0", "b1_no_old_key", "b1_other_old_key", "bad_cold_signature", "b1", "b0"]),
    "forger_first": chain(["a0_forged", "a0", "a1"]),
    "two_pools": chain(["b0", "a0", "b1", "a1", "a2", "other_network"]),
    "nothing_valid": chain(["a1", "a2", "b1", "bad_cold_signature", "unknown_algorithm"]),
}

root = os.path.join(os.path.dirname(__file__), "..", "vectors")
keys = {"cold_A": {"seed": A.seed.hex(), "vkey": A.vkey.hex(), "pool": A.pool.hex()},
        "cold_B": {"seed": B.seed.hex(), "vkey": B.vkey.hex(), "pool": B.pool.hex()},
        "S1": {"alg": q.SLH, "secret": S1.sk.hex(), "public": S1.public.hex(), "note": "derived from cold_A as keygen --from-cold does"},
        "S2": {"alg": q.SLH, "secret": S2.sk.hex(), "public": S2.public.hex()},
        "L1": {"alg": q.HSS, "I": L1.I.hex(), "seed": L1.seed.hex(), "public": L1.public.hex()},
        "L2": {"alg": q.HSS, "I": L2.I.hex(), "seed": L2.seed.hex(), "public": L2.public.hex()},
        "L3": {"alg": q.HSS, "I": L3.I.hex(), "seed": L3.seed.hex(), "public": L3.public.hex()}}
hashes = {n: {"payload_cbor": q.enc(q.from_json(R[n]["record"])[1]).hex(), "payload_hash": q.payload_hash(q.from_json(R[n]["record"])[1]).hex(),
              "cold_key_signs": (q.TAG_COLD + q.payload_hash(q.from_json(R[n]["record"])[1])).hex()} for n in ("a0", "a1", "b0")}
with open(os.path.join(root, "records.json"), "w") as f:
    json.dump({"about": "Test records for the pool PQ key registry, version 1. TEST keys: all secrets are in this file.",
               "test_keys": keys, "worked": hashes, "records": R}, f, indent=1)
    f.write("\n")
with open(os.path.join(root, "expected.json"), "w") as f:
    json.dump({"about": "What a resolver must conclude from records.json, reading the named records in the given order.",
               "chains": CHAINS}, f, indent=1)
    f.write("\n")
print("%d records (%d valid, %d not), %d chains" % (len(R), sum(r["valid"] for r in R.values()), sum(not r["valid"] for r in R.values()), len(CHAINS)))
