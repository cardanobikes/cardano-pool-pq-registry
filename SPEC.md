# Pool PQ key registry, version 1

Experimental. Not a CIP. Metadata label **1617** is not registered in CIP-0010 (unused on mainnet and preprod when checked on 9 Dec 2026).

A pool commits to a post-quantum public key in transaction metadata. The pool's cold key signs the commitment. Once a pool has a registration, only a record signed by the registered post-quantum key can replace it, so a later forger of the cold key can't.

## Record

```cddl
metadata = { 1617 : record }

record = {
    1 : payload,
    2 : [ bytes .size 32, bytes .size 64 ],   ; cold verification key, its signature
  ? 3 : chunks,   ; the post-quantum public key
  ? 4 : chunks,   ; proof of possession: that key's signature
  ? 5 : chunks,   ; updates: signature by the key being replaced
  ? 6 : chunks,   ; updates: the key being replaced, if its registration never published it
}

payload = {
    0 : 1,                 ; version
    1 : uint,              ; network magic: 764824073 mainnet, 1 preprod, 2 preview
    2 : bytes .size 28,    ; pool id (blake2b-224 of the cold verification key)
    3 : uint,              ; sequence: 0 for a pool's first registration, then +1
    4 : text,              ; algorithm name
    5 : bytes .size 32,    ; blake2b-256 of the post-quantum public key
  ? 6 : bytes .size 32,    ; payload hash of the registration being replaced; present exactly when sequence > 0
}

chunks = [ * bytes .size (0..64) ]   ; concatenate (metadata strings hold 64 bytes at most)
```

One record per transaction. Any transaction can carry it; who pays doesn't matter.

## What is signed

`payload hash` = blake2b-256 of the payload in deterministic CBOR (RFC 8949 section 4.2.1: shortest integer forms, definite lengths, keys ascending). A reader re-encodes the payload it decoded, so how the transaction encoded it doesn't matter.

| Signer | Message | Field |
|---|---|---|
| Cold key (Ed25519) | `"cardano-pool-pq-key/v1/cold"` ‖ payload hash (59 bytes) | 2 |
| The key in the payload | `"cardano-pool-pq-key/v1/own"` ‖ payload hash | 4 |
| The key being replaced | `"cardano-pool-pq-key/v1/next"` ‖ the new payload's hash | 5 |

The tags keep these apart from everything else a cold key signs: a transaction id or a CIP-88 payload hash is 32 bytes, an operational certificate 48, a CIP-8 structure starts with CBOR.

## Algorithms

| Name | Standard | Key | Signature | Signing mode |
|---|---|---|---|---|
| `SLH-DSA-SHA2-128s` | FIPS 205 | 32 B (PK.seed ‖ PK.root) | 7,856 B | pure, empty context |
| `HSS-LMS` | RFC 8554, NIST SP 800-208 | 60 B (HSS public key) | 2,512 B at one level of H10/W4 | RFC 8554 section 6 |

`HSS-LMS` accepts 1 to 8 levels of the RFC 8554 parameter sets (LMS types 5 to 9, LM-OTS types 1 to 4). Version 1 has hash-based schemes only: a pool's root key signs rarely, so signature size doesn't matter and the weakest assumption wins. Any other name makes the record invalid.

## Rules

A record is **valid** when all of these hold. An invalid record is ignored.

1. Record and payload are maps with exactly the fields above, no repeated keys, the types and lengths above. Version 1. The network magic is the network being read.
2. blake2b-224 of the witness key is the pool id, and the Ed25519 signature verifies as cardano-node verifies a key witness: S below the group order, the key canonical, neither key nor R of small order, `[S]B − [k]A` encodes to R.
3. Field 3, if present, is a well-formed key for the algorithm and hashes to payload field 5.
4. Field 4, if present, needs field 3 and verifies under it.
5. Sequence 0 has no field 5 or 6. A higher sequence has field 5.

Read valid records in chain order (block, then transaction index). Per pool id:

- **No registration yet:** a record with sequence 0 becomes the pool's registration. Others are ignored.
- **Registered:** a record replaces the current one only if its sequence is the current one plus 1, its payload field 6 is the current payload hash, and field 5 verifies under the current key. The current key is field 3 of the current record, or field 6 of the new one; either way it must hash to the current payload's field 5. Everything else is ignored, including any other sequence-0 record.

## What a reader gets, and what it has to decide

- Per pool: algorithm, key hash, the key if published, whether it came with a proof, where the pool first registered and where the current record is.
- **How old a first registration must be.** The registry orders records; it can't say when Ed25519 stopped being safe. A reader picks a point up to which it trusts cold-key signatures and ignores pools that first registered later.
- How deep a record must be before it counts.

## Notes

- A registration with fields 1 and 2 alone (about 190 bytes) is enough: the key can be shown later, by anyone, and checked against the hash.
- A lost post-quantum key can't be replaced. That is the price of the update rule.
- Two SLH-DSA signatures don't fit one 16,384-byte transaction, so an SLH-DSA to SLH-DSA update leaves out field 4.
- Explorer JSON can differ from the transaction in three cases only the cold-key holder can produce (a repeated key, a text key that looks like a number, text that looks like `0x` hex). The transaction bytes decide.
- Test records with expected results: `vectors/records.json`, `vectors/expected.json`.

## Key derivation used by the tool (optional)

`keygen slh --from-cold` takes SHAKE256(`"cardano-pool-pq-key/v1/derive/SLH-DSA-SHA2-128s"` ‖ 0x00 ‖ the cold key's 32-byte seed), 48 bytes, as SK.seed ‖ SK.prf ‖ PK.seed. Breaking Ed25519 yields the cold key's scalar, which is half of SHA-512(seed) with five bits fixed. It doesn't yield the seed, so it doesn't yield this key. Only for cold keys made by `cardano-cli node key-gen` (32-byte seed).
