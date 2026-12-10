# cardano-pool-pq-registry

A stake pool commits to a post-quantum key now, signed by its cold key, in transaction metadata. If Ed25519 is ever broken, a registration that is old enough is the pool's authenticated post-quantum identity. Nothing in the ledger changes.

**Experimental.** Not a CIP, not audited, metadata label 1617 is not registered. Ran on preprod on 9 December 2026 with test keys.

## Why register early

Every pool's cold public key is on chain. Whoever can forge its signature later can claim anything in the pool's name, including "this is my post-quantum key". The one thing that can't be done after a break is to bind a new key to a pool. So the binding goes on chain before, and the rule is:

- A pool's **first** registration stands.
- It can only be replaced by a record that the **registered post-quantum key** signed.

A forger of the cold key can register for a pool that never did. For a pool that did, he can't change anything.

## What's here

| File | |
|---|---|
| `SPEC.md` | The format and the rules (two pages) |
| `pqreg.py` | The tool: one file, Python 3.8+, standard library only. Includes Ed25519, SLH-DSA-SHA2-128s and HSS/LMS signing and verification |
| `vectors/` | 31 test records (11 valid, 20 not) and 5 chains with the expected outcome; RFC 8554 and NIST ACVP known answers |
| `tests/run.py` | 18 tests, 19 with `--regen` |
| `preprod/` | The preprod run |

## Register a pool

On the machine with the cold key (it needs only Python; check the copy first):

```
python3 pqreg.py selftest
python3 pqreg.py pool-id node.vkey
python3 pqreg.py keygen slh pq.key --from-cold node.skey
python3 pqreg.py new --network mainnet --pool POOLID --key pq.key -o registration.json
python3 pqreg.py cold registration.json --skey node.skey
python3 pqreg.py verify --network mainnet registration.json
```

Carry `registration.json` to an online machine and put it in any transaction:

```
cardano-cli conway transaction build --tx-in TXIN --change-address ADDR --metadata-json-file registration.json --out-file reg.raw
```

Sign with a payment key and submit. Fee on preprod: 0.53 ADA with the key and its proof, 0.17 ADA for the hash alone (`new ... --commit-only`).

- `--from-cold` derives the key from the cold key's seed, so there is nothing new to back up. Without it the key is random and `pq.key` needs the same care as the cold key: **if it's lost, the registration can never be changed.**
- To sign with cardano-signer instead of `cold --skey`: `new` prints the bytes and the command. **Not run here** (cardano-signer wasn't available); the built-in signer agrees with the `cryptography` library on 40 keys and with RFC 8032's vectors.
- `keygen lms` makes an LMS key (H10/W4, 1,024 signatures, 2,512 bytes each). It is stateful: the key file counts used leaves. Never copy it to a second machine and sign from both.

## Replace the key

```
python3 pqreg.py update --network mainnet --prev registration.json --prev-key pq.key --key new.key -o update.json
python3 pqreg.py cold update.json --skey node.skey
```

## Read the registry

```
python3 pqreg.py scan --network preprod
python3 pqreg.py resolve --network preprod tx1.signed tx2.signed ...
```

`resolve` takes transaction files or registration files in chain order. `scan` asks Koios for every transaction under the label and resolves them (run on preprod; see preprod/README.md).

## Checks

- SLH-DSA: key generation and deterministic signing reproduce NIST ACVP sigGen case 159 byte for byte; 24 signatures under 4 keys are byte-identical to the Rust `slh-dsa` 0.2.0 crate; 231 verify cases agree with it; the CIP-0206 vectors pass.
- LMS: RFC 8554 appendix F (two-level HSS) verifies; 8 signatures byte-identical to improve.blue's reference signer; 340 mutated signatures and keys refused by both.
- Ed25519: RFC 8032 tests 1 to 3; 40 keys against `cryptography` 50.0.1; small-order keys and R, non-canonical keys and S ≥ L refused.
- Pool ids equal `cardano-cli conway stake-pool id` for two keys made by `cardano-cli node key-gen`.
- Records: any single flipped bit in a payload, witness, key or signature makes the record invalid or the update rejected.

## Limits

- A convention, not a ledger rule. It's worth what readers make of it; a hard fork or a tool has to choose to honour it and pick how old a registration must be.
- Hash-based keys only in version 1 (SLH-DSA-SHA2-128s, HSS/LMS). No ML-DSA or Falcon.
- Cold keys on hardware wallets can't sign the 59-byte message. A CIP-8 witness, as CIP-88 v2 has, would be the way; not in version 1.
- A lost post-quantum key can't be replaced.
- The signing code is plain Python: not constant-time, meant for an offline machine.
- No on-chain enforcement. A Plutus registry could check both signature schemes today (verifiers exist for both); not built.

## Credits

- CIP-88 (Adam Dean) and CIP-151 Calidus keys (Adam Dean, Martin Lang): the pattern of a cold-key-signed registration in metadata. cardano-signer (Martin Lang) for the signing route.
- Ethereum's draft EIP-8450: a registry of dormant hash-based validator keys.
- Baldimtsi, Chalkias, Roy, "Post-Quantum Readiness in EdDSA Chains" (eprint 2025/1368): an EdDSA seed outlives its key, which is what `--from-cold` relies on.
- Ryun1 / improve.blue: the challenge vectors and reference implementations used for cross-checks. NIST ACVP-Server, RFC 8554, RFC 8032, FIPS 205, CIP-0206 (Quantova) for vectors.
- Built with Claude (Anthropic).

Apache-2.0.
