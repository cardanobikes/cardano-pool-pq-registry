# Preprod run, 9 December 2026

Two throwaway cold keys made with `cardano-cli conway node key-gen` (never registered as pools). Six transactions, submitted in this order from one funding key, each spending the previous one's change so the order on chain is fixed.

| # | Record | Transaction | Bytes | Fee (lovelace) | Resolver |
|---|---|---|---|---|---|
| 1 | Pool 1 registers an SLH-DSA key derived from its cold key, with proof | [b9166116…](https://preprod.cardanoscan.io/transaction/b91661163c3ed24bcd4af36d175a5b5721409ef547dd9966b90e4c3903906a06) | 8,577 | 532,725 | accepted |
| 2 | Pool 1's cold key signs a second sequence-0 registration for another key | [8f69f140…](https://preprod.cardanoscan.io/transaction/8f69f1406cff020d1ef7a6b4e6dc3875622026ca68b7c8b63a052d39d8233218) | 436 | 174,521 | ignored |
| 3 | Pool 1 updates to an LMS key, signed by the SLH-DSA key | [47e14764…](https://preprod.cardanoscan.io/transaction/47e14764691c262759bc81c8b39005bd0c9a28e863daf4bf813930c4477e39a8) | 11,224 | 649,193 | accepted |
| 4 | Pool 2 registers the hash of an LMS key, nothing else | [8bc1aa04…](https://preprod.cardanoscan.io/transaction/8bc1aa0444098ad78061407bd971748ac66f946466f254539ebe85542a7ddf7f) | 426 | 174,081 | accepted |
| 5 | Pool 2 update signed by a key that isn't the registered one | [34e65b65…](https://preprod.cardanoscan.io/transaction/34e65b651323c82d9923a75b63606e99c109ab5b010dc7935eb620185ef33632) | 3,165 | 294,597 | ignored |
| 6 | Pool 2 updates to an SLH-DSA key and shows the LMS key it replaces | [088d763d…](https://preprod.cardanoscan.io/transaction/088d763d10bbfa6fb0b62c0d4e7a1824a516b0ccb97b7b5a36bb9cfe4c161ff3) | 3,165 | 294,597 | accepted |

- Pool 1: `pool1p2qu4gc4yph64gr4xuce3g3cv2gmhjl7vz26l05ervz5s9vk92e`, ends on HSS-LMS, sequence 1, key published with proof.
- Pool 2: `pool1zhh8a0u5khv7rdxs0eaha0zzn0j7ffaw597jxhphljlhvhw8pm4`, ends on SLH-DSA-SHA2-128s, sequence 1, key published, no proof.
- The resolver column comes from `pqreg.py resolve` over the six signed transaction files, so the records were read back from transaction CBOR that cardano-cli 11.2.3 built from the JSON.

All six are in block 5,510,256 (transaction indexes 4 to 9, in the order above). `python3 pqreg.py scan --network preprod`, which reads them back through Koios (`tx_by_metalabel`, `tx_info`), gives the same six decisions and the same two pools.
