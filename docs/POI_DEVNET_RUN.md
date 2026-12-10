# Proof of innocence on devnet

Written by `cargo run --release --features relayed-pool --bin poi_run`.

- pool program [`HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv`](https://explorer.solana.com/address/HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv?cluster=devnet) (upgraded with `set_screening` / `deposit_screened`), pool [`7B6EQJgrABFaAeR8YAEFxQvRiekASVic77EG7y7JBvgP`](https://explorer.solana.com/address/7B6EQJgrABFaAeR8YAEFxQvRiekASVic77EG7y7JBvgP?cluster=devnet), screening account [`5sKyzRrwpd1yzHX6u7vXgqhD5TUDF2mvNdbYB4NZQThi`](https://explorer.solana.com/address/5sKyzRrwpd1yzHX6u7vXgqhD5TUDF2mvNdbYB4NZQThi?cluster=devnet)
- published set: 1024 addresses, depth 11, root `57fdb143889be0fcc5dc4b4f32faba641f245d6a348407cde4bfc01b5cd727e5`; list file [`docs/sanctions/devnet-demo-list.txt`](sanctions/devnet-demo-list.txt), SHA-256 `ebb10e422a9ee80fdae29201d63296163114180ac3c41b68a9b592b95da8cca3` (stored on chain next to the root)
- the set is a **demo list** (random devnet addresses plus the one listed depositor of this run), not a real sanctions list; the mechanism takes any published list
- SOL: payer spent 0.037444 in this run

| step | result | signature |
|---|---|---|
| fund operator, a clean depositor and a listed one | landed | [`3uDYtxqK…4UwzCE`](https://explorer.solana.com/tx/3uDYtxqKNnWzAR9D47DvD9SAmf1hoa2AVHmy4ShQm75STQY13PYfSZtE8XfYyBmmp17cVdT7Ed7y83V4d34UwzCE?cluster=devnet) |
| test dollar + treasury | landed | [`4xmnW6iX…NdB5PL`](https://explorer.solana.com/tx/4xmnW6iXzH2pdD7fkV5U48Wzrt9iXGvJS9LSfBsmULShBNHbeFZdwxfLWounfoL2qraoMv5A6MtPXRKjcyNdB5PL?cluster=devnet) |
| initialize pool (no allowlist entries at all) | landed | [`5FiAdHk7…6buAnt`](https://explorer.solana.com/tx/5FiAdHk7ogBw6AomGPwRaC6xj8AkV5NN672RTSyWihJqzc1Ct6aExazYEq8CjByiqnXk6XfnX1YBkB46Js6buAnt?cluster=devnet) |
| operator publishes the set: 1024 addresses, depth 11, root + list hash | landed | [`4zyi9asG…NG7W9i`](https://explorer.solana.com/tx/4zyi9asG2U19YV9iKxfnKa6GfmbGpmxW14qkXDu12X5NzTxbU1KRTjMMZP9PmLxK4ZjDcL68F38HtjZGETNG7W9i?cluster=devnet) |
| clean depositor holds 1 note | landed | [`3fYyvtTQ…7Any6j`](https://explorer.solana.com/tx/3fYyvtTQRnZkoZYVSYcYZQ78EgEqkazpS7tpA4CP78yj3Xt31L9SVMhB2x5UMJtaTPTUP6haWwUSHB6e1K7Any6j?cluster=devnet) |
| listed depositor holds 1 note | landed | [`5rA2RDM2…22Vx7d`](https://explorer.solana.com/tx/5rA2RDM25dnHzPoYH6jBxxPVY7nCoUd9uEk65YmLuPC8bRSHJCXanhCvgq1grWA77BZ235YnC9acF2frZQ22Vx7d?cluster=devnet) |
| clean depositor: deposit_screened with its non-membership proof | landed | [`3dUeo5Gf…Lff4KH`](https://explorer.solana.com/tx/3dUeo5GfnAoaExPXqWrffnbLswodWLBvJRLtMyQp7E42Vzkgizs1pkmUUnsCefBVkBidGhTrBrPJj4JGnGLff4KH?cluster=devnet) |
| listed depositor reuses the clean depositor's interval | **refused** `InstructionError(0, Custom(6015))` | [`4xZ57Zvv…PSmx9K`](https://explorer.solana.com/tx/4xZ57ZvvSpGgrob4hmXSCwNXsyaXwkzR1jHKjC6pWYirhsQNnbERUkyF4a8Dg6bt6D2qaZXGgd977oTts6PSmx9K?cluster=devnet) |
| listed depositor invents an interval around itself | **refused** `InstructionError(0, Custom(6016))` | [`s6Jgy5BZ…kJ3kb7`](https://explorer.solana.com/tx/s6Jgy5BZAM56d2z6c4KpHPYdQYUN3UVFMUFFuasKiBQm2pa9z7N5rctjrtGp8evNbzNbpogsgyk7afwzjkJ3kb7?cluster=devnet) |
| listed depositor tries the plain deposit (no allowlist entry) | **refused** `InstructionError(0, Custom(3012))` | [`2zmzMFBs…hYKvi7`](https://explorer.solana.com/tx/2zmzMFBsd1XiCpQrDDV2jPWYxTtGEacG7WgAWa22B238fbJhYwzkzuufXYwAMoJsKp47GazCo9Yra6jfjhYKvi7?cluster=devnet) |
| operator returns its SOL | landed | [`3JeESRRR…3GFQmo`](https://explorer.solana.com/tx/3JeESRRRpZUGmDY2M88p96WZ6scXyyD2Y5Z9zHN6ZkiQoWXFV9WmpkJHAAVJYkdkZMda5KDoaXqTZgbYn83GFQmo?cluster=devnet) |
