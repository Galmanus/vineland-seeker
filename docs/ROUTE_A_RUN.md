# Route A on devnet

Written by `target/release/route_a_run` (748 s end to end). The sequencer is `client/src/bin/sequencer.rs`, run as its own process on the box.

- **6 payments settled with one STARK proof**: 213 verifier transactions for the whole batch (Route B would run that many per payment).
- batch [`2iPbVHsBZ99urx7QjcYdJiTXqr4dkjMY974knD6RPf7W`](https://explorer.solana.com/address/2iPbVHsBZ99urx7QjcYdJiTXqr4dkjMY974knD6RPf7W?cluster=devnet), escrow [`2QdDCfEUV2LQ4wSNUU5SfyURXjJyru8kr21LxG8gBBqD`](https://explorer.solana.com/address/2QdDCfEUV2LQ4wSNUU5SfyURXjJyru8kr21LxG8gBBqD?cluster=devnet), root `3aade698f21e9feef02ed23455f49e79d2e8af09c199cb932e9ea6be936e24e2` (Falcon-signed by the sequencer, verified on chain by OpenBatch)
- pool [`AaxX1SKsn4f4VVhUjzFac6vy2HEuygX4ny7QcyWX8W4q`](https://explorer.solana.com/address/AaxX1SKsn4f4VVhUjzFac6vy2HEuygX4ny7QcyWX8W4q?cluster=devnet) (program [`HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv`](https://explorer.solana.com/address/HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv?cluster=devnet)), verifier [`8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo`](https://explorer.solana.com/address/8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo?cluster=devnet), PQ program [`J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6`](https://explorer.solana.com/address/J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6?cluster=devnet)
- every pre-confirmation's leaf is at its position in the settled root (checked by the run); both stealth vaults were funded by the pool payout, not by the payer
- settlement took 640 s from close to the last payout; payer `BwHtGQCuBDL9vSkw2uGdXEniQqjrxtPbZg1UjF8zKqpf` spent 0.085455 SOL net (rent float returned)

### Pool setup

| step | signature |
|---|---|
| fund operator and members | [`2CLQexnr…daKhWu`](https://explorer.solana.com/tx/2CLQexnr843KietCtp3nV2SzwWPDJmwb4Xt6dPWiiMGwUjKds9fm117PhjVbi8xnM1taBbneFizSgEpLXedaKhWu?cluster=devnet) |
| test dollar + treasury | [`24T68UtK…ivC7nJ`](https://explorer.solana.com/tx/24T68UtKP1ih6XhPXGt4DzREugE19tn5hJtFhFLH8MLsiG6EKDGLCxBTQanMDtifGJ8p585uAVh5kdCnntivC7nJ?cluster=devnet) |
| initialize pool | [`2NkcHTMx…2JxKim`](https://explorer.solana.com/tx/2NkcHTMxufPKwT5wXeSVnZtK4MdF9HVgiPyfzgwUo2NaCybXpzQz4cuYPzkEBTXq1EfdEpAk9PUD3Gemjk2JxKim?cluster=devnet) |
| member 0: token account, 1 note, approved | [`21x2JV1E…Y2SZn3`](https://explorer.solana.com/tx/21x2JV1EHrtXZn7rqromfa7Jy7ve1Ty5L6bVLfDysQQwJ9R3gfhjzT9CCh6iBDsqou8KmaPA95f8RMNmdqY2SZn3?cluster=devnet) |
| member 0 deposits | [`3qhfPBEe…qxNpFE`](https://explorer.solana.com/tx/3qhfPBEeaMDdk5VxBpBs5XefEEC7imz4GVL56NhVm2mDFAAPZTAsLK4vpqY4GATpueQUfct5APqam9NbLZqxNpFE?cluster=devnet) |
| fold leaf 0 (1/3) | [`e9AfHMhx…KMCg4d`](https://explorer.solana.com/tx/e9AfHMhxAPdSZCdhChK3cHwzEunU7R33nQJWPCt9DiJHbwf6zfwD3YtHGxmwnfVJbQxDdK88PGhPaWpvmKMCg4d?cluster=devnet) |
| fold leaf 0 (2/3) | [`5bVLLaKZ…CZoom2`](https://explorer.solana.com/tx/5bVLLaKZSa5g5vQbH9k2nrw2hJXutTH1TWR8gvairYEu7XMvFVtGHLSiq3DuhJVErnn9CrgvHzVRP76bAHCZoom2?cluster=devnet) |
| fold leaf 0 (3/3) | [`2cMndjxP…TsEAdw`](https://explorer.solana.com/tx/2cMndjxPtgcYJERRnFWuZrff8959hnbVNPF8YcQ175DaJDKGti88Kh1GmzA5vE6e8VYHMKujtkcp5WoH9dTsEAdw?cluster=devnet) |
| member 1: token account, 1 note, approved | [`5gMnUEXx…uwBSDY`](https://explorer.solana.com/tx/5gMnUEXx8NtxMwb4TJtUF7eAud8XHhxFFynXpxyuC796xpPfAdoH6ZXB1Aza4mw4ysaFtpy6ZB9qN5uvunuwBSDY?cluster=devnet) |
| member 1 deposits | [`XojPAV1S…4oPkv8`](https://explorer.solana.com/tx/XojPAV1SrDvCScXmtxzZQHvjurDPbC6VbntfNciQXHZtTvpBmmkFgirjsn8ajTqvhsdUu6Y4EpJfgFACW4oPkv8?cluster=devnet) |
| fold leaf 1 (1/3) | [`34wenwyP…TXzSn3`](https://explorer.solana.com/tx/34wenwyP55CBB7vXLgc99VeXuKW2dFmizmUrahTjo34L53poCQRz9JDgSaYBjCn8ZWi9wZmh1X8wM98JLgTXzSn3?cluster=devnet) |
| fold leaf 1 (2/3) | [`52qpKR3P…yTpu8j`](https://explorer.solana.com/tx/52qpKR3Pmw1VLd58ar5kydENxt3W4EfLXprX6tGpTvTS2AdspLBPVyfbzaQvZgDYy8HmQ5FxAAQEkzLnM1yTpu8j?cluster=devnet) |
| fold leaf 1 (3/3) | [`Y1BWwSco…BcbXWz`](https://explorer.solana.com/tx/Y1BWwSco8qJFKuXpL6fJkH5sdrYA45ijEyLXaqrfcGsCYnMtEUepZ9kPfXNfxSMc9RGjkM9dPddrfJZhNBcbXWz?cluster=devnet) |
| member 2: token account, 1 note, approved | [`VhrxEcYK…PxgTBJ`](https://explorer.solana.com/tx/VhrxEcYKjnnQvPRDCeeyyYxGeQcyrHVnRWrgPxS8vk8eMRVK4H5bLtUQgE9Nai7VPspSyuDYsbxGDHoGrPxgTBJ?cluster=devnet) |
| member 2 deposits | [`3x4NwgRM…RqUcvc`](https://explorer.solana.com/tx/3x4NwgRM7HDs8AEBd4WbAcWJKrehN1jwz1n1KvaX7RXsKu1YE93GJCWuP5g1AofAiPGthGPcx6R6wvV2kSRqUcvc?cluster=devnet) |
| fold leaf 2 (1/3) | [`57shN2sK…otfjVo`](https://explorer.solana.com/tx/57shN2sKtWWq5NyT2Wu6Q9EC5euKaFP75n5PhQ56y4gZwdVVDuvauxsaMjDqHqSzwoDaEW2S85Y3d1YveSotfjVo?cluster=devnet) |
| fold leaf 2 (2/3) | [`2m8GrCCs…kJypZ4`](https://explorer.solana.com/tx/2m8GrCCsisBYihQEkVkYqezJFptiAEtnb1TEFgziAZXSx142KnAL91tP4S4wCmKFBjHPpZByBiEFkEubhbkJypZ4?cluster=devnet) |
| fold leaf 2 (3/3) | [`4XFNpfBt…VBtsz5`](https://explorer.solana.com/tx/4XFNpfBtJAfwaNfcum6GQyiQbfuQinKWDLb4EM7qTqDd2Erf6Y6QWAPFSPJYZWkhpCZrWvERdvPwN3AxZqVBtsz5?cluster=devnet) |

### Recipients

| step | signature |
|---|---|
| fund a throwaway vault opener | [`28TZWgCr…rNPbWN`](https://explorer.solana.com/tx/28TZWgCrLsgibuFQuN3sLnZumDLGER2FGi7aXjrnymuRqueAVZWgJWWig3AcEeqmhrxQMRYhvyheRQ9KxGrNPbWN?cluster=devnet) |
| alice registers her/his Falcon key | [`4Ym2UTdV…hVMkyj`](https://explorer.solana.com/tx/4Ym2UTdVVn9gFBvCbGbC7iJkuNZvhkGRT4HEDGx1K2SHNrgeqH1PhJEHRDQfgaZAqrTnsThoKNXMqUfcfrhVMkyj?cluster=devnet) |
| stealth vault for alice (1/2, ML-KEM ciphertext on chain) | [`21uhpxTN…nmN8WN`](https://explorer.solana.com/tx/21uhpxTNj3WRgD4pSb24Rb3PoEWontsEPd1P6pZt4YqG2qod2a2PbcKA4LCt49Y77q9KUijBVWV3VVLMdJnmN8WN?cluster=devnet) |
| stealth vault for alice (2/2, ML-KEM ciphertext on chain) | [`4CpiTtn8…GkSngf`](https://explorer.solana.com/tx/4CpiTtn8ruPGjrctg2iz6nRzLMfWpqgd6SZMw8R4FaPWqWXEWsoQjKGxrMwqqY348NqWo8EeEEpCZsFNXtGkSngf?cluster=devnet) |
| bob registers her/his Falcon key | [`2vMaSqJG…9GMvv9`](https://explorer.solana.com/tx/2vMaSqJGAAXbjwpokjUejNsneYW2JyjLB5ZG4kf5nn7neZp8KdxNpg4Ytzo3Lwjdza45WxGya7R3ecHgcM9GMvv9?cluster=devnet) |
| stealth vault for bob (1/2, ML-KEM ciphertext on chain) | [`4EJ2xDtr…CbERDn`](https://explorer.solana.com/tx/4EJ2xDtrQQdYfD6dh52x7mAESbo4eBrhGFNas6ad31fSa9C2zLDFnbzqs6qLaBdizrSVmcutSscvfeDMrrCbERDn?cluster=devnet) |
| stealth vault for bob (2/2, ML-KEM ciphertext on chain) | [`5svPEKhF…nFvDHm`](https://explorer.solana.com/tx/5svPEKhFJr9p524jHQPGBg1Hd1QhLndKtTXLbaMoA2qdpbdkKPYB71NQATvxydWkMzVhhWCb9UwSFXGbMvnFvDHm?cluster=devnet) |
| provider 0 token account | [`4rm2savp…nW3HzS`](https://explorer.solana.com/tx/4rm2savpFwd8KjrY6ihtWpctw86eR67W6VjWbdGJHcYG1KzHxKyE3bFEH9XWRyUcjioFcSMqBnYBFXTwbnW3HzS?cluster=devnet) |
| provider 1 token account | [`UwqdN6se…1ciKvY`](https://explorer.solana.com/tx/UwqdN6seAKGHim15UjN85DT9zi2QG6WMN2ggCbqnXCP4iYvpvE6Q64mEntm3Ar6vhuZUUmzEGPbpsafNE1ciKvY?cluster=devnet) |
| agent change account | [`5yh9nKMr…Qw5PDU`](https://explorer.solana.com/tx/5yh9nKMr88xE22VnQs84LAeUqhasxro5C3ksoNc7444TVfWkxk4ApGWguNkcHydhD7Fax1uRzZkr5aGiaaQw5PDU?cluster=devnet) |
| fund the sequencer (fees + verifier buffer rent float) | [`2pUzmvTc…2cSCv5`](https://explorer.solana.com/tx/2pUzmvTcyYdJjkE3ZfYabLeCnddTqfAuZuKjbYzb6L6njDr5JK7BpUEgamZA3w4ZcrWSwGfH6R5Xzs7paE2cSCv5?cluster=devnet) |

### Intents and pre-confirmations (off chain, sequencer on this box)

| # | to | amount | sequencer time | round trip | Falcon pre-confirmation verified by the agent |
|---|---|---|---|---|---|
| 0 | alice (stealth vault) | 200000 | 557 µs | 44 ms | yes |
| 1 | provider 0 | 100000 | 407 µs | 43 ms | yes |
| 2 | bob (stealth vault) | 150000 | 352 µs | 43 ms | yes |
| 3 | provider 1 | 50000 | 378 µs | 43 ms | yes |
| 4 | provider 0 | 25000 | 349 µs | 43 ms | yes |

Refused by the sequencer: an intent above the remaining balance (HTTP 402), an intent whose agent signature does not match (HTTP 401).

### Stealth recipient spends (Falcon, verified on chain)

| step | signature |
|---|---|
| alice's destination account | [`g1DpvS1J…WFKdZa`](https://explorer.solana.com/tx/g1DpvS1JhbXdNAvUQCz6TjygR1XksAVdzHioxSrL8BzYZv61N2aWiPA4M4HYgmA779za5GNc77rR5qncvWFKdZa?cluster=devnet) |
| alice spends her stealth vault (Falcon-512 verified in-program) | [`3Rp5kZsW…PdCUiy`](https://explorer.solana.com/tx/3Rp5kZsWyVibH2D4S2zJE9DYjR3SkBXxSeEvRDmjswzLMDzr67qCeYghRTPYcYwExCfSt6Vmwmtmvpm8BPdCUiy?cluster=devnet) |
| sequencer returns its SOL | [`ix9D3BXc…PbWcMd`](https://explorer.solana.com/tx/ix9D3BXcfczrium1fmPd5DSr9BspxUPnNQoC8AyYKZEtLTgj4TU2KosVZjuQeTymsJPWEb4afrvAghPbVPbWcMd?cluster=devnet) |
| operator returns its SOL | [`4T1C16P5…Fwz3E1`](https://explorer.solana.com/tx/4T1C16P5XGLKUL7pzyNjqoNhW8UvcEpU4x9fDt1qSyoQ8tyzAnxptFMxnHAF2MNrJUusodQAeQcSNhNaSWFwz3E1?cluster=devnet) |

### Batch settlement (sent by the sequencer)

| step | signature |
|---|---|
| OpenBatch (sequencer Falcon signature over the root, verified on chain) | [`3qzjJyat…u8srzz`](https://explorer.solana.com/tx/3qzjJyatLXk2ju3sRASdsgik52Jj91qRTNBXRq6hB3MyQrDSZrrg2v1DpyUS9DSvZTAEMiTteGKtsq82Pau8srzz?cluster=devnet) |
| sequencer fee account | [`26pDmTvE…qVSFgQ`](https://explorer.solana.com/tx/26pDmTvEjRpPRGmZZxsk6Z9o6ibTxxa9ywKz1nVFRB69pSh5C7eqxejv8wTbfxuE9futS8yZADaVJQy6JHqVSFgQ?cluster=devnet) |
| verifier 1/213 create + INIT | [`exa2zE1L…Z9hvSj`](https://explorer.solana.com/tx/exa2zE1LbACwp6NiVGE6fVCh9qBhDZEoDbNvbRLC9CU9sW57inzg3NWeeYyfkXC9oNpLeDwLuRYincenoZ9hvSj?cluster=devnet) |
| verifier 2/213 slot 0 WRITE 0 | [`37Qe8iyu…3yiis3`](https://explorer.solana.com/tx/37Qe8iyuugV4RuqLaX2naYEUnSJ76YqW4xC2LKbTSTsThGd61dNaB19dpjkvkGrf65EsTQZDdabFpsmdBc3yiis3?cluster=devnet) |
| verifier 3/213 slot 0 WRITE 1 | [`3mYxok4x…cJYFA5`](https://explorer.solana.com/tx/3mYxok4xvZ59ggF94TmNATBkH2hgaQ5jS65vXbmhcD3gqMfMzts534R4TzJTnxMfGfTAizQkbPJpGJ44KWcJYFA5?cluster=devnet) |
| verifier 4/213 slot 0 WRITE 2 | [`PHDwtaZA…Mu61qa`](https://explorer.solana.com/tx/PHDwtaZAXuskP1okJwxuxRN4PAsGUD7bapjL9VEE7X4BJsf28wJ8sqx99nq1V4Vo8SHrmw2fBwEZb88o3Mu61qa?cluster=devnet) |
| verifier 5/213 slot 0 WRITE 3 | [`2uVKwL2v…xmj6U7`](https://explorer.solana.com/tx/2uVKwL2v6kDn6DRfAQcUTkYALQPKVmykUjFyo9qtAbhUFdDhpz4vuZqAoj7EADVHHfv3HdRs8u6Hmi2Vf3xmj6U7?cluster=devnet) |
| verifier 6/213 slot 0 WRITE 4 | [`4aVwGrMy…DB2G76`](https://explorer.solana.com/tx/4aVwGrMyCEzhA36uygxwAp1EcVy6HqvHKJHKkSW5w2cmnQEmy3zGyTV5ZWUGV4uUuaSdRGcpMTgz9y8sjnDB2G76?cluster=devnet) |
| verifier 7/213 slot 0 WRITE 5 | [`5ErVwST8…dwoiYj`](https://explorer.solana.com/tx/5ErVwST8sH7QgauYLo4tkdpJ55xqtpVm9j5tUUTbKwEkSdR8X1dtq7APLbUPBdQgqFg6X8i7A4d1HUtjDudwoiYj?cluster=devnet) |
| verifier 8/213 slot 0 WRITE 6 | [`2sRP3dAD…4nceuX`](https://explorer.solana.com/tx/2sRP3dADa2wkRf7iSCJqk1ztCRKKswb5UjtCTNHHvCqnRXxCmV74KDsKDRPjiUGnveNpy8poB7CR9dxcRY4nceuX?cluster=devnet) |
| verifier 9/213 slot 0 WRITE 7 | [`4F6Bb34K…LXKU9V`](https://explorer.solana.com/tx/4F6Bb34KG7489R4Jp9jSEqTsdXNcb6HwuAphMQDCpqBjkDQYkGdsRpEpkHxAeveGsC9MnEBS4MiuS8zQtWLXKU9V?cluster=devnet) |
| verifier 10/213 slot 0 WRITE 8 | [`3Jps4NfB…DMKVZF`](https://explorer.solana.com/tx/3Jps4NfB977vwcowWAWJ1CB4VNjMQsvTNkVAZjrNfvk28UfYpwzNKSs5z5RT3cuEcmKQPp37LbGXfyqAKzDMKVZF?cluster=devnet) |
| verifier 11/213 slot 0 WRITE 9 | [`2bHAg5wV…ahvMHk`](https://explorer.solana.com/tx/2bHAg5wVo8fUoc58BmecJKsdJskZu9YaqS88CXVXFVNm7X2pVHcRnMc8eSTgv16ESf7y22gvQh7gsT8KCTahvMHk?cluster=devnet) |
| verifier 12/213 slot 0 WRITE 10 | [`5adWQLaG…hsxZQT`](https://explorer.solana.com/tx/5adWQLaG3L699B93gcPChKFbFQZE7WDnVqjU4HEykP37WXtejYP3rFohqVRmyAThCzALrPmXiYVvzU1mnRhsxZQT?cluster=devnet) |
| verifier 13/213 slot 0 WRITE 11 | [`478vkv6a…iDEask`](https://explorer.solana.com/tx/478vkv6au13ikv55SgSEFh79mqWM1fzzUVoCtBfaZe1KTgqDqcU4R2BaYmSkarDytYsVtCCNfKSHtk9ixuiDEask?cluster=devnet) |
| verifier 14/213 slot 0 WRITE 12 | [`uGXSwMoQ…hYwxkr`](https://explorer.solana.com/tx/uGXSwMoQio9NKXT1NhNRdL1XxRDWkW2cWiFkpjks2XodQQpyh4j27pjQnjHF4sEpDzsQsCdCyjfBu3PmVhYwxkr?cluster=devnet) |
| verifier 15/213 slot 0 WRITE 13 | [`aV6w4Kah…C1B6AM`](https://explorer.solana.com/tx/aV6w4Kah5bTmu83qGXUJvfdHtjiDjAgaUgi4grhumPdzkwHwrvrr94T98fhKA8HEDveg8oWzMCoFkxdenC1B6AM?cluster=devnet) |
| verifier 16/213 slot 0 WRITE 14 | [`2cPn61mp…py6itH`](https://explorer.solana.com/tx/2cPn61mpZasjeDKtRi6FhbsKL6ZAZWFsyHxPYzXpHg3FZfe27BJ5XAbQVy9W5vb6dW4PDXrsn295zMPQc3py6itH?cluster=devnet) |
| verifier 17/213 slot 0 WRITE 15 | [`4U8GMGNm…GNnMKm`](https://explorer.solana.com/tx/4U8GMGNmv4mMhzxnsp3kYYazKSXqLuWLn5RCgh3vticfYPhmWqP2prq1wCZUpagQKHHATJ6ygXYU1uxkXeGNnMKm?cluster=devnet) |
| verifier 18/213 slot 0 WRITE 16 | [`5WDWafrH…tfSsBE`](https://explorer.solana.com/tx/5WDWafrHqZi16KjK6JxvCzDn7MMm91TRCPjn8HChsLY6NAqHtowywMRVEZh71pCt4whCNk7A7ZUjBScALmtfSsBE?cluster=devnet) |
| verifier 19/213 slot 0 WRITE 17 | [`xtEVujci…QC4XND`](https://explorer.solana.com/tx/xtEVujciPuC7v4E4xq9fRq14xh7NW31xPpKLwJ74c4EhgCEBAqFGumYNFuptQ7o2xLFFUJJWkSPHe9bZ7QC4XND?cluster=devnet) |
| verifier 20/213 slot 0 WRITE 18 | [`4fNrm3R2…XnmwHV`](https://explorer.solana.com/tx/4fNrm3R28zXXqGFrgAY9xvQ2BUz5sVWtK777zogp8y2SckzY5zN6Pk4BZLnTTmz3ZpHELiE11BUMfhQ45AXnmwHV?cluster=devnet) |
| verifier 21/213 slot 0 WRITE 19 | [`5QmaBruF…QGFArp`](https://explorer.solana.com/tx/5QmaBruFQ8Z9gfcib7xPToUqADr6P3Hgf295xTeZeD58AN8SX2kPzkwuCq4vhdJKmLqDBhYpE4w2GekzdHQGFArp?cluster=devnet) |
| verifier 22/213 slot 0 WRITE 20 | [`Q6v1kYNx…jnBtij`](https://explorer.solana.com/tx/Q6v1kYNxtqJkS8Mw7k2WsGN7pRvnNtzGkzATw78DFqJk6zdsoSQMrxMYfpgFCi74TKi3wVXpHmvVLVe4ejnBtij?cluster=devnet) |
| verifier 23/213 slot 0 WRITE 21 | [`2fHNKFYs…7wBMcL`](https://explorer.solana.com/tx/2fHNKFYs1Y3Xr37PwMYctJb2mUTHN5Ddf5C7c7qYC2p8oJLUNuAgudVZrVFoe2jcXSD5vAk4zE4UU8Gn9f7wBMcL?cluster=devnet) |
| verifier 24/213 slot 0 WRITE 22 | [`4ANiGFzs…7nv4fd`](https://explorer.solana.com/tx/4ANiGFzsD2D1Hs34U2LNyoKetKqvCDuJkmjS1AV8Rih1eCfuQMDeV8w8dHYvnoHYkXbD7C65DkHroKSWrb7nv4fd?cluster=devnet) |
| verifier 25/213 slot 0 WRITE 23 | [`3Rtf9R1a…yVxZTK`](https://explorer.solana.com/tx/3Rtf9R1a9MecBKKP1UdYh7sBi5dNJ6dg7WXQJhg8N4VBH5LZwuvPcLreMVbcL74VQZtKnWXpJpKFdtigb2yVxZTK?cluster=devnet) |
| verifier 26/213 slot 0 WRITE 24 | [`43XvcBCf…Lo6yYa`](https://explorer.solana.com/tx/43XvcBCfjpeWZ5K36VpXu5LDUXzp35nSNueEYVUGoJeXkF8Ltqq3nmM5pLgEADNrZEsGFmsKMda7ZSLpwfLo6yYa?cluster=devnet) |
| verifier 27/213 slot 0 WRITE 25 | [`3dJrK9KS…pMSrvY`](https://explorer.solana.com/tx/3dJrK9KSQM3wZuqZkTZbeCNsnSa9vTfQrtrC5GVJWRfR9w4gZK5LhMc48iBEceEqgi4UYbRyV97jUnFWoBpMSrvY?cluster=devnet) |
| verifier 28/213 slot 0 WRITE 26 | [`64QXduXp…7HSGfk`](https://explorer.solana.com/tx/64QXduXp8vkWzSPEpfHGaeptkVDr1ZF7kxajsmT5JNQVhHmnihY77qcGeqjhBthAZhDStBpc1V5QitpJgy7HSGfk?cluster=devnet) |
| verifier 29/213 slot 0 WRITE 27 | [`4uZKxbPo…Ty47E5`](https://explorer.solana.com/tx/4uZKxbPofP3HJT9BX7RG7daDdZBeYBLmkSvXG6nXBkQxNYgLrvSujde3aziwhVvso69LxeXvttXD14QtbdTy47E5?cluster=devnet) |
| verifier 30/213 slot 0 WRITE 28 | [`3AkeUoCT…GdJjBQ`](https://explorer.solana.com/tx/3AkeUoCTsM1kH9sqS8iHHqFAsAqiKrL1UzXBRL29smwkFvWs9kgMDCCSXnQSFBD6JyFHK2p2H7pFhGbFQyGdJjBQ?cluster=devnet) |
| verifier 31/213 slot 0 WRITE 29 | [`4enpqQ9t…jguJfu`](https://explorer.solana.com/tx/4enpqQ9tKMafJxr8EaFYrt7xr8FFGtvhusEo3cn32M3RhdWdr22qrGn55j67Rffzwg6B3Y4a2qF63hxdZjguJfu?cluster=devnet) |
| verifier 32/213 slot 0 WRITE 30 | [`2dBN1p7D…X1MDdK`](https://explorer.solana.com/tx/2dBN1p7DfDDYCrs4J8DHm1vbrT9RXe2ADhYvoQe5qyMKnXcQfJangEeA7V9WmLwVgjiTgixjSWPLFwRtjNX1MDdK?cluster=devnet) |
| verifier 33/213 slot 0 WRITE 31 | [`2sjmpNJj…9jbpJg`](https://explorer.solana.com/tx/2sjmpNJjtYKbYTUh5HKwSpGztdtr5w1c4dJLP5LDbrcespXfbNnjVMpEQDFBVV1KtYzk85qDgS1Up5KCmB9jbpJg?cluster=devnet) |
| verifier 34/213 slot 0 WRITE 32 | [`ueXPgk8P…xXGrEa`](https://explorer.solana.com/tx/ueXPgk8P64ogvMC5CAVKZEzTFUPVYhuU2xdxyZRx5ztHHcoPKgcthf6yetBrjxJn5ZCkPiWhJukJjMrc5xXGrEa?cluster=devnet) |
| verifier 35/213 slot 0 WRITE 33 | [`Hu1M4kMP…1GohQK`](https://explorer.solana.com/tx/Hu1M4kMPEyEiJMAPMPvXxkP3FVtZujnHoACiPN7k9yj7KwTRsrckw56tbX3RTRWBwCzgdZd19FsC3qdrP1GohQK?cluster=devnet) |
| verifier 36/213 slot 0 WRITE 34 | [`657iX3pg…8YNVD9`](https://explorer.solana.com/tx/657iX3pgLnZthtsws7qDtBnCD9BDjMgWe2oCa8GU7sEDjSZBfDjjDi4AapZt6HLpWYu4RyHgrPNN6vTdcA8YNVD9?cluster=devnet) |
| verifier 37/213 slot 0 WRITE 35 | [`2VdJyfB2…CBXRGC`](https://explorer.solana.com/tx/2VdJyfB2s62SDUjL5XwQUjyAG5x3deXwWzi2bTEThGUbKV9xYNz5LVqYC2Jw7Hj3s25pMo8jwJNCHXEhtXCBXRGC?cluster=devnet) |
| verifier 38/213 slot 0 WRITE 36 | [`611zBrHk…JYLSRJ`](https://explorer.solana.com/tx/611zBrHkfPYBaTeRSJHqvssQcdMV1241wFmPRycAgHNuZTDQNudrCSjSGpqy7dHHfs66VJypi4vH6iqeayJYLSRJ?cluster=devnet) |
| verifier 39/213 slot 0 WRITE 37 | [`4LWVjymD…cCikQN`](https://explorer.solana.com/tx/4LWVjymDRvw6q7qvyAN6G41iL2cmgHaASJGbNBfiUaSXK3ga5stLGe3rvn9P6jC3W3Nc3wZFmjjy1BcGA6cCikQN?cluster=devnet) |
| verifier 40/213 slot 0 WRITE 38 | [`4uugGFzL…vWGgmD`](https://explorer.solana.com/tx/4uugGFzLAxQn7yu5kawt3Xy61SrWqx6icPuVHfaQ2xbtczrHaphuFzfhiAvwgXnWHGrmWdTuqz3UZ65fivWGgmD?cluster=devnet) |
| verifier 41/213 slot 0 WRITE 39 | [`5emtVcCt…seEQ8W`](https://explorer.solana.com/tx/5emtVcCtuqGBABZu7C49b215B7EGtmpd6fnicvwwbZeJQBFmk176daPU8yMskEQNCkTZKCik2rbXtBr8LdseEQ8W?cluster=devnet) |
| verifier 42/213 slot 0 WRITE 40 | [`5dGjVEmQ…y6YTkw`](https://explorer.solana.com/tx/5dGjVEmQncoVr22y8R4Cyed5GGDCtUUAQg2HGCjTQWQVZfWawKDoZqEzLrbrZNYDDyw4rzBbVyJtKoPemAy6YTkw?cluster=devnet) |
| verifier 43/213 slot 0 WRITE 41 | [`5F5ZCotQ…y7nWzh`](https://explorer.solana.com/tx/5F5ZCotQswswyEaqy8AhK4DbtFSqZm69xbextkVf7vA4tdnVk4CRYJ6EWEDAuWHfQPoT9YSBgfv7pkce8My7nWzh?cluster=devnet) |
| verifier 44/213 slot 0 WRITE 42 | [`3CkgdGuV…2VcTJn`](https://explorer.solana.com/tx/3CkgdGuV12f63Wo96vxzf6BE9z969rvdGQDCumDi37SbXdTQVEbEXfYuRZ3rYa4tvoKE1KFzvaWnGHmyVK2VcTJn?cluster=devnet) |
| verifier 45/213 slot 0 WRITE 43 | [`mmz5JoZM…kBpRph`](https://explorer.solana.com/tx/mmz5JoZMkjEd4f9CHi8NmpzCXNPFR5bB4r2vreGsSexxZDe8DjmKKUo4aeLDmXSQXtNmXKUbAXjc9NfePkBpRph?cluster=devnet) |
| verifier 46/213 slot 0 WRITE 44 | [`5NxDdQTy…pjftfK`](https://explorer.solana.com/tx/5NxDdQTyh6uq8J84uUsVje9a1XQtxL3pPcbirpkNe8ANpZ2TiykgvvD3sFQirqqPfUeZxtYgUD9CJWCbP2pjftfK?cluster=devnet) |
| verifier 47/213 slot 0 WRITE 45 | [`2PEpTDBS…fpGYEq`](https://explorer.solana.com/tx/2PEpTDBS2mqC4xeAXXQgeT5an8kB8KNDG7eh1MW5CRrwS1ZFeuieTgs7pkoPYRWaWdZzfobceYitnDZ5xVfpGYEq?cluster=devnet) |
| verifier 48/213 slot 0 WRITE 46 | [`4mcNUoZh…vH7Jpp`](https://explorer.solana.com/tx/4mcNUoZhbi4a53JhRmWLEH7Uw7xdtn7X8hFCRXFLbdRri3VburvyvvRjsQsRTM7mWZ9CkLpKP3DUt9maJWvH7Jpp?cluster=devnet) |
| verifier 49/213 slot 0 WRITE 47 | [`4oT95AAq…r122du`](https://explorer.solana.com/tx/4oT95AAqNHVJD1NVnvcshNAQZukLbzLfgk6fRfzdrRL3YLaNLdC91bxmD8DectkyDVZcfz4EYngo3hNsfLr122du?cluster=devnet) |
| verifier 50/213 slot 0 WRITE 48 | [`3iX6ob9X…gA4tE2`](https://explorer.solana.com/tx/3iX6ob9XLNF2jdsmZeZisNVtmNVed7f5dNPDCNMsmtro9mRbVuct3BVn1XpZC63mbaXY9eSFTeE7wPx7YqgA4tE2?cluster=devnet) |
| verifier 51/213 slot 0 WRITE 49 | [`4HekyscR…Qtie5z`](https://explorer.solana.com/tx/4HekyscRnfRLwrAvqtusMJWmbZsQtg6mckdT7EfG9xoHV3zgBHMRoByRSGs3qwnGZrFPZ4So8pTcSqxMzEQtie5z?cluster=devnet) |
| verifier 52/213 slot 0 WRITE 50 | [`25GzU9RP…CurGMW`](https://explorer.solana.com/tx/25GzU9RPsT46yfA8ci2gewHecoWVQKQMBzUyTYLN41UnqcK6i7RLugeXTxmS1ZC9WUYPHpsMzfiAUDKK61CurGMW?cluster=devnet) |
| verifier 53/213 slot 0 WRITE 51 | [`5ucjVPdn…2NJzYa`](https://explorer.solana.com/tx/5ucjVPdnNRFzvZj6fUrWc6uL5xrp87KQgYejupn7gjnk1nqECbFhQSLNHjLPD36sMgTJa3ATi3ptZ8c5j22NJzYa?cluster=devnet) |
| verifier 54/213 slot 0 WRITE 52 | [`2pZrNnYw…gx1k6A`](https://explorer.solana.com/tx/2pZrNnYwdu9QSkHozfnb5uHQRNUGvWuQMhnAhNLsv1udgZTjHjmDd6QJQrC8qZ75wwgPAReYBJbDh7NL2wgx1k6A?cluster=devnet) |
| verifier 55/213 slot 0 WRITE 53 | [`27zT5PWA…QZQn8b`](https://explorer.solana.com/tx/27zT5PWAnasMKvJrDwNtertWf6gSwSPW4YujGmKA2zr2uA19G7kho7iq8vaSS1tk7fVPnquYymWJ6BGBL7QZQn8b?cluster=devnet) |
| verifier 56/213 slot 0 WRITE 54 | [`42unKzvi…AVj41t`](https://explorer.solana.com/tx/42unKzvis6xDDozf8KnTqHv9oRBrZFKcZEkG7SDC5ENjpHS2nx2wb3YEhGHZV52ak4AdHVaxtWd4efb9vdAVj41t?cluster=devnet) |
| verifier 57/213 slot 0 WRITE 55 | [`3zCaodtF…vEVpdx`](https://explorer.solana.com/tx/3zCaodtF3Shi9Q1M39dFTzw2gNZ5SMbNS6fKDgX1AMZn2ohpXY54b98w4Uk7nes2nHuS7hb4cHuiP9wXv2vEVpdx?cluster=devnet) |
| verifier 58/213 slot 0 WRITE 56 | [`52RX47WU…EguBVW`](https://explorer.solana.com/tx/52RX47WU6J4d4tp4pdia45ixELSh5uEZ5hbTiV3xkxm4pkMyHqD2xK93E4QGaKBEUbNK4i4jbHLBjyDNfbEguBVW?cluster=devnet) |
| verifier 59/213 slot 0 WRITE 57 | [`28oohHTQ…YqsYZ1`](https://explorer.solana.com/tx/28oohHTQXYFUAgViwH5yh5TrTMcgrA846zHxTSNkPNR3cWqGchZCJqtEsLCJMrN5iFcqFC9KJjf2zt5geCYqsYZ1?cluster=devnet) |
| verifier 60/213 slot 0 WRITE 58 | [`27WMpCZa…YFr8nx`](https://explorer.solana.com/tx/27WMpCZaXvPtMnyg52Ucmi92T97pGadnWvCJ3NBeDJwGqxACVwkz48P8WYADmKA2BPGa71GfGth4yVHFtrYFr8nx?cluster=devnet) |
| verifier 61/213 slot 0 WRITE 59 | [`5dxG6v5Z…Xnc91V`](https://explorer.solana.com/tx/5dxG6v5ZTfGF9xABL9XTVkmuyHhVGwXBeMuF9GdmE5UwbgEtVANAmTtWCgBhM2PAJWjkMgHPzJ4n6HJWtWXnc91V?cluster=devnet) |
| verifier 62/213 slot 0 WRITE 60 | [`5yoBAMLS…mxv4cy`](https://explorer.solana.com/tx/5yoBAMLSvfBU8K6jF2pV6U4veMMPB4g6pU6Xy8LEj2dCjcoQTWroP7Xmv85871FKhcVrzHbyWCuvSsQDkpmxv4cy?cluster=devnet) |
| verifier 63/213 slot 0 WRITE 61 | [`5r3qtSUv…1HuQyw`](https://explorer.solana.com/tx/5r3qtSUvqxysdt5xhyMV9gMehoVHmh1LKEXyUAxBQTmithTLGJz86NbK4DrhayvxZHnnDaqj8ZRLBMQ2Sv1HuQyw?cluster=devnet) |
| verifier 64/213 slot 0 WRITE 62 | [`4iz3Ys1a…yggk7X`](https://explorer.solana.com/tx/4iz3Ys1abqKmYua2JZUbRdLT6Ei75552nZY29Dm1izeMJj6rjEq1dXGPECMXk716CAKS5HpB9Be78n4JLPyggk7X?cluster=devnet) |
| verifier 65/213 slot 0 WRITE 63 | [`2FUSN2Yf…6kQfQC`](https://explorer.solana.com/tx/2FUSN2YfiLE9brKdqS5oFs8ikJn7v2u3oC7AcQJYMW3FSG8f5sKKqqypop8BudK4xgzGXZ32EVcz6k8trf6kQfQC?cluster=devnet) |
| verifier 66/213 slot 0 WRITE 64 | [`4evt2XvE…YdG2bv`](https://explorer.solana.com/tx/4evt2XvEWhxUMyrz3zuENi775jMsMhxLkBsJgf553hmHQwgZcjioCpBHXKMrB1SToFEyVMnrtUaFYdsXNoYdG2bv?cluster=devnet) |
| verifier 67/213 slot 0 WRITE 65 | [`3io4GDQe…jRYpiG`](https://explorer.solana.com/tx/3io4GDQeqWhfXFRHR5SEYe734spjCKgo8BZemMW8Hg6CKLVoDmuLiijBPcqGGaD5ZBaMghokZQYRvQbbZPjRYpiG?cluster=devnet) |
| verifier 68/213 slot 0 WRITE 66 | [`re1PBhAA…uAs65F`](https://explorer.solana.com/tx/re1PBhAABquixV9Txw3GJdXK6wQ7XUbq6t8ZJ5ZuH5pEmhuqKzZCeF8VGUNfNghmd5xSGwL32VhPSsVrVuAs65F?cluster=devnet) |
| verifier 69/213 slot 0 WRITE 67 | [`E4ZYyPfU…4uKsry`](https://explorer.solana.com/tx/E4ZYyPfUzDTA94D3ekdxqoiMbnLomjDZMNzjbFjvaxttPKjjEjq3aujkuTFcG3AQAiKEhr2dinEqEKGne4uKsry?cluster=devnet) |
| verifier 70/213 slot 0 WRITE 68 | [`4QVrBAZW…XRdTeP`](https://explorer.solana.com/tx/4QVrBAZWj1w9bYevwddjAJibmk5cLpJjbPHcHGg5vujUX6i1WtuikpkiXgPLcXdgWtTexV4eKUURAp7uDMXRdTeP?cluster=devnet) |
| verifier 71/213 slot 0 WRITE 69 | [`3i7eAj4f…Pv3DQ7`](https://explorer.solana.com/tx/3i7eAj4fcwZxxMyjZwR9WcVAk3Pg4cTwMGBB1QL5FL7EfuAws4e6UU7n8soSbgXfLyTfXJduLkRcuS5a1gPv3DQ7?cluster=devnet) |
| verifier 72/213 slot 0 WRITE 70 | [`Bwmm4zEg…d4fyA5`](https://explorer.solana.com/tx/Bwmm4zEgH3uqMd9o74Hv14p78vsneGRYXjP99hHqNnzekDB36xMhN1BxDgBaTEe8h5nQgDNqcZPtgTJBjd4fyA5?cluster=devnet) |
| verifier 73/213 slot 0 WRITE 71 | [`2Z5G6c8i…eREvYg`](https://explorer.solana.com/tx/2Z5G6c8iMLqzz5Z781B3kpmhgkVZEUvFc4xQjucFKZ2dYWWLz26PjUyMe6V44Y71WbjhdxFxKsVPX5Pr7teREvYg?cluster=devnet) |
| verifier 74/213 slot 0 WRITE 72 | [`DWj1NJyH…LBwYeY`](https://explorer.solana.com/tx/DWj1NJyHcSnWcAW358MH5Ti8ZY5BbUvtdgwBXcGz8iy7g57BvRsesFt7AvaWTZqTdJ435HSzaMyr4nMvQLBwYeY?cluster=devnet) |
| verifier 75/213 slot 0 WRITE 73 | [`3nEgrukm…xwcuiu`](https://explorer.solana.com/tx/3nEgrukmWBVv15u2DnJ6S6dT12WYLZU94SM96YWomRZ7Ez2dspnweWCMGHhNGDzhKHw6hWKVXGVF3vT5Thxwcuiu?cluster=devnet) |
| verifier 76/213 slot 0 WRITE 74 | [`4KdgXzj2…GMcek1`](https://explorer.solana.com/tx/4KdgXzj2wTFshuZQkqAma3HWTej292mXsgsswZeUjxdH24qVPbQRUPZX1Ga2j9MfHM1Le4gx2gG7gAChSbGMcek1?cluster=devnet) |
| verifier 77/213 slot 0 WRITE 75 | [`4k54ZcS1…Sygabz`](https://explorer.solana.com/tx/4k54ZcS1yJWNrkyjJrNSEFeijpLxKV6wndYNwQ7uWpWyuhLmy63CzEyKovhFNYwVeUg8C39ijWxCtpvob2Sygabz?cluster=devnet) |
| verifier 78/213 slot 0 WRITE 76 | [`2weSokzb…X8eA93`](https://explorer.solana.com/tx/2weSokzbaYst2ptdHCb5YytmMoBR46DsaBehAGsY8J4fMBeYADASfXPSfFEB8RZsxJgCpXjc447EY1gHGFX8eA93?cluster=devnet) |
| verifier 79/213 slot 0 WRITE 77 | [`ZJtP4jrS…G4PUnH`](https://explorer.solana.com/tx/ZJtP4jrS5bnvEP3RtNpBue6YRUpE2YQnroiw2f1bHAmHunL2K8oHtawrXLcpHBnon1Qbc7chUfRqRhiJTG4PUnH?cluster=devnet) |
| verifier 80/213 slot 0 WRITE 78 | [`2D9YMaYN…6Ldspi`](https://explorer.solana.com/tx/2D9YMaYN5bv15qnEducykRK48pJJXGaBKwfatYgGHfZNjvBRWedjiQx3jsTdNnagGZaHMghx5qQMWiyzj66Ldspi?cluster=devnet) |
| verifier 81/213 slot 0 WRITE 79 | [`wWhaUPqk…NRm2Mb`](https://explorer.solana.com/tx/wWhaUPqkWRuEPjKDi2B8tFBd9bnFU1wzkhqBqq6QQ4Co1JqBi92RwX6Qky2uoh83g3LfkEaZLHqyqJJY6NRm2Mb?cluster=devnet) |
| verifier 82/213 slot 0 WRITE 80 | [`2TvhyBx6…vEcYhs`](https://explorer.solana.com/tx/2TvhyBx6BD6oArSZ91nhJtnts5ekGg3dwEzdHJk7UyMSfyrykFA2RVxVnXt8aGLz37n1EDUUAcg7qbLwDMvEcYhs?cluster=devnet) |
| verifier 83/213 slot 0 WRITE 81 | [`2spDTfK1…uaa2iW`](https://explorer.solana.com/tx/2spDTfK1F9PMSBa3UkstXEfVNYP6fdny2ANerGTXT31RWj91JkyE5Y2VaQX8crfcQqX5JBbhkzKx653nT8uaa2iW?cluster=devnet) |
| verifier 84/213 slot 0 WRITE 82 | [`5H35YMRR…JNYn2t`](https://explorer.solana.com/tx/5H35YMRRxvSE55hUsoc8heqzMNAUpJkkZkZ1QmhYgafvviTdyivBt2ivJDn1Ui3jGUfmePsr88xRUBBkhXJNYn2t?cluster=devnet) |
| verifier 85/213 slot 0 WRITE 83 | [`2Mum2NZL…LnXY1D`](https://explorer.solana.com/tx/2Mum2NZLCL5ENUmspdV3V7qNK9g1cExx3NTP7496Q2Vj6yu46xGwwvce6tDSKHyyTE2HUh8WquyMKr2o3SLnXY1D?cluster=devnet) |
| verifier 86/213 slot 0 WRITE 84 | [`2i3BM4c4…KAfEcA`](https://explorer.solana.com/tx/2i3BM4c46L6AAXxsKkoP9gqQXUZpizBCbgE49spQ4e9zhd6FWGfY6kKzSEW7jbK6JdAfSioUPfXk7kSRihKAfEcA?cluster=devnet) |
| verifier 87/213 slot 0 WRITE 85 | [`4ooz8ftC…psP57k`](https://explorer.solana.com/tx/4ooz8ftCxHjdMCt3oxboNd5bqMt6qTmDGTyAzGhdPUKXt4mMPgdjBeHvfvNakbTHtrGSJeBxEPiLKfNzJspsP57k?cluster=devnet) |
| verifier 88/213 slot 0 WRITE 86 | [`3XwgEkzL…TNjSMU`](https://explorer.solana.com/tx/3XwgEkzLhRnadUGZTefHS8U9qQuhY92wEMH71xwTaJ3E2fJidQrgmdanZbYfeYRKTFDoUKWoE1toa5NVkaTNjSMU?cluster=devnet) |
| verifier 89/213 slot 0 WRITE 87 | [`3r5YBvAH…tWBvFd`](https://explorer.solana.com/tx/3r5YBvAHUZGtVaLY42DWnZ2hqMGcSn5DgpZGKmuqeoSNidfvJmm4UqBrer7Z74KaZZN7wB71NYvjHQPA4BtWBvFd?cluster=devnet) |
| verifier 90/213 slot 0 WRITE 88 | [`4oSXdncW…WYSWqR`](https://explorer.solana.com/tx/4oSXdncWAqJtpBqtYbgCKcWz85apYSRDfsnAUJ9Vnz53FFaJex3uxSUn1PmuDZY9WCoCER73X44KMg2p4oWYSWqR?cluster=devnet) |
| verifier 91/213 slot 0 WRITE 89 | [`tuvsGdwN…3eCv3L`](https://explorer.solana.com/tx/tuvsGdwNXoUX7oD9rny1YndHsWMr1edLQCRmwJ36CQ9gxWnrrExmYz7ySatdC3KwSmXP9iKPCJCroAiFC3eCv3L?cluster=devnet) |
| verifier 92/213 slot 0 WRITE 90 | [`hEufGXMZ…G8PJyo`](https://explorer.solana.com/tx/hEufGXMZqi4z6neujjpudGiZvaNXgMNBdSuvoJYqzPyQDVkrkGFmfgnCp4Rx6v332u4iy1XhZk6ziufyfG8PJyo?cluster=devnet) |
| verifier 93/213 slot 0 WRITE 91 | [`FRgQ4G3m…PQb1DK`](https://explorer.solana.com/tx/FRgQ4G3mFXEFJT79izqU6fUqQbKNSiEa8Gdb9pDETTToeHWebCLkagWBF5oGsqyhZp8wPLQkLpL4mDXfQPQb1DK?cluster=devnet) |
| verifier 94/213 slot 0 WRITE 92 | [`2m8dyp68…QYhqgd`](https://explorer.solana.com/tx/2m8dyp68xGydQaz6vmThCptwx6Xd78CkrQAwYmokpMSuvAvNjuzLk6S6DdxyW3xjucixa3NCCxKvW3DZeaQYhqgd?cluster=devnet) |
| verifier 95/213 slot 0 WRITE 93 | [`3VV8TdUv…3riFGy`](https://explorer.solana.com/tx/3VV8TdUvdTRpXeTnEed3qnmYX424wTxHhzZK22LZMpwAkkWZeADx9HmdLnGoGgqr6Nnx2H4jTjHpTGRrpn3riFGy?cluster=devnet) |
| verifier 96/213 slot 0 WRITE 94 | [`4XHDcYPr…saNdwc`](https://explorer.solana.com/tx/4XHDcYPr6TSbLTfWCLQWtLduv4cjPjXLhyy91gVVtXZ78F7CMGaR6CxQsRFAnJxTCXWrdZ8VJ3fzEhVLNjsaNdwc?cluster=devnet) |
| verifier 97/213 slot 0 WRITE 95 | [`2KQKmrH3…Pq3JA9`](https://explorer.solana.com/tx/2KQKmrH3jFPWchaKaMVGTgdebwvJEQ7fErTr8ts2ie4YHPsn4mG5EkpC3MeXgyHTbWgC8fBFrYHuaMyCeDPq3JA9?cluster=devnet) |
| verifier 98/213 slot 0 WRITE 96 | [`GvyWqEfB…whheRV`](https://explorer.solana.com/tx/GvyWqEfBZozJcc3AiYFn7Hi1EVDNJTekkyCRq45gs27suKYKCXsN2svNtPtdgGR8D7iPUsadTa7AcHHbQwhheRV?cluster=devnet) |
| verifier 99/213 slot 0 WRITE 97 | [`2t3kJL61…skw9Lx`](https://explorer.solana.com/tx/2t3kJL61XLpQToxhwjy89aJZDKFccg7aPK22dZHhgfUmBYx73EEFCbzAXsKtbZvTCiDxBnyMQ3udyJQhqZskw9Lx?cluster=devnet) |
| verifier 100/213 slot 0 WRITE 98 | [`3SjrDCZ8…Xjsfrj`](https://explorer.solana.com/tx/3SjrDCZ8HLWHs2suwuZo7RauLFdskS8pHBkxLVGeykSeyPJkqVFnrjUvezWLgcz8wh1XJvPYPrvPPogPZ6Xjsfrj?cluster=devnet) |
| verifier 101/213 slot 0 WRITE 99 | [`62XGdjVe…qYs8rt`](https://explorer.solana.com/tx/62XGdjVemhNv7cWDzejixPhXqAiZnq1aBdBH4vWZgcHh5qX16QoiR8VjW2bExhPZs9dbYY5aaKvi3KTGg3qYs8rt?cluster=devnet) |
| verifier 102/213 slot 0 WRITE 100 | [`56srDwK1…Z35MpG`](https://explorer.solana.com/tx/56srDwK1LfzmPdEbhXVMKEwtKFhLszFj8mM33Rtj25wjMRAqvaB9PaNXWAVvBVpVTAtPbMc2n5ozRYjh7LZ35MpG?cluster=devnet) |
| verifier 103/213 slot 0 WRITE 101 | [`5fowtJtj…ebLLAZ`](https://explorer.solana.com/tx/5fowtJtjkhoMtWd9egPBmmW7XfwRf7y5tBsixsVJ5y1bdJ7L2RCU55efDQTdypABouFp1aHWKhPBNLtutTebLLAZ?cluster=devnet) |
| verifier 104/213 slot 0 WRITE 102 | [`3gnQq1dJ…7EMqSv`](https://explorer.solana.com/tx/3gnQq1dJ2EkQDN2JzRfSMv8qHBNZQy1xBjzcCwLGmA92p7tXTm2UF9QPC42z9rvcWcbb8L5SeM9H9nU6Kt7EMqSv?cluster=devnet) |
| verifier 105/213 slot 0 WRITE 103 | [`3BiTJkEo…eHP8Mo`](https://explorer.solana.com/tx/3BiTJkEoA2QL2UN62DDEqKDJYDSQHqcKa9Mt8cr6hNUie2kPhn8NDzPmD3oioDi4w6PQFhGautksJpUv6veHP8Mo?cluster=devnet) |
| verifier 106/213 slot 0 WRITE 104 | [`4WmqKPq5…xeQNDN`](https://explorer.solana.com/tx/4WmqKPq5TNndFp1tsNXbp37fmg86rUkDtHnerCBJFGm3SiDHUY8PusLSa3wrHqL5MmFaY4BV1DcVaDtthVxeQNDN?cluster=devnet) |
| verifier 107/213 slot 0 WRITE 105 | [`5u8to1s3…d1ipJk`](https://explorer.solana.com/tx/5u8to1s3YVqrL2wDU91Lf5mvegHwhfPEDwmBooJKkfcifiZcFKhwLyxkiKeCm1yP4hhM4kar8bFmJ11aimd1ipJk?cluster=devnet) |
| verifier 108/213 slot 0 WRITE 106 | [`4xZEfBYG…Wc9Umq`](https://explorer.solana.com/tx/4xZEfBYGbDGcyex7xrdQbnVJqEM8ytwdiDwQckHZKnAXW3wmcMzEgZ2Xkk867ST5AMWaPgLq3ygosqn2rRWc9Umq?cluster=devnet) |
| verifier 109/213 slot 0 WRITE 107 | [`1EFUFPte…PShjkK`](https://explorer.solana.com/tx/1EFUFPtezcSaUJy4KEvb28KDVvwp1qAJL4HHkPePbW6H2muyCSzGDFAdV3BhCdfdiVEZtXi132PaTm72iPShjkK?cluster=devnet) |
| verifier 110/213 slot 1 WRITE 0 | [`5cqX964G…prRVZg`](https://explorer.solana.com/tx/5cqX964G7ncUdDcJnb7bB8hhwkRynBsxeGTDMbf5EADH6JQG6PEjGbwdBNghjHtnsavjKmbWfVG8PKdCU9prRVZg?cluster=devnet) |
| verifier 111/213 slot 1 WRITE 1 | [`1vDtXK39…KhNCSC`](https://explorer.solana.com/tx/1vDtXK39iEpr9hm8WKjHpyHAocwPnD7kBA4Ad3gZSQzFbivfDaRP7AL4NC7R3fng2C8djha6wVNfjkWZtKhNCSC?cluster=devnet) |
| verifier 112/213 slot 1 WRITE 2 | [`54UG9GbT…ZUSoS7`](https://explorer.solana.com/tx/54UG9GbT6nsrP9R8DXMAmYrttXHUs5dGfi8S23v1qy7dY4aLB36p2ApSpwKGsWCtNcYZ7wu82chzUDkqepZUSoS7?cluster=devnet) |
| verifier 113/213 slot 1 WRITE 3 | [`dFVRM8QD…7ZAdTd`](https://explorer.solana.com/tx/dFVRM8QDphjGaYV6cTbhZU5ufzoHkzeSE4HXXXpNByzytfiq5STxBvk34P7x5DDzfezNTLa6AQdo7qE9g7ZAdTd?cluster=devnet) |
| verifier 114/213 slot 1 WRITE 4 | [`4eZawPw6…q6P22k`](https://explorer.solana.com/tx/4eZawPw65GRZWk2nVyxw5rRjCVM9boxcha5cUb89HXUHhSdjiu3ZG8V3odyhDo7NfEH6FbUzEJG7udPpHpq6P22k?cluster=devnet) |
| verifier 115/213 slot 1 WRITE 5 | [`2JUGVZrF…YeRUJj`](https://explorer.solana.com/tx/2JUGVZrFVKAQr58TccV8L9oy6cdrD3dyvwuLpGoFUsG5b1ffPHW7NFivLG2ASAcnJ1vnFVhjbju2V46PBCYeRUJj?cluster=devnet) |
| verifier 116/213 slot 1 WRITE 6 | [`3yXSGscP…DpKx93`](https://explorer.solana.com/tx/3yXSGscPGaeS3PQ3Km8YDqdBjTx7etBCTYNnqvTiY4N7UT3SooQN9JnVsFhiPG4CRDg1gXgyDKmKGUB5sJDpKx93?cluster=devnet) |
| verifier 117/213 slot 1 WRITE 7 | [`5gfvAHyP…UWaAz3`](https://explorer.solana.com/tx/5gfvAHyPMEj9YZGjJwjd44h6xAA8jCmTCtPaHhKbuPgAwgDswk5VfrWEakzQdC2b7BLQ17DEUU427Woz6oUWaAz3?cluster=devnet) |
| verifier 118/213 slot 1 WRITE 8 | [`4q6yG3fE…CfQFvz`](https://explorer.solana.com/tx/4q6yG3fEWzmpyJhdWjamj2oP5JNHpDEpkT8q2Z5W2pvFXmSAaCoXCNYngLcUPjdJ9SHsau99e18PqgR3vKCfQFvz?cluster=devnet) |
| verifier 119/213 slot 1 WRITE 9 | [`2PydTvQk…hPRRUp`](https://explorer.solana.com/tx/2PydTvQkSWhywnXSGrYNLqtmrmQrq1vbJWat5YGwLxfBUCye82c2z8eAQPJYs5pGoYGdFMjc2rq65nqCT6hPRRUp?cluster=devnet) |
| verifier 120/213 slot 1 WRITE 10 | [`4FnbtQ3o…biTGPJ`](https://explorer.solana.com/tx/4FnbtQ3oPTMRt8F3F48KpwYk3E3EprcTJFkkdUwHGGFnnkwerfp8JckBQEZuRCC3jo3VfvwXJGqjTG3ZsHbiTGPJ?cluster=devnet) |
| verifier 121/213 slot 1 WRITE 11 | [`2xL6VD9E…Twug5d`](https://explorer.solana.com/tx/2xL6VD9EG6sEGWAJo1VesJDWnosjQTYXkP3i6rF9dc845G7j689tRyzeGdhLEuUQjmBn7tMXgMmnah9pXCTwug5d?cluster=devnet) |
| verifier 122/213 slot 1 WRITE 12 | [`3sYdJoWS…5gMU2y`](https://explorer.solana.com/tx/3sYdJoWSnjT6sobtT7UQvTaVdhYhWvrZ84vzW8UAqNUxtCSjF7xK7FfHnVurbfR7WSVdVmNRxLZqLffnSN5gMU2y?cluster=devnet) |
| verifier 123/213 slot 1 WRITE 13 | [`5FGe6i8N…jCvo3g`](https://explorer.solana.com/tx/5FGe6i8Nk6Jpvg6bgnUpmbJjA7BzSP4ogiZFR2Nca6vApzgJZp5qBd6DZt82D794PuWq5fTnd4pX1oNtfcjCvo3g?cluster=devnet) |
| verifier 124/213 slot 1 WRITE 14 | [`4uxx5e1L…DjqrB4`](https://explorer.solana.com/tx/4uxx5e1LcXzhKqnyzgt5mWoFg4dw3joYPcqP69Y6K5acebhWSpZkZKLsB2GvtQ2WPsk3DHESh5htuTHZxQDjqrB4?cluster=devnet) |
| verifier 125/213 slot 1 WRITE 15 | [`5QBautPQ…MAiuEB`](https://explorer.solana.com/tx/5QBautPQt17eUa75qDpKihUoxfGnYEwCW6fkR6wPTuUY4r2ENzG6UznGLVQy1Uwou74sFESqdFcULG59k4MAiuEB?cluster=devnet) |
| verifier 126/213 slot 1 WRITE 16 | [`3a22RSZy…W1cue6`](https://explorer.solana.com/tx/3a22RSZy38mHFjLKpz59jrkPEDe6cTW1hjAaPARtY1xXUkbkRz9H4ZhcLmrnRm4jQB7hLeYFfiRgTj7M2iW1cue6?cluster=devnet) |
| verifier 127/213 slot 1 WRITE 17 | [`2DSRr9Yq…CkGTRG`](https://explorer.solana.com/tx/2DSRr9YqCT1GeidSpBgx95uLuCGi6tiXc9i5dL6jGcAuBMnsh3Vi1tEtTTcmKCwJiCPb8yW1gHse2JN7GwCkGTRG?cluster=devnet) |
| verifier 128/213 slot 1 WRITE 18 | [`J9PFz5Kk…BEvnL8`](https://explorer.solana.com/tx/J9PFz5KkWXphNM5RaupfxeHTcNRfsc58pwP1A728sx3gSTJvemFTm9AAf3pLt2roa8yYmfkhcv7CMyJgFBEvnL8?cluster=devnet) |
| verifier 129/213 slot 1 WRITE 19 | [`2WVNsZef…tmWzEb`](https://explorer.solana.com/tx/2WVNsZef9jnhHZZ3A8nQc4cKs7j6wjGq9h2ZDZfJXMbtZY9e6NZgKBMCYHMWZLuTLgpDbrPBtFC9W7F4mLtmWzEb?cluster=devnet) |
| verifier 130/213 slot 1 WRITE 20 | [`4aWRFK1s…98MpBW`](https://explorer.solana.com/tx/4aWRFK1svzMEu8JgBXqy9XVWQrPgJpUbMFDmoUdZJ4vUPevg2WqBW9ra5Qr9GBmtJaf1wja5qCYt8xpzpq98MpBW?cluster=devnet) |
| verifier 131/213 slot 1 WRITE 21 | [`2yyDDD7h…c1XPQj`](https://explorer.solana.com/tx/2yyDDD7h3CEk7R1Fn8ze73Lq6bh34Cno4QQ9jGyWzKiTrAiWfpHZW5w6kwTUpaXtRnQBLrsyymr9xR8LRqc1XPQj?cluster=devnet) |
| verifier 132/213 slot 1 WRITE 22 | [`sN4ftf5T…aMN2ho`](https://explorer.solana.com/tx/sN4ftf5TRDWiWD7FwrY2ZFcXgxqrAH5RruE1ZPbx4DdJeQXUzipxKc4DZtFr2XbDXsd43C9VJR3CibSGqaMN2ho?cluster=devnet) |
| verifier 133/213 slot 1 WRITE 23 | [`3iAyQ5w1…6BP62h`](https://explorer.solana.com/tx/3iAyQ5w1K7S6DfJERGpaw8YcWSYceNX1B8RtGqZ146LfhDB4bjFU949tcSh6D66RdhxYvn9h3Cq6NKiA8e6BP62h?cluster=devnet) |
| verifier 134/213 slot 1 WRITE 24 | [`3fLMPZ6T…35Pa8W`](https://explorer.solana.com/tx/3fLMPZ6TtMVaGbkLqTJLK5uk1HxpxngkTybLgFpskwSVHZmtmKWKQmSasN9WuY72cAzUREbByy4cp4SN6v35Pa8W?cluster=devnet) |
| verifier 135/213 slot 1 WRITE 25 | [`2XXs7Cdq…YmZ4D3`](https://explorer.solana.com/tx/2XXs7CdqGdhHoHxcZQSzKFBwmGD8ie1zEYe4UEPZqRvRH8RZZyYrwUGbewAAuFqGJyVKYAmjyYju17hYaEYmZ4D3?cluster=devnet) |
| verifier 136/213 slot 1 WRITE 26 | [`2mcru4JP…6eKtbg`](https://explorer.solana.com/tx/2mcru4JPbe4XefTbSkmmt8oJupAnsKF1LFSQmoSd17VWq6BaQJ2EA6dr6cQy4hMwxZxqHg4gywnow9UhKY6eKtbg?cluster=devnet) |
| verifier 137/213 slot 1 WRITE 27 | [`5F52aDEH…5sePCG`](https://explorer.solana.com/tx/5F52aDEHLbRAphQ33g3yWPJYNm2LNDF94atm2EXXM343WW3iCEZFXhwXNKm9kRGVbzcMwDnxvd7um4abS35sePCG?cluster=devnet) |
| verifier 138/213 slot 1 WRITE 28 | [`3xxXWEHg…FppjV2`](https://explorer.solana.com/tx/3xxXWEHgeavHf4CtYQXbw8U28PaoQTLYE3eowNsxbP7Na65qWXn9S79ZRK7Axnt9gP7GpywFjajRhbptGSFppjV2?cluster=devnet) |
| verifier 139/213 slot 1 WRITE 29 | [`3zdrVqCR…SDWt5J`](https://explorer.solana.com/tx/3zdrVqCRTPv3QN6VxaKSrguMzpDqqWNTouzseXPQUdEYc3X6D7xjsUEEGxhN8TNFSHpZZwc5sznCmiGm39SDWt5J?cluster=devnet) |
| verifier 140/213 slot 1 WRITE 30 | [`Rd5a3ngH…vCEQUF`](https://explorer.solana.com/tx/Rd5a3ngHKhu3rh44Kn7w9jHyJMQ1C1nB9bPwZEmLEqvaYDaRxkU1d9wpE3QTYyyh7WKhBQtfzaSi8bsRkvCEQUF?cluster=devnet) |
| verifier 141/213 slot 1 WRITE 31 | [`2Xtt1z5i…Efmgf9`](https://explorer.solana.com/tx/2Xtt1z5iyeyACR8xmTpvpksqrngbs5VTBSrrP72A75BmRBpc594WaGTbtaVTpPLCrdaRUTTCENRteWUj2yEfmgf9?cluster=devnet) |
| verifier 142/213 slot 1 WRITE 32 | [`4dVByca2…NWJnQf`](https://explorer.solana.com/tx/4dVByca2mDCKLHymQw44PQdxrUXcR7XBXrRz4idZi3mM7JiSFAmGKwceL44MpNa5UmdMPdGoWDsd8AYhYzNWJnQf?cluster=devnet) |
| verifier 143/213 slot 1 WRITE 33 | [`5AnvK7N6…iPSX6B`](https://explorer.solana.com/tx/5AnvK7N6oSzhN4bfdEpcyZyfSMT1KDBVrnheWp3Yxf1ZFMbZYv2GWQ3z9AqfmMoHQ9facrDHaMCVqQj8u8iPSX6B?cluster=devnet) |
| verifier 144/213 slot 1 WRITE 34 | [`3E3wpAVT…mJEDw3`](https://explorer.solana.com/tx/3E3wpAVTT1isreEAXkGPS8VwVnPcE4NkcXnENmiG1izY9BqWA2U7gEMyExvgZgR4W3qDLz4e6jTLv3x3cHmJEDw3?cluster=devnet) |
| verifier 145/213 slot 1 WRITE 35 | [`4uFZbUaf…5qm4m2`](https://explorer.solana.com/tx/4uFZbUafkicftvp1mAGtGNviTrSJTHHFuAdQ8Dz5PCZkhBrkfj8aED9CTpdK581DyBinw52VeqocuWwH2G5qm4m2?cluster=devnet) |
| verifier 146/213 slot 1 WRITE 36 | [`3hocwEeB…AnpPBe`](https://explorer.solana.com/tx/3hocwEeBTaH6R6GWiFBjbckph2bCkmGpHJ33LMNz5yFcMeNxwjr5P2wBiCTJiH4C6RK7KvNNh6hj66FkTpAnpPBe?cluster=devnet) |
| verifier 147/213 slot 1 WRITE 37 | [`dUfaFzAU…Vt1rpB`](https://explorer.solana.com/tx/dUfaFzAUBQX9PPAzjE8L2SD5eNDhVoZNcf9RV4n5EQGqTBJmScMC6H5QPT7CUcDvHQ4mU8M1cv94frKMkVt1rpB?cluster=devnet) |
| verifier 148/213 slot 1 WRITE 38 | [`3eJgwUXo…XrEsKD`](https://explorer.solana.com/tx/3eJgwUXo9gPC4a9xh61s9kEs1wEqqGrYCRvbrdZHCfaWw1f6hFqFRtrTGjXvc9AzEwGuzvwSdxLqc5vCF5XrEsKD?cluster=devnet) |
| verifier 149/213 slot 1 WRITE 39 | [`2Nca8sYK…iGikwF`](https://explorer.solana.com/tx/2Nca8sYKrneEMqV2bz4mTUJ1UrkZNCwRfHNcmBiv1Ywg4rsTJMvaZCY7EBHbnwyU2D2BftHps9cP4UibDQiGikwF?cluster=devnet) |
| verifier 150/213 slot 1 WRITE 40 | [`2x7bUZk8…4rmJ9C`](https://explorer.solana.com/tx/2x7bUZk8UrjfF78yZFNHErb6JHjgTWWkEHowsopnhrHjXU7iSDa8qKAPr5chWFoc7h42xRjbfDTby7tLqm4rmJ9C?cluster=devnet) |
| verifier 151/213 slot 1 WRITE 41 | [`62CqmyJg…3NCwU4`](https://explorer.solana.com/tx/62CqmyJgqWJyBiHCYyLJCY9pFrZKssQVHMDGmkdwPFRtvbGDCFdpB7niFkH1QQ7MQC49jg3XEHsjhjZKDy3NCwU4?cluster=devnet) |
| verifier 152/213 slot 1 WRITE 42 | [`2WSRk1Bh…r5PUnw`](https://explorer.solana.com/tx/2WSRk1BhCnLJc17CTR2bwJJztDvWvjQjAMpDY58FHJNJceNCfcGVMBEFbb2Xxc3LAHh5apaBT7GhvVG7kmr5PUnw?cluster=devnet) |
| verifier 153/213 slot 1 WRITE 43 | [`3LYeiiGa…3dC5uv`](https://explorer.solana.com/tx/3LYeiiGaEbms3Ax1FSDPQ8c3dvexZo48UxXESQC9b7pfAzfYq8MShA5L9cjgcWMVvjAuVgnjqTGKRTfgsN3dC5uv?cluster=devnet) |
| verifier 154/213 slot 1 WRITE 44 | [`2h5ntKA5…xWDjcb`](https://explorer.solana.com/tx/2h5ntKA56uNDNUr8HgaNK4fyAW35vkt2cvF892X77KW5jnMQfjmnmSCX5QuREDKy2qS1XkRhHnhnkGACbZxWDjcb?cluster=devnet) |
| verifier 155/213 slot 1 WRITE 45 | [`1nhk9Nex…NbhFSY`](https://explorer.solana.com/tx/1nhk9NexhUSJT61vaeLwkeZLfCXVcP6wvCXYL1sCz9BQCgxWy8zwRa8VaPYNm7p71qwfa5PoTPgwUmHPUNbhFSY?cluster=devnet) |
| verifier 156/213 slot 1 WRITE 46 | [`4hiq5zdz…f4LEqn`](https://explorer.solana.com/tx/4hiq5zdz1Yq8p1MWbYk2p7DtoMaxiSczVPYzqBUqHSHx8T3YS2zNTTUFSobqvajG8DZULjaMcHnYzveNJxf4LEqn?cluster=devnet) |
| verifier 157/213 slot 1 WRITE 47 | [`58mBRZfS…QTqP7U`](https://explorer.solana.com/tx/58mBRZfSHF62DCHYexvzVUuG2xxZrmCiJvyEqCAvS5qUkeY8iCUDFBq5dBL3M373Uy5LKL9e6RpPj1VGM1QTqP7U?cluster=devnet) |
| verifier 158/213 slot 1 WRITE 48 | [`Q2yHtgK9…ZWoy9W`](https://explorer.solana.com/tx/Q2yHtgK9HMVKHMV3E9RPu9ZFdtkfdEVveXmstqc3GoTagUuzAck38QAE6sXZasqqQQjAdTdfT93m99kNYZWoy9W?cluster=devnet) |
| verifier 159/213 slot 1 WRITE 49 | [`4MAbYKW6…xAoXQt`](https://explorer.solana.com/tx/4MAbYKW6v4fMU1QaePy4c6cDD3eGqWqwVmaAS3gF3zWzYAyCkE7tApVDL3KMmgAoDCdBgqWsjXt2sq4J9vxAoXQt?cluster=devnet) |
| verifier 160/213 slot 1 WRITE 50 | [`4j73m5iv…J7bqd9`](https://explorer.solana.com/tx/4j73m5ivkdV8zEHzAHTNNVtxyujLnkGxGbyvH6P7WoTBSAnFeoLJS9CEhzQ6nsHtTnJprtnYbHYiJq8SiSJ7bqd9?cluster=devnet) |
| verifier 161/213 slot 1 WRITE 51 | [`53d8mZ6i…8YZNCA`](https://explorer.solana.com/tx/53d8mZ6iktgMDM2N7FLNdAo5BFroBZhHyZ63tjbr5hC1JFA9bznEZY2PmCThhSVM1nNR9tyTchkK5UVF5J8YZNCA?cluster=devnet) |
| verifier 162/213 slot 1 WRITE 52 | [`5defoD6e…QAcGsi`](https://explorer.solana.com/tx/5defoD6esvMkrPjHZbcDJZB1kjN3F8bYmjEJXqUEKWbjgwtqwckPbovYkm3JvQKTfgkYqwUdbk3zvM1ytwQAcGsi?cluster=devnet) |
| verifier 163/213 slot 1 WRITE 53 | [`5gX6ygYQ…2HTUna`](https://explorer.solana.com/tx/5gX6ygYQv9oMw3tDRYvJH4amzfmNhcLnENcyFdXj1uKxvmgbQGxzFvF8Rv7t2mNFCbsMnHh8AUUEf6b2Lc2HTUna?cluster=devnet) |
| verifier 164/213 slot 1 WRITE 54 | [`iuPbLx1v…72aEcN`](https://explorer.solana.com/tx/iuPbLx1vgotEQRzDAqpfiPsyfEc9RjHg4oFNCaVX7KSFEXVP2CrkcTyVbTe5fni2yGT6xkEZtLejQtLKr72aEcN?cluster=devnet) |
| verifier 165/213 slot 1 WRITE 55 | [`5BnrFedU…thmqu7`](https://explorer.solana.com/tx/5BnrFedUdeYLUZ77YZFuNMcjEDGb4yf3sSL4rwpZd6pNT5JXFv9wLn6SJtTAZF9SfFNmPyc6ECYdf6oRMnthmqu7?cluster=devnet) |
| verifier 166/213 slot 1 WRITE 56 | [`46dgDojn…Kie1sV`](https://explorer.solana.com/tx/46dgDojnuENJPfNRSqX2Ura23Stob83brj4zziKPT4ysPpKHRt3q15tibWq5TP7xCfTnasRXCjRF3zuXa3Kie1sV?cluster=devnet) |
| verifier 167/213 slot 1 WRITE 57 | [`3iK49oLH…Y7YSUN`](https://explorer.solana.com/tx/3iK49oLHtJbC4H3mkQxX6ShWjifii9kaQE9Fr5Me9y4Bd9w71pYbdbnJ9xUePB7Z1B7bEi2aoiVND2YHRxY7YSUN?cluster=devnet) |
| verifier 168/213 slot 1 WRITE 58 | [`3KoQWZL7…S31yhJ`](https://explorer.solana.com/tx/3KoQWZL781CeYVMZXHovRo1BS7ghtqDWNspDbuVP6n7VcX36gGn2NKSr2JZion17UH1ozfmW1ECHRZe6E8S31yhJ?cluster=devnet) |
| verifier 169/213 slot 1 WRITE 59 | [`4cJAfEc8…z4eaM3`](https://explorer.solana.com/tx/4cJAfEc8FhZdy4yfwswcz37tUhRJYD6XfydTc8655o9YjBMvyZgbJTpnTDtYBxxMgJNxAZDzc8nu9A4m6Uz4eaM3?cluster=devnet) |
| verifier 170/213 slot 1 WRITE 60 | [`j2D7CtuT…3jaxbQ`](https://explorer.solana.com/tx/j2D7CtuTFEbuyk33bHCnATLgPiA1R3gj7wxQ4JTFbaLP6QuT8TJRn8FBSDpnGz2DA9G861AdSocMMuFbK3jaxbQ?cluster=devnet) |
| verifier 171/213 slot 1 WRITE 61 | [`2AKABmuL…z1keBz`](https://explorer.solana.com/tx/2AKABmuLcdy1GQJrMYxgD1jBNJHQqGR3g8eKL98XMav7np3z7fQXScoUbtrCJj5fszDco1Wjn5des9LdJjz1keBz?cluster=devnet) |
| verifier 172/213 slot 1 WRITE 62 | [`3N77Nr94…eEYAHT`](https://explorer.solana.com/tx/3N77Nr94orDtgKAEFeXA7TGZMh8YvutsZDHws3ZfPBcdPZ6VsZyTX3QKnVWoRsexTzHKX8b5HQ2g9C4CwveEYAHT?cluster=devnet) |
| verifier 173/213 slot 1 WRITE 63 | [`x7odQpC2…ftTP69`](https://explorer.solana.com/tx/x7odQpC2GQcE8SCGQUpU21Dx9hfmztJinURMmim2wEKRBxHL7gbeTsctaY3uFGAc3Czc49nfF9Pydn2SrftTP69?cluster=devnet) |
| verifier 174/213 slot 1 WRITE 64 | [`4fqbshws…sZRDne`](https://explorer.solana.com/tx/4fqbshwspvgV24yEfu73fRRFgcAGRcRiPn4crKjq5ssvMnrXz4eGjgSRueDk9cXwbTS4wZhbACF2sSXJ4fsZRDne?cluster=devnet) |
| verifier 175/213 slot 1 WRITE 65 | [`4ddfuFMM…1cKdjr`](https://explorer.solana.com/tx/4ddfuFMMvHmsg2LBR97jTZccpSvrNDYHYYZZJxAkoyxofnEwWwt8r8btjNsTW9FNhi9yNVR6rH76EWc3DA1cKdjr?cluster=devnet) |
| verifier 176/213 slot 1 WRITE 66 | [`5MBrxWvY…aJjdgb`](https://explorer.solana.com/tx/5MBrxWvYYrMeudzMsH84YhWRge7jPJmTEMFSdATgNGdMvXVKnB4wuMmpTDMcMXGcc2tNtahmC8YdjLpARxaJjdgb?cluster=devnet) |
| verifier 177/213 slot 1 WRITE 67 | [`2J7TrAU9…23KBmL`](https://explorer.solana.com/tx/2J7TrAU9fBQgFvrFMndjxZJqJXCZ6dVmBZ5KgSLtV3FnzkRkNhg4g1qvXqxqq5fmkb8vfzkurou7VeVwxo23KBmL?cluster=devnet) |
| verifier 178/213 slot 1 WRITE 68 | [`4pSALQ6A…zJK94x`](https://explorer.solana.com/tx/4pSALQ6Aj6PfYfFfCuopD4pZ5AbhcqNTdEtQNowMCyCruAARUTLJpohUqzGAufebJVenm4V3ZnTEvUpBnDzJK94x?cluster=devnet) |
| verifier 179/213 slot 1 WRITE 69 | [`3upU5wXv…gdFt4R`](https://explorer.solana.com/tx/3upU5wXvKUje5xd5TBMxbyR4KVAV9w3D8ET14W5MUGn3KK7pgNgFD2wQkH7bbi1fCH8YFJLHjzVXkzZnnggdFt4R?cluster=devnet) |
| verifier 180/213 slot 1 WRITE 70 | [`3EU34pea…VQ2MvX`](https://explorer.solana.com/tx/3EU34peaoYnQXMQqhZLzp25qXXV2UjLmAHh1rHkcW7XXfgc67mcr59ohqx6MbD2N5ABLAh5mXCEK3x4NymVQ2MvX?cluster=devnet) |
| verifier 181/213 slot 1 WRITE 71 | [`zPgWRXRm…GcYJjz`](https://explorer.solana.com/tx/zPgWRXRmQL6ZmueqgdRxgkiv9gDV6wjt4BaGz52rLeG3RNNDmQGbefdB6o51E57KoVauerEKb2TivF9vRGcYJjz?cluster=devnet) |
| verifier 182/213 slot 1 WRITE 72 | [`59pVVLhG…byzbEi`](https://explorer.solana.com/tx/59pVVLhGjB3vpVmFa7NF7cjperJok7CZ7Lih44NFbrX1r6yjH35KwG9GjP2wAP5g2n2wxhwtzZ684tcRnybyzbEi?cluster=devnet) |
| verifier 183/213 slot 1 WRITE 73 | [`42tjyoCZ…8h2n8M`](https://explorer.solana.com/tx/42tjyoCZUHjVfrvwFk7mRGW6jbhhUbSt6hJKeGvEHLZ713yuA3Pe3aARofd95ZwgmPUwnaVsueKu4w5ThD8h2n8M?cluster=devnet) |
| verifier 184/213 slot 1 WRITE 74 | [`RjcQDwF1…ZxgwMY`](https://explorer.solana.com/tx/RjcQDwF1EhiQxR3PmjCqvmT8rWRhUkv25J27tnwAwrohBL9LPjRudUDhd6TFT1DC8v1gGE3rWSswn675vZxgwMY?cluster=devnet) |
| verifier 185/213 slot 1 WRITE 75 | [`4cN16JGi…6r16e8`](https://explorer.solana.com/tx/4cN16JGi5GLpu3YTNePaTnqpByEyhcVjo4hAQpEeuFWVQKXQ2jRrN5AbZ8n7PJLfsQTVnNzFnmgRUw4uot6r16e8?cluster=devnet) |
| verifier 186/213 slot 1 WRITE 76 | [`5fuq3XsY…RHixe4`](https://explorer.solana.com/tx/5fuq3XsYNfrkccKvSSJLUXtCaDZYRLwtrSiBqbizG24xypYrGZi4GyXhxQi9AyH92yVNqBNdWAKHrpnQcDRHixe4?cluster=devnet) |
| verifier 187/213 slot 1 WRITE 77 | [`3G1oN9kX…B7dbTX`](https://explorer.solana.com/tx/3G1oN9kXWodNTiBFKAypq6LCQXgNUhM6T7cF7kXdZkZsaSJKaDweP4MoaAHyQwXPBRwzCCL1jekxEMFPNoB7dbTX?cluster=devnet) |
| verifier 188/213 slot 1 WRITE 78 | [`2d3FFZek…xAgREu`](https://explorer.solana.com/tx/2d3FFZeksFhj2kMZhuLDS8gmR1L5b3wBMPRcGaVbkkVzg6eLQtD1dMcBa4cRFYSoXckNNAvt2M7PhX2XvdxAgREu?cluster=devnet) |
| verifier 189/213 slot 1 WRITE 79 | [`2wvQZhni…eiAv8k`](https://explorer.solana.com/tx/2wvQZhni37TFgX542ENA3wyRbuNTPt1FttiZenjcW1qewCuGqB7wHPzd6EzSMA11RWKzgcWYoGy6THYgXkeiAv8k?cluster=devnet) |
| verifier 190/213 slot 1 WRITE 80 | [`5kMnGXGF…pFnhnk`](https://explorer.solana.com/tx/5kMnGXGF8ECTH9RyueuQKUsmsaEut2scS2jX4mEccoXqNMyPMaM5fMsWXawzDzRgnUy9QpJHWsAJcEUgmYpFnhnk?cluster=devnet) |
| verifier 191/213 slot 1 WRITE 81 | [`3o36Be6T…mUXaxK`](https://explorer.solana.com/tx/3o36Be6TQ2XUbd2pvtDVU39rhPpaWzCqW1bXSzm7RM1EcCY898DQP9XRg48daUK4FbsMqQqZD7jieyPJ3hmUXaxK?cluster=devnet) |
| verifier 192/213 slot 1 WRITE 82 | [`4yKeAfCK…t8Pqqf`](https://explorer.solana.com/tx/4yKeAfCKbCdEYcFEXEThLE8B5YJDkYQmzTEAQfy3uUuGusRgHBQpqYrpeqSy787Ze7DvW2UPDQ8XdBavdBt8Pqqf?cluster=devnet) |
| verifier 193/213 slot 1 WRITE 83 | [`4rYzz7nZ…W3XV9Q`](https://explorer.solana.com/tx/4rYzz7nZM2xSJPCTjsrkyEGg4F5oF2kbBQvitNrJNECMJvW7spDtikBc3w4PeZ3MLVtfSVU8uL1RkxLrVNW3XV9Q?cluster=devnet) |
| verifier 194/213 SEAL | [`WL29Gjer…q2kBew`](https://explorer.solana.com/tx/WL29GjerahJxZeTqrH2jgDiLpEjPUC1CfixciNgVbaYjtAz7y7rq4MSgrfgDCao5HQ1mjWU7dFnAnvDU4q2kBew?cluster=devnet) |
| verifier 195/213 slot 0 TRANSCRIPT | [`m3SNNYZR…Epb8Mb`](https://explorer.solana.com/tx/m3SNNYZRZbUG78TexQD6AkYkbTMzMubChK4DUueQaWFnva9WExhqzySz95Rt5DdubSVCvVYicUv98jbFhEpb8Mb?cluster=devnet) |
| verifier 196/213 slot 0 QUOTIENT | [`fW6HFVxB…cgRjyd`](https://explorer.solana.com/tx/fW6HFVxBgQ2dd2bfNcUVK7hZWm2e1p44KYhsMwjDE48SJvWzqrEe13Xi7pStb8N57BDuZhySEGP97hACCcgRjyd?cluster=devnet) |
| verifier 197/213 slot 0 OOD | [`4oNHE4rp…bgNfwz`](https://explorer.solana.com/tx/4oNHE4rpf22pMcLuPsv5yW4vz8dd1vsd5rQpXMSh7CzTjqfUVQ8JsA2pM9a9Z69MSJuQn8EQXJiZJJV2BabgNfwz?cluster=devnet) |
| verifier 198/213 slot 0 QUERIES [0, 1] | [`3mNHqdpd…mJg1BR`](https://explorer.solana.com/tx/3mNHqdpdiyM6Nt9jJEuZ3TKJMNkLC3oVu94WNXoJeFDiFKsvJQJZj1WGSQ5G3eQSUyT4NypgeRTK2KLx23mJg1BR?cluster=devnet) |
| verifier 199/213 slot 0 QUERIES [2, 3] | [`2MZrndSz…Mgp57L`](https://explorer.solana.com/tx/2MZrndSz25QYisT6p7QZs5Bbn1ponLhQHk7f1GfBdjdZ6JAh7tNSk94UVtHHSrgBGzCswHk3jbUitqR6fGMgp57L?cluster=devnet) |
| verifier 200/213 slot 0 QUERIES [4, 5] | [`62hnzJb6…AJzPTy`](https://explorer.solana.com/tx/62hnzJb6hJYc9v2cvSGfCFLFHvyNGgY992BvcPKKSr8H8pAPTDWx77fYRf7ZAhGLaMCUgXAC7KdUvDGj6gAJzPTy?cluster=devnet) |
| verifier 201/213 slot 0 QUERIES [6, 7] | [`49wAXWg2…LYCCUN`](https://explorer.solana.com/tx/49wAXWg2WYyzttZRs3otLDYtmfXW4rW3jTXgVjUsQq1T6SYnAF8jaeQzYQBLXiGwU6N6Pz8epMn6pz82pNLYCCUN?cluster=devnet) |
| verifier 202/213 slot 0 QUERIES [8, 9] | [`3SBDwqY4…5P8nfX`](https://explorer.solana.com/tx/3SBDwqY4TwJkR7gDGFacak35bhpykqPpkd3XMW82LqSA67wZhCZwPB1u546T8MS5jH8akvuL9WQU2XWqTZ5P8nfX?cluster=devnet) |
| verifier 203/213 slot 0 QUERIES [10, 11] | [`5Q9pzx9s…voREeR`](https://explorer.solana.com/tx/5Q9pzx9syZZJuCVAbn8Z5zX4qWDddjnZ8J65jkeGzkcmsPjyJdqUGxZk4xzPwfj98qs6hwcGCzDqEJFYuyvoREeR?cluster=devnet) |
| verifier 204/213 slot 1 TRANSCRIPT | [`365hJdZ8…Nifqvi`](https://explorer.solana.com/tx/365hJdZ8dUK9VGiyworgyBce2thtibdnVQQVfp4ty2YCTpRjw6U2KqFBeNUwVeY5jk9ULcHonxqXsbbkBFNifqvi?cluster=devnet) |
| verifier 205/213 slot 1 QUOTIENT | [`3QLuWqQh…qqJSZY`](https://explorer.solana.com/tx/3QLuWqQhhRtKTMBhdBNmEmw2CsZZ8vEEArodYqcGevM73H4HoCfL273gXz7ycnWi2MnirFB3KZqHxuEczmqqJSZY?cluster=devnet) |
| verifier 206/213 slot 1 OOD | [`5uREXN92…jQPECT`](https://explorer.solana.com/tx/5uREXN92oAgTDXjnJMJ2qUcq62WYUrNDm7RmHkRDr3eVQdm6BqTG58y847r9Bvuu5tLdt5bcBtPPCuMSsfjQPECT?cluster=devnet) |
| verifier 207/213 slot 1 QUERIES [0, 1] | [`33kjn62G…1kLGcQ`](https://explorer.solana.com/tx/33kjn62GNKJW7irYijtCh6HWZUFSu5MoLjGvEDKeTSwR7UEbb7CcNBz8AKANagCVNPA7t4QFfTpomedrat1kLGcQ?cluster=devnet) |
| verifier 208/213 slot 1 QUERIES [2, 3] | [`D7YBt1xW…H1FCTh`](https://explorer.solana.com/tx/D7YBt1xWhdC2zCwM7wRwYGoieRhV44SNgHgDp6QTtJmt17vS9LG62xHHYJFtxK6chR5jRFzkHngoX3nZrH1FCTh?cluster=devnet) |
| verifier 209/213 slot 1 QUERIES [4, 5] | [`477AyZJQ…SbhJZi`](https://explorer.solana.com/tx/477AyZJQEcF4h2HnukJ4yKTMPhndwZKjcW61PWcLJHYj5BUZSktoJQSZiSRudWNUfy2epZaUAi5hy8PRGcSbhJZi?cluster=devnet) |
| verifier 210/213 slot 1 QUERIES [6, 7] | [`2RjWPhVo…Xj6AsC`](https://explorer.solana.com/tx/2RjWPhVoDEo34LKRvx11BzuyabcBHgBYZK9k5VMiVdWFzdt5E7E4HmQKYwKsAjymoH8nA3y7cNHb7BiS1zXj6AsC?cluster=devnet) |
| verifier 211/213 slot 1 QUERIES [8, 9] | [`3K2oCKZn…Dt4YER`](https://explorer.solana.com/tx/3K2oCKZnMVsP12QYYBk5pyTRcvD52Ptri9ptupcghtVSZRx3RbkxD3zbebAziE2gzGUgwejmfniztHYHaZDt4YER?cluster=devnet) |
| verifier 212/213 slot 1 QUERIES [10, 11] | [`3QfN8ht3…VXvnUh`](https://explorer.solana.com/tx/3QfN8ht3f1tF4EgZ8KZb2vpkZJ51G6tsq6RYqT7sb3RZqqigV4bbXwHtT25GzBKdxqMNomdRLgQrwLGUZgVXvnUh?cluster=devnet) |
| verifier 213/213 FINALIZE | [`iW51ikqM…8cdz1R`](https://explorer.solana.com/tx/iW51ikqMGDaaNhRiX2WK1M4fe5QLMyN9tASG2vMkijnav1BG4QPJXdnMY3R7CmV4XsVzzT7RayKZ6g6588cdz1R?cluster=devnet) |
| pool withdraw_relayed -> batch escrow (proof-bound) | [`2Un7ZQPs…C8DZnm`](https://explorer.solana.com/tx/2Un7ZQPs3MjQjbopnofmuvYJSgDFaUhearcfFLv3xUBvfiW5oi2NQVy5YN3cmd99ESyDUoA6wxtfYmt1iTC8DZnm?cluster=devnet) |
| CLOSE verifier buffer (rent back) | [`3UjBjqJt…coLyHL`](https://explorer.solana.com/tx/3UjBjqJt4s9EmaFK42TF4hxzgzjWCnsrtPAFuhr4xf44NgNedNmGH6WXxTTeHcraCyM6dix4HgrEiKfadpcoLyHL?cluster=devnet) |
| SettleBatch entries [0, 1, 2, 3] | [`31DCdXPz…GYfbeY`](https://explorer.solana.com/tx/31DCdXPz2PAMpCiKckBottJE9C73vSZre2pTCGknyXGHgCZPtPF3BTj5jL6tQSecLuePtDGHqngvr2kANDGYfbeY?cluster=devnet) |
| SettleBatch entries [4, 5] | [`ufNhyeXT…K3FVj4`](https://explorer.solana.com/tx/ufNhyeXTmi1SpNTZYGdEynG6Xfpm4mvXLM2LVV6fLYKEeRS4dtYugafGrJAAUj5itCW5wuB8f49rZdFuHK3FVj4?cluster=devnet) |

### Payments in the batch

| # | destination | amount |
|---|---|---|
| 0 | [`6AueupGDCYFdJwuR3kVuQHxuXKRbApTSmttQ1QcznxnA`](https://explorer.solana.com/address/6AueupGDCYFdJwuR3kVuQHxuXKRbApTSmttQ1QcznxnA?cluster=devnet) | 200000 |
| 1 | [`FYHwo4HLXhbA37jvGWFq8xog6gFeGvdABbXcxTgjGSzD`](https://explorer.solana.com/address/FYHwo4HLXhbA37jvGWFq8xog6gFeGvdABbXcxTgjGSzD?cluster=devnet) | 100000 |
| 2 | [`HBvey7H3szbGF87qhrnCq7og5rQ2eqduTYK89Wm8Sid5`](https://explorer.solana.com/address/HBvey7H3szbGF87qhrnCq7og5rQ2eqduTYK89Wm8Sid5?cluster=devnet) | 150000 |
| 3 | [`7bL5Kz5KHibuWdu1jdKdk8frPP4nVmJMCrvnYB3p5xQe`](https://explorer.solana.com/address/7bL5Kz5KHibuWdu1jdKdk8frPP4nVmJMCrvnYB3p5xQe?cluster=devnet) | 50000 |
| 4 | [`FYHwo4HLXhbA37jvGWFq8xog6gFeGvdABbXcxTgjGSzD`](https://explorer.solana.com/address/FYHwo4HLXhbA37jvGWFq8xog6gFeGvdABbXcxTgjGSzD?cluster=devnet) | 25000 |
| 5 | [`6KRWEDziBbTWriv1MRuMBVMTD185wYhSpyBsLRWL83J2`](https://explorer.solana.com/address/6KRWEDziBbTWriv1MRuMBVMTD185wYhSpyBsLRWL83J2?cluster=devnet) | 430300 |
