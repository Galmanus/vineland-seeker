# Vineland for Seeker: tap to pay, privately

A merchant charges in their own currency; the customer's Seeker taps, converts
at the CoinGecko price and pays in USDC, either **Fast** (one transaction,
signed with Falcon, a post-quantum signature) or **Private** (a hash-based
proof made on the phone; nobody can tell which deposit paid). On mainnet a
charge can also be paid with **any token** the wallet holds, swapped to USDC
for the merchant, with CoinGecko as the referee of the price.

Built for the CoinGecko Long Tail Seeker track, on the official
`solana-mobile` Kotlin Compose template (Seeker Connect for the wallet).
Fast and Private run on Solana devnet with Circle's devnet USDC; Any token
runs on mainnet.

**Install:** the signed APK (arm64, Android 13+) is on the
[latest release](../../releases/latest). **Demo video:** VIDEO_LINK.

<p>
  <img src="docs/screenshots/home.png" width="23%" alt="Home: private and Fast balances, actions, activity" />
  <img src="docs/screenshots/pay.png" width="23%" alt="Pay: a charge in local currency, Fast or Private" />
  <img src="docs/screenshots/proving.png" width="23%" alt="A proof made on the phone" />
  <img src="docs/screenshots/agent.png" width="23%" alt="Agent allowance: rules signed with Falcon, enforced on chain" />
</p>

**What is post-quantum, exactly.** The Fast vault's spend signature
(Falcon-512, verified on chain by `vineland-pq`) and the Private proof
(hash-based, Poseidon2 over M31: no elliptic curve) resist a quantum
computer. The wallet's own key is ed25519, which does not: Shielding (the
deposit) and Any token are signed by it.

## What is new since 1 December

- **The Seeker app**, from the template up: Seeker Connect wallet, the
  Vineland noir design, Home with both balances, actions and activity.
- **Tap to pay by NFC.** The merchant's phone becomes an NFC Forum Type 4 tag
  (host card emulation) holding the charge; the customer's phone reads it.
  A charge can also be shared as a link, so one phone is enough to try it.
- **CoinGecko at the core of every charge** (below).
- **Fast**: a Falcon-512 vault per phone on `vineland-pq`, opened and paid for
  by the relayer, so the connected wallet is never next to it. Any amount.
- **Private**: hidden-amount notes (1-in-2-out transfer) proved on the phone
  in Rust (`mobile/vineland-core`), verified on chain step by step, settled by
  a relayer that cannot change the recipient or its fee.
- **Move to Fast**: a Private exit into the Fast vault, so Fast spending
  starts from money whose origin is hidden.
- **Any token (mainnet)**: pay a charge with whatever the wallet holds.
  Jupiter swaps it to USDC for the merchant; before the wallet is asked, the
  phone checks the quote against CoinGecko (below), caps it, and dry-runs it
  on mainnet. Status: the picker, quote and checks run on a Seeker; in our
  tests Solflare's own transaction scanner refused to show the swap for
  signing ("server error"), so no Any token payment has landed yet.
- **Agent allowance**: let an AI agent pay from the Fast vault within rules
  Falcon-signed on the phone: a daily cap (typed in the local currency,
  signed in USDC at CoinGecko's rate), the one shop it may pay, an expiry.
  `vineland-pq` enforces them on every payment the agent makes on its own
  key; over the cap, to another shop, after expiry or after a revoke, the
  chain refuses it. A demo agent on the relayer pays on request, so the
  refusal can be seen.
- **Scan before you pay** (Any token): each token in the picker carries
  CoinGecko's token info in one line (trust score, mint and freeze authority,
  top-10 holder share); a token CoinGecko marks as a honeypot is not offered.
- **Seeker-verified shop**: a charge from a wallet that holds a Seeker
  Genesis Token shows as Seeker-verified to the payer (one token per device:
  a real Seeker behind the charge, not a throwaway key).
- **Send to your wallet**: either balance back to the connected wallet,
  Fast in one transaction or Private out of the pool.
- **Starter funds for judges**: an empty devnet wallet gets SOL for fees and
  12 USDC from the relayer, once, from Home, plus a little USDC in the
  phone's Fast vault in the same transaction, so a first payment takes
  seconds.
- **Value pool program** `vineland-value-pool` with screening at deposit, a
  fee tier table and a minimum on the amount leaving the pool.

## How CoinGecko is used

The relayer proxies `GET /api/v3/simple/price?ids=usd-coin&vs_currencies=…`
for a fixed basket of 12 currencies and caches it for 60 s (`GET /prices`).
The API key stays on the relayer; it is never in the APK.

1. **Pricing a charge.** The merchant types an amount in the local currency;
   the app asks for the USDC equivalent at CoinGecko's rate, rounded up.
2. **Checking a charge.** The customer's phone re-prices the charge with its
   own copy of the table and refuses, before any signature, a charge more than
   1% above it, a table older than 10 minutes, or USDC off its dollar peg
   (±0.5% passes, up to ±2% warns, beyond that nothing is paid).
3. **Showing value.** Home and Pay show USDC in the local currency (picked
   from the SIM's country, never USD). Every price carries
   "Price data by CoinGecko".
4. **Privacy of the lookup.** Every phone downloads the whole basket, so the
   relayer never learns which currency or amount a phone is about to pay.
5. **Referee for Any token.** The relayer proxies CoinGecko's on-chain API
   (`/onchain/networks/solana/tokens/multi/{mints}?include=top_pools`) for
   the price and deepest pool of each token, and the popular pools list. The
   phone reads its holdings from Solana itself and asks for them mixed with
   popular mints as decoys, so the relayer can't tell which tokens it holds.
   A swap is refused before signing if it costs more than 3% over
   CoinGecko's price, takes more than 1% of the token's deepest pool, pays
   the merchant less than the charge, or exceeds 25 USDC.
6. **Scan before you pay.** For every token it prices, the relayer also reads
   `/onchain/networks/solana/tokens/{mint}/info` (cached 6 h) and returns
   the trust score (`gt_score`), the top-10 holder share, mint and freeze
   authority and the honeypot flag in the same reply, so the scan reveals
   nothing the price request didn't. The picker shows them in plain words;
   a honeypot is never offered.
7. **Agent allowance caps.** The person types the agent's daily cap in their
   own currency; it is converted at CoinGecko's rate and signed in USDC.

## How Solana Mobile is used

- The app starts from the official `solana-mobile` Kotlin Compose template
  and connects with **Seeker Connect** (Mobile Wallet Adapter): devnet for
  Shield, a second client on `solana:mainnet` with its own authorization
  cache for Any token.
- The wallet (the **Seed Vault** on a Seeker) signs Shield deposits; the Falcon key and the
  note secrets stay in the app, never in a wallet.
- **NFC** host card emulation turns the merchant's Seeker into a tag; the
  customer's Seeker reads it. Proofs are made on the phone (Rust over JNI).
- **Seeker Genesis Token**: the app reads, on mainnet, whether a wallet holds
  an SGT (a port of `@solana-mobile/skr-genesis-token`: a Token-2022 mint
  whose group member and metadata pointer are the SGT group). A merchant
  holding one is shown to payers as a Seeker-verified shop; the wallet menu
  shows the holder's own Genesis number. **SKR** can be paid with like any
  token CoinGecko prices.

## Devnet addresses

| What | Address |
|---|---|
| Value pool program | `Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE` |
| Pool | `e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb` |
| STARK verifier | `8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo` |
| Fast vaults (`vineland-pq`) | `J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6` |
| USDC (Circle devnet) | `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU` |

## Try it

1. Install the APK on a Seeker and connect a wallet. If it is empty on
   devnet, tap **Get test funds** on Home (SOL for fees, 12 USDC, and a
   little USDC in your Fast vault, once per wallet), or use
   faucet.solana.com and faucet.circle.com.
2. **Pay** right away from Fast, or tap **Fast vault** then *Let an AI agent
   pay* to sign an allowance and watch the chain refuse the agent past it.
3. **Shield** USDC into the pool. Tap **Private balance** for *Move to
   Fast* (a Private exit into your Fast vault) or *Send to my wallet*.
4. **Charge** on one phone, **Tap to pay** on the other: back to back. With
   one phone: Charge, *Share charge link*, copy it, then *Tap to pay*,
   *Paste a charge link*.
5. Confirm Fast or Private. The merchant's screen turns to *Paid*.

## Build

```sh
cd apps/vineland
./build-core.sh                       # the Rust core for arm64 (needs the NDK)
./gradlew assembleDebug -Pvineland.relayer=https://<relayer host>
```

The app has no secrets and no `.env`: its one setting is the relayer URL
above. The relayer is `programs/vineland-value-pool/examples/relayer.rs`;
its settings are in [`.env.example`](.env.example) (the CoinGecko key is
read from a file on the relayer host, never from the repo or the APK).

```sh
cd programs/vineland-value-pool
cargo test --release                  # the programs in LiteSVM, the agent allowance, starter funds, the CoinGecko scan
```

## Repository

| Path | What |
|---|---|
| `apps/vineland` | The Seeker app (Kotlin, Jetpack Compose), on the `solana-mobile` template |
| `mobile/vineland-core` | The Rust core over JNI: proofs, Falcon-512, note secrets |
| `programs/vineland-pq` | Fast vaults: Falcon-512 verified on chain, agent sessions |
| `programs/vineland-value-pool` | The private pool, its tests and the relayer (`examples/relayer.rs`) |
| `vendor/riverrun` | riverrun's Circle-STARK over M31 and its staged on-chain verifier |
| `docs/PROTOCOL.md` | The protocol underneath, as written for IslandHack V5 |

## Relayer

Public devnet relayer: `https://187-41-104-93.sslip.io` (the app's default).
It runs as its own system user under systemd behind nginx with TLS and a
per-address rate limit; the unit and nginx block are in
`programs/vineland-value-pool/deploy/`. Its key pays fees and Fast vault
rent; the pool authority's key is never on that host.

## What is not done

- Devnet only. The STARK verifier and pool have had an internal audit, not an
  external one.
- Starter funds are limited: the relayer holds devnet USDC from Circle's
  faucet. When they run out the app says so and points to the faucets.
- Any token: see its status above.

## License

Business Source License 1.1 ([`LICENSE`](LICENSE)). riverrun's MIT parts
keep their license ([`NOTICE`](NOTICE)).
