# Vineland

<img src="docs/img/hero.jpg" alt="Vineland: tap to pay, privately. With keys a quantum computer can't forge." width="100%" />

### Tap to pay, privately. With keys a quantum computer can't forge.

A shop charges in its own currency. Your Seeker taps its phone, checks the
price against CoinGecko, and pays in USDC on Solana: **Fast**, in one
transaction signed with a post-quantum key that never leaves the phone, or
**Private**, with a proof made on the phone so nobody can tell which deposit
paid. You can also hand an **AI agent** an allowance the chain enforces, and on
mainnet pay with **any token** you hold.

On 9 December the Solana Foundation formed a
[Post-Quantum Working Group](https://genfinity.io/2026/12/09/solana-post-quantum-working-group-62-members-march-2027/)
(Solana Mobile, Circle, Phantom, Solflare among its members) and set out a
roadmap for post-quantum keys on mainnet. Vineland already pays with one, from
a phone, today, on devnet.

**[Download the APK](../../releases/latest)** (Android 13+, arm64 and
x86_64) · **[Watch the demo video](https://youtu.be/ZrqYQ9bHdfc)** · Built for the CoinGecko Long Tail Seeker track

<p>
<img src="docs/img/screens/1-home.jpg" alt="Home: private balance hidden, Fast vault, CoinGecko price" width="24%" />
<img src="docs/img/screens/2-charge.jpg" alt="Charge R$25 priced at CoinGecko's rate" width="24%" />
<img src="docs/img/screens/3-pay.jpg" alt="Pay: checked on this phone, Fast, Private or any token" width="24%" />
<img src="docs/img/screens/4-paid-privately.jpg" alt="Paid privately, verified on Solana" width="24%" />
</p>

## What you can do with it

| You | What happens |
|---|---|
| **Charge** R$ 45,00 | Your phone prices it at CoinGecko's USDC rate and becomes an NFC tag holding the charge |
| **Tap to pay** | The customer's phone reads the tag, re-prices it with its own CoinGecko table, and refuses an overquote, a stale price or a USDC off its peg before anything is signed |
| Pay **Fast** | One transaction, signed with Falcon-512 on the phone and verified inside a Solana program. The relayer pays the fee and can't change where the money goes |
| Pay **Private** | A STARK made on the phone spends a hidden note; the chain verifies it; the payer is one of every deposit in the pool |
| **Let an AI agent pay** | Sign a daily cap (in your currency), the one shop it may pay and an expiry. The agent pays on its own key; over the cap, to another shop, late or after you revoke, the chain says no |
| Pay with **any token** (mainnet, not yet settled end to end) | Jupiter swaps it to USDC for the shop. CoinGecko referees the price and scans the token first; a honeypot is never offered |

## Why it belongs on a phone

- **The tap is the checkout.** The merchant's phone is the terminal (NFC host
  card emulation); the customer's phone is the card. No QR app, no reader.
- **The keys live in the phone.** The Falcon key and the note secrets are
  sealed under the Android Keystore and never enter a wallet or a server.
- **The proof is made in your hand.** The prover is Rust on the phone; the
  relayer only ever sees a proof it cannot redirect.
- **The wallet is a Seeker's.** Seeker Connect and the Seed Vault sign the
  deposit; a Seeker Genesis Token marks a shop as Seeker-verified.

## Try it in two minutes

1. Install the APK and connect a wallet (the Seeker's own, or any Mobile
   Wallet Adapter wallet). Everything below runs on **devnet**.
2. On an empty wallet, tap **Get test funds**: SOL for fees, USDC in the
   wallet and a little USDC in your Fast vault, once. If they run out, the
   app points to faucet.solana.com and faucet.circle.com.
3. **Pay** right away from Fast, to any address.
4. Tap **Fast vault**, then *Let an AI agent pay*. Sign an allowance, have the
   demo agent pay 1.00 USDC, then try past the cap and watch the chain refuse.
5. **Shield** USDC into the pool, then pay **Private**, or move a note to Fast.
6. With two phones: **Charge** on one, **Tap to pay** on the other. With one:
   Charge, *Share charge link*, copy it, *Tap to pay*, *Paste a charge link*.

## What is new since 1 December

Vineland's protocol (the private pool, the STARK verifier on Solana, Falcon
vaults) predates the hackathon; see [`docs/PROTOCOL.md`](docs/PROTOCOL.md).
Built from 1 December, for this track:

- **The Seeker app**, from the official template up: Seeker Connect, the
  noir design, Home with both balances, actions and activity.
- **Tap to pay by NFC**: the merchant's phone as an NFC Forum Type 4 tag; a
  charge can also travel as a link.
- **CoinGecko at the core of every charge** (below).
- **Fast** from the phone: a Falcon-512 vault per phone, opened and paid for
  by the relayer, so the connected wallet is never next to it.
- **Private** from the phone: hidden-amount notes (1-in-2-out) proved on the
  phone in Rust, verified on chain in stages, settled by a relayer bound by
  the proof; a new value pool program with screening at deposit, fee tiers
  and a minimum.
- **Move to Fast**, **Send to my wallet**: between the two balances and back.
- **Agent allowance**: Falcon-signed sessions with on-chain rules.
- **Any token (mainnet)** with **scan before you pay**. Status: the picker,
  quote and checks run on a Seeker; in our tests Solflare's own transaction
  scanner refused to show the swap ("server error"), so no Any-token payment
  has landed yet; other wallets are untested.
- **Seeker-verified shop**: Seeker Genesis Token detection.
- **Starter funds** so a judge's empty wallet can pay in seconds.
- **A security review** of all of the above, with fixes ([`SECURITY.md`](SECURITY.md)).

## How CoinGecko is used

The relayer proxies CoinGecko; the API key stays on the relayer host and is
never in the APK. Every price on screen says "Price data by CoinGecko".

1. **Pricing a charge.** `GET /api/v3/simple/price?ids=usd-coin&vs_currencies=…`
   for a fixed basket of 12 currencies, cached 60 s. The merchant types local
   currency; the app asks for the USDC equivalent, rounded up.
2. **Checking a charge.** The customer's phone re-prices it with its own copy
   of the table and refuses, before any signature, a charge more than 1% above
   it, a table older than 10 minutes, or USDC off its peg (±0.5% passes, up to
   ±2% warns, beyond that nothing is paid).
3. **Showing value.** Balances in the local currency (from the SIM's country).
4. **Privacy of the lookup.** Every phone downloads the whole basket, so the
   relayer never learns which currency a phone is about to pay in.
5. **Referee for Any token.** `/onchain/networks/solana/tokens/multi/{mints}?include=top_pools`
   for price and deepest pool; the phone asks for its holdings mixed with
   popular mints as decoys. A swap is refused if it costs more than 3% over
   CoinGecko, takes more than 1% of the deepest pool, pays the shop less than
   the charge, or exceeds 25 USDC; then it is dry-run on mainnet.
6. **Scan before you pay.** `/onchain/networks/solana/tokens/{mint}/info`
   (cached 6 h): trust score, top-10 holder share, mint and freeze authority,
   honeypot flag, in the same reply as the price.
7. **Agent caps** are typed in local currency and signed in USDC at
   CoinGecko's rate.

## How Solana Mobile is used

- The official `solana-mobile` Kotlin Compose template; **Seeker Connect**
  (Mobile Wallet Adapter) on devnet for Shield, and a second client on
  `solana:mainnet` with its own authorization for Any token.
- The **Seed Vault** signs Shield deposits; payments never open the wallet.
- **NFC** host card emulation: the merchant's Seeker is the tag.
- **Seeker Genesis Token**: a port of `@solana-mobile/skr-genesis-token`
  (Token-2022 group member and metadata pointer both the SGT group) read on
  mainnet. A shop holding one is shown as Seeker-verified; the wallet menu
  shows your Genesis number. **SKR** is payable like any token CoinGecko
  prices.
- **Toward the dApp Store**: a signed, non-debuggable release APK, with its
  signing key kept outside the repository.

## How it works

```mermaid
flowchart LR
  subgraph Seeker
    App[App] --> Core[Rust core<br/>Falcon-512 + STARK prover]
    App -- MWA --> Wallet[Seed Vault]
  end
  App -- charge over NFC --> Shop[Shop's Seeker]
  App --> Relayer[Relayer<br/>fees + CoinGecko proxy]
  Relayer --> PQ[vineland-pq<br/>Falcon vaults, agent rules]
  Relayer --> Verifier[STARK verifier] --> Pool[Private pool]
  Wallet -- Shield --> Pool
  Agent[AI agent] -- pays within rules --> PQ
```

| Piece | Holds | Can't |
|---|---|---|
| The phone | The Falcon key, the note secrets | Be bypassed: nothing moves without its signature or proof |
| The relayer | A fee-paying devnet key, the CoinGecko key | Move a vault's money or change a private payout |
| The programs | The vaults, the pool, the nullifiers | Trust anyone off chain for a spend |

Full walk-through, every flow and a map of every file:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Security, honestly

Read [`SECURITY.md`](SECURITY.md): the threat model, 24 ranked threats and
their status. In short:

- **Post-quantum:** Fast spends, agent grants and revokes (Falcon-512, verified
  on chain), and the Private proofs (hash-based). **Not** post-quantum: the
  wallet's ed25519 key (deposits, swaps), the agent's own key, Solana's
  transaction layer.
- **Fixed in this release** after the review: the pay screen always shows the
  address being paid; a relayer can no longer name any fee; revoking an agent
  can't be rate-limited away; a failed balance read can't fake *Paid*; sealed
  files are synced before they replace the old ones.
- **Open, and why it is devnet:** each program can be upgraded by a single
  key; the STARK parameters give about 47 proven bits; a few program-level
  fixes need a redeploy. No external audit yet.

## Devnet addresses

| What | Address |
|---|---|
| Fast vaults and agent rules (`vineland-pq`) | `J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6` |
| Value pool program | `Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE` |
| Pool | `e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb` |
| STARK verifier | `8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo` |
| USDC (Circle devnet) | `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU` |

Public relayer: `https://187-41-104-93.sslip.io` (the app's default), under
systemd as its own user, behind nginx with TLS and a per-address rate limit.

## Build and test

```sh
# the app
cd apps/vineland
./build-core.sh                      # the Rust core for arm64 and x86_64 (needs the NDK)
./gradlew assembleDebug testDebugUnitTest
./gradlew assembleRelease -Pvineland.keystore=<keystore.properties>

# the programs, the relayer's logic and the CoinGecko parsers, in LiteSVM
cd programs/vineland-value-pool && cargo test --release

# the phone's Rust core
cd mobile/vineland-core && cargo test --release --lib
```

The app has no secrets and no `.env`: its one setting is the relayer URL
(`-Pvineland.relayer=`). The relayer's settings are in
[`.env.example`](.env.example).

## Repository

| Path | What |
|---|---|
| `apps/vineland` | The Seeker app (Kotlin, Jetpack Compose) |
| `mobile/vineland-core` | The Rust core over JNI: Falcon-512, proofs, charges |
| `programs/vineland-pq` | Fast vaults and agent sessions, Falcon-512 verified on chain |
| `programs/vineland-value-pool` | The private pool, its tests and the relayer (`examples/relayer.rs`) |
| `vendor/riverrun` | riverrun's Circle-STARK over M31 and its staged on-chain verifier |
| `docs/` | Architecture, the protocol underneath, earlier devnet runs |

## License

Business Source License 1.1 ([`LICENSE`](LICENSE)). riverrun's MIT parts keep
their license ([`NOTICE`](NOTICE)).
