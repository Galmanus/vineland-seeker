# Architecture

Vineland for Seeker has four parts. Each holds a different secret, and none can
act alone for another:

| Part | Where it runs | Holds | Can never do |
|---|---|---|---|
| **The app** (`apps/vineland`) | The phone | The Falcon-512 key of the Fast vault; the note secrets | Nothing on chain without a signature or proof it makes itself |
| **The Rust core** (`mobile/vineland-core`) | The phone, over JNI | Nothing at rest (the app passes secrets in per call) | Network I/O: it builds, proves and signs, the app sends |
| **The relayer** (`programs/vineland-value-pool/examples/relayer.rs`) | A server | A fee-paying devnet key; the CoinGecko API key; the demo agent's key | Move a vault's tokens without the phone's Falcon signature; redirect a private payment the proof binds |
| **The programs** (`programs/vineland-pq`, `programs/vineland-value-pool`, the riverrun verifier) | Solana | The vaults, the pool, the nullifiers | Trust any off-chain party for a spend |

The connected wallet (Seeker Connect / Mobile Wallet Adapter, the Seed Vault on
a Seeker) signs only two things: Shield deposits and Any-token swaps on mainnet.

```mermaid
flowchart LR
  subgraph Phone
    UI[Compose UI] --> Core[vineland-core<br/>Falcon-512, STARK prover]
    UI --> Store[(Sealed files<br/>AES-GCM, Android Keystore)]
    UI -- MWA --> Wallet[Wallet / Seed Vault]
  end
  UI -- HTTPS --> Relayer
  Relayer -- simple/price, onchain API --> CG[CoinGecko]
  Relayer -- fee-paid txs --> PQ[vineland-pq<br/>Falcon vaults, agent sessions]
  Relayer -- staged proof txs --> V[riverrun M31 verifier]
  V --> Pool[vineland-value-pool]
  Wallet -- Shield deposit --> Pool
  Wallet -- Any token swap --> Jup[Jupiter, mainnet]
  Agent[AI agent key] -- session_spend --> PQ
  UI -- read-only RPC --> RPC[Solana RPC<br/>devnet + mainnet]
```

## Flows

**Charge.** The merchant types an amount in local currency. The app converts it
at CoinGecko's rate (`GET /prices`, a fixed basket so the relayer cannot tell
which currency) and serves `vineland:charge?v=1&to=&fiat=&cur=&usdc=&ref=&name=`
as an NFC Forum Type 4 tag (`nfc/ChargeTagService.kt`, host card emulation) or
as a link. It watches its USDC balance to turn the screen to *Paid*.

**Check before paying.** The customer's phone parses the charge in Rust
(`charge.rs`) and re-prices it with its own copy of the table: refused if it
asks more than 1% over CoinGecko, if the table is older than 10 minutes, or if
USDC is off its peg. The recipient and amount then come from the charge and
cannot be edited.

**Fast.** One vault per phone on `vineland-pq`. The relayer pays to open it
(`POST /fast/open`); the vault stores a commitment to the phone's Falcon key.
A payment is `spend_message(program, vault, nonce, dest, amount)` signed with
Falcon-512 on the phone and verified in the program (`falcon.rs`, FN-DSA,
logn 9). The relayer submits and pays the fee; it cannot change `dest` or
`amount`, and the nonce makes each signature single-use.

**Private.** Shield: the wallet deposits USDC into the pool with a sanctions
non-membership proof; the leaf is folded into a depth-127 tree on chain. Pay:
the phone reads every leaf, picks a root covering at least `k_min` deposits,
and proves a 1-in-2-out transfer (Circle-STARK over M31, Poseidon2) bound to
`payout_binding(recipient, relayer token, relayer fee)`. The relayer uploads it
to the verifier in stages and calls `settle_transfer`, which spends the
nullifier, appends two leaves and pays out. A relayer that changes the
recipient or its fee breaks the binding.

**Move to Fast.** A Private exit whose recipient is the phone's own Fast vault.

**Agent allowance.** The phone Falcon-signs `grant_message` (agent key, cap per
window, window, expiry, allowed shops). From then the agent pays on its own
ed25519 key with `session_spend`; the program refuses anything over the cap,
to another shop, after expiry or after a Falcon-signed revoke. The cap is typed
in local currency and converted at CoinGecko's rate before signing.

**Any token (mainnet).** The phone reads its own holdings from a public RPC,
asks the relayer to price them mixed with popular mints as decoys, and shows
CoinGecko's token scan per token. A Jupiter quote is refused if it costs more
than 3% over CoinGecko, takes more than 1% of the token's deepest pool, pays the
merchant less than the charge, or exceeds 25 USDC; then it is dry-run on
mainnet before the wallet is asked.

**Seeker Genesis Token.** The phone reads, on mainnet, whether a wallet holds an
SGT (Token-2022, group `GT22s89n…`), and shows a charge from such a wallet as a
Seeker-verified shop.

## Code map

### App (`apps/vineland/app/src/main/java/app/vineland/seeker`)

| File | Responsibility |
|---|---|
| `MainActivity.kt` | The one Activity: NFC reader/tag modes, charge intake (NFC, links, clipboard), wiring of the data layer, the screen state machine |
| `Native.kt` | JNI facade over the Rust core (14 calls, all blocking, run off the main thread) |
| `data/Sealed.kt`, `data/NoteStore.kt` | AES-256-GCM files under per-file Android Keystore keys in `noBackupFilesDir`; notes carry write-ahead statuses |
| `data/FastVault.kt` | The Fast vault: key generation and storage, open, pay, grant, revoke |
| `data/Payer.kt`, `data/Shielder.kt` | Private pay and Shield end to end, with reconciliation against the chain |
| `data/Charge.kt`, `data/Prices.kt` | The charge and the CoinGecko table |
| `data/AnyToken.kt`, `data/TokenPay.kt`, `data/Jupiter.kt`, `data/Mainnet.kt` | Any token: referee checks, decoys, Jupiter, mainnet reads and dry-run |
| `data/SeekerGenesis.kt` | SGT detection (port of `@solana-mobile/skr-genesis-token`) |
| `data/Wallet.kt` | Seeker Connect / MWA: connect, sign Shield, sign mainnet swaps |
| `data/Relayer.kt`, `data/Devnet.kt` | Relayer client; read-only devnet RPC |
| `data/Activity.kt`, `data/Money.kt` | Sealed local activity log; base58 and USDC formatting |
| `nfc/ChargeTagService.kt` | HCE Type 4 tag serving one read-only NDEF charge |
| `ui/*.kt` | Compose screens: Welcome, Home, Pay, Paying, Charge, Tap, Shield, Proving, Agent; the sphere; the noir theme |

### Rust core (`mobile/vineland-core/src`)

| File | Responsibility |
|---|---|
| `lib.rs` | JNI exports; every export catches panics and returns errors as text |
| `fast.rs` | Falcon-512 keygen and signing; the digests and PDAs, mirroring `vineland-pq` |
| `charge.rs` | Charge URI format and the customer-side CoinGecko check |
| `pay.rs` | Private pay: leaves, root, `k_min`, payout binding, proofs |
| `shield.rs` | Shield: unsigned deposit and insert transactions (no I/O, no randomness) |
| `screening.rs` | The sanctions tree and non-membership proofs |
| `solana.rs` | Base58, PDAs, legacy messages (layout pinned by a vector from solana-sdk) |

`fast.rs`, `pay.rs`, `shield.rs`, `screening.rs` and `solana.rs` are compiled
into the program tests too (`#[path]`), so the phone and the chain are checked
against one implementation.

### Programs

`programs/vineland-pq/src/lib.rs` (native, 1-byte tags):

| Tag | Instruction | What it does |
|---|---|---|
| 0 | `REGISTER_KEY` | Decode a Falcon-512 key once; store it under PDA(pk hash) |
| 1 | `OPEN_VAULT` | Vault + token PDAs; stores a commitment to the spending key |
| 2 | `ANNOUNCE` | Rest of an ML-KEM stealth announcement (creator only) |
| 3 | `SPEND` | Transfer on a Falcon signature over (program, vault, nonce, dest, amount) |
| 4 | `GRANT_SESSION` | Falcon-signed agent rules: cap, window, expiry, providers |
| 5 | `SESSION_SPEND` | The agent pays on its own key, inside the rules |
| 6 | `REVOKE_SESSION` | Falcon-signed revoke |
| 7, 8 | `OPEN_BATCH`, `SETTLE_BATCH` | Route A batches (not used by the app) |

`programs/vineland-value-pool/src/lib.rs` (Anchor): `initialize`,
`set_screening`, `deposit`, `insert`, `settle_transfer`. Depth-127 tree,
`ROOT_HISTORY = 128`, values below 2^48, fee tiers fixed at `initialize`.

`vendor/riverrun`: the M31 Circle-STARK (Poseidon2, Plonky3 0.6.2 with four
patches) and its staged on-chain verifier.

### Relayer (`programs/vineland-value-pool/examples/relayer.rs`)

| Route | Purpose |
|---|---|
| `GET /info` | Relayer key, token account, fee |
| `POST /pay`, `GET /job/<id>` | Relay a Private payment; its progress |
| `GET /prices` | CoinGecko USDC price in 12 currencies (cached 60 s) |
| `GET /tokens?mints=…`, `GET /tokens/popular` | CoinGecko on-chain prices + token scan (scans cached 6 h) |
| `POST /fast/open`, `POST /fast/spend`, `GET /fast/vault/<v>` | Fast vaults |
| `POST /fast/grant`, `POST /fast/revoke`, `GET /fast/session/<v>/<agent>` | Agent sessions |
| `GET /agent`, `POST /agent/pay` | The demo agent |
| `POST /starter` | Devnet test funds for an empty wallet, once |

Deployed under systemd as its own user behind nginx with TLS and a per-address
rate limit (`programs/vineland-value-pool/deploy/`).

## Tests

- `programs/vineland-value-pool/tests/value_pool.rs`: the programs as compiled
  `.so` files in LiteSVM: deposits, screening, the tree, settlement, payout
  binding, fee tiers, the app's own Shield and Pay builders, Fast vaults,
  agent sessions (inside and outside the rules), starter funds, CoinGecko
  parsers on real responses. Four tests need the verifier or a validator and
  are `#[ignore]`.
- `mobile/vineland-core`: `cargo test --release --lib`.
- `apps/vineland/app/src/test`: Any-token referee checks, money parsing, SGT
  decoding on a real mainnet mint.
