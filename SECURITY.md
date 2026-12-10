# Security: threat model and audit

This is an honest account of what Vineland for Seeker protects, what it does
not, and what an attacker can do today. It covers the code in this repository
on Solana **devnet** (Fast, Private, Agent allowance) and the mainnet Any-token
route. Nothing here has had an external audit.

Report a vulnerability privately to the address in [`LICENSE`](LICENSE).

## What is protected, and against whom

| Asset | Protected against | By |
|---|---|---|
| Money in a Fast vault | The relayer, anyone who relays, a quantum computer | A Falcon-512 signature over (program, vault, nonce, destination, amount), verified in `vineland-pq`; the key never leaves the phone |
| Money in the private pool | The relayer redirecting a payout; double spends | The STARK binds recipient, relayer account and relayer fee; a nullifier PDA per note |
| Who paid whom (Private) | Chain observers | A note is spent by a proof over a root covering at least `k_min` deposits; the payer never signs the payout |
| An agent's spending | The agent itself | `session_spend`: cap per window, one allowed shop, expiry, Falcon-signed revoke, all enforced on chain |
| The customer, at the till | An overpriced charge | The phone re-prices every charge against its own CoinGecko table before any signature |
| Secrets on the phone | Backups, other apps, cloud sync | AES-256-GCM under per-file Android Keystore keys in `noBackupFilesDir`; `allowBackup=false` |
| The CoinGecko key | Users and the APK | It exists only on the relayer host, sent to CoinGecko on stdin |

**What is post-quantum, exactly.** Fast-vault spends, agent grants and revokes
(Falcon-512) and the Private proofs (hash-based STARK, no elliptic curve).
**Not** post-quantum: the connected wallet's ed25519 key (Shield deposits and
Any-token swaps are signed by it), the agent's own ed25519 key, the relayer's
fee-paying key, and Solana's transaction layer itself.

## Trust assumptions

1. **The program upgrade keys.** All three programs are upgradeable on devnet,
   each by one key: `vineland-pq` by `BwHtGQCu…`, the value pool and the
   verifier by `F9neSDGm…` (read with `solana program show -u devnet` on 10 Dec).
   Whoever holds them can replace the code and take every vault and the pool.
   This is the largest risk in the system and the first thing to change
   before mainnet (a multisig with a timelock, or immutable programs).
2. **The pool authority** publishes the sanctions list and fixed the treasury
   and fee table at `initialize`. It cannot move notes.
3. **The relayer** pays fees and sees metadata (IP address, timing, which
   vault and which wallet ask for starter funds together). It cannot move a
   vault's tokens or change a Private payout. It names its own fee; the app
   refuses more than 1 USDC per payment.
4. **CoinGecko and the relayer's copy of its prices.** The table is not
   signed. A relayer that lies about prices can make a merchant's charge look
   fair at up to the lie; the 1% check protects against the merchant, not
   against a relayer colluding with one.
5. **Jupiter (Any token).** The app checks the quote against CoinGecko and
   dry-runs the transaction, but does not decode its instructions; the
   wallet's own preview is the last check.
6. **The STARK parameters.** 12 queries at blowup 2^7 with 8 bits of query
   proof of work: about 47 bits of *proven* soundness (Johnson bound), 92 under
   the capacity conjecture. Enough for a devnet demo, not for mainnet value.

## THREATS

L = likelihood, S = severity (1 to 5), rank = L × S. Status as of this commit.

| # | Vector | STRIDE | CIA | L | S | Rank | Status |
|---|---|---|---|---|---|---|---|
| 1 | **ADMIN**: a single upgrade key per program replaces the code and drains vaults and pool | E | I | 2 | 5 | 10 | Open (devnet) |
| 2 | **PARAM**: STARK proven soundness about 47 bits (queries 12, blowup 2^7, PoW 8/0) | S | I | 2 | 5 | 10 | Open |
| 3 | **APP-NAME**: a hand-made charge (sticker tag, link) shows a familiar shop name while paying the attacker's address | S | I | 3 | 4 | 12 | **Fixed** 7a862f7: the address is always shown, a name is marked "not verified" |
| 4 | **APP-CHANGE**: a relayer error or a payment stale past 15 min makes the phone drop the change note's secret, while the relayer can still settle | D | A | 3 | 4 | 12 | Open: keep change secrets in an orphan state until the root leaves the ring |
| 5 | **RELAY-REVOKE**: an allowed shop exhausts the relayer's agent budget with `/agent/pay`, so the owner's revoke is refused for the hour | D | A | 3 | 4 | 12 | **Fixed** 6e86ae4: revoke is never budgeted |
| 6 | **RELAY-PANIC**: an RPC error panics a job while it holds the payment lock; every later Private payment fails until restart | D | A | 3 | 4 | 12 | **Fixed** 6e86ae4: panics become error replies, locks survive them |
| 7 | **VP-FEE**: a note owner names their own account as "relayer" with `relayer_fee = v_pub`, skipping the treasury fee and the minimum | T | I | 4 | 3 | 12 | Open (program): charge the fee on `v_pub`, require `relayer_fee + fee <= v_pub` |
| 8 | **RELAY-CAPS**: every relayer cap is global (starter 15/day, opens 30/h, agent 120/h): one client can use them up | D | A | 4 | 3 | 12 | Open: per-address caps behind nginx |
| 9 | **APP-PAID**: a failed balance read was taken as zero, so a merchant holding USDC saw "Paid" with nothing paid | S | I | 2 | 4 | 8 | **Fixed** 7a862f7 |
| 10 | **VP-TREAS**: every settlement requires the treasury token account; whoever controls it can close it and halt settlements | D | A | 2 | 4 | 8 | Open (program): accrue fees on the pool, sweep separately |
| 11 | **PQ-OPEN**: the vault address depends on `vault_id` only, so a vault id can be squatted with another key's commitment | S | I | 2 | 4 | 8 | Open (program): derive the vault from `[vault_id, auth]` |
| 12 | **RELAY-RENT**: Fast spends of 1 base unit to fresh addresses make the relayer pay a token account's rent each | D | A | 3 | 3 | 9 | **Fixed** 6e86ae4: hourly budget for accounts it creates |
| 13 | **RELAY-SOL**: within the caps, vault opens and grants cost the relayer rent that is never returned | D | A | 3 | 3 | 9 | Open: close instructions that refund rent; a SOL floor |
| 14 | **ROOT**: 128 deposits during an in-flight payment evict its root (`ROOT_HISTORY = 128`); the payer re-proves | D | A | 3 | 2 | 6 | Open: a PDA per root |
| 15 | **CG-QUOTA**: unpriced mints are not cached, so `/tokens` can burn the CoinGecko quota | D | A | 4 | 2 | 8 | Open: negative cache, a global call budget |
| 16 | **APP-JUP**: the Any-token transaction is not decoded; a compromised Jupiter API could add an approval the dry run does not show | E | I | 1 | 5 | 5 | Open: allowlist programs, reject Approve/SetAuthority |
| 17 | **APP-RELAY-FEE**: the relayer named any fee for Move to Fast and the proof bound it | T | I | 2 | 5 | 10 | **Fixed** 7a862f7: at most 1 USDC |
| 18 | **APP-NONCE**: the phone signs the nonce the relayer reports; a lying relayer can hold one signature and get a second | T | I | 1 | 3 | 3 | Open: read the vault from RPC on the phone |
| 19 | **APP-FSYNC**: a power cut right after a write could leave a sealed file truncated (key or notes unreadable) | D | A | 1 | 5 | 5 | **Fixed** 7a862f7: fsync before rename |
| 20 | **PRIV-LINK**: the starter request carries the wallet and the Fast vault together, so the relayer can link them | I | C | 5 | 2 | 10 | Open: separate requests |
| 21 | **PQ-SESS**: a re-grant resets what the agent spent this window | E | I | 2 | 2 | 4 | Open: carry the window over |
| 22 | **PQ-XCLUSTER**: grant digests carry no cluster tag; one identity reused on two clusters could replay a grant | S | I | 2 | 3 | 6 | Open |
| 23 | **APP-SCREEN**: balances are hidden from screenshots only while revealed on Home | I | C | 2 | 1 | 2 | Open |
| 24 | **APP-JNI**: secrets cross JNI as Java Strings, which cannot be wiped | I | C | 1 | 2 | 2 | Open |

Deeper STARK items (proof malleability with zero commit PoW, the FRI salt
stream shared between trees, the transcript not absorbing λ, Plonky3 0.6.2
drift) are tracked from earlier rounds; none is a known attack on the
production relations.

## Solana battery

- **Reentrancy.** N/A in the Solana sense (no callback into the program
  mid-CPI). Effects before interactions anyway: the Falcon nonce is bumped
  before the token transfer; the pool decrements escrow with `checked_sub`
  before paying out; the nullifier PDA is created in the same instruction.
- **Authorization scope.** Every Falcon digest is domain-separated
  (`vineland/pq/…/v1`) and binds program, vault, nonce and the operation's
  arguments; a signature for one spend cannot authorize another, a grant or a
  revoke. The pool binds recipient, relayer account and fee into the proof.
- **Integer overflow.** Value paths use `checked_add`/`checked_sub`; fees in
  u128 with bps ≤ 1000; values below 2^48. Neither program sets
  `overflow-checks`, so an unchecked operator would wrap: the remaining ones
  (nonce bump, batch count, leaf index + 1) cannot realistically reach the limit.
- **Account substitution.** PDAs are recomputed from stored bumps; owners and
  discriminators checked; the token program pinned to SPL Token; the session
  bound to its vault and agent; the shop's token account must hold the vault's
  mint and belong to an allowed provider.
- **Admin key exposure.** See ADMIN. No key is in this repository; the relayer
  host never holds the pool authority's or the upgrade keys.

## RESIDUAL RISK

After the fixes above, the system is fit for a devnet demo and not for real
money. Before mainnet: move upgrade authority to a multisig with a timelock
(or freeze the programs), raise the STARK parameters to at least 100 proven
bits, fix VP-FEE, VP-TREAS, PQ-OPEN and APP-CHANGE, give the relayer
per-client caps, and get an external audit. The relayer's fixes in 6e86ae4 take
effect when it is redeployed.

## FALSIFIABLE RISK STATEMENT

If the upgrade keys `F9neSDGm…` and `BwHtGQCu…` stay single keys, their
compromise drains 100% of every Fast vault and the pool escrow in one upgrade
plus one transaction per account, with probability about 1 given the leak.
VP-FEE is falsified if `settle_transfer` with `relayer_fee = v_pub` and the
owner's own token account as `relayer_token` charges a treasury fee; today it
charges 0 (`programs/vineland-value-pool/src/lib.rs:305-308`, and the "relayer
only" case in `tests/value_pool.rs`).

## How this was done

Three independent reviews on 10 Dec (programs, relayer, app and core), each
finding checked against the code before it was listed here; earlier rounds on
the STARK verifier and pool. Code reading and the LiteSVM suite
(`cargo test --release` in `programs/vineland-value-pool`), not fuzzing or
formal proof.
