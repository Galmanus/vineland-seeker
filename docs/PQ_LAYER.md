# Post-quantum layer on chain (`programs/vineland-pq`)

Devnet program: [`J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6`](https://explorer.solana.com/address/J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6?cluster=devnet).
Every devnet signature from the run is in [`PQ_DEVNET_RUN.md`](PQ_DEVNET_RUN.md).

## 1. Falcon-512 verified inside a Solana program

Solana has no Falcon syscall or precompile. The proposals for one
(SIMD-0416, renumbered SIMD-0461) were closed unmerged, so the verifier is
ordinary SBF code in this program: `src/falcon.rs`.

- It is FN-DSA / Falcon-512 (logn 9) verification exactly as in Thomas
  Pornin's `fn-dsa` reference crate (the arithmetic, codecs and SHAKE256 come
  from `fn-dsa-comm`), re-assembled over heap buffers because the crate's own
  verifier keeps ~4 KB of polynomials on the stack, more than an SBF frame.
  A native test checks it against the reference verifier on fresh keys,
  tampered signatures, other keys and other contexts.
- Cost: one verification is ~490k compute units (devnet: 494,927 to 502,851
  per transaction, including the rest of the instruction). That fits in one
  transaction (1.4M CU limit), so no staging buffer is needed. Size is the
  constraint that forces a split: key (897 B) + signature (666 B) do not fit
  in one 1232-byte packet, so the key is registered once (`RegisterKey`,
  ~126k CU: decoded on chain into `h` and `SHAKE256(pk)`, stored in a PDA
  keyed by `SHA256(pk)`), and each authorisation carries only the signature.
- Every Falcon-signed message is `SHA256(domain || program id || vault ||
  vault nonce || arguments)` with FN-DSA context `vineland-pq/v1`, so a
  signature does not replay across actions, vaults, deployments or time
  (the nonce advances on every authorised action).

**What it authorises.** A *vault*: a PDA token account whose only spend path
is a Falcon signature. The vault stores
`auth = SHA256("vineland/pq/auth/v1" || salt || SHA256(falcon_pk))`.
`Spend` checks the registered key against `auth`, verifies the signature
over (nonce, destination, amount) and moves the tokens. Any fee payer can
submit the spend (gas abstraction): the authority is the Falcon signature,
not the Solana signer. A Route B payout lands in a vault by binding the
vault's token account into the proof (see Route A / batches below).

**Honest scope.** Falcon gates the vault the shielded note is paid into,
not the note inside the pool: the note's spend condition is fixed by the
riverrun STARK circuit (knowledge of the note secret), and adding a Falcon key
to the leaf needs a circuit change in mirror-pool, which this branch does not
make. The custody after the exit is post-quantum; the STARK statement itself
is hash-based (Poseidon2), so it is not broken by Shor either.

## 2. ML-KEM-768 stealth vaults

Recipient meta-address: an ML-KEM-768 encapsulation key (1184 B) and the
hash of a registered Falcon-512 key.

1. The sender encapsulates to the recipient: `(ct, ss)`. From `ss` it derives
   `vault_id` and `salt`, opens the vault with
   `auth = commit(salt, recipient_falcon_pk_hash)` and writes `ct` into the
   vault account (OpenVault + one Announce: 1088 B does not fit in one packet
   next to six accounts; only the creator may write it, and only up to one
   ciphertext).
2. The recipient scans the program's vaults (`getProgramAccounts`, size
   filter), decapsulates each ciphertext, re-derives `vault_id` and keeps the
   ones whose address matches.
3. Only the recipient can spend: the sender knows `ss` and therefore the
   salt, but the vault requires a signature from the recipient's Falcon key.
   On devnet the sender's attempt is refused with `AuthMismatch`.

**Limits.** Two payments to one recipient produce unrelated vault addresses
and ciphertexts. But spending reveals `SHA256(falcon_pk)` (the key account),
so two *spends* by the same recipient are linkable to each other; a recipient
who cares rotates the Falcon key in their meta-address, or sweeps into the
shielded pool. In `pq_run` the sender funds the vault with a plain SPL
transfer, which links sender and vault; the private path is a pool payout to
the vault's token account (Route A below).

## 3. Agent session keys, enforced on chain

`GrantSession` is Falcon-signed by the vault owner and verified on chain. It
stores, per (vault, agent): cap per window, window length, expiry and up to
four provider wallets. `SessionSpend` needs only the agent's ordinary Solana
signature (cheap: ~6.6k CU) and the program enforces:

- the destination is a token account of the vault's mint owned by an
  allowlisted provider (`ProviderNotAllowed` otherwise);
- spent-in-window + amount <= cap, with a new window once the current one has
  elapsed (`OverCap`);
- now < expiry (`SessionExpired`), and not revoked (`SessionRevoked`;
  `RevokeSession` is Falcon-signed too).

Devnet run: grant 20 per hour to one provider; 15 allowed, 6 more refused
(21 > 20), a non-allowlisted account refused, 5 allowed (at cap), revoke,
then refused.

**Limit.** The rules are enforced by the program, not inside a ZK circuit
as the architecture sketch has it; the session (rules, spent amount,
provider) is public account state.

## Tests

- `programs/vineland-pq`: `cargo test --release` (verifier vs reference).
- `client/tests/pq_vault.rs` (LiteSVM, the built .so, real SPL Token):
  Falcon spend, replay, tampered amount, swapped destination, other key,
  corrupted signature, direct transfer; stealth scan/spend and the sender's
  refusal; session cap/window/allowlist/expiry/impersonation/revocation.
  `(cd programs/vineland-pq && cargo-build-sbf --arch v0) && cd client && cargo test --release --test pq_vault`
