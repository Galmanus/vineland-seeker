# Route A: sequencer, pre-confirmations, one proof per batch

Code: `client/src/bin/sequencer.rs` (the service), `client/src/arch/batch.rs`
(batch tree, instructions, the intent and pre-confirmation digests),
`client/src/arch/relay.rs` (the staged-verifier relayer loop),
`programs/vineland-pq` (`OpenBatch`, `SettleBatch`). Devnet run:
[`ROUTE_A_RUN.md`](ROUTE_A_RUN.md).

```
agent ──intent (ed25519-signed)──▶ sequencer (process on the box)
      ◀─pre-confirmation─────────  Falcon-512 signature over (batch, position, leaf)   ~0.4 ms
                                    ...more intents...
close ─────────────────────────▶  1. Merkle root of the payments (+ change)
                                      Falcon-signed, verified ON CHAIN by OpenBatch,
                                      which creates the batch escrow (PDA token account)
                                   2. ONE riverrun STARK proof of the funding note,
                                      bound to (escrow, sequencer fee account, fee)
                                   3. staged verifier: ~213 transactions, once per batch
                                   4. pool withdraw_relayed pays the escrow
                                   5. SettleBatch pays each entry by Merkle path
```

## What is real

- The sequencer is a separate HTTP service (`tiny_http`), started as its own
  process. It validates each intent (agent signature, nonce, remaining
  balance) and answers with a Falcon-512 pre-confirmation in well under a
  millisecond of its own time.
- The batch root is fixed on chain, under the sequencer's Falcon signature
  verified in-program, before the proof is made; the proof's recipient
  binding is the escrow, so the single proof pays exactly that list.
  `SettleBatch` is permissionless, checks each entry's path against the
  root, and a bitmap stops double payment; the total cannot exceed the
  signed total.
- Payment destinations can be ML-KEM stealth vaults; their funding then
  comes from the pool, not from the payer.
- A pre-confirmation that is not in the settled root is provable
  equivocation: the agent holds a Falcon signature over (batch, position,
  leaf) and the chain holds the Falcon-signed root.

## What is not (stated plainly)

- **No recursion or aggregation.** riverrun proves one note's membership
  per proof, and mirror-pool has no recursive or aggregating prover. So a
  batch is funded by ONE note: many payments from one payer share one
  verification (the cost the architecture wants to amortise: ~213
  transactions and ~1.4 SOL of rent float per batch instead of per payment),
  but payments from N payers need N proofs. A batch proof over many notes
  needs a new circuit (or a recursive STARK) in mirror-pool.
- **Custody.** The payer hands the sequencer its note secret; until
  settlement the sequencer can spend that note. The architecture sketch
  puts the sequencer in a TEE; this one is a plain process on the box.
- **Privacy of the batch.** The escrow's payouts (destinations, amounts)
  are public account activity. What stays private is the link between the
  depositor and the payouts (the pool's anonymity set). Using stealth vaults
  as destinations hides who receives.
- The batch interval is "on close" (the agent or an operator calls
  `/close`); a 12-15 minute timer is a configuration of the same call.
