# Vineland dual-route architecture

One privacy layer, two ways to settle a payment on Solana. This document separates what runs on chain from what does not.

- **Route B, direct L1.** The payer's own STARK is verified on Solana by the staged riverrun verifier, and the pool pays out from the verified buffer. This runs, end to end, against the real programs.
- **Route A, batched.** A sequencer that pre-confirms and settles many payments under one recursive proof. **Not built.** There is no sequencer and no batch prover in this repository, and the router never picks Route A unless an operator turns it on.

The pool with `withdraw_relayed` is a second devnet deployment, `HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv`, selected by the program feature `relayed-devnet` and the client feature `relayed-pool`. Default builds still target `3W1FD5Q1ELFzVAoJUasSj3aZGmgs4zrRdgfZZV1K5VXi`, which the hosted dashboard uses.

Code: [`client/src/arch/`](../client/src/arch), the pool's `withdraw_relayed` in [`programs/vineland-pool/src/lib.rs`](../programs/vineland-pool/src/lib.rs), the runner [`client/src/bin/route_b_run.rs`](../client/src/bin/route_b_run.rs), and the LiteSVM test [`client/tests/route_b_resume.rs`](../client/tests/route_b_resume.rs).

## Flow (Route B)

```mermaid
flowchart TD
    PAYER["Payer proves locally<br/>riverrun Circle-STARK, recipient-bound"]
    BIND["Bound value = SHA-256(domain, recipient,<br/>relayer fee account, relayer fee)"]
    ROUTER{"Router"}
    PLAN["Route B plan: 213 transactions<br/>create + INIT, 192 WRITEs of 1,015 B,<br/>SEAL, 18 stages, FINALIZE"]
    READ["Relayer reads the buffer account<br/>arch::buffer::progress"]
    SEND["Send only the missing steps<br/>SEAL only after every WRITE is on chain"]
    VER["riverrun verifier (deployed binary)<br/>buffer: proof bytes, stage flags,<br/>query bitmap, FINALIZE"]
    POOL["Pool: withdraw_relayed<br/>recomputes the bound value, checks root,<br/>nullifier, k_min; pays recipient,<br/>treasury and relayer"]
    CLOSE["CLOSE: buffer rent back to relayer"]

    PAYER --> BIND --> ROUTER
    ROUTER -- "Route B" --> PLAN --> READ --> SEND --> VER
    VER -- "next pass" --> READ
    VER -- "finalized" --> POOL --> CLOSE
    ROUTER -. "Route A: not built" .-> NONE["(no sequencer)"]
```

## What each piece does

- **Router** (`arch::router`). One pure function: L1-only payers, amounts at or above a threshold, a disabled Route A, or a down sequencer all go direct. With the default policy every payment goes direct.
- **Route B plan** (`arch::route_b`). The plan the relayer already sent on devnet (`staged_withdraw_txs`), with a typed step per transaction parsed from the upstream labels. An unknown label is an error, not a guess. For production proof sizes it is 213 verification transactions, the number measured on devnet.
- **Resume from chain** (`arch::buffer`). The buffer account is the only state. `progress` reads it and marks each plan step done or not: WRITEs by comparing the account's bytes with the proof chunk, SEAL and FINALIZE by their flags, TRANSCRIPT, QUOTIENT and OOD by the per-slot stage flags, QUERIES by the per-slot bitmap. It refuses a buffer with another authority, kind, recipient, size or slot length. Two things the runs taught:
  - The verifier seals whatever the account holds. A SEAL sent while a WRITE is missing succeeds, then TRANSCRIPT fails and the buffer can never finalize. `Progress::ready_to_seal` guards this, and `progress` returns `SealedOverOtherBytes` for a buffer already in that state (CLOSE it and start over).
  - The per-slot offsets are private in the verifier at the pinned revision, so they are mirrored here. The LiteSVM test checks them against the deployed binary by crashing mid-QUERIES and resuming.
- **Relayer fee bound into the proof** (`arch::fee_binding`, pool `withdraw_relayed`). The verifier binds the proofs to 32 bytes declared at INIT. For a relayed withdrawal those bytes are SHA-256 over a domain, the recipient token account, the relayer's token account and the fee. The pool recomputes that hash from its accounts and the fee argument, so a different fee, fee account or recipient fails with ProofMismatch, and so does the plain `withdraw`. No circuit change was needed. The payout is note minus pool fee minus relayer fee, with checked arithmetic. A fee that leaves nothing fails with `RelayerFeeTooHigh`.
- **Fee quote** (`arch::fees`). Signatures and priority fees per plan, plus the rent float returned by CLOSE.
- **Post-quantum keys** (`arch::pq`). Falcon-512 signing and ML-KEM-768 one-time secrets, off chain only. The one-time payout wallet mixes in a spend seed only the recipient holds, so the payer cannot derive or sign for it. Secrets are zeroized on drop, compared in constant time, and redacted in Debug output. Nothing on chain consumes these yet. Solana has no Falcon syscall: SIMD-0416, renumbered SIMD-0461, was closed unmerged in June 2026.

Removed from the first version because they ran nowhere: the in-memory sequencer, the session-key policy that only that sequencer enforced, the in-memory buffer state machine, and the proof-of-innocence interface.

## What ran

| run | where | result |
|---|---|---|
| `tests/route_b_resume.rs` | LiteSVM, pool built from this branch, verifier binary dumped from devnet | dropped WRITE and mid-QUERIES crash resumed from chain; `withdraw_relayed` refuses higher fee, other fee account, other recipient and plain `withdraw`; pays 955,300 / 25,000 / 19,700; CLOSE refunds the rent |
| `scripts/route_b_local.sh` | local `solana-test-validator`, same two programs at their devnet addresses | 237 transactions in 120 s, 213 of them verification in 107 s over 2 passes (4 WRITEs withheld in pass 1); [`docs/ROUTE_B_RUN.md`](ROUTE_B_RUN.md) |
| `tests/committee_free.rs` | LiteSVM | still passes with the changed pool program (213 transactions, withdraw 36,651 CU) |
| `route_b_run` | **Solana devnet**: pool from this branch deployed at `HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv`, the existing verifier `8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo` | 237 transactions in 756 s, 213 of them verification in 672 s over 2 passes (4 WRITEs withheld, resumed from chain); `withdraw_relayed` paid 955,300 / 25,000 / 19,700; every signature with explorer links in [`docs/ROUTE_B_RUN.md`](ROUTE_B_RUN.md) |

Measured on devnet earlier (`docs/DEVNET_RUN_COMMITTEE_FREE.md`): 213 verification transactions in 618 s, 239 in 703 s for the whole run.

## Status

| piece | status |
|---|---|
| Staged STARK verifier, buffer, FINALIZE, CLOSE | deployed on devnet (pre-existing) |
| Pool: on-chain Poseidon2-M31 tree, nullifiers, allowlist, `fee_bps` | deployed on devnet (pre-existing) |
| Pool: `withdraw_relayed`, relayer fee bound into the proof | deployed on devnet at `HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv` (feature `relayed-devnet`), run end to end there |
| Router, Route B plan, packet check | implemented, used by the runner |
| Resume from the on-chain buffer, SEAL guard | implemented, checked against the deployed verifier binary |
| Relayer fee quote | implemented |
| Falcon-512 verified inside a Solana program (no syscall; SIMD-0416/0461 closed), gating vault spends | deployed on devnet (`programs/vineland-pq`, `J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6`), ~490k CU per verification in one transaction; [`PQ_LAYER.md`](PQ_LAYER.md), [`PQ_DEVNET_RUN.md`](PQ_DEVNET_RUN.md) |
| ML-KEM-768 stealth vaults, spendable only with the recipient's Falcon key | deployed on devnet; funded directly in `pq_run` and by a pool payout in the Route A run |
| Agent sessions: Falcon-signed grant; cap per window, provider allowlist, expiry, revoke enforced on chain | deployed on devnet; allowed and refused spends in [`PQ_DEVNET_RUN.md`](PQ_DEVNET_RUN.md) |
| Route A: sequencer service, Falcon pre-confirmations, batch root verified on chain, one STARK proof per batch | built and run on devnet ([`ROUTE_A.md`](ROUTE_A.md), [`ROUTE_A_RUN.md`](ROUTE_A_RUN.md)): 6 payments, one staged verification. **No recursive/aggregating prover**: one batch = one funding note |
| Proof of innocence at deposit (indexed-Merkle non-membership, checked by the pool) | deployed on devnet ([`PROOF_OF_INNOCENCE.md`](PROOF_OF_INNOCENCE.md), [`POI_DEVNET_RUN.md`](POI_DEVNET_RUN.md)); a Merkle proof, not ZK |
| Falcon key or session rules inside the STARK circuit (note-level) | not built: needs a mirror-pool circuit change; Falcon gates the vault the note pays into |
| Light Protocol compression | not built ([`LIGHT_COMPRESSION.md`](LIGHT_COMPRESSION.md)) |
| TEE sequencing | not built: the sequencer is a plain process with custody of the delegated note |

## Run it

```bash
(cd programs/vineland-pool && cargo-build-sbf --arch v0 && cargo test --release)
solana program dump -u devnet 8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo /tmp/riverrun_m31_verifier.so
cd client && cargo test --release --lib
RIVERRUN_VERIFIER_SO=/tmp/riverrun_m31_verifier.so cargo test --release --test route_b_resume --test committee_free -- --ignored --nocapture
cd .. && RIVERRUN_VERIFIER_SO=/tmp/riverrun_m31_verifier.so scripts/route_b_local.sh
# devnet, against the deployed pool with withdraw_relayed (id.json needs ~1.7 SOL of float, ~0.05 SOL is spent):
cd client && ROUTE_B_DROP_EVERY=40 cargo run --release --features relayed-pool --bin route_b_run
```

`--arch v0` matters: the current platform tools default to SBF v3, which the deployed programs and LiteSVM 0.6 do not load.
