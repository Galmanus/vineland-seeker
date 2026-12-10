//! The dual-route privacy layer on Solana.
//!
//! - [`router`] picks the route for a payment. Route A (the sequencer in
//!   `bin/sequencer.rs`, batches in [`batch`]) is off by default; an operator
//!   who runs a sequencer enables it.
//! - [`route_b`] is the staged verification plan (`staged_withdraw_txs`) with
//!   a typed step per transaction.
//! - [`buffer`] reads the verifier buffer account on chain and says which
//!   steps already landed, so a relayer resumes from chain state.
//! - [`fee_binding`] binds the relayer's fee and fee account into the proof
//!   (through the verifier's recipient binding) for the pool's
//!   `withdraw_relayed`.
//! - [`fees`] quotes what a relayer fronts in SOL.
//! - [`pq`] holds Falcon-512 keys and ML-KEM-768 one-time secrets.
//! - [`pq_vault`] drives the on-chain `vineland-pq` program: Falcon-512
//!   verified in-program gating vaults, ML-KEM stealth vaults, and agent
//!   sessions whose rules the program enforces.
//!
//! - [`batch`] and [`relay`]: Route A batches (Falcon-signed root, one proof
//!   per batch, settlement by Merkle path) and the staged-verifier relayer loop.
//! - [`poi`]: proof of innocence at deposit (sanctions-set non-membership).
//!
//! `src/bin/route_b_run.rs` runs Route B against a cluster, and
//! `tests/route_b_resume.rs` runs it in LiteSVM against the deployed verifier
//! binary.

pub mod batch;
pub mod buffer;
pub mod fee_binding;
pub mod fees;
pub mod poi;
pub mod pq;
pub mod pq_vault;
pub mod relay;
pub mod route_b;
pub mod router;
