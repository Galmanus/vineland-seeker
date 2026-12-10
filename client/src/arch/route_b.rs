//! Route B: direct L1 settlement through the staged verifier.
//!
//! Wraps [`crate::staged_withdraw_txs`], the plan the relayer already drives on
//! devnet, and gives every transaction a typed [`Step`] parsed from its label,
//! so a relayer can match the plan against the buffer account on chain
//! ([`crate::arch::buffer`]) and resume after a crash.
//!
//! The proof is sliced by the verifier's own `WRITE_CHUNK` (1,015 bytes of
//! proof per WRITE transaction). 1,232 bytes is Solana's limit for the whole
//! transaction, signatures and accounts included.

use solana_sdk::{hash::Hash, pubkey::Pubkey, rent::Rent, signature::Keypair};

use crate::{staged_buffer_len, staged_withdraw_txs, BoundWithdraw, StagedTx};

/// Solana's maximum serialized transaction size (`PACKET_DATA_SIZE`).
pub const PACKET_DATA_SIZE: usize = 1232;

/// What one transaction of the plan does to the verifier buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// System create_account plus the verifier's INIT, co-signed by the buffer.
    CreateInit,
    /// WRITE of chunk `chunk` (offset `chunk * WRITE_CHUNK`) of proof slot `slot`.
    Write { slot: u8, chunk: usize },
    Seal,
    Transcript(u8),
    Quotient(u8),
    Ood(u8),
    Queries { slot: u8, positions: Vec<u8> },
    /// The buffer becomes settleable.
    Finalize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownLabel(pub String);

fn slot_of(rest: &str) -> Option<(u8, &str)> {
    let rest = rest.strip_prefix("slot ")?;
    let (n, tail) = rest.split_once(' ')?;
    Some((n.parse().ok()?, tail))
}

/// Parses a label emitted by [`crate::staged_withdraw_txs`] (and, inside it,
/// the verifier's `verification_plan`). Labels are the only structure the
/// upstream plan exposes; an unknown one is an error, never a guess.
pub fn parse_step(label: &str) -> Result<Step, UnknownLabel> {
    let bad = || UnknownLabel(label.to_string());
    match label {
        "create + INIT" => return Ok(Step::CreateInit),
        "SEAL" => return Ok(Step::Seal),
        "FINALIZE" => return Ok(Step::Finalize),
        _ => {}
    }
    let (slot, tail) = slot_of(label).ok_or_else(bad)?;
    match tail {
        "TRANSCRIPT" => Ok(Step::Transcript(slot)),
        "QUOTIENT" => Ok(Step::Quotient(slot)),
        "OOD" => Ok(Step::Ood(slot)),
        t if t.starts_with("WRITE ") => Ok(Step::Write { slot, chunk: t[6..].parse().map_err(|_| bad())? }),
        t if t.starts_with("QUERIES [") && t.ends_with(']') => {
            let inner = &t[9..t.len() - 1];
            let positions = inner.split(", ").map(|p| p.parse::<u8>()).collect::<Result<Vec<_>, _>>().map_err(|_| bad())?;
            if positions.is_empty() {
                return Err(bad());
            }
            Ok(Step::Queries { slot, positions })
        }
        _ => Err(bad()),
    }
}

/// Counts per step kind of a staged plan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseCounts {
    pub create_init: usize,
    pub writes: usize,
    /// SEAL and every per-slot stage.
    pub verify: usize,
    pub finalize: usize,
}

impl PhaseCounts {
    /// Transactions that take the proof to a finalized buffer.
    pub fn verification_txs(&self) -> usize {
        self.create_init + self.writes + self.verify + self.finalize
    }
}

/// Route B for one bundle: the verification transactions, their steps, and
/// what they cost.
pub struct DirectPlan {
    pub txs: Vec<StagedTx>,
    pub steps: Vec<Step>,
    pub counts: PhaseCounts,
    pub buffer_len: usize,
    /// Lamports fronted for the buffer at `Rent::default()`, returned by CLOSE.
    pub buffer_rent_lamports: u64,
}

impl DirectPlan {
    /// Verification, then the withdraw and the CLOSE the relayer sends after it.
    pub fn total_txs(&self) -> usize {
        self.counts.verification_txs() + 2
    }

    /// Labels and sizes of any transaction over [`PACKET_DATA_SIZE`]. Empty
    /// means the whole plan fits.
    pub fn oversized(&self, authority: &Keypair, buffer: &Keypair) -> Vec<(String, usize)> {
        self.txs
            .iter()
            .filter_map(|t| {
                let tx = t.sign(authority, buffer, Hash::default());
                let size = 1 + 64 * tx.signatures.len() + tx.message.serialize().len();
                (size > PACKET_DATA_SIZE).then(|| (t.label.clone(), size))
            })
            .collect()
    }
}

/// Builds Route B for `b`. `authority` pays and signs; `buffer` is the fresh
/// verifier buffer account. Fails only if the upstream plan emits a label this
/// crate does not know, which would mean the verifier pin changed.
pub fn plan_direct(verifier: &Pubkey, authority: &Pubkey, buffer: &Pubkey, b: &BoundWithdraw) -> Result<DirectPlan, UnknownLabel> {
    let txs = staged_withdraw_txs(verifier, authority, buffer, b);
    let steps = txs.iter().map(|t| parse_step(&t.label)).collect::<Result<Vec<_>, _>>()?;
    let mut counts = PhaseCounts::default();
    for s in &steps {
        match s {
            Step::CreateInit => counts.create_init += 1,
            Step::Write { .. } => counts.writes += 1,
            Step::Finalize => counts.finalize += 1,
            _ => counts.verify += 1,
        }
    }
    let buffer_len = staged_buffer_len(b);
    Ok(DirectPlan { txs, steps, counts, buffer_len, buffer_rent_lamports: Rent::default().minimum_balance(buffer_len) })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use riverrun_m31::DIGEST_LEN;
    use riverrun_m31_verifier::client::WRITE_CHUNK;
    use solana_sdk::signer::Signer;

    /// Production proof sizes (from the verifier's tests), dummy bytes:
    /// counts and sizes do not depend on content.
    pub(crate) fn production_shaped_plan() -> (DirectPlan, BoundWithdraw, Keypair, Keypair) {
        let b = BoundWithdraw {
            pool: Pubkey::new_unique().to_string(),
            recipient: Pubkey::new_unique().to_string(),
            root: [1; DIGEST_LEN],
            c: [2; DIGEST_LEN],
            nullifier: [3; DIGEST_LEN],
            binding: (0..109_377u32).map(|i| (i % 251) as u8 + 1).collect(),
            membership: (0..84_257u32).map(|i| (i % 241) as u8 + 1).collect(),
        };
        let (authority, buffer) = (Keypair::new(), Keypair::new());
        let plan = plan_direct(&Pubkey::new_unique(), &authority.pubkey(), &buffer.pubkey(), &b).unwrap();
        (plan, b, authority, buffer)
    }

    #[test]
    fn production_shape_is_the_213_transactions_measured_on_devnet() {
        let (plan, _, _, _) = production_shaped_plan();
        let writes = 109_377usize.div_ceil(WRITE_CHUNK) + 84_257usize.div_ceil(WRITE_CHUNK);
        assert_eq!(WRITE_CHUNK, 1015);
        assert_eq!(plan.counts, PhaseCounts { create_init: 1, writes, verify: 1 + 2 * (3 + 6), finalize: 1 });
        // docs/DEVNET_RUN_COMMITTEE_FREE.md: "on-chain verification: 213 transactions"
        assert_eq!(plan.counts.verification_txs(), 213);
        assert_eq!(plan.total_txs(), 215);
        assert_eq!(plan.buffer_len, 196_066);
    }

    #[test]
    fn every_route_b_transaction_fits_the_packet() {
        let (plan, _, authority, buffer) = production_shaped_plan();
        assert!(plan.oversized(&authority, &buffer).is_empty());
    }

    #[test]
    fn every_upstream_label_parses_and_unknown_ones_are_errors() {
        let (plan, _, _, _) = production_shaped_plan();
        assert_eq!(plan.steps[0], Step::CreateInit);
        assert_eq!(plan.steps[1], Step::Write { slot: 0, chunk: 0 });
        assert_eq!(plan.steps.last(), Some(&Step::Finalize));
        assert!(plan.steps.contains(&Step::Queries { slot: 1, positions: vec![10, 11] }));
        for l in ["", "slot", "slot x OOD", "slot 0 WRITE", "slot 0 QUERIES []", "slot 0 QUERIES [1,2]", "slot 0 NOPE", "SEAL "] {
            assert!(parse_step(l).is_err(), "{l:?}");
        }
    }
}
