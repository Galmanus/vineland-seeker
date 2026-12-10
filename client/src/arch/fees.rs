//! What a relayer fronts, per route.
//!
//! Real today: the counting. Base fees are signatures times the cluster's
//! lamports per signature, priority fees are the compute-unit price times each
//! verification transaction's explicit 1.4M CU limit, and the buffer rent is
//! fronted and returned by CLOSE. All inputs are parameters, not claims: read
//! `lamports_per_signature` and a priority price from the cluster at quote time.
//!
//! How the relayer gets paid back without a link to the payer: the pool's
//! `withdraw_relayed` pays it a fee from the vault, and that fee and the
//! relayer's token account are bound into the proof
//! ([`crate::arch::fee_binding`]).

use solana_sdk::{hash::Hash, signature::Keypair};

use super::route_b::{DirectPlan, Step};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeInputs {
    pub lamports_per_signature: u64,
    /// Priority price in micro-lamports per compute unit (0 for none).
    pub micro_lamports_per_cu: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub transactions: usize,
    pub signatures: u64,
    pub base_fee_lamports: u64,
    pub priority_fee_lamports: u64,
    /// Fronted, then returned by CLOSE.
    pub rent_float_lamports: u64,
}

impl Quote {
    /// What the relayer does not get back.
    pub fn spent_lamports(&self) -> u64 {
        self.base_fee_lamports + self.priority_fee_lamports
    }

    /// One payment's share when `n` payments settle under one proof (Route A,
    /// once batch proving exists). Rounded up.
    pub fn per_payment(&self, n: u64) -> u64 {
        self.spent_lamports().div_ceil(n.max(1))
    }
}

/// CU limit the staged plan sets on each verification stage.
const STAGE_CU_LIMIT: u64 = 1_400_000;

/// Quotes Route B for `plan`, plus the withdraw and CLOSE (one signature each).
pub fn quote_direct(plan: &DirectPlan, authority: &Keypair, buffer: &Keypair, f: FeeInputs) -> Quote {
    let mut signatures = 2u64;
    let mut cu = 0u64;
    for (t, step) in plan.txs.iter().zip(&plan.steps) {
        signatures += t.sign(authority, buffer, Hash::default()).signatures.len() as u64;
        if !matches!(step, Step::CreateInit | Step::Write { .. }) {
            cu += STAGE_CU_LIMIT;
        }
    }
    Quote {
        transactions: plan.total_txs(),
        signatures,
        base_fee_lamports: signatures * f.lamports_per_signature,
        priority_fee_lamports: (cu as u128 * f.micro_lamports_per_cu as u128).div_ceil(1_000_000) as u64,
        rent_float_lamports: plan.buffer_rent_lamports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::route_b::tests::production_shaped_plan;

    #[test]
    fn route_b_quote_counts_every_signature() {
        let (plan, _, a, b) = production_shaped_plan();
        let q = quote_direct(&plan, &a, &b, FeeInputs { lamports_per_signature: 5_000, micro_lamports_per_cu: 0 });
        // 213 verification transactions, one of them co-signed by the buffer, plus withdraw and CLOSE
        assert_eq!(q.transactions, 215);
        assert_eq!(q.signatures, 216);
        assert_eq!(q.base_fee_lamports, 216 * 5_000);
        assert_eq!(q.priority_fee_lamports, 0);
        assert_eq!(q.rent_float_lamports, plan.buffer_rent_lamports);
        assert_eq!(q.per_payment(1), q.spent_lamports());
        assert_eq!(q.per_payment(1_000), (216 * 5_000u64).div_ceil(1_000));
    }

    #[test]
    fn priority_fees_follow_the_stage_cu_limits() {
        let (plan, _, a, b) = production_shaped_plan();
        let q = quote_direct(&plan, &a, &b, FeeInputs { lamports_per_signature: 0, micro_lamports_per_cu: 1_000_000 });
        // SEAL + 2 x (TRANSCRIPT, QUOTIENT, OOD, 6 QUERIES) + FINALIZE = 20 stages at 1.4M CU, 1 lamport per CU
        assert_eq!(q.priority_fee_lamports, 20 * 1_400_000);
    }
}
