//! The privacy router: which route a payment takes.
//!
//! Route A (batched) trades trust for latency: a sequencer gives an instant
//! pre-confirmation and settles many payments under one proof later. Route B
//! (direct) trusts nobody but the chain: the payer's own proof is verified on
//! Solana by the staged verifier, which today takes about 213 transactions
//! (measured on devnet, `docs/DEVNET_RUN_COMMITTEE_FREE.md`).
//!
//! The decision is plain policy, kept in one pure function so it can be tested
//! and audited. Route A does not exist in this repository (no sequencer, no
//! batch prover), so [`RouterPolicy::route_a_enabled`] defaults to `false` and
//! every payment goes direct until it does.

use serde::{Deserialize, Serialize};

/// Where a payment settles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Route {
    /// Route A: through a sequencer, pre-confirmed at once, settled in a batch.
    Batched,
    /// Route B: the payer's own proof, verified on Solana by the staged verifier.
    DirectL1,
}

/// Who is paying. Agents are expected to carry a session grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Payer {
    Human,
    Agent,
}

/// What the payer will accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trust {
    /// A sequencer's pre-confirmation is acceptable until the batch settles.
    AcceptSequencer,
    /// Only the chain counts: never route through a sequencer.
    L1Only,
}

/// One payment, as the router sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentRequest {
    /// In the pool mint's base units.
    pub amount: u64,
    pub payer: Payer,
    pub trust: Trust,
    /// The payer needs an answer within seconds (an agent paying for an API
    /// call, a checkout), not within minutes.
    pub needs_instant: bool,
}

/// The operator's routing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterPolicy {
    /// Payments at or above this amount always go direct (treasury moves):
    /// they should not rest on a sequencer's promise.
    pub direct_threshold: u64,
    /// Route A is only offered when a sequencer is deployed and its batch
    /// settlement works. Off by default: batch proving is not implemented.
    pub route_a_enabled: bool,
}

impl Default for RouterPolicy {
    fn default() -> Self {
        RouterPolicy { direct_threshold: 10_000 * 1_000_000, route_a_enabled: false }
    }
}

/// Why the router chose what it chose, for logs and the dashboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    PayerRequiresL1,
    AtOrAboveDirectThreshold,
    RouteADisabled,
    SequencerUnavailable,
    InstantSmallPayment,
    NoUrgency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub route: Route,
    pub reason: Reason,
}

/// Picks the route. Rules, in order:
/// 1. a payer who accepts only L1 goes direct;
/// 2. an amount at or above the threshold goes direct;
/// 3. if Route A is disabled or its sequencer is down, go direct;
/// 4. a payment that needs an instant answer goes batched;
/// 5. anything else goes direct (no reason to trust a sequencer).
pub fn decide(policy: &RouterPolicy, req: &PaymentRequest, sequencer_up: bool) -> Decision {
    let d = |route, reason| Decision { route, reason };
    if req.trust == Trust::L1Only {
        return d(Route::DirectL1, Reason::PayerRequiresL1);
    }
    if req.amount >= policy.direct_threshold {
        return d(Route::DirectL1, Reason::AtOrAboveDirectThreshold);
    }
    if !policy.route_a_enabled {
        return d(Route::DirectL1, Reason::RouteADisabled);
    }
    if !sequencer_up {
        return d(Route::DirectL1, Reason::SequencerUnavailable);
    }
    if req.needs_instant {
        return d(Route::Batched, Reason::InstantSmallPayment);
    }
    d(Route::DirectL1, Reason::NoUrgency)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> RouterPolicy {
        RouterPolicy { direct_threshold: 1_000, route_a_enabled: true }
    }

    fn req(amount: u64, trust: Trust, needs_instant: bool) -> PaymentRequest {
        PaymentRequest { amount, payer: Payer::Agent, trust, needs_instant }
    }

    #[test]
    fn default_policy_never_routes_to_the_unbuilt_route_a() {
        let p = RouterPolicy::default();
        for amount in [1, 999, 10_000 * 1_000_000 - 1] {
            let r = decide(&p, &req(amount, Trust::AcceptSequencer, true), true);
            assert_eq!(r.route, Route::DirectL1);
        }
    }

    #[test]
    fn l1_only_wins_over_everything() {
        let r = decide(&on(), &req(1, Trust::L1Only, true), true);
        assert_eq!(r, Decision { route: Route::DirectL1, reason: Reason::PayerRequiresL1 });
    }

    #[test]
    fn threshold_is_inclusive() {
        assert_eq!(decide(&on(), &req(999, Trust::AcceptSequencer, true), true).route, Route::Batched);
        let r = decide(&on(), &req(1_000, Trust::AcceptSequencer, true), true);
        assert_eq!(r, Decision { route: Route::DirectL1, reason: Reason::AtOrAboveDirectThreshold });
    }

    #[test]
    fn a_down_sequencer_falls_back_to_l1() {
        let r = decide(&on(), &req(10, Trust::AcceptSequencer, true), false);
        assert_eq!(r, Decision { route: Route::DirectL1, reason: Reason::SequencerUnavailable });
    }

    #[test]
    fn no_urgency_means_no_reason_to_trust_a_sequencer() {
        let r = decide(&on(), &req(10, Trust::AcceptSequencer, false), true);
        assert_eq!(r, Decision { route: Route::DirectL1, reason: Reason::NoUrgency });
    }
}
