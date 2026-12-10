//! The staged verifier must accept exactly what `value::verify_transfer` and
//! `value::verify_funds` accept, at production parameters (12 queries,
//! blowup 128, 128 rows), on honest proofs and on tampered ones.

use std::sync::OnceLock;
use std::vec::Vec;

use super::*;
use crate::crowd::BLINDER_LEN;
use crate::value::{
    note_inner, prove_funds, prove_transfer, verify_funds, verify_transfer, FundsProof, FundsPublic, TransferProof,
    TransferPublic, TransferWitness, ACTION_LIMBS,
};

const Q: usize = 12;
const LOG_B: usize = 7;
const BINDING: [u8; 32] = [0x5a; 32];

fn params(rel: Relation, recipient: [u8; 32]) -> Params {
    Params { num_queries: Q, log_blowup: LOG_B, degree_bits: rel.degree_bits(), recipient: Some(recipient) }
}

struct Fixture {
    transfer: Vec<u8>,
    transfer_public: TransferPublic,
    funds: Vec<u8>,
    funds_public: FundsPublic,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let secret: [u64; 8] = core::array::from_fn(|i| 1000 + i as u64);
        let action: [u64; ACTION_LIMBS] = core::array::from_fn(|i| 100 + i as u64);
        let round: [u64; CONTEXT_LEN] = [7, 0, 0, 0, 0, 0, 0, 0];
        let blinder: [u64; BLINDER_LEN] = core::array::from_fn(|i| 7000 + i as u64);
        let w = TransferWitness {
            secret,
            value: 25_000_000,
            round,
            blinder,
            pay: (note_inner([3; 8]), 12_000_000),
            change: (note_inner(secret), 13_000_000),
            v_pub: 0,
            min_pay: 10_000_000,
        };
        let (tp, transfer_public, _) = prove_transfer(&w, action, &BINDING, Q, LOG_B, Seed::reproducible(42)).unwrap();
        let (fp, funds_public, _) =
            prove_funds(secret, 25_000_000, action, blinder, 20_000_000, &BINDING, Q, LOG_B, Seed::reproducible(43)).unwrap();
        Fixture { transfer: tp.to_bytes(), transfer_public, funds: fp.to_bytes(), funds_public }
    })
}

fn limbs(xs: &[u64]) -> Vec<u32> {
    xs.iter().map(|&x| x as u32).collect()
}

fn split(v: u64) -> Vec<u64> {
    crate::value::split_value(v).unwrap().to_vec()
}

fn transfer_publics(p: &TransferPublic) -> Vec<Val> {
    let mut l = Vec::new();
    l.extend(limbs(&p.action));
    l.extend(limbs(&p.round));
    for d in [p.c, p.nullifier, p.out_pay, p.out_change] {
        l.extend(limbs(&d));
    }
    l.extend(limbs(&split(p.v_pub)));
    l.extend(limbs(&split(p.min_pay)));
    publics_from_limbs(&l).unwrap()
}

fn funds_publics(p: &FundsPublic) -> Vec<Val> {
    let mut l = Vec::new();
    l.extend(limbs(&p.action));
    l.extend(limbs(&p.c));
    l.extend(limbs(&split(p.threshold)));
    publics_from_limbs(&l).unwrap()
}

fn mono(rel: Relation, bytes: &[u8], f: &Fixture, binding: &[u8; 32]) -> bool {
    match rel {
        Relation::Transfer => {
            TransferProof::from_bytes(bytes).is_some_and(|p| verify_transfer(&p, &f.transfer_public, binding, Q, LOG_B))
        }
        Relation::Funds => FundsProof::from_bytes(bytes).is_some_and(|p| verify_funds(&p, &f.funds_public, binding, Q, LOG_B)),
        _ => unreachable!(),
    }
}

fn staged(rel: Relation, bytes: &[u8], f: &Fixture, binding: [u8; 32], batch: usize) -> bool {
    let pis = match rel {
        Relation::Transfer => transfer_publics(&f.transfer_public),
        Relation::Funds => funds_publics(&f.funds_public),
        _ => unreachable!(),
    };
    verify_staged_bytes(rel, params(rel, binding), bytes, &pis, batch)
}

#[test]
fn honest_value_proofs_verify_both_ways_at_every_batch_size() {
    let f = fixture();
    std::println!("transfer: {} B bincode, funds: {} B bincode", f.transfer.len(), f.funds.len());
    for (rel, bytes) in [(Relation::Transfer, &f.transfer), (Relation::Funds, &f.funds)] {
        assert!(mono(rel, bytes, f, &BINDING), "{rel:?} monolithic");
        for batch in [1, 4, Q] {
            assert!(staged(rel, bytes, f, BINDING, batch), "{rel:?} staged, batch {batch}");
        }
    }
}

#[test]
fn value_proofs_verify_only_for_their_binding() {
    let f = fixture();
    for (rel, bytes) in [(Relation::Transfer, &f.transfer), (Relation::Funds, &f.funds)] {
        assert!(!mono(rel, bytes, f, &[0x5b; 32]));
        assert!(!staged(rel, bytes, f, [0x5b; 32], 4), "{rel:?} accepted under another binding");
    }
}

#[test]
fn changed_value_publics_are_rejected_staged() {
    let f = fixture();
    let mut p = f.transfer_public;
    p.v_pub += 1;
    let pis = transfer_publics(&p);
    assert!(!verify_staged_bytes(Relation::Transfer, params(Relation::Transfer, BINDING), &f.transfer, &pis, 4));
    let mut p = f.funds_public;
    p.threshold += 1;
    let pis = funds_publics(&p);
    assert!(!verify_staged_bytes(Relation::Funds, params(Relation::Funds, BINDING), &f.funds, &pis, 4));
}

#[test]
fn a_proof_of_one_value_relation_is_not_a_proof_of_another() {
    let f = fixture();
    // Transfer bytes against the Funds relation (and vice versa), each with publics of the right length.
    assert!(!verify_staged_bytes(Relation::Funds, params(Relation::Funds, BINDING), &f.transfer, &funds_publics(&f.funds_public), 4));
    assert!(!verify_staged_bytes(
        Relation::Transfer,
        params(Relation::Transfer, BINDING),
        &f.funds,
        &transfer_publics(&f.transfer_public),
        4
    ));
}

/// Single-bit flips across both whole proofs: the two paths agree on every
/// one, and every one is rejected.
#[test]
fn a_byte_flip_sweep_never_separates_the_two_paths_for_value_proofs() {
    let f = fixture();
    let mut checked = 0;
    for (rel, bytes) in [(Relation::Transfer, &f.transfer), (Relation::Funds, &f.funds)] {
        let step = bytes.len() / 100;
        for off in (0..bytes.len()).step_by(step).chain([bytes.len() - 1]) {
            for bit in [0u8, 6] {
                let mut b = bytes.clone();
                b[off] ^= 1 << bit;
                let (m, s) = (mono(rel, &b, f, &BINDING), staged(rel, &b, f, BINDING, 4));
                assert_eq!(m, s, "{rel:?}: paths disagree on bit {bit} of byte {off}");
                assert!(!m, "{rel:?}: a flip at byte {off} bit {bit} was accepted");
                checked += 1;
            }
        }
    }
    std::println!("{checked} single-bit flips over value proofs, all rejected by both paths");
}
