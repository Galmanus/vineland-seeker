//! Time the client side of one hidden-amount transfer at production
//! parameters: the transfer proof plus the membership proof over the same C,
//! the two proofs a Vineland transfer uploads to the verifier. Built to run on
//! a phone (static aarch64 binary pushed over adb) as well as on a laptop.
//!
//! Run: cargo run --release --example bench_value_mobile --features wire-postcard -- [runs]

use std::time::Instant;

use riverrun_m31::value::{note_inner, prove_transfer, verify_transfer, TransferWitness};
use riverrun_m31::{prove_membership_crowd_for, verify_membership_crowd_for, zk::Seed, PathStep, CROWD_DEPTH};

const NQ: usize = 12;
const LB: usize = 7;

fn main() {
    let runs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let secret = [11, 22, 33, 44, 55, 66, 77, 88];
    let action = [101, 202, 303, 404, 505, 606];
    let binding = [7u8; 32];
    let blinder = [9, 8, 7, 6, 5, 4, 3, 2];
    let path: [PathStep; CROWD_DEPTH] = core::array::from_fn(|i| PathStep {
        sibling: core::array::from_fn(|j| ((i * 31 + j * 7 + 1) as u64) % ((1 << 31) - 1)),
        node_on_right: i % 3 == 0,
    });
    let w = TransferWitness {
        secret,
        value: 100_000_000,
        round: [3, 0, 0, 0, 0, 0, 0, 0],
        blinder,
        pay: ([1, 2, 3, 4, 5, 6, 7, 8], 25_000_000),
        change: ([8, 7, 6, 5, 4, 3, 2, 1], 70_000_000),
        v_pub: 5_000_000,
        min_pay: 10_000_000,
    };
    let _ = note_inner(secret);
    for run in 0..runs {
        let t0 = Instant::now();
        let (tp, public, leaf) = prove_transfer(&w, action, &binding, NQ, LB, Seed::reproducible(run + 1)).expect("conserves");
        let t1 = Instant::now();
        let (mp, c, root) = prove_membership_crowd_for(&binding, leaf, blinder, &path, NQ, LB, Seed::reproducible(run + 100));
        let t2 = Instant::now();
        assert!(verify_transfer(&tp, &public, &binding, NQ, LB));
        assert!(verify_membership_crowd_for(&binding, &mp, c, root, NQ, LB));
        let t3 = Instant::now();
        println!(
            "run {run}: transfer prove {} ms, membership prove {} ms, total prove {} ms, verify both {} ms, proofs {} + {} B",
            (t1 - t0).as_millis(),
            (t2 - t1).as_millis(),
            (t2 - t0).as_millis(),
            (t3 - t2).as_millis(),
            tp.to_postcard().len(),
            mp.to_postcard().len()
        );
    }
}
