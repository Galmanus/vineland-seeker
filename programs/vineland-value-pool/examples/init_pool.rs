//! Initialize a value pool on a live cluster (plan 2, Task 4), then read the
//! account back and check every configured field.
//!
//! Fee table and minimum are fixed by the spec (§2.4): one tier, 2% from the
//! first unit, 10 USDC minimum. The treasury token account must already
//! exist (`spl-token create-account <mint> --owner <treasury owner>`).
//!
//! VINELAND_RPC=https://api.devnet.solana.com VINELAND_AUTHORITY=<keypair> \
//! VINELAND_MINT=<mint> VINELAND_TREASURY=<token account> VINELAND_K_MIN=2 \
//!   cargo run --release --example init_pool

#[path = "../tests/support/chain.rs"]
mod chain;

use chain::{Chain, Rpc};
use sha2::{Digest, Sha256};
use solana_sdk::{
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{read_keypair_file, Signer},
    system_program,
    transaction::Transaction,
};
use std::str::FromStr;

const PROGRAM_ID: Pubkey = solana_sdk::pubkey!("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE");
const MIN: u64 = 10_000_000;
const TIERS: [(u64, u16); 1] = [(0, 200)];

fn var(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

fn pda(seeds: &[&[u8]]) -> Pubkey {
    Pubkey::find_program_address(seeds, &PROGRAM_ID).0
}

fn main() {
    let url = var("VINELAND_RPC");
    let authority = read_keypair_file(var("VINELAND_AUTHORITY")).expect("authority keypair");
    let mint = Pubkey::from_str(&var("VINELAND_MINT")).unwrap();
    let treasury = Pubkey::from_str(&var("VINELAND_TREASURY")).unwrap();
    let k_min: u32 = var("VINELAND_K_MIN").parse().unwrap();
    let mut chain = Rpc::new(&url);

    let owner = authority.pubkey();
    let pool = pda(&[b"pool", owner.as_ref(), mint.as_ref()]);
    let tree = pda(&[b"tree", pool.as_ref()]);
    let vault = pda(&[b"vault", pool.as_ref()]);
    assert!(chain.account(&pool).is_none(), "pool {pool} already exists");
    let t = chain.account(&treasury).expect("treasury token account must exist");
    assert_eq!(&t.data[0..32], mint.as_ref(), "treasury holds another mint");

    let mut data = Sha256::digest(b"global:initialize")[..8].to_vec();
    data.extend_from_slice(&(TIERS.len() as u32).to_le_bytes());
    for (min_gross, bps) in TIERS {
        data.extend_from_slice(&min_gross.to_le_bytes());
        data.extend_from_slice(&bps.to_le_bytes());
    }
    data.extend_from_slice(&MIN.to_le_bytes());
    data.extend_from_slice(&k_min.to_le_bytes());
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(tree, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(treasury, false),
            AccountMeta::new(owner, true),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data,
    };
    let bh = chain.blockhash();
    let tx = Transaction::new_signed_with_payer(
        &[ComputeBudgetInstruction::set_compute_unit_limit(400_000), ix],
        Some(&owner),
        &[&authority],
        bh,
    );
    let sig = tx.signatures[0];
    let cu = chain.send(tx).unwrap_or_else(|(e, logs)| panic!("initialize: {e:?}\n{}", logs.join("\n")));

    // Read back: authority, mint, treasury, min_amount, k_min, tiers, num_tiers.
    let d = chain.account(&pool).expect("pool account").data;
    let at = |o: usize, n: usize| &d[8 + o..8 + o + n];
    assert_eq!(at(0, 32), owner.as_ref());
    assert_eq!(at(32, 32), mint.as_ref());
    assert_eq!(at(64, 32), treasury.as_ref());
    assert_eq!(u64::from_le_bytes(at(96, 8).try_into().unwrap()), MIN);
    assert_eq!(u32::from_le_bytes(at(104, 4).try_into().unwrap()), k_min);
    assert_eq!(u64::from_le_bytes(at(108, 8).try_into().unwrap()), TIERS[0].0);
    assert_eq!(u16::from_le_bytes(at(116, 2).try_into().unwrap()), TIERS[0].1);
    assert_eq!(at(108 + 4 * 10, 1)[0], TIERS.len() as u8);
    println!("initialized: sig {sig}, {cu} CU");
    println!("pool {pool}\ntree {tree}\nvault {vault}\ntreasury {treasury}\nauthority {owner}\nmint {mint}\nk_min {k_min}, min {MIN}, tiers {TIERS:?}");
}
