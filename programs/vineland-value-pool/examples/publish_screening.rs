//! Publish a sanctions set to a value pool (`set_screening`, pool authority
//! only), then read the Screening account back. The tree comes from the
//! Seeker app's own module, so the phone and the chain cannot disagree.
//! Re-publishing the same list is a no-op.
//!
//! VINELAND_RPC=https://api.devnet.solana.com VINELAND_AUTHORITY=<keypair> \
//! VINELAND_MINT=<mint> VINELAND_LIST=docs/sanctions/devnet-demo-list.txt \
//!   cargo run --release --example publish_screening

#[path = "../tests/support/chain.rs"]
mod chain;
#[path = "../../../mobile/vineland-core/src/screening.rs"]
mod screening;

use chain::{Chain, Rpc};
use sha2::{Digest, Sha256};
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{read_keypair_file, Signer},
    system_program,
    transaction::Transaction,
};
use std::str::FromStr;

const PROGRAM_ID: Pubkey = solana_sdk::pubkey!("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE");

fn var(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Screening after the discriminator: pool 32, root 32, depth 1, count 4, list_hash 32.
fn read(chain: &Rpc, at: &Pubkey) -> Option<([u8; 32], u8, u32, [u8; 32])> {
    let d = chain.account(at)?.data;
    Some((d[40..72].try_into().unwrap(), d[72], u32::from_le_bytes(d[73..77].try_into().unwrap()), d[77..109].try_into().unwrap()))
}

fn main() {
    let url = var("VINELAND_RPC");
    let authority = read_keypair_file(var("VINELAND_AUTHORITY")).expect("authority keypair");
    let mint = Pubkey::from_str(&var("VINELAND_MINT")).unwrap();
    let text = std::fs::read_to_string(var("VINELAND_LIST")).expect("list file");
    let set = screening::SanctionsSet::from_list(&text).expect("list file");
    let want = (set.root(), set.depth, set.members.len() as u32, set.list_hash());
    println!("list: {} addresses, depth {}, root {}, list_hash {}", want.2, want.1, hex(&want.0), hex(&want.3));

    let mut chain = Rpc::new(&url);
    let owner = authority.pubkey();
    let pool = Pubkey::find_program_address(&[b"pool", owner.as_ref(), mint.as_ref()], &PROGRAM_ID).0;
    let at = Pubkey::find_program_address(&[b"screening", pool.as_ref()], &PROGRAM_ID).0;
    if read(&chain, &at) == Some(want) {
        println!("already published at {at}");
        return;
    }

    let mut data = Sha256::digest(b"global:set_screening")[..8].to_vec();
    data.extend_from_slice(&want.0);
    data.push(want.1);
    data.extend_from_slice(&want.2.to_le_bytes());
    data.extend_from_slice(&want.3);
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new(at, false),
            AccountMeta::new(owner, true),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data,
    };
    let bh = chain.blockhash();
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&owner), &[&authority], bh);
    let sig = tx.signatures[0];
    chain.send(tx).unwrap_or_else(|(e, logs)| panic!("set_screening: {e:?}\n{}", logs.join("\n")));
    assert_eq!(read(&chain, &at), Some(want), "Screening read back differs");
    println!("published: sig {sig}\npool {pool}\nscreening {at}");
}
