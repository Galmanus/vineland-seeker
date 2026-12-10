//! Proof of innocence on devnet: a pool publishes a sanctions set (root,
//! depth, size and the SHA-256 of the list file, committed in
//! docs/sanctions/), a clean address deposits with an on-chain
//! non-membership proof and no allowlist entry, and a listed address is
//! refused. Writes docs/POI_DEVNET_RUN.md.
//!
//!   cargo run --release --features relayed-pool --bin poi_run

use std::fmt::Write as _;
use std::time::Duration;

use solana_client::rpc_config::RpcSendTransactionConfig;
use solana_sdk::{
    instruction::Instruction,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair, Signature, Signer},
    system_instruction,
    transaction::Transaction,
};
use vineland_client::arch::poi::*;
use vineland_client::v2::{self, token_account_ixs, Rpc, POOL_ID};
use vineland_client::Note;

const NOTE: u64 = 1_000_000;

fn link(kind: &str, id: &str) -> String {
    format!("https://explorer.solana.com/{kind}/{id}?cluster=devnet")
}
fn short(s: &Signature) -> String {
    let s = s.to_string();
    format!("{}…{}", &s[..8], &s[s.len() - 6..])
}

struct Run {
    rpc: Rpc,
    log: String,
}
impl Run {
    fn ok(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Signature {
        let (sig, _) = self.rpc.land(ixs, payer, extra).unwrap_or_else(|e| panic!("{label}: {e}"));
        println!("  ok      {label:<62} {sig}");
        let _ = writeln!(self.log, "| {label} | landed | [`{}`]({}) |", short(&sig), link("tx", &sig.to_string()));
        sig
    }
    fn refused(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, expect: &str) -> Signature {
        let bh = self.rpc.client.get_latest_blockhash().unwrap();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &[payer], bh);
        let sig = self.rpc.client.send_transaction_with_config(&tx, RpcSendTransactionConfig { skip_preflight: true, ..Default::default() }).unwrap();
        let status = loop {
            std::thread::sleep(Duration::from_millis(800));
            if let Ok(Some(s)) = self.rpc.client.get_signature_status(&sig) {
                break s;
            }
        };
        let err = format!("{:?}", status.expect_err("must be refused"));
        assert!(err.contains(expect), "{label}: expected {expect}, got {err}");
        println!("  refused {label:<62} {sig} ({err})");
        let _ = writeln!(self.log, "| {label} | **refused** `{err}` | [`{}`]({}) |", short(&sig), link("tx", &sig.to_string()));
        sig
    }
}

fn main() {
    let url = std::env::var("VINELAND_RPC").unwrap_or_else(|_| v2::DEVNET_URL.to_string());
    assert!(url.contains("devnet"));
    let home = std::env::var("HOME").unwrap();
    let payer = read_keypair_file(format!("{home}/.config/solana/id.json")).unwrap();
    let mut run = Run { rpc: Rpc::new(&url), log: String::new() };
    let before = run.rpc.client.get_balance(&payer.pubkey()).unwrap();
    let ta_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(165).unwrap();
    let mint_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN).unwrap();

    let operator = Keypair::new();
    let (clean, listed) = (Keypair::new(), Keypair::new());
    let (mint, treasury) = (Keypair::new(), Keypair::new());
    let pool = v2::pool_address(&operator.pubkey(), &mint.pubkey());
    let _ = writeln!(run.log, "| step | result | signature |\n|---|---|---|");
    run.ok(
        "fund operator, a clean depositor and a listed one",
        &[
            system_instruction::transfer(&payer.pubkey(), &operator.pubkey(), 40_000_000),
            system_instruction::transfer(&payer.pubkey(), &clean.pubkey(), 10_000_000),
            system_instruction::transfer(&payer.pubkey(), &listed.pubkey(), 10_000_000),
        ],
        &payer,
        &[],
    );
    let mut ixs = vec![
        system_instruction::create_account(&operator.pubkey(), &mint.pubkey(), mint_rent, 82, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &operator.pubkey(), None, 6).unwrap(),
    ];
    ixs.extend(token_account_ixs(&operator.pubkey(), &treasury.pubkey(), &mint.pubkey(), &operator.pubkey(), ta_rent));
    run.ok("test dollar + treasury", &ixs, &operator, &[&mint, &treasury]);
    run.ok("initialize pool (no allowlist entries at all)", &[v2::initialize_ix(&operator.pubkey(), &mint.pubkey(), &treasury.pubkey(), NOTE, 197, 3)], &operator, &[]);

    // the published set: 1023 addresses plus the listed depositor
    let mut members: Vec<[u8; 32]> = (0..1023).map(|_| Keypair::new().pubkey().to_bytes()).collect();
    members.push(listed.pubkey().to_bytes());
    let set = SanctionsSet::new(members);
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/sanctions");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/devnet-demo-list.txt"), set.list_file()).unwrap();
    run.ok(
        &format!("operator publishes the set: {} addresses, depth {}, root + list hash", set.members.len(), set.depth),
        &[set_screening_ix(&pool, &operator.pubkey(), &set)],
        &operator,
        &[],
    );

    let mut accounts = vec![];
    for (who, k) in [("clean", &clean), ("listed", &listed)] {
        let ta = Keypair::new();
        let mut ixs = token_account_ixs(&operator.pubkey(), &ta.pubkey(), &mint.pubkey(), &k.pubkey(), ta_rent);
        ixs.push(spl_token::instruction::mint_to(&spl_token::id(), &mint.pubkey(), &ta.pubkey(), &operator.pubkey(), &[], NOTE).unwrap());
        run.ok(&format!("{who} depositor holds 1 note"), &ixs, &operator, &[&ta]);
        accounts.push(ta.pubkey());
    }
    let p = set.prove(&clean.pubkey()).expect("clean is not listed");
    assert!(verify(&set.root(), &clean.pubkey(), &p));
    let note = Note::new(&pool);
    run.ok(
        "clean depositor: deposit_screened with its non-membership proof",
        &[deposit_screened_ix(&pool, &mint.pubkey(), &clean.pubkey(), &accounts[0], note.commitment(), &p)],
        &clean,
        &[],
    );
    assert!(set.prove(&listed.pubkey()).is_none(), "a listed address has no interval");
    let n2 = Note::new(&pool);
    run.refused(
        "listed depositor reuses the clean depositor's interval",
        &[deposit_screened_ix(&pool, &mint.pubkey(), &listed.pubkey(), &accounts[1], n2.commitment(), &p)],
        &listed,
        "Custom(6015)",
    );
    let fake = NonMembership { low: [0; 32], high: [0xff; 32], ..p.clone() };
    run.refused(
        "listed depositor invents an interval around itself",
        &[deposit_screened_ix(&pool, &mint.pubkey(), &listed.pubkey(), &accounts[1], n2.commitment(), &fake)],
        &listed,
        "Custom(6016)",
    );
    run.refused(
        "listed depositor tries the plain deposit (no allowlist entry)",
        &[v2::deposit_ix(&pool, &mint.pubkey(), &listed.pubkey(), &accounts[1], n2.commitment())],
        &listed,
        "Custom(3012)",
    );
    let left = run.rpc.client.get_balance(&operator.pubkey()).unwrap();
    run.ok("operator returns its SOL", &[system_instruction::transfer(&operator.pubkey(), &payer.pubkey(), left - 5_000)], &operator, &[]);
    let spent = before - run.rpc.client.get_balance(&payer.pubkey()).unwrap();

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let doc = format!(
        "# Proof of innocence on devnet\n\nWritten by `cargo run --release --features relayed-pool --bin poi_run`.\n\n\
         - pool program [`{POOL_ID}`]({}) (upgraded with `set_screening` / `deposit_screened`), pool [`{pool}`]({}), screening account [`{s}`]({})\n\
         - published set: {n} addresses, depth {d}, root `{root}`; list file [`docs/sanctions/devnet-demo-list.txt`](sanctions/devnet-demo-list.txt), SHA-256 `{lh}` (stored on chain next to the root)\n\
         - the set is a **demo list** (random devnet addresses plus the one listed depositor of this run), not a real sanctions list; the mechanism takes any published list\n\
         - SOL: payer spent {sol:.6} in this run\n\n{log}",
        link("address", &POOL_ID.to_string()),
        link("address", &pool.to_string()),
        link("address", &screening_address(&pool).to_string()),
        s = screening_address(&pool),
        n = set.members.len(),
        d = set.depth,
        root = hex(&set.root()),
        lh = hex(&set.list_hash()),
        sol = spent as f64 / 1e9,
        log = run.log,
    );
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/POI_DEVNET_RUN.md"), doc).unwrap();
    println!("payer spent {:.6} SOL; wrote docs/POI_DEVNET_RUN.md", spent as f64 / 1e9);
    let _ = Pubkey::default();
}
