//! Route A end to end on devnet: a shielded pool with three deposits, the
//! sequencer service (bin/sequencer.rs) started as a separate process on this
//! box, an agent that delegates its note and sends payment intents (two to
//! ML-KEM stealth vaults, three to providers), Falcon-signed
//! pre-confirmations checked by the agent, then the batch settled on chain
//! with ONE STARK proof through the staged verifier, and finally a stealth
//! recipient finding her vault and spending it with Falcon.
//!
//!   cargo build --release --features relayed-pool --bin sequencer --bin route_a_run
//!   target/release/route_a_run
//!
//! Writes docs/ROUTE_A_RUN.md with every signature.

use std::fmt::Write as _;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use solana_client::rpc_config::{RpcAccountInfoConfig, RpcProgramAccountsConfig};
use solana_client::rpc_filter::RpcFilterType;
use solana_sdk::{
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{read_keypair_file, write_keypair_file, Keypair, Signature, Signer},
    system_instruction,
};
use vineland_client::arch::batch::{intent_digest, parse_batch, preconf_digest, BatchTree, Payment};
use vineland_client::arch::pq::{FalconKeypair, FalconPublicKey, StealthKeys};
use vineland_client::arch::pq_vault::*;
use vineland_client::v2::{self, allow_ix, deposit_ix, insert_ixs, token_account_ixs, Rpc, POOL_ID, VERIFIER_ID};
use vineland_client::{enc, tree_from_deposits, Note};

const NOTE: u64 = 1_000_000;
const FEE_BPS: u16 = 197;
const K_MIN: u32 = 3;
const MEMBERS: usize = 3;
const SEQ_URL: &str = "http://127.0.0.1:7311";

fn link(kind: &str, id: &str) -> String {
    format!("https://explorer.solana.com/{kind}/{id}?cluster=devnet")
}
fn short(s: &str) -> String {
    format!("{}…{}", &s[..8], &s[s.len() - 6..])
}

struct Run {
    rpc: Rpc,
    log: String,
}
impl Run {
    fn send(&mut self, label: &str, ixs: &[solana_sdk::instruction::Instruction], payer: &Keypair, extra: &[&Keypair]) -> Signature {
        match self.rpc.land(ixs, payer, extra) {
            Ok((sig, _)) => {
                println!("  {label:<60} {sig}");
                let s = sig.to_string();
                let _ = writeln!(self.log, "| {label} | [`{}`]({}) |", short(&s), link("tx", &s));
                sig
            }
            Err(e) => {
                eprintln!("  {label}: FAIL {e}");
                std::process::exit(1);
            }
        }
    }
    fn token(&self, k: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.rpc.client.get_account_data(k).unwrap()).unwrap().amount
    }
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn main() {
    let url = std::env::var("VINELAND_RPC").unwrap_or_else(|_| v2::DEVNET_URL.to_string());
    assert!(url.contains("devnet"));
    let home = std::env::var("HOME").unwrap();
    let payer = read_keypair_file(format!("{home}/.config/solana/id.json")).unwrap();
    let mut run = Run { rpc: Rpc::new(&url), log: String::new() };
    let started = Instant::now();
    let before = run.rpc.client.get_balance(&payer.pubkey()).unwrap();
    let ta_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(165).unwrap();
    let mint_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN).unwrap();

    // ---- pool with three deposits (member 0 is the agent) ----------------------------
    let _ = writeln!(run.log, "\n### Pool setup\n\n| step | signature |\n|---|---|");
    let operator = Keypair::new();
    let members: Vec<Keypair> = (0..MEMBERS).map(|_| Keypair::new()).collect();
    let (mint, treasury) = (Keypair::new(), Keypair::new());
    let pool = v2::pool_address(&operator.pubkey(), &mint.pubkey());
    println!("pool program {POOL_ID}\nverifier     {VERIFIER_ID}\npq program   {PQ_PROGRAM_ID}\npool         {pool}");
    let mut fund = vec![system_instruction::transfer(&payer.pubkey(), &operator.pubkey(), 60_000_000)];
    for m in &members {
        fund.push(system_instruction::transfer(&payer.pubkey(), &m.pubkey(), 10_000_000));
    }
    run.send("fund operator and members", &fund, &payer, &[]);
    let mut ixs = vec![
        system_instruction::create_account(&operator.pubkey(), &mint.pubkey(), mint_rent, spl_token::state::Mint::LEN as u64, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &operator.pubkey(), None, 6).unwrap(),
    ];
    ixs.extend(token_account_ixs(&operator.pubkey(), &treasury.pubkey(), &mint.pubkey(), &operator.pubkey(), ta_rent));
    run.send("test dollar + treasury", &ixs, &operator, &[&mint, &treasury]);
    run.send("initialize pool", &[v2::initialize_ix(&operator.pubkey(), &mint.pubkey(), &treasury.pubkey(), NOTE, FEE_BPS, K_MIN)], &operator, &[]);
    let notes: Vec<Note> = (0..MEMBERS).map(|_| Note::new(&pool)).collect();
    for (i, m) in members.iter().enumerate() {
        let ta = Keypair::new();
        let mut ixs = token_account_ixs(&operator.pubkey(), &ta.pubkey(), &mint.pubkey(), &m.pubkey(), ta_rent);
        ixs.push(spl_token::instruction::mint_to(&spl_token::id(), &mint.pubkey(), &ta.pubkey(), &operator.pubkey(), &[], NOTE).unwrap());
        ixs.push(allow_ix(&pool, &operator.pubkey(), &m.pubkey()));
        run.send(&format!("member {i}: token account, 1 note, approved"), &ixs, &operator, &[&ta]);
        run.send(&format!("member {i} deposits"), &[deposit_ix(&pool, &mint.pubkey(), &m.pubkey(), &ta.pubkey(), notes[i].commitment())], m, &[]);
        for part in 0..3 {
            run.send(&format!("fold leaf {i} ({}/3)", part + 1), &insert_ixs(&pool, notes[i].commitment()), &payer, &[]);
        }
    }
    let deposits = run.rpc.deposits(&pool).unwrap();
    let tree = tree_from_deposits(&deposits, deposits.len() as u32).unwrap();
    assert_eq!(run.rpc.tree_state(&pool).unwrap().latest().unwrap(), (enc(&tree.root()), 3));

    // ---- recipients ----------------------------------------------------------------------
    let _ = writeln!(run.log, "\n### Recipients\n\n| step | signature |\n|---|---|");
    let opener = Keypair::new(); // a throwaway key opens the stealth vaults
    run.send("fund a throwaway vault opener", &[system_instruction::transfer(&payer.pubkey(), &opener.pubkey(), 20_000_000)], &payer, &[]);
    let alice = (StealthKeys::generate(), FalconKeypair::generate());
    let bob = (StealthKeys::generate(), FalconKeypair::generate());
    let mut stealth = vec![];
    for (name, (kem, fal)) in [("alice", &alice), ("bob", &bob)] {
        run.send(&format!("{name} registers her/his Falcon key"), &[register_key_ix(&payer.pubkey(), &fal.public.0)], &payer, &[]);
        let meta = PqMetaAddress { kem: kem.meta.clone(), falcon_pk_hash: pk_hash(&fal.public.0) };
        let (v, txs) = send_stealth(&opener.pubkey(), &meta, &mint.pubkey()).unwrap();
        for (k, tx) in txs.iter().enumerate() {
            run.send(&format!("stealth vault for {name} ({}/2, ML-KEM ciphertext on chain)", k + 1), tx, &opener, &[]);
        }
        stealth.push(v);
    }
    let mut providers = vec![];
    for i in 0..2 {
        let kp = Keypair::new();
        run.send(&format!("provider {i} token account"), &token_account_ixs(&payer.pubkey(), &kp.pubkey(), &mint.pubkey(), &Keypair::new().pubkey(), ta_rent), &payer, &[&kp]);
        providers.push(kp.pubkey());
    }
    let change = Keypair::new();
    run.send("agent change account", &token_account_ixs(&payer.pubkey(), &change.pubkey(), &mint.pubkey(), &Keypair::new().pubkey(), ta_rent), &payer, &[&change]);

    // ---- the sequencer process ------------------------------------------------------------
    let notes_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../notes");
    std::fs::create_dir_all(notes_dir).unwrap();
    let seq_kp_path = format!("{notes_dir}/sequencer-solana.json");
    let seq_kp = read_keypair_file(&seq_kp_path).unwrap_or_else(|_| {
        let k = Keypair::new();
        write_keypair_file(&k, &seq_kp_path).unwrap();
        k
    });
    let seq_bal = run.rpc.client.get_balance(&seq_kp.pubkey()).unwrap_or(0);
    if seq_bal < 1_550_000_000 {
        run.send("fund the sequencer (fees + verifier buffer rent float)", &[system_instruction::transfer(&payer.pubkey(), &seq_kp.pubkey(), 1_550_000_000 - seq_bal)], &payer, &[]);
    }
    let exe = std::env::current_exe().unwrap().with_file_name("sequencer");
    let log_file = std::fs::File::create(format!("{notes_dir}/sequencer.log")).unwrap();
    let _child = Kill(
        Command::new(exe)
            .env("VINELAND_RPC", &url)
            .env("SEQ_KEYPAIR", &seq_kp_path)
            .env("SEQ_FALCON", format!("{notes_dir}/sequencer-falcon.json"))
            .env("BIND", "127.0.0.1:7311")
            .stderr(log_file)
            .spawn()
            .expect("start target/release/sequencer"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build().unwrap();
    let info: Value = loop {
        std::thread::sleep(Duration::from_millis(500));
        if let Ok(r) = http.get(format!("{SEQ_URL}/info")).send() {
            break r.json().unwrap();
        }
    };
    let seq_pk = FalconPublicKey(hex::decode(info["falcon_public"].as_str().unwrap()).unwrap());
    let seq_pkh = pk_hash(&seq_pk.0);
    println!("sequencer up: solana {} falcon {}", info["solana"], info["falcon_pk_hash"]);
    // the sequencer registers its key on first start; wait for it
    let (seq_fkey, _) = key_pda(&PQ_PROGRAM_ID, &seq_pkh);
    while run.rpc.client.get_account(&seq_fkey).is_err() {
        std::thread::sleep(Duration::from_secs(2));
    }

    // ---- intents and pre-confirmations ----------------------------------------------------------
    let agent = &members[0];
    let f: Value = http
        .post(format!("{SEQ_URL}/fund"))
        .json(&json!({"agent": agent.pubkey().to_string(), "note": notes[0], "mint": mint.pubkey().to_string(),
                      "treasury": treasury.pubkey().to_string(), "change": change.pubkey().to_string(),
                      "note_amount": NOTE, "fee_bps": FEE_BPS}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    println!("funded: {f}");
    let batch_id = f["batch_id"].as_u64().expect("fund ok");
    let intents: Vec<(&str, Pubkey, u64)> = vec![
        ("alice (stealth vault)", stealth[0].tokens(), 200_000),
        ("provider 0", providers[0], 100_000),
        ("bob (stealth vault)", stealth[1].tokens(), 150_000),
        ("provider 1", providers[1], 50_000),
        ("provider 0", providers[0], 25_000),
    ];
    let mut receipts = vec![];
    let _ = writeln!(run.log, "\n### Intents and pre-confirmations (off chain, sequencer on this box)\n\n| # | to | amount | sequencer time | round trip | Falcon pre-confirmation verified by the agent |\n|---|---|---|---|---|---|");
    for (nonce, (name, dest, amount)) in intents.iter().enumerate() {
        let sig = agent.sign_message(&intent_digest(&agent.pubkey(), dest, *amount, nonce as u64));
        let t = Instant::now();
        let r: Value = http
            .post(format!("{SEQ_URL}/intent"))
            .json(&json!({"agent": agent.pubkey().to_string(), "dest": dest.to_string(), "amount": amount, "nonce": nonce, "sig": sig.to_string()}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let rtt = t.elapsed().as_millis();
        let index = r["index"].as_u64().expect("intent accepted") as u16;
        let leaf: [u8; 32] = hex::decode(r["leaf"].as_str().unwrap()).unwrap().try_into().unwrap();
        assert_eq!(leaf, vineland_pq::batch_leaf(index, dest, *amount), "the leaf is exactly my payment");
        let pre = hex::decode(r["preconfirmation"].as_str().unwrap()).unwrap();
        let ok = seq_pk.verify(b"vineland/preconf/v1", &preconf_digest(&seq_pkh, batch_id, index, &leaf), &pre);
        assert!(ok);
        println!("  intent {nonce}: {name} {amount} -> batch {batch_id} #{index}, {} µs in the sequencer, {rtt} ms round trip", r["micros"]);
        let _ = writeln!(run.log, "| {index} | {name} | {amount} | {} µs | {rtt} ms | yes |", r["micros"]);
        receipts.push((index, leaf));
    }
    // two refusals
    let sig = agent.sign_message(&intent_digest(&agent.pubkey(), &providers[0], 10_000_000, 5));
    let over = http.post(format!("{SEQ_URL}/intent")).json(&json!({"agent": agent.pubkey().to_string(), "dest": providers[0].to_string(), "amount": 10_000_000u64, "nonce": 5, "sig": sig.to_string()})).send().unwrap();
    let forged = http.post(format!("{SEQ_URL}/intent")).json(&json!({"agent": agent.pubkey().to_string(), "dest": providers[0].to_string(), "amount": 1u64, "nonce": 5, "sig": sig.to_string()})).send().unwrap();
    let (s1, s2) = (over.status().as_u16(), forged.status().as_u16());
    assert_eq!((s1, s2), (402, 401));
    let _ = writeln!(run.log, "\nRefused by the sequencer: an intent above the remaining balance (HTTP {s1}), an intent whose agent signature does not match (HTTP {s2}).");

    // ---- settlement -------------------------------------------------------------------------------
    let t_settle = Instant::now();
    let c: Value = http.post(format!("{SEQ_URL}/close")).json(&json!({"agent": agent.pubkey().to_string()})).send().unwrap().json().unwrap();
    println!("close: {c}");
    let rec: Value = loop {
        std::thread::sleep(Duration::from_secs(20));
        let r: Value = http.get(format!("{SEQ_URL}/batch?id={batch_id}")).send().unwrap().json().unwrap();
        let n = r["signatures"].as_array().map(|a| a.len()).unwrap_or(0);
        println!("  batch {batch_id}: {} ({n} transactions so far, {} s)", r["status"], t_settle.elapsed().as_secs());
        if r["status"] != "settling" {
            break r;
        }
    };
    assert_eq!(rec["status"], "settled", "settlement failed: {}", rec["error"]);
    let settle_s = t_settle.elapsed().as_secs();

    // check the chain
    let payments: Vec<Payment> = serde_json::from_value(rec["payments"].clone()).unwrap();
    let bt = BatchTree::new(payments.clone());
    let batch: Pubkey = rec["batch"].as_str().unwrap().parse().unwrap();
    let st = parse_batch(&run.rpc.client.get_account_data(&batch).unwrap()).unwrap();
    assert_eq!(st.root, bt.root());
    assert_eq!((st.paid_count as usize, st.paid_total), (payments.len(), st.total));
    for (index, leaf) in &receipts {
        assert_eq!(bt.leaf(*index as usize), *leaf, "every pre-confirmed payment is in the settled root");
    }
    let mut expected = std::collections::HashMap::<Pubkey, u64>::new();
    for p in &payments {
        *expected.entry(p.dest).or_default() += p.amount;
    }
    for (d, amt) in &expected {
        assert_eq!(run.token(d), *amt);
    }
    let sigs: Vec<(String, String)> = serde_json::from_value(rec["signatures"].clone()).unwrap();
    let verifier_n = sigs.iter().filter(|(l, _)| l.starts_with("verifier")).count();

    // ---- a stealth recipient finds her pool-funded vault and spends it with Falcon ----------------
    let _ = writeln!(run.log, "\n### Stealth recipient spends (Falcon, verified on chain)\n\n| step | signature |\n|---|---|");
    let accounts = run
        .rpc
        .client
        .get_program_accounts_with_config(
            &PQ_PROGRAM_ID,
            RpcProgramAccountsConfig {
                filters: Some(vec![RpcFilterType::DataSize(vineland_pq::VAULT_LEN as u64)]),
                account_config: RpcAccountInfoConfig { encoding: Some(solana_account_decoder_client_types::UiAccountEncoding::Base64), ..Default::default() },
                ..Default::default()
            },
        )
        .unwrap();
    let mine: Vec<StealthVault> = accounts.iter().filter_map(|(k, a)| scan_vault(&alice.0, k, &a.data)).collect();
    assert_eq!(mine.len(), 1);
    println!("  alice scanned {} vaults, found hers holding {}", accounts.len(), run.token(&mine[0].tokens()));
    let alice_dest = Keypair::new();
    run.send("alice's destination account", &token_account_ixs(&payer.pubkey(), &alice_dest.pubkey(), &mint.pubkey(), &Keypair::new().pubkey(), ta_rent), &payer, &[&alice_dest]);
    let owner = VaultOwner { falcon: &alice.1, salt: mine[0].salt };
    run.send("alice spends her stealth vault (Falcon-512 verified in-program)", &owner.spend(&mine[0].address(), 0, &alice_dest.pubkey(), 200_000), &payer, &[]);
    assert_eq!(run.token(&alice_dest.pubkey()), 200_000);

    // ---- sweep the sequencer's SOL back -------------------------------------------------------------
    drop(_child);
    let left = run.rpc.client.get_balance(&seq_kp.pubkey()).unwrap();
    if left > 10_000 {
        run.send("sequencer returns its SOL", &[system_instruction::transfer(&seq_kp.pubkey(), &payer.pubkey(), left - 5_000)], &seq_kp, &[]);
    }
    let left = run.rpc.client.get_balance(&operator.pubkey()).unwrap();
    if left > 10_000 {
        run.send("operator returns its SOL", &[system_instruction::transfer(&operator.pubkey(), &payer.pubkey(), left - 5_000)], &operator, &[]);
    }
    let after = run.rpc.client.get_balance(&payer.pubkey()).unwrap();
    let spent = before.saturating_sub(after);
    println!("\nsettled {} payments with 1 proof ({verifier_n} verifier transactions) in {settle_s} s; payer spent {:.6} SOL", payments.len(), spent as f64 / 1e9);

    let mut doc = String::new();
    let _ = write!(
        doc,
        "# Route A on devnet\n\nWritten by `target/release/route_a_run` ({secs} s end to end). The sequencer is `client/src/bin/sequencer.rs`, run as its own process on the box.\n\n\
         - **{n} payments settled with one STARK proof**: {verifier_n} verifier transactions for the whole batch (Route B would run that many per payment).\n\
         - batch [`{batch}`]({bl}), escrow [`{esc}`]({el}), root `{root}` (Falcon-signed by the sequencer, verified on chain by OpenBatch)\n\
         - pool [`{pool}`]({pl}) (program [`{POOL_ID}`]({ppl})), verifier [`{VERIFIER_ID}`]({vl}), PQ program [`{PQ_PROGRAM_ID}`]({qpl})\n\
         - every pre-confirmation's leaf is at its position in the settled root (checked by the run); both stealth vaults were funded by the pool payout, not by the payer\n\
         - settlement took {settle_s} s from close to the last payout; payer `{payer}` spent {sol:.6} SOL net (rent float returned)\n",
        secs = started.elapsed().as_secs(),
        n = payments.len(),
        batch = batch,
        bl = link("address", &batch.to_string()),
        esc = rec["escrow"].as_str().unwrap(),
        el = link("address", rec["escrow"].as_str().unwrap()),
        root = rec["root"].as_str().unwrap(),
        pool = pool,
        pl = link("address", &pool.to_string()),
        ppl = link("address", &POOL_ID.to_string()),
        vl = link("address", &VERIFIER_ID.to_string()),
        qpl = link("address", &PQ_PROGRAM_ID.to_string()),
        payer = payer.pubkey(),
        sol = spent as f64 / 1e9,
    );
    doc.push_str(&run.log);
    let _ = writeln!(doc, "\n### Batch settlement (sent by the sequencer)\n\n| step | signature |\n|---|---|");
    for (label, s) in &sigs {
        let _ = writeln!(doc, "| {label} | [`{}`]({}) |", short(s), link("tx", s));
    }
    let _ = writeln!(doc, "\n### Payments in the batch\n\n| # | destination | amount |\n|---|---|---|");
    for (i, p) in payments.iter().enumerate() {
        let _ = writeln!(doc, "| {i} | [`{}`]({}) | {} |", p.dest, link("address", &p.dest.to_string()), p.amount);
    }
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/ROUTE_A_RUN.md"), doc).unwrap();
    println!("wrote docs/ROUTE_A_RUN.md");
}
