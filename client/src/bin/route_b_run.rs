//! Route B end to end on a live cluster, through `vineland_client::arch`:
//! router -> Route B plan -> relayer sending from on-chain buffer state ->
//! the riverrun verifier -> the pool's `withdraw_relayed` with the relayer fee
//! bound into the proof -> CLOSE.
//!
//! The relayer loop does not trust its own memory: before every pass it reads
//! the verifier buffer account and sends only the steps `arch::buffer::progress`
//! says are missing, so a dropped transaction or a restart costs nothing.
//!
//! Needs the pool program that has `withdraw_relayed` at `v2::POOL_ID` and the
//! verifier at `v2::VERIFIER_ID` on the target cluster, and ~2 SOL in
//! `~/.config/solana/id.json`. The default cluster is devnet; set
//! `VINELAND_RPC` for another (a local validator: `scripts/route_b_local.sh`).
//! Refuses mainnet (`Rpc::new`). Writes its cluster's section of
//! `docs/ROUTE_B_RUN.md` (devnet or local), leaving the other section as is.

use std::fmt::Write as _;
use std::time::Instant;

use riverrun_m31_verifier::client as staged_client;
use solana_sdk::{
    instruction::Instruction,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair, Signature, Signer},
    system_instruction,
};
use vineland_client::arch::{
    buffer::progress,
    fee_binding::{relayed_binding, withdraw_relayed_ix},
    fees::{quote_direct, FeeInputs},
    route_b::{plan_direct, Step},
    router::{decide, Payer, PaymentRequest, Route, RouterPolicy, Trust},
};
use vineland_client::v2::{self, allow_ix, deposit_ix, insert_ixs, token_account_ixs, Rpc, POOL_ID, VERIFIER_ID};
use vineland_client::{enc, prove_withdraw_bound, tree_from_deposits};
use vineland_client::Note;

const NOTE: u64 = 1_000_000;
const FEE_BPS: u16 = 197;
const RELAYER_FEE: u64 = 25_000;
const K_MIN: u32 = 3;
const MEMBERS: usize = 3;

fn rpc_url() -> String {
    std::env::var("VINELAND_RPC").unwrap_or_else(|_| v2::DEVNET_URL.to_string())
}

fn link(kind: &str, id: &str) -> String {
    match std::env::var("VINELAND_RPC") {
        Ok(url) => format!("https://explorer.solana.com/{kind}/{id}?cluster=custom&customUrl={url}"),
        Err(_) => format!("https://explorer.solana.com/{kind}/{id}?cluster=devnet"),
    }
}

struct Run {
    rpc: Rpc,
    log: String,
    sent: usize,
}

impl Run {
    fn send(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Signature {
        match self.rpc.land(ixs, payer, extra) {
            Ok((sig, size)) => {
                self.sent += 1;
                println!("  {label:<44} {sig}  ({size} B)");
                let _ = writeln!(self.log, "| {label} | [`{}`]({}) |", sig, link("tx", &sig.to_string()));
                sig
            }
            Err(e) => {
                eprintln!("  {label:<44} FAIL {}", e.lines().next().unwrap_or(""));
                std::process::exit(1);
            }
        }
    }

    fn token(&self, k: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.rpc.client.get_account_data(k).expect("token account")).unwrap().amount
    }

    fn account(&self, k: &Pubkey) -> Option<Vec<u8>> {
        self.rpc.client.get_account(k).ok().map(|a| a.data)
    }
}

fn main() {
    let rpc = Rpc::new(&rpc_url());
    let home = std::env::var("HOME").unwrap();
    let payer = read_keypair_file(format!("{home}/.config/solana/id.json")).expect("~/.config/solana/id.json");
    let mut run = Run { rpc, log: String::new(), sent: 0 };
    let started = Instant::now();
    let payer_before = run.rpc.client.get_balance(&payer.pubkey()).expect("payer balance");

    let operator = Keypair::new();
    let members: Vec<Keypair> = (0..MEMBERS).map(|_| Keypair::new()).collect();
    let relayer = Keypair::new();
    let (mint, treasury) = (Keypair::new(), Keypair::new());
    let pool = v2::pool_address(&operator.pubkey(), &mint.pubkey());
    let ta_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(165).unwrap();
    let mint_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN).unwrap();
    println!("cluster          : {}", run.rpc.url);
    println!("pool program     : {POOL_ID}");
    println!("verifier program : {VERIFIER_ID}");
    println!("pool             : {pool}\n");

    let mut fund = vec![
        system_instruction::transfer(&payer.pubkey(), &operator.pubkey(), 100_000_000),
        system_instruction::transfer(&payer.pubkey(), &relayer.pubkey(), 1_600_000_000),
    ];
    for m in &members {
        fund.push(system_instruction::transfer(&payer.pubkey(), &m.pubkey(), 10_000_000));
    }
    run.send("fund roles", &fund, &payer, &[]);
    let mut ixs = vec![
        system_instruction::create_account(&operator.pubkey(), &mint.pubkey(), mint_rent, spl_token::state::Mint::LEN as u64, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &operator.pubkey(), None, 6).unwrap(),
    ];
    ixs.extend(token_account_ixs(&operator.pubkey(), &treasury.pubkey(), &mint.pubkey(), &operator.pubkey(), ta_rent));
    run.send("test dollar + treasury", &ixs, &operator, &[&mint, &treasury]);
    run.send(
        "initialize pool",
        &[v2::initialize_ix(&operator.pubkey(), &mint.pubkey(), &treasury.pubkey(), NOTE, FEE_BPS, K_MIN)],
        &operator,
        &[],
    );

    let notes: Vec<Note> = (0..MEMBERS).map(|_| Note::new(&pool)).collect();
    for (i, m) in members.iter().enumerate() {
        let ta = Keypair::new();
        let mut ixs = token_account_ixs(&operator.pubkey(), &ta.pubkey(), &mint.pubkey(), &m.pubkey(), ta_rent);
        ixs.push(spl_token::instruction::mint_to(&spl_token::id(), &mint.pubkey(), &ta.pubkey(), &operator.pubkey(), &[], NOTE).unwrap());
        ixs.push(allow_ix(&pool, &operator.pubkey(), &m.pubkey()));
        run.send(&format!("member {i}: token account, 1 note, approved"), &ixs, &operator, &[&ta]);
        run.send(&format!("member {i} deposits"), &[deposit_ix(&pool, &mint.pubkey(), &m.pubkey(), &ta.pubkey(), notes[i].commitment())], m, &[]);
        for part in 0..3 {
            run.send(&format!("fold leaf {i} ({}/3)", part + 1), &insert_ixs(&pool, notes[i].commitment()), &relayer, &[]);
        }
    }
    let deposits = run.rpc.deposits(&pool).expect("deposit records");
    let tree = tree_from_deposits(&deposits, deposits.len() as u32).expect("canonical leaves");
    let (root, covered) = run.rpc.tree_state(&pool).expect("tree").latest().expect("root");
    assert_eq!((root, covered), (enc(&tree.root()), 3), "on-chain root == client root");

    // Router.
    let policy = RouterPolicy::default();
    let req = PaymentRequest { amount: NOTE, payer: Payer::Human, trust: Trust::L1Only, needs_instant: false };
    let decision = decide(&policy, &req, false);
    println!("  router: {:?} ({:?})", decision.route, decision.reason);
    assert_eq!(decision.route, Route::DirectL1);
    let _ = writeln!(run.log, "| router | `{:?}` because `{:?}` |", decision.route, decision.reason);

    // Recipient and relayer fee accounts; the proof is bound to both and to the fee.
    let (clean_ta, relayer_ta) = (Keypair::new(), Keypair::new());
    let clean = Keypair::new().pubkey();
    run.send("relayer opens recipient account", &token_account_ixs(&relayer.pubkey(), &clean_ta.pubkey(), &mint.pubkey(), &clean, ta_rent), &relayer, &[&clean_ta]);
    run.send(
        "relayer opens its fee account",
        &token_account_ixs(&relayer.pubkey(), &relayer_ta.pubkey(), &mint.pubkey(), &relayer.pubkey(), ta_rent),
        &relayer,
        &[&relayer_ta],
    );
    let bound = relayed_binding(&clean_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE);
    let t0 = Instant::now();
    let bundle = prove_withdraw_bound(&notes[0], &tree, 0, &bound);
    println!("  member 0 proves locally, bound to (recipient, relayer fee account, {RELAYER_FEE}): {} ms", t0.elapsed().as_millis());

    let buffer = Keypair::new();
    let plan = plan_direct(&VERIFIER_ID, &relayer.pubkey(), &buffer.pubkey(), &bundle).expect("known plan labels");
    let quote = quote_direct(&plan, &relayer, &buffer, FeeInputs { lamports_per_signature: 5_000, micro_lamports_per_cu: 0 });
    println!("  plan: {} verification txs ({:?}); relayer fronts {} lamports rent, spends {}", plan.counts.verification_txs(), plan.counts, quote.rent_float_lamports, quote.spent_lamports());

    // The relayer loop: read the buffer, send what is missing, repeat.
    let t1 = Instant::now();
    let mut passes = 0;
    let mut keep = Vec::new();
    // ROUTE_B_DROP_EVERY=n withholds every n-th transaction in the first pass
    // (WRITEs only; the SEAL guard then ends the pass), to show the second
    // pass recovering from what the chain holds.
    let drop_every: Option<usize> = std::env::var("ROUTE_B_DROP_EVERY").ok().and_then(|v| v.parse().ok()).filter(|n| *n > 1);
    let mut withheld = 0;
    loop {
        let p = progress(run.account(&buffer.pubkey()).as_deref(), &plan, &bundle, &relayer.pubkey()).expect("our own buffer");
        if p.finalized {
            break;
        }
        passes += 1;
        assert!(passes <= 3, "no progress after 3 passes");
        let remaining = p.remaining();
        println!("  pass {passes}: {} of {} steps missing on chain", remaining.len(), plan.txs.len());
        for k in remaining {
            let t = &plan.txs[k];
            if plan.steps[k] == Step::Seal {
                // The verifier seals whatever the account holds: never SEAL
                // before every WRITE is on chain byte for byte.
                let now = progress(run.account(&buffer.pubkey()).as_deref(), &plan, &bundle, &relayer.pubkey()).expect("our own buffer");
                if !now.ready_to_seal(&plan) {
                    println!("  SEAL held back: {} WRITEs not on chain yet, ending pass {passes}", now.remaining().iter().filter(|&&i| i < k).count());
                    break;
                }
            }
            if passes == 1 && matches!(plan.steps[k], Step::Write { .. }) && drop_every.is_some_and(|n| k % n == n - 1) {
                withheld += 1;
                continue;
            }
            let extra: Vec<&Keypair> = if t.buffer_signs { vec![&buffer] } else { vec![] };
            match run.rpc.land(&t.instructions, &relayer, &extra) {
                Ok((sig, _)) => {
                    run.sent += 1;
                    if matches!(plan.steps[k], Step::CreateInit | Step::Seal | Step::Finalize) || k % 50 == 0 {
                        println!("  verifier {:>3}/{} {:<26} {sig}", k + 1, plan.txs.len(), t.label);
                    }
                    keep.push((format!("pass {passes}, {}", t.label), sig));
                }
                // End the pass; the next one re-reads the chain.
                Err(e) => {
                    let why = v2::explain(e.lines().next().unwrap_or(""));
                    println!("  {} refused, ending pass {passes}: {why}", t.label);
                    break;
                }
            }
        }
    }
    let verify_s = t1.elapsed().as_secs();
    if withheld > 0 {
        println!("  {withheld} WRITEs withheld in pass 1; pass 2 found and sent exactly what the chain lacked");
        let _ = writeln!(run.log, "| resume | {withheld} WRITEs withheld in pass 1; pass 2 read the buffer and sent only the missing steps |");
    }
    for (label, sig) in keep {
        let _ = writeln!(run.log, "| verifier: {label} | [`{sig}`]({}) |", link("tx", &sig.to_string()));
    }
    let _ = writeln!(run.log, "| verifier buffer ({} transactions, {passes} pass(es), {verify_s} s) | [`{}`]({}) |", plan.txs.len(), buffer.pubkey(), link("address", &buffer.pubkey().to_string()));

    let nf = bundle.nullifier_bytes();
    let wsig = run.send(
        "withdraw_relayed (fee bound in proof)",
        &[withdraw_relayed_ix(&pool, &mint.pubkey(), &treasury.pubkey(), &buffer.pubkey(), &clean_ta.pubkey(), &relayer_ta.pubkey(), &relayer.pubkey(), nf, RELAYER_FEE)],
        &relayer,
        &[],
    );
    run.send("CLOSE buffer (rent back)", &[staged_client::close(&VERIFIER_ID, &buffer.pubkey(), &relayer.pubkey(), &relayer.pubkey())], &relayer, &[]);

    let (clean_bal, relayer_bal, treasury_bal) = (run.token(&clean_ta.pubkey()), run.token(&relayer_ta.pubkey()), run.token(&treasury.pubkey()));
    let pool_fee = NOTE * FEE_BPS as u64 / 10_000;
    assert_eq!((clean_bal, relayer_bal, treasury_bal), (NOTE - pool_fee - RELAYER_FEE, RELAYER_FEE, pool_fee));
    for (label, kp) in [("relayer returns its SOL", &relayer), ("operator returns its SOL", &operator)] {
        let left = run.rpc.client.get_balance(&kp.pubkey()).unwrap_or(0);
        if left > 10_000 {
            run.send(label, &[system_instruction::transfer(&kp.pubkey(), &payer.pubkey(), left - 5_000)], kp, &[]);
        }
    }
    let elapsed = started.elapsed().as_secs();
    println!("\nrecipient {clean_bal}, relayer fee {relayer_bal}, treasury {treasury_bal}; {} transactions in {elapsed} s (verification {verify_s} s)", run.sent);

    let payer_after = run.rpc.client.get_balance(&payer.pubkey()).unwrap_or(0);
    let spent = payer_before.saturating_sub(payer_after);
    println!("payer {}: spent {} lamports, {} left", payer.pubkey(), spent, payer_after);
    let local = run.rpc.url.contains("127.0.0.1") || run.rpc.url.contains("localhost");
    let (key, title, note) = if local {
        (
            "local",
            "Local validator",
            "These signatures exist only on that local ledger (deleted after the run); they are not on any public explorer. The programs are the pool built from this branch and the verifier binary dumped from devnet, at their devnet addresses.\n\n",
        )
    } else {
        ("devnet", "Solana devnet", "")
    };
    let section = format!(
        "<!-- begin {key} -->\n## {title}\n\nCluster: `{}`. Written by `cargo run --release --bin route_b_run`.\n\n{note}\
         router -> Route B plan -> relayer reading the verifier buffer on chain -> riverrun verifier -> \
         `withdraw_relayed` with the relayer fee bound into the proof -> CLOSE.\n\n\
         - transactions sent: {} in {elapsed} s; verification {} transactions in {verify_s} s over {passes} pass(es)\n\
         - payout: recipient `{clean_bal}`, relayer fee `{relayer_bal}` (bound in the proof), pool fee to treasury `{treasury_bal}`\n\
         - pool program [`{POOL_ID}`]({}), verifier [`{VERIFIER_ID}`]({}), pool [`{pool}`]({})\n\
         - SOL: payer `{}` spent {spent} lamports ({:.6} SOL) in this run, {:.6} SOL left\n\
         - payout transaction (`withdraw_relayed`): [`{wsig}`]({})\n\n| step | signature |\n|---|---|\n{}<!-- end {key} -->\n",
        run.rpc.url,
        run.sent,
        plan.txs.len(),
        link("address", &POOL_ID.to_string()),
        link("address", &VERIFIER_ID.to_string()),
        link("address", &pool.to_string()),
        payer.pubkey(),
        spent as f64 / 1e9,
        payer_after as f64 / 1e9,
        link("tx", &wsig.to_string()),
        run.log
    );
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/ROUTE_B_RUN.md");
    let old = std::fs::read_to_string(path).unwrap_or_else(|_| "# Route B runs\n\n".into());
    let (b, e) = (format!("<!-- begin {key} -->"), format!("<!-- end {key} -->\n"));
    let doc = match (old.find(&b), old.find(&e)) {
        (Some(i), Some(j)) if j > i => format!("{}{section}{}", &old[..i], &old[j + e.len()..]),
        _ => format!("{}\n{section}", old.trim_end()),
    };
    std::fs::write(path, doc).expect("write docs/ROUTE_B_RUN.md");
}
