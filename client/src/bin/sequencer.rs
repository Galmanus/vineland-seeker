//! The Route A sequencer: takes payment intents, answers each with a
//! Falcon-signed pre-confirmation in milliseconds, and settles a batch of
//! them on Solana with ONE shielded-pool withdrawal (one riverrun STARK proof
//! through the staged verifier) whose payout is bound to the batch's escrow.
//!
//! Flow for one funding note:
//!   POST /fund     the payer delegates one pool note to the sequencer (its
//!                  secret, pool, mint, treasury and a change account). The
//!                  sequencer checks the deposit is on chain.
//!   POST /intent   {agent, dest, amount, nonce, sig}: `sig` is the agent's
//!                  ed25519 signature over SHA256("vineland/intent/v1" ||
//!                  agent || dest || amount || nonce). Checked with the
//!                  remaining balance; the reply is a pre-confirmation:
//!                  (batch id, position, leaf) signed by the sequencer's
//!                  Falcon-512 key.
//!   POST /close    {agent}: settle in the background:
//!                  1. Merkle root of the payments (+ change), Falcon-signed
//!                     and verified on chain by vineland-pq OpenBatch, which
//!                     creates the batch escrow;
//!                  2. one STARK proof of the note, bound to (escrow, sequencer
//!                     fee account, fee), verified by the staged verifier;
//!                  3. pool withdraw_relayed pays the escrow;
//!                  4. SettleBatch pays every payment by Merkle path.
//!   GET  /batch?id=N   status and every signature.
//!   GET  /info         sequencer keys.
//!
//! Trust (honest): the payer hands the sequencer its note secret, so the
//! sequencer has custody of that note until settlement (the architecture
//! sketch puts the sequencer in a TEE; this one is a process on the box).
//! What the payer gets in return is checkable: every pre-confirmation is a
//! Falcon signature over the exact (batch, position, destination, amount),
//! and the on-chain root is Falcon-signed by the same key, so a settled batch
//! that omits a pre-confirmed payment is provable equivocation.
//!
//! One batch = one funding note = one proof. Several payers in one batch
//! would need one proof per note, or a recursive/aggregating prover, which
//! riverrun does not have (see docs/ROUTE_A.md).
//!
//! Config (env): VINELAND_RPC (default devnet), SEQ_KEYPAIR (Solana key that
//! pays fees and fronts the verifier buffer rent), SEQ_FALCON (file holding
//! the Falcon key; created on first run), BIND (default 127.0.0.1:7311),
//! SEQ_FEE (default 25000, the relayer fee bound in the proof).
//! Build with `--features relayed-pool` (the pool with withdraw_relayed).

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use riverrun_m31_verifier::client as staged_client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use solana_sdk::{
    pubkey::Pubkey,
    signature::{read_keypair_file, write_keypair_file, Keypair, Signature, Signer},
};
use tiny_http::{Header, Method, Request, Response, Server};
use vineland_client::arch::batch::{intent_digest, preconf_digest, batch_message, batch_pda, batch_tokens_pda, open_batch_ix, settle_ix, BatchTree, Payment};
use vineland_client::arch::fee_binding::{relayed_binding, withdraw_relayed_ix};
use vineland_client::arch::pq::FalconKeypair;
use vineland_client::arch::pq_vault::{key_pda, pk_hash, register_key_ix, PQ_PROGRAM_ID};
use vineland_client::arch::relay::relay_staged;
use vineland_client::arch::route_b::plan_direct;
use vineland_client::v2::{self, token_account_ixs, Rpc, VERIFIER_ID};
use vineland_client::{enc, prove_withdraw_bound, tree_from_deposits, Note};

#[derive(Deserialize)]
struct FundReq {
    agent: String,
    note: Note,
    mint: String,
    treasury: String,
    change: String,
    note_amount: u64,
    fee_bps: u16,
}

struct Funding {
    note: Note,
    pool: Pubkey,
    mint: Pubkey,
    treasury: Pubkey,
    change: Pubkey,
    available: u64,
    net: u64,
    nonce: u64,
    batch_id: u64,
    payments: Vec<Payment>,
    closed: bool,
}

#[derive(Clone, Serialize, Default)]
struct BatchRecord {
    id: u64,
    agent: String,
    status: String,
    payments: Vec<Payment>,
    root: String,
    batch: String,
    escrow: String,
    signatures: Vec<(String, String)>,
    verifier_txs: usize,
    error: Option<String>,
    seconds: u64,
}

struct Seq {
    rpc_url: String,
    solana: Keypair,
    falcon: FalconKeypair,
    fee: u64,
    fundings: Mutex<HashMap<Pubkey, Funding>>,
    batches: Mutex<HashMap<u64, BatchRecord>>,
    next_id: Mutex<u64>,
}

impl Seq {
    fn pkh(&self) -> [u8; 32] {
        pk_hash(&self.falcon.public.0)
    }
}

fn load_falcon(path: &str) -> FalconKeypair {
    if let Ok(s) = std::fs::read_to_string(path) {
        let v: Value = serde_json::from_str(&s).expect("falcon key file");
        let sk = hex::decode(v["sign_key"].as_str().unwrap()).unwrap();
        let pk = hex::decode(v["public"].as_str().unwrap()).unwrap();
        return FalconKeypair::from_bytes(&sk, &pk).expect("valid Falcon key");
    }
    let k = FalconKeypair::generate();
    let (sk, pk) = k.to_bytes();
    std::fs::write(path, json!({"sign_key": hex::encode(sk), "public": hex::encode(pk)}).to_string()).expect("write falcon key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    k
}

fn reply(req: Request, code: u16, body: Value) {
    let h = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    let _ = req.respond(Response::from_string(body.to_string()).with_status_code(code).with_header(h));
}

fn main() {
    let rpc_url = std::env::var("VINELAND_RPC").unwrap_or_else(|_| v2::DEVNET_URL.to_string());
    assert!(!rpc_url.contains("mainnet"), "devnet only: the programs are not audited");
    let kp_path = std::env::var("SEQ_KEYPAIR").expect("SEQ_KEYPAIR");
    let solana = read_keypair_file(&kp_path).unwrap_or_else(|_| {
        let k = Keypair::new();
        write_keypair_file(&k, &kp_path).expect("write SEQ_KEYPAIR");
        k
    });
    let falcon = load_falcon(&std::env::var("SEQ_FALCON").expect("SEQ_FALCON"));
    let fee = std::env::var("SEQ_FEE").ok().and_then(|v| v.parse().ok()).unwrap_or(25_000);
    let start_id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let seq = Arc::new(Seq {
        rpc_url,
        solana,
        falcon,
        fee,
        fundings: Mutex::new(HashMap::new()),
        batches: Mutex::new(HashMap::new()),
        next_id: Mutex::new(start_id),
    });

    // register the Falcon key on chain once (OpenBatch verifies against it)
    let rpc = Rpc::new(&seq.rpc_url);
    let (fkey, _) = key_pda(&PQ_PROGRAM_ID, &seq.pkh());
    if rpc.client.get_account(&fkey).is_err() {
        match rpc.land(&[register_key_ix(&seq.solana.pubkey(), &seq.falcon.public.0)], &seq.solana, &[]) {
            Ok((sig, _)) => eprintln!("sequencer Falcon key registered: {sig}"),
            Err(e) => eprintln!("could not register the Falcon key yet ({e}); fund {} and restart", seq.solana.pubkey()),
        }
    }

    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:7311".into());
    let server = Server::http(&bind).expect("bind");
    eprintln!("sequencer on http://{bind}  solana {}  falcon {}", seq.solana.pubkey(), hex::encode(seq.pkh()));
    for mut req in server.incoming_requests() {
        let mut body = String::new();
        if req.as_reader().take(1 << 20).read_to_string(&mut body).is_err() {
            reply(req, 400, json!({"error": "body"}));
            continue;
        }
        let url = req.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let out = match (req.method(), path) {
            (Method::Get, "/info") => Ok(json!({
                "solana": seq.solana.pubkey().to_string(),
                "falcon_public": hex::encode(&seq.falcon.public.0),
                "falcon_pk_hash": hex::encode(seq.pkh()),
                "falcon_key_account": fkey.to_string(),
                "program": PQ_PROGRAM_ID.to_string(),
            })),
            (Method::Post, "/fund") => fund(&seq, &body),
            (Method::Post, "/intent") => intent(&seq, &body),
            (Method::Post, "/close") => close(&seq, &body),
            (Method::Get, "/batch") => {
                let id: u64 = query.trim_start_matches("id=").parse().unwrap_or(0);
                seq.batches.lock().unwrap().get(&id).map(|b| json!(b)).ok_or((404, "no such batch".to_string()))
            }
            _ => Err((404, "not found".to_string())),
        };
        match out {
            Ok(v) => reply(req, 200, v),
            Err((code, e)) => reply(req, code, json!({"error": e})),
        }
    }
}

type R = Result<Value, (u16, String)>;

fn bad<E: std::fmt::Display>(e: E) -> (u16, String) {
    (400, e.to_string())
}

fn fund(seq: &Arc<Seq>, body: &str) -> R {
    let f: FundReq = serde_json::from_str(body).map_err(bad)?;
    let agent: Pubkey = f.agent.parse().map_err(bad)?;
    let pool: Pubkey = f.note.pool.parse().map_err(bad)?;
    let rpc = Rpc::new(&seq.rpc_url);
    let deposits = rpc.deposits(&pool).map_err(|e| (502, e))?;
    let c = f.note.commitment();
    if !deposits.iter().any(|d| d.commitment == c && !d.exited) {
        return Err((400, "the note's commitment is not a live deposit of that pool".into()));
    }
    let pool_fee = f.note_amount * f.fee_bps as u64 / 10_000;
    let net = f.note_amount.checked_sub(pool_fee + seq.fee).ok_or((400, "note smaller than fees".to_string()))?;
    let id = {
        let mut n = seq.next_id.lock().unwrap();
        *n += 1;
        *n
    };
    seq.fundings.lock().unwrap().insert(
        agent,
        Funding {
            note: f.note,
            pool,
            mint: f.mint.parse().map_err(bad)?,
            treasury: f.treasury.parse().map_err(bad)?,
            change: f.change.parse().map_err(bad)?,
            available: net,
            net,
            nonce: 0,
            batch_id: id,
            payments: vec![],
            closed: false,
        },
    );
    Ok(json!({"batch_id": id, "available": net, "sequencer_fee": seq.fee, "pool_fee": pool_fee}))
}

fn intent(seq: &Arc<Seq>, body: &str) -> R {
    let t0 = Instant::now();
    let v: Value = serde_json::from_str(body).map_err(bad)?;
    let agent: Pubkey = v["agent"].as_str().unwrap_or("").parse().map_err(bad)?;
    let dest: Pubkey = v["dest"].as_str().unwrap_or("").parse().map_err(bad)?;
    let amount = v["amount"].as_u64().ok_or((400, "amount".to_string()))?;
    let nonce = v["nonce"].as_u64().ok_or((400, "nonce".to_string()))?;
    let sig: Signature = v["sig"].as_str().unwrap_or("").parse().map_err(bad)?;
    if !sig.verify(agent.as_ref(), &intent_digest(&agent, &dest, amount, nonce)) {
        return Err((401, "bad agent signature".into()));
    }
    let mut fs = seq.fundings.lock().unwrap();
    let f = fs.get_mut(&agent).ok_or((404, "agent has no funding".to_string()))?;
    if f.closed {
        return Err((409, "batch already closed".into()));
    }
    if nonce != f.nonce {
        return Err((409, format!("nonce: expected {}", f.nonce)));
    }
    if amount == 0 || amount > f.available {
        return Err((402, format!("insufficient: {} available", f.available)));
    }
    // the last slot is kept for the change payment
    if f.payments.len() + 2 > vineland_pq::MAX_BATCH {
        return Err((409, "batch full".into()));
    }
    let index = f.payments.len() as u16;
    let leaf = vineland_pq::batch_leaf(index, &dest, amount);
    let pre = seq.falcon.sign(b"vineland/preconf/v1", &preconf_digest(&seq.pkh(), f.batch_id, index, &leaf));
    f.payments.push(Payment { dest, amount });
    f.available -= amount;
    f.nonce += 1;
    Ok(json!({
        "batch_id": f.batch_id,
        "index": index,
        "leaf": hex::encode(leaf),
        "preconfirmation": hex::encode(pre),
        "sequencer_falcon_pk_hash": hex::encode(seq.pkh()),
        "available": f.available,
        "micros": t0.elapsed().as_micros() as u64,
    }))
}

fn close(seq: &Arc<Seq>, body: &str) -> R {
    let v: Value = serde_json::from_str(body).map_err(bad)?;
    let agent: Pubkey = v["agent"].as_str().unwrap_or("").parse().map_err(bad)?;
    let (id, payments) = {
        let mut fs = seq.fundings.lock().unwrap();
        let f = fs.get_mut(&agent).ok_or((404, "agent has no funding".to_string()))?;
        if f.closed || f.payments.is_empty() {
            return Err((409, "nothing to close".into()));
        }
        f.closed = true;
        let mut p = f.payments.clone();
        if f.available > 0 {
            p.push(Payment { dest: f.change, amount: f.available });
        }
        (f.batch_id, p)
    };
    let rec = BatchRecord { id, agent: agent.to_string(), status: "settling".into(), payments: payments.clone(), ..Default::default() };
    seq.batches.lock().unwrap().insert(id, rec);
    let s = seq.clone();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| settle(&s, agent, id, payments)));
        let mut b = s.batches.lock().unwrap();
        let rec = b.get_mut(&id).unwrap();
        rec.seconds = t0.elapsed().as_secs();
        match r {
            Ok(Ok(())) => rec.status = "settled".into(),
            Ok(Err(e)) => {
                rec.status = "failed".into();
                rec.error = Some(e);
            }
            Err(_) => {
                rec.status = "failed".into();
                rec.error = Some("panic during settlement".into());
            }
        }
    });
    Ok(json!({"batch_id": id, "status": "settling"}))
}

fn settle(seq: &Arc<Seq>, agent: Pubkey, id: u64, payments: Vec<Payment>) -> Result<(), String> {
    let rpc = Rpc::new(&seq.rpc_url);
    let log = |label: &str, sig: Signature| {
        eprintln!("  batch {id}: {label} {sig}");
        seq.batches.lock().unwrap().get_mut(&id).unwrap().signatures.push((label.to_string(), sig.to_string()));
    };
    let (note, pool, mint, treasury, net) = {
        let fs = seq.fundings.lock().unwrap();
        let f = &fs[&agent];
        (f.note.clone(), f.pool, f.mint, f.treasury, f.net)
    };
    let tree = BatchTree::new(payments);
    assert_eq!(tree.total(), net, "payments + change = the note's net payout");
    let pkh = seq.pkh();
    let (batch, _) = batch_pda(&PQ_PROGRAM_ID, &pkh, id);
    let (escrow, _) = batch_tokens_pda(&PQ_PROGRAM_ID, &batch);
    {
        let mut b = seq.batches.lock().unwrap();
        let r = b.get_mut(&id).unwrap();
        r.root = hex::encode(tree.root());
        r.batch = batch.to_string();
        r.escrow = escrow.to_string();
    }
    let me = &seq.solana;
    // 1. the Falcon-signed root, verified on chain; creates the escrow
    let n = tree.payments.len() as u16;
    let sig = seq.falcon.sign(vineland_pq::falcon::CONTEXT, &batch_message(&PQ_PROGRAM_ID, &pkh, id, &tree.root(), n, tree.total(), &mint));
    let (fkey, _) = key_pda(&PQ_PROGRAM_ID, &pkh);
    let (s, _) = rpc.land(&open_batch_ix(&me.pubkey(), &pkh, &fkey, id, &tree, &mint, &sig), me, &[])?;
    log("OpenBatch (sequencer Falcon signature over the root, verified on chain)", s);
    // the sequencer's fee account
    let fee_ta = Keypair::new();
    let rent = rpc.client.get_minimum_balance_for_rent_exemption(165).map_err(|e| e.to_string())?;
    let (s, _) = rpc.land(&token_account_ixs(&me.pubkey(), &fee_ta.pubkey(), &mint, &me.pubkey(), rent), me, &[&fee_ta])?;
    log("sequencer fee account", s);
    // 2. one STARK proof for the whole batch, bound to the escrow
    let deposits = rpc.deposits(&pool)?;
    let (root, covered) = rpc.tree_state(&pool)?.latest().ok_or("no root")?;
    let ptree = tree_from_deposits(&deposits, covered).ok_or("deposit tree")?;
    if enc(&ptree.root()) != root {
        return Err("client tree != on-chain root".into());
    }
    let c = note.commitment();
    let index = deposits.iter().find(|d| d.commitment == c).ok_or("note not deposited")?.index;
    let bound = relayed_binding(&escrow, &fee_ta.pubkey(), seq.fee);
    let t = Instant::now();
    let bundle = prove_withdraw_bound(&note, &ptree, index, &bound);
    eprintln!("  batch {id}: proved in {} ms", t.elapsed().as_millis());
    let buffer = Keypair::new();
    let plan = plan_direct(&VERIFIER_ID, &me.pubkey(), &buffer.pubkey(), &bundle).map_err(|e| format!("{e:?}"))?;
    seq.batches.lock().unwrap().get_mut(&id).unwrap().verifier_txs = plan.txs.len();
    let mut count = 0usize;
    relay_staged(&rpc, &plan, &bundle, me, &buffer, &mut |k, label, sig| {
        count += 1;
        log(&format!("verifier {}/{} {label}", k + 1, plan.txs.len()), sig);
    })?;
    // 3. the pool pays the escrow
    let (s, _) = rpc.land(
        &[withdraw_relayed_ix(&pool, &mint, &treasury, &buffer.pubkey(), &escrow, &fee_ta.pubkey(), &me.pubkey(), bundle.nullifier_bytes(), seq.fee)],
        me,
        &[],
    )?;
    log("pool withdraw_relayed -> batch escrow (proof-bound)", s);
    let (s, _) = rpc.land(&[staged_client::close(&VERIFIER_ID, &buffer.pubkey(), &me.pubkey(), &me.pubkey())], me, &[])?;
    log("CLOSE verifier buffer (rent back)", s);
    // 4. pay every entry by Merkle path, four per transaction
    let idx: Vec<usize> = (0..tree.payments.len()).collect();
    for chunk in idx.chunks(4) {
        let (s, _) = rpc.land(&[settle_ix(&batch, &tree, chunk)], me, &[])?;
        log(&format!("SettleBatch entries {:?}", chunk), s);
    }
    Ok(())
}
