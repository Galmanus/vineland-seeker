//! Where the tests' transactions land: LiteSVM in-process, or a real
//! validator over JSON-RPC. The same client code drives both, so the local
//! validator run (plan 2, Task 3) exercises exactly what LiteSVM pinned.
//!
//! The RPC side shells out to `curl` rather than pulling solana-client into
//! the test build; serde_json and base64 are already in the lockfile.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_sdk::{
    account::Account,
    hash::Hash,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction,
    transaction::{Transaction, TransactionError},
};
use std::io::Write;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

/// The transaction error and the program logs that came with it.
pub type SendError = (TransactionError, Vec<String>);

pub trait Chain {
    fn airdrop(&mut self, to: &Pubkey, lamports: u64);
    fn rent(&self, len: usize) -> u64;
    /// A blockhash no earlier transaction of this run used, so two
    /// byte-identical transactions (an `insert` repeated) stay distinct.
    fn blockhash(&mut self) -> Hash;
    /// Lands `tx` and returns the compute units it consumed.
    fn send(&mut self, tx: Transaction) -> Result<u64, SendError>;
    /// Lands every transaction (independent of each other: no order between
    /// them), reporting how many have landed. The default sends one by one.
    fn send_many(&mut self, txs: Vec<Transaction>, on: &mut dyn FnMut(usize)) -> Result<(), SendError> {
        for (i, tx) in txs.into_iter().enumerate() {
            self.send(tx)?;
            on(i + 1);
        }
        Ok(())
    }
    fn account(&self, key: &Pubkey) -> Option<Account>;
    /// LiteSVM only: write an account without a transaction.
    fn set_account(&mut self, key: Pubkey, account: Account);
}

pub struct Svm(pub LiteSVM);

impl Chain for Svm {
    fn airdrop(&mut self, to: &Pubkey, lamports: u64) {
        self.0.airdrop(to, lamports).unwrap();
    }
    fn rent(&self, len: usize) -> u64 {
        self.0.minimum_balance_for_rent_exemption(len)
    }
    fn blockhash(&mut self) -> Hash {
        self.0.latest_blockhash()
    }
    fn send(&mut self, tx: Transaction) -> Result<u64, SendError> {
        let r = self.0.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|f| (f.err, f.meta.logs));
        self.0.expire_blockhash();
        r
    }
    fn account(&self, key: &Pubkey) -> Option<Account> {
        self.0.get_account(key)
    }
    fn set_account(&mut self, key: Pubkey, account: Account) {
        self.0.set_account(key, account).unwrap();
    }

    /// As a cluster: one blockhash serves the whole batch (it expires after).
    fn send_many(&mut self, txs: Vec<Transaction>, on: &mut dyn FnMut(usize)) -> Result<(), SendError> {
        for (i, tx) in txs.into_iter().enumerate() {
            self.0.send_transaction(tx).map_err(|f| (f.err, f.meta.logs))?;
            on(i + 1);
        }
        self.0.expire_blockhash();
        Ok(())
    }
}

pub struct Rpc {
    url: String,
    last: Option<Hash>,
    /// Devnet has no RPC airdrop: a funded key pays instead, at most `cap`
    /// lamports to any other account (throwaway depositors).
    funder: Option<(Keypair, u64)>,
}

impl Rpc {
    pub fn new(url: &str) -> Self {
        Rpc { url: url.to_string(), last: None, funder: None }
    }

    pub fn with_funder(url: &str, funder: Keypair, cap: u64) -> Self {
        Rpc { url: url.to_string(), last: None, funder: Some((funder, cap)) }
    }

    /// One JSON-RPC call. HTTP 429 (public devnet rate-limits per IP and per
    /// method) and transport failures back off from 0.5 s up to 8 s and retry
    /// the same body, up to 12 times; re-sending a signed transaction is safe,
    /// the cluster drops duplicates.
    fn call(&self, method: &str, params: Value) -> Result<Value, Value> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let mut wait = Duration::from_millis(500);
        for attempt in 0.. {
            let mut child = Command::new("curl")
                .args(["-sS", "--max-time", "30", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@-", &self.url])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("curl");
            child.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            let parsed: Option<Value> = serde_json::from_slice(&out.stdout).ok();
            let limited = parsed.as_ref().is_none_or(|v| v["code"] == 429 || v["error"]["code"] == 429);
            if limited && attempt < 12 {
                std::thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(8));
                continue;
            }
            let v = parsed.unwrap_or_else(|| panic!("{method}: not JSON: {}", String::from_utf8_lossy(&out.stdout)));
            return match v.get("error") {
                Some(e) => Err(e.clone()),
                None => Ok(v["result"].clone()),
            };
        }
        unreachable!()
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params).unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// Waits for `sig` at confirmed commitment; Some(err) if it failed.
    fn confirm(&self, sig: &str) -> Option<Value> {
        let start = Instant::now();
        loop {
            let st = &self.ok("getSignatureStatuses", json!([[sig]]))["value"][0];
            if !st.is_null() && matches!(st["confirmationStatus"].as_str(), Some("confirmed" | "finalized")) {
                return (!st["err"].is_null()).then(|| st["err"].clone());
            }
            assert!(start.elapsed() < Duration::from_secs(90), "{sig} not confirmed in 90 s");
            std::thread::sleep(Duration::from_millis(400));
        }
    }
}

fn tx_error(v: &Value) -> TransactionError {
    serde_json::from_value(v.clone()).unwrap_or_else(|_| panic!("unrecognised transaction error {v}"))
}

impl Chain for Rpc {
    fn airdrop(&mut self, to: &Pubkey, lamports: u64) {
        if let Some((f, cap)) = &self.funder {
            if *to == f.pubkey() {
                return;
            }
            let (f, cap) = (f.insecure_clone(), *cap);
            let bh = self.blockhash();
            let tx = Transaction::new_signed_with_payer(&[system_instruction::transfer(&f.pubkey(), to, lamports.min(cap))], Some(&f.pubkey()), &[&f], bh);
            self.send(tx).unwrap_or_else(|(e, _)| panic!("funding {to}: {e:?}"));
            return;
        }
        let sig = self.ok("requestAirdrop", json!([to.to_string(), lamports, { "commitment": "confirmed" }]));
        assert!(self.confirm(sig.as_str().unwrap()).is_none(), "airdrop failed");
    }

    fn rent(&self, len: usize) -> u64 {
        self.ok("getMinimumBalanceForRentExemption", json!([len])).as_u64().unwrap()
    }

    fn blockhash(&mut self) -> Hash {
        loop {
            let h = self.ok("getLatestBlockhash", json!([{ "commitment": "confirmed" }]));
            let h = Hash::from_str(h["value"]["blockhash"].as_str().unwrap()).unwrap();
            if self.last != Some(h) {
                self.last = Some(h);
                return h;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn send(&mut self, tx: Transaction) -> Result<u64, SendError> {
        let sig = tx.signatures[0].to_string();
        let wire = B64.encode(bincode::serialize(&tx).unwrap());
        if let Err(e) = self.call("sendTransaction", json!([wire, { "encoding": "base64", "preflightCommitment": "confirmed" }])) {
            let data = &e["data"];
            let logs = data["logs"].as_array().map(|l| l.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
            if data["err"].is_null() {
                panic!("sendTransaction: {e}");
            }
            return Err((tx_error(&data["err"]), logs));
        }
        if let Some(err) = self.confirm(&sig) {
            return Err((tx_error(&err), vec![]));
        }
        let start = Instant::now();
        loop {
            let t = self.ok("getTransaction", json!([sig, { "encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 0 }]));
            if let Some(cu) = t["meta"]["computeUnitsConsumed"].as_u64() {
                return Ok(cu);
            }
            assert!(start.elapsed() < Duration::from_secs(30), "{sig}: no meta");
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    /// Pipelined: a window of transactions goes out back to back, then one
    /// getSignatureStatuses call covers the window, instead of a blockhash
    /// wait, a send, a confirm loop and a getTransaction per transaction.
    /// Anything unconfirmed after 20 s is re-sent (same bytes: the cluster
    /// drops duplicates); 90 s without landing is a failure.
    fn send_many(&mut self, txs: Vec<Transaction>, on: &mut dyn FnMut(usize)) -> Result<(), SendError> {
        const WINDOW: usize = 24;
        let mut landed = 0;
        for chunk in txs.chunks(WINDOW) {
            let wires: Vec<String> = chunk.iter().map(|t| B64.encode(bincode::serialize(t).unwrap())).collect();
            let sigs: Vec<String> = chunk.iter().map(|t| t.signatures[0].to_string()).collect();
            let mut pending: Vec<usize> = (0..chunk.len()).collect();
            let start = Instant::now();
            let mut sent_at = Instant::now() - Duration::from_secs(60);
            while !pending.is_empty() {
                if sent_at.elapsed() > Duration::from_secs(20) {
                    for &i in &pending {
                        if let Err(e) = self.call("sendTransaction", json!([wires[i], { "encoding": "base64", "preflightCommitment": "confirmed" }])) {
                            let data = &e["data"];
                            if !data["err"].is_null() {
                                let logs = data["logs"].as_array().map(|l| l.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
                                return Err((tx_error(&data["err"]), logs));
                            }
                        }
                    }
                    sent_at = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(500));
                let want: Vec<&String> = pending.iter().map(|&i| &sigs[i]).collect();
                let st = self.ok("getSignatureStatuses", json!([want]));
                let mut still = vec![];
                for (k, &i) in pending.iter().enumerate() {
                    let s = &st["value"][k];
                    if !s.is_null() && matches!(s["confirmationStatus"].as_str(), Some("confirmed" | "finalized")) {
                        if !s["err"].is_null() {
                            return Err((tx_error(&s["err"]), vec![]));
                        }
                        landed += 1;
                        on(landed);
                    } else {
                        still.push(i);
                    }
                }
                pending = still;
                assert!(start.elapsed() < Duration::from_secs(90), "{} transactions not confirmed in 90 s", pending.len());
            }
        }
        Ok(())
    }

    fn account(&self, key: &Pubkey) -> Option<Account> {
        let r = self.ok("getAccountInfo", json!([key.to_string(), { "encoding": "base64", "commitment": "confirmed" }]));
        let v = &r["value"];
        (!v.is_null()).then(|| Account {
            lamports: v["lamports"].as_u64().unwrap(),
            data: B64.decode(v["data"][0].as_str().unwrap()).unwrap(),
            owner: Pubkey::from_str(v["owner"].as_str().unwrap()).unwrap(),
            executable: v["executable"].as_bool().unwrap(),
            rent_epoch: v["rentEpoch"].as_u64().unwrap_or(u64::MAX),
        })
    }

    fn set_account(&mut self, _: Pubkey, _: Account) {
        panic!("set_account exists only in LiteSVM");
    }
}
