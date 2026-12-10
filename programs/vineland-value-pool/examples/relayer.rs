//! The Private-payment relayer: takes a phone's proofs, checks them off
//! chain, then drives the verifier, settles, files the new leaves and closes
//! the buffer (tests/support/relay.rs, the same code the LiteSVM test runs).
//! One payment at a time, so two settles never race for the same leaf index.
//!
//! VINELAND_RPC=https://api.devnet.solana.com VINELAND_RELAYER=<keypair> \
//! VINELAND_POOL=e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb VINELAND_FEE=100000 \
//! VINELAND_LISTEN=127.0.0.1:18787 cargo run --release --example relayer
//!
//!   GET  /info       {"relayer", "relayer_token", "fee"}
//!   POST /pay        a job (hex fields, see `parse_job`) -> {"job": id} or {"error"}
//!   GET  /job/<id>   {"state": running|done|failed, "phase", "done", "total", "sig", "error"}
//!   GET  /prices     USDC in a fixed basket of currencies, from CoinGecko
//!   POST /fast/open  {"pk", "vault_id", "auth"} (hex) -> {"vault", "tokens", "fkey"}
//!   POST /fast/spend {"vault", "to"} (base58), {"pk_hash", "salt", "sig"} (hex), "amount" -> {"sig"}
//!   GET  /fast/vault/<address>  {"nonce", "mint", "balance"}
//!   GET  /tokens/popular  the tokens of CoinGecko's top Solana pools, priced: the same
//!                         for every phone, and the decoys a phone mixes its own mints with
//!   POST /starter {"owner", "vault"?}  devnet SOL + USDC for an empty wallet, once, and a little
//!                 USDC in the phone's empty Fast vault (VINELAND_STARTER=lamports,usdc,per_day[,fast])
//!   GET  /tokens?mints=a,b,...  up to 30 mints -> {"tokens": {mint: {symbol, name, decimals, usd, liquidity_usd,
//!                 scan: {gt_score, top10_pct, mint_authority, freeze_authority, honeypot, blocks, warnings}}}}
//!   POST /fast/grant  {"vault", "agent", "providers": [..]} (base58), {"pk_hash", "salt", "sig"} (hex),
//!                     "cap", "window", "expiry" -> {"sig"}: file an agent's Falcon-signed rules
//!   POST /fast/revoke {"vault", "agent"}, {"pk_hash", "salt", "sig"} -> {"sig"}
//!   GET  /fast/session/<vault>/<agent>  {"cap", "window", "expiry", "window_start", "spent", "revoked", "providers"}
//!   GET  /agent       {"agent"}: the demo agent's address (VINELAND_AGENT keypair), if any
//!   POST /agent/pay   {"vault", "to"}, "amount" -> {"sig"}: the demo agent pays on its own key;
//!                     vineland-pq refuses anything outside the rules the owner signed. Anyone
//!                     can ask it to: it moves money only to a shop the owner allowed, within
//!                     the owner's cap, so the worst a stranger does is spend the allowance early.

#[path = "../tests/support/chain.rs"]
mod chain;
#[path = "../tests/support/relay.rs"]
mod relay;
#[path = "../tests/support/prices.rs"]
mod prices;
#[path = "../tests/support/fast.rs"]
mod fast;
#[path = "../tests/support/starter.rs"]
mod starter;

use chain::{Chain, Rpc};
use serde_json::{json, Value};
use solana_sdk::{pubkey::Pubkey, signature::read_keypair_file, signature::Signer};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

const PROGRAM: Pubkey = solana_sdk::pubkey!("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE");
const VERIFIER: Pubkey = solana_sdk::pubkey!("8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo");
/// Two proofs are ~100-200 KB; hex doubles it.
const MAX_BODY: usize = 2 << 20;
/// A Fast request: a Falcon key (897 B) or signature (666 B), in hex.
const MAX_FAST_BODY: usize = 8 << 10;
/// Opening a vault costs the relayer ~0.02 SOL of rent: a cap per hour keeps
/// a stranger from draining it.
const FAST_OPENS_PER_HOUR: usize = 30;
/// A session account costs the relayer its rent; an agent payment a fee.
const AGENT_CALLS_PER_HOUR: usize = 120;
/// Merchant token accounts the relayer creates (and pays rent for) on Fast
/// spends, per hour: a spend of 1 base unit to a fresh address would otherwise
/// cost the relayer an account's rent each time.
const NEW_ACCOUNTS_PER_HOUR: usize = 60;

fn var(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

#[derive(Default, Clone)]
struct Status {
    state: String,
    phase: String,
    done: usize,
    total: usize,
    sig: String,
    error: String,
}

struct Shared {
    url: String,
    keypair: String,
    pool: Pubkey,
    fee: u64,
    jobs: Mutex<HashMap<u64, Status>>,
    next: Mutex<u64>,
    /// Held for the whole relay: one payment at a time.
    busy: Mutex<()>,
    /// Nullifiers of accepted jobs not yet finished: one note, one job.
    inflight: Mutex<std::collections::HashSet<[u8; 32]>>,
    /// CoinGecko Pro key (Analyst plan), read once at start; never logged
    /// and never in a reply. None: /prices answers 503.
    cg_key: Option<String>,
    /// The last good table and when it was fetched (unix seconds).
    prices: Mutex<Option<(prices::Table, u64)>>,
    /// When the vaults of the last hour were opened (unix seconds).
    opens: Mutex<Vec<u64>>,
    /// Tokens priced by mint, and when (unix seconds).
    tokens: Mutex<HashMap<String, (prices::Token, u64)>>,
    /// The popular set and when it was fetched.
    popular: Mutex<Option<(Vec<String>, u64)>>,
    /// CoinGecko token info read into a scan, by mint, and when (unix seconds).
    scans: Mutex<HashMap<String, (prices::Scan, u64)>>,
    /// Starter funds: (lamports, USDC base units, grants per day, USDC for the
    /// Fast vault); None = off.
    starter: Option<(u64, u64, usize, u64)>,
    /// When the grants of the last day were made (unix seconds).
    starters: Mutex<Vec<u64>>,
    /// The demo agent's keypair file; None = no demo agent.
    agent: Option<String>,
    /// When the agent calls (grants, revokes, agent payments) of the last hour were made.
    agent_calls: Mutex<Vec<u64>>,
    /// When the merchant token accounts of the last hour were created.
    new_accounts: Mutex<Vec<u64>>,
}

fn hexn<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], String> {
    let b = hexv(v, k)?;
    b.try_into().map_err(|_| format!("{k}: wrong length"))
}

fn hexv(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    let t = v[k].as_str().ok_or(format!("missing {k}"))?;
    if t.len() % 2 != 0 {
        return Err(format!("{k}: not hex"));
    }
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).map_err(|_| format!("{k}: not hex"))).collect()
}

fn addr(v: &Value, k: &str) -> Result<Pubkey, String> {
    Pubkey::from_str(v[k].as_str().ok_or(format!("missing {k}"))?).map_err(|_| format!("{k}: not an address"))
}

fn fast_open(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let pk = hexv(v, "pk")?;
    let vault_id: [u8; 32] = hexn(v, "vault_id")?;
    let auth: [u8; 32] = hexn(v, "auth")?;
    {
        let mut opens = sh.opens.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_s();
        opens.retain(|t| now - t < 3600);
        if opens.len() >= FAST_OPENS_PER_HOUR {
            return Err("too many vaults opened this hour; try again later".into());
        }
        opens.push(now);
    }
    let mut c = Rpc::new(&sh.url);
    let pool = c.account(&sh.pool).ok_or("no pool")?.data;
    let mint = Pubkey::new_from_array(pool[40..72].try_into().unwrap());
    let o = fast::open(&mut c, key, &pk, &vault_id, &auth, &mint)?;
    Ok(json!({"vault": o.vault.to_string(), "tokens": o.tokens.to_string(), "fkey": o.fkey.to_string()}))
}

fn starter_grant(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let (lamports, micro, per_day, fast_micro) = sh.starter.ok_or("starter funds are off on this relayer")?;
    let owner = addr(v, "owner")?;
    let vault = if v["vault"].is_null() { None } else { Some(addr(v, "vault")?) };
    // One grant at a time, and a daily cap: a fresh address is free to make.
    let mut starters = sh.starters.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_s();
    starters.retain(|t| now - t < 86_400);
    if starters.len() >= per_day {
        return Err("starter funds ran out for today; try again tomorrow".into());
    }
    let mut c = Rpc::new(&sh.url);
    let pool = c.account(&sh.pool).ok_or("no pool")?.data;
    let mint = Pubkey::new_from_array(pool[40..72].try_into().unwrap());
    let fast = vault.filter(|_| fast_micro > 0).map(|v| (v, fast_micro));
    starter::grant(&mut c, key, &owner, &mint, lamports, micro, fast)?;
    starters.push(now);
    Ok(json!({"lamports": lamports, "usdc": micro, "fast": fast.map(|f| f.1).unwrap_or(0)}))
}

fn fast_spend(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let s = fast::Spend {
        vault: addr(v, "vault")?,
        pk_hash: hexn(v, "pk_hash")?,
        to: addr(v, "to")?,
        amount: v["amount"].as_u64().ok_or("missing amount")?,
        salt: hexn(v, "salt")?,
        sig: hexv(v, "sig")?,
    };
    let mut c = Rpc::new(&sh.url);
    // The relayer pays the rent of a missing merchant token account: budget
    // those, counting only spends that landed (a refused one creates nothing,
    // so it can't use the budget up for others).
    let mint = c.account(&s.vault).filter(|a| a.owner == fast::PQ_PROGRAM).and_then(|a| fast::parse_vault(&a.data)).map(|(_, m)| m);
    let creates = mint.is_some_and(|m| c.account(&relay::ata(&s.to, &m)).is_none());
    if creates {
        let mut made = sh.new_accounts.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_s();
        made.retain(|t| now - t < 3600);
        if made.len() >= NEW_ACCOUNTS_PER_HOUR {
            return Err("too many new shop accounts this hour; try again later".into());
        }
    }
    let sig = fast::spend(&mut c, key, &s)?;
    if creates {
        sh.new_accounts.lock().unwrap_or_else(|e| e.into_inner()).push(now_s());
    }
    Ok(json!({"sig": sig}))
}

fn agent_budget(sh: &Shared) -> Result<(), String> {
    hourly(&sh.agent_calls, AGENT_CALLS_PER_HOUR, "too many agent requests this hour; try again later")
}

/// Count one use against an hourly budget, or refuse.
fn hourly(m: &Mutex<Vec<u64>>, per_hour: usize, refusal: &str) -> Result<(), String> {
    let mut calls = m.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_s();
    calls.retain(|t| now - t < 3600);
    if calls.len() >= per_hour {
        return Err(refusal.into());
    }
    calls.push(now);
    Ok(())
}

fn fast_grant(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let providers = v["providers"].as_array().ok_or("missing providers")?
        .iter().map(|p| p.as_str().and_then(|p| Pubkey::from_str(p).ok()).ok_or("providers: not addresses"))
        .collect::<Result<Vec<_>, _>>()?;
    let g = fast::Grant {
        vault: addr(v, "vault")?,
        pk_hash: hexn(v, "pk_hash")?,
        salt: hexn(v, "salt")?,
        agent: addr(v, "agent")?,
        cap: v["cap"].as_u64().ok_or("missing cap")?,
        window: v["window"].as_i64().ok_or("missing window")?,
        expiry: v["expiry"].as_i64().ok_or("missing expiry")?,
        providers,
        sig: hexv(v, "sig")?,
    };
    agent_budget(sh)?;
    let mut c = Rpc::new(&sh.url);
    Ok(json!({"sig": fast::grant(&mut c, key, &g)?}))
}

fn fast_revoke(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let (vault, agent) = (addr(v, "vault")?, addr(v, "agent")?);
    // No budget here: a shop the agent may pay could otherwise use up the
    // agent budget with /agent/pay and keep the owner from revoking. A revoke
    // creates no account, and a bad signature fails in simulation for free.
    let mut c = Rpc::new(&sh.url);
    Ok(json!({"sig": fast::revoke(&mut c, key, &vault, &hexn(v, "pk_hash")?, &hexn(v, "salt")?, &agent, &hexv(v, "sig")?)?}))
}

fn demo_agent(sh: &Shared) -> Result<solana_sdk::signature::Keypair, String> {
    let f = sh.agent.as_ref().ok_or("no demo agent on this relayer")?;
    read_keypair_file(f).map_err(|_| "the demo agent's key is unreadable".to_string())
}

fn agent_pay(sh: &Shared, key: &solana_sdk::signature::Keypair, v: &Value) -> Result<Value, String> {
    let agent = demo_agent(sh)?;
    let (vault, to) = (addr(v, "vault")?, addr(v, "to")?);
    let amount = v["amount"].as_u64().ok_or("missing amount")?;
    agent_budget(sh)?;
    let mut c = Rpc::new(&sh.url);
    Ok(json!({"sig": fast::agent_pay(&mut c, key, &agent, &vault, &to, amount)?}))
}

fn fast_session(sh: &Shared, rest: &str) -> Result<Value, String> {
    let (vault, agent) = rest.split_once('/').ok_or("use /fast/session/<vault>/<agent>")?;
    let (vault, agent) = (Pubkey::from_str(vault).map_err(|_| "not an address")?, Pubkey::from_str(agent).map_err(|_| "not an address")?);
    let c = Rpc::new(&sh.url);
    let a = c.account(&fast::session_pda(&vault, &agent)).filter(|a| a.owner == fast::PQ_PROGRAM).ok_or("no allowance for this agent")?;
    let s = fast::parse_session(&a.data).ok_or("no allowance for this agent")?;
    Ok(json!({
        "cap": s.cap, "window": s.window, "expiry": s.expiry, "window_start": s.window_start, "spent": s.spent,
        "revoked": s.revoked, "providers": s.providers.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
    }))
}

fn fast_vault(sh: &Shared, at: &str) -> Result<Value, String> {
    let vault = Pubkey::from_str(at).map_err(|_| "not an address")?;
    let c = Rpc::new(&sh.url);
    let a = c.account(&vault).filter(|a| a.owner == fast::PQ_PROGRAM).ok_or("no such vault")?;
    let (nonce, mint) = fast::parse_vault(&a.data).ok_or("no such vault")?;
    let balance = c.account(&fast::tokens_pda(&vault)).and_then(|t| fast::token_amount(&t.data)).unwrap_or(0);
    Ok(json!({"nonce": nonce, "mint": mint.to_string(), "balance": balance}))
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// GET a CoinGecko Pro path. The key goes to curl on stdin (`-K -`), so it
/// never shows in the process list.
fn cg_get(key: &str, path: &str) -> Option<String> {
    let mut child = std::process::Command::new("curl")
        .args(["-sS", "--max-time", "15", "-K", "-", &format!("https://pro-api.coingecko.com{path}")])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(format!("header = \"x-cg-pro-api-key: {key}\"\n").as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Prices of [mints] (each a valid address, at most MAX_MINTS), from the
/// cache when younger than a minute; the rest in one CoinGecko call. A mint
/// CoinGecko can't price is absent from the answer.
fn token_prices(sh: &Shared, mints: &[String]) -> Option<std::collections::BTreeMap<String, prices::Token>> {
    let key = sh.cg_key.as_ref()?;
    let now = now_s();
    let mut out = std::collections::BTreeMap::new();
    let missing: Vec<String> = {
        let cache = sh.tokens.lock().unwrap_or_else(|e| e.into_inner());
        mints.iter().filter(|m| match cache.get(*m) {
            Some((t, at)) if now - at < 60 => { out.insert((*m).clone(), t.clone()); false }
            _ => true,
        }).cloned().collect()
    };
    if !missing.is_empty() {
        let fresh = prices::tokens_from(&cg_get(key, &prices::tokens_query(&missing))?).ok()?;
        let mut cache = sh.tokens.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, (_, at)| now - *at < 3600);
        for (m, t) in fresh {
            cache.insert(m.clone(), (t.clone(), now));
            out.insert(m, t);
        }
    }
    Some(out)
}

/// The popular set, refreshed at most every 5 minutes.
fn popular(sh: &Shared) -> Option<Vec<String>> {
    let key = sh.cg_key.as_ref()?;
    let mut p = sh.popular.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((m, at)) = p.as_ref() {
        if now_s() - at < 300 {
            return Some(m.clone());
        }
    }
    let mut mints = prices::popular_from(&cg_get(key, &prices::popular_query())?).ok()?;
    mints.truncate(prices::MAX_MINTS);
    *p = Some((mints.clone(), now_s()));
    Some(mints)
}

/// How long a token's scan is kept: authorities and holders move slowly.
const SCAN_TTL_S: u64 = 6 * 3600;

/// Scans of [mints] (CoinGecko token info, one call per mint not cached),
/// fetched 8 at a time. A mint CoinGecko can't describe is left out.
fn token_scans(sh: &Shared, mints: &[String]) -> HashMap<String, prices::Scan> {
    let Some(key) = sh.cg_key.as_ref() else { return HashMap::new() };
    let now = now_s();
    let mut out = HashMap::new();
    let missing: Vec<String> = {
        let cache = sh.scans.lock().unwrap_or_else(|e| e.into_inner());
        mints.iter().filter(|m| match cache.get(*m) {
            Some((s, at)) if now - at < SCAN_TTL_S => { out.insert((*m).clone(), s.clone()); false }
            _ => true,
        }).cloned().collect()
    };
    for chunk in missing.chunks(8) {
        let fresh: Vec<(String, prices::Scan)> = std::thread::scope(|sc| {
            let hs: Vec<_> = chunk.iter().map(|m| sc.spawn(move || {
                cg_get(key, &prices::info_query(m)).and_then(|b| prices::scan_from(&b).ok()).map(|s| (m.clone(), s))
            })).collect();
            hs.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
        });
        let mut cache = sh.scans.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, (_, at)| now - *at < SCAN_TTL_S);
        for (m, s) in fresh {
            cache.insert(m.clone(), (s.clone(), now));
            out.insert(m, s);
        }
    }
    out
}

/// Prices and scans in one reply: the phone asks for its own mints padded
/// with popular ones, so the scan request reveals no more than the price one.
fn tokens_reply(sh: &Shared, t: std::collections::BTreeMap<String, prices::Token>) -> Value {
    let scans = token_scans(sh, &t.keys().cloned().collect::<Vec<_>>());
    let m: serde_json::Map<String, Value> = t
        .into_iter()
        .map(|(k, v)| {
            let mut j = v.json();
            if let Some(s) = scans.get(&k) {
                j["scan"] = s.json();
            }
            (k, j)
        })
        .collect();
    json!({ "tokens": m, "source": "CoinGecko", "attribution": "Price data by CoinGecko" })
}

/// The table, refreshed from CoinGecko at most once a minute.
fn price_table(sh: &Shared) -> Option<prices::Table> {
    let key = sh.cg_key.as_ref()?;
    let mut cached = sh.prices.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, at)) = cached.as_ref() {
        if now_s() - at < 60 {
            return Some(t.clone());
        }
    }
    let fresh = cg_get(key, &prices::query()).and_then(|b| prices::table_from(&b).ok());
    match fresh {
        Some(t) => {
            *cached = Some((t.clone(), now_s()));
            Some(t)
        }
        None => {
            eprintln!("prices: CoinGecko refresh failed; serving the last table");
            cached.as_ref().map(|(t, _)| t.clone())
        }
    }
}

fn reply(mut s: TcpStream, code: u16, body: Value) {
    let text = body.to_string();
    let reason = match code { 200 => "OK", 503 => "Service Unavailable", _ => "Bad Request" };
    let _ = write!(s, "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
}

fn handle(s: TcpStream, sh: Arc<Shared>) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    if r.read_line(&mut line).is_err() {
        return;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    let (method, path) = (parts.first().copied().unwrap_or(""), parts.get(1).copied().unwrap_or(""));
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).is_err() || h == "\r\n" || h.is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let key = read_keypair_file(&sh.keypair).expect("relayer keypair");
    match (method, path) {
        ("GET", "/prices") => match price_table(&sh) {
            // updated_at is CoinGecko's own: the phone judges staleness.
            Some(t) => reply(s, 200, t.json()),
            None => reply(s, 503, json!({"error": "prices unavailable"})),
        },
        ("GET", "/tokens/popular") => match popular(&sh).and_then(|m| token_prices(&sh, &m)) {
            Some(t) => reply(s, 200, tokens_reply(&sh, t)),
            None => reply(s, 503, json!({"error": "prices unavailable"})),
        },
        ("GET", p) if p.starts_with("/tokens?mints=") => {
            let mut mints: Vec<String> = p["/tokens?mints=".len()..].split(',').filter(|m| !m.is_empty()).map(String::from).collect();
            mints.sort();
            mints.dedup();
            if mints.is_empty() || mints.len() > prices::MAX_MINTS || mints.iter().any(|m| Pubkey::from_str(m).is_err()) {
                return reply(s, 400, json!({"error": format!("1 to {} mint addresses", prices::MAX_MINTS)}));
            }
            match token_prices(&sh, &mints) {
                Some(t) => reply(s, 200, tokens_reply(&sh, t)),
                None => reply(s, 503, json!({"error": "prices unavailable"})),
            }
        }
        ("POST", "/fast/open") | ("POST", "/fast/spend") | ("POST", "/starter") | ("POST", "/fast/grant") | ("POST", "/fast/revoke") | ("POST", "/agent/pay") => {
            if len == 0 || len > MAX_FAST_BODY {
                return reply(s, 400, json!({"error": "body size"}));
            }
            let mut body = vec![0u8; len];
            if r.read_exact(&mut body).is_err() {
                return reply(s, 400, json!({"error": "short body"}));
            }
            let v: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => return reply(s, 400, json!({"error": "body is not JSON"})),
            };
            // The RPC layer panics on errors it can't recover from (429s past
            // its retries, a confirmation timeout): answer with an error.
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match path {
                "/fast/open" => fast_open(&sh, &key, &v),
                "/starter" => starter_grant(&sh, &key, &v),
                "/fast/grant" => fast_grant(&sh, &key, &v),
                "/fast/revoke" => fast_revoke(&sh, &key, &v),
                "/agent/pay" => agent_pay(&sh, &key, &v),
                _ => fast_spend(&sh, &key, &v),
            }))
            .unwrap_or_else(|_| Err("Solana RPC failed; try again in a minute".into()));
            match out {
                Ok(v) => reply(s, 200, v),
                Err(e) => {
                    eprintln!("{path}: {e}");
                    reply(s, 400, json!({"error": e}))
                }
            }
        }
        ("GET", p) if p.starts_with("/fast/session/") => match fast_session(&sh, &p["/fast/session/".len()..]) {
            Ok(v) => reply(s, 200, v),
            Err(e) => reply(s, 400, json!({"error": e})),
        },
        ("GET", "/agent") => match demo_agent(&sh) {
            Ok(a) => reply(s, 200, json!({"agent": a.pubkey().to_string()})),
            Err(e) => reply(s, 400, json!({"error": e})),
        },
        ("GET", p) if p.starts_with("/fast/vault/") => match fast_vault(&sh, &p[12..]) {
            Ok(v) => reply(s, 200, v),
            Err(e) => reply(s, 400, json!({"error": e})),
        },
        ("GET", "/info") => {
            let chain = Rpc::new(&sh.url);
            let mut c = chain;
            let rel = relay::Relayer { chain: &mut c, key: &key, program: PROGRAM, verifier: VERIFIER, pool: sh.pool };
            match rel.token() {
                Ok(t) => reply(s, 200, json!({"relayer": key.pubkey().to_string(), "relayer_token": t.to_string(), "fee": sh.fee})),
                Err(e) => reply(s, 400, json!({"error": e})),
            }
        }
        ("POST", "/pay") => {
            if len == 0 || len > MAX_BODY {
                return reply(s, 400, json!({"error": "body size"}));
            }
            let mut body = vec![0u8; len];
            if r.read_exact(&mut body).is_err() {
                return reply(s, 400, json!({"error": "short body"}));
            }
            let job = match relay::parse_job(&body) {
                Ok(j) => j,
                Err(e) => return reply(s, 400, json!({"error": e})),
            };
            if job.relayer_fee != sh.fee {
                return reply(s, 400, json!({"error": format!("this relayer's fee is {}", sh.fee)}));
            }
            // Refuse before spending anything.
            let mut c = Rpc::new(&sh.url);
            let check = relay::Relayer { chain: &mut c, key: &key, program: PROGRAM, verifier: VERIFIER, pool: sh.pool }.check(&job);
            if let Err(e) = check {
                return reply(s, 400, json!({"error": e}));
            }
            if !sh.inflight.lock().unwrap_or_else(|e| e.into_inner()).insert(job.nullifier) {
                return reply(s, 400, json!({"error": "this note is already being paid"}));
            }
            let id = {
                let mut n = sh.next.lock().unwrap_or_else(|e| e.into_inner());
                *n += 1;
                *n
            };
            sh.jobs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Status { state: "queued".into(), ..Default::default() });
            let sh2 = sh.clone();
            std::thread::spawn(move || {
                let _one = sh2.busy.lock().unwrap_or_else(|e| e.into_inner());
                let mut c = Rpc::new(&sh2.url);
                let mut rel = relay::Relayer { chain: &mut c, key: &key, program: PROGRAM, verifier: VERIFIER, pool: sh2.pool };
                let sh3 = sh2.clone();
                // The chain moved while this job waited (a job before it may
                // have spent the note or rotated the root): check again
                // before paying for a single transaction.
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rel.check(&job).and_then(|()| rel.relay(&job, &mut |phase, done, total| {
                    let mut j = sh3.jobs.lock().unwrap_or_else(|e| e.into_inner());
                    let st = j.get_mut(&id).unwrap();
                    *st = Status { state: "running".into(), phase: phase.into(), done, total, ..Default::default() };
                    if done % 20 == 0 || done == total {
                        eprintln!("job {id}: {phase} {done}/{total}");
                    }
                }))))
                // An RPC panic mid-job: report it and free the note for a retry.
                .unwrap_or_else(|_| Err("Solana RPC failed while relaying; try again".into()));
                sh2.inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&job.nullifier);
                let mut j = sh2.jobs.lock().unwrap_or_else(|e| e.into_inner());
                let st = j.get_mut(&id).unwrap();
                match out {
                    Ok(rc) => {
                        eprintln!("job {id}: settled {} at leaf {}", rc.settle_sig, rc.pay_index);
                        st.state = "done".into();
                        st.sig = rc.settle_sig;
                    }
                    Err(e) => {
                        eprintln!("job {id}: failed: {e}");
                        st.state = "failed".into();
                        st.error = e;
                    }
                }
            });
            reply(s, 200, json!({"job": id}));
        }
        ("GET", p) if p.starts_with("/job/") => {
            let id: u64 = p[5..].parse().unwrap_or(0);
            match sh.jobs.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned() {
                Some(st) => reply(s, 200, json!({"state": st.state, "phase": st.phase, "done": st.done, "total": st.total, "sig": st.sig, "error": st.error})),
                None => reply(s, 400, json!({"error": "no such job"})),
            }
        }
        _ => reply(s, 400, json!({"error": "not found"})),
    }
}

fn main() {
    let sh = Arc::new(Shared {
        url: var("VINELAND_RPC"),
        keypair: var("VINELAND_RELAYER"),
        pool: Pubkey::from_str(&var("VINELAND_POOL")).unwrap(),
        fee: var("VINELAND_FEE").parse().unwrap(),
        jobs: Mutex::new(HashMap::new()),
        next: Mutex::new(0),
        busy: Mutex::new(()),
        inflight: Mutex::new(Default::default()),
        cg_key: std::env::var("VINELAND_COINGECKO_KEY_FILE")
            .ok()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty() && !k.contains('"') && !k.contains('\n')),
        prices: Mutex::new(None),
        opens: Mutex::new(vec![]),
        tokens: Mutex::new(HashMap::new()),
        popular: Mutex::new(None),
        scans: Mutex::new(HashMap::new()),
        starter: std::env::var("VINELAND_STARTER").ok().and_then(|v| {
            let p: Vec<u64> = v.split(',').filter_map(|x| x.trim().parse().ok()).collect();
            (p.len() == 3 || p.len() == 4).then(|| (p[0], p[1], p[2] as usize, p.get(3).copied().unwrap_or(0)))
        }),
        starters: Mutex::new(vec![]),
        agent: std::env::var("VINELAND_AGENT").ok().filter(|f| !f.is_empty()),
        agent_calls: Mutex::new(vec![]),
        new_accounts: Mutex::new(vec![]),
    });
    let listen = var("VINELAND_LISTEN");
    let l = TcpListener::bind(&listen).expect("bind");
    eprintln!("relayer on {listen}, pool {}, fee {}, prices {}", sh.pool, sh.fee, if sh.cg_key.is_some() { "on" } else { "off" });
    for s in l.incoming().flatten() {
        let sh = sh.clone();
        std::thread::spawn(move || handle(s, sh));
    }
}
