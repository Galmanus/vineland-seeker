//! The relayer's CoinGecko price table. Every phone downloads the same full
//! table (USDC in a fixed set of currencies), so the server never learns
//! which currency or amount a phone is about to pay.

use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The fixed basket: USDC priced in these currencies, always all of them.
pub const CURRENCIES: [&str; 12] = ["usd", "brl", "eur", "gbp", "jpy", "inr", "ngn", "mxn", "ars", "php", "idr", "try"];

pub fn query() -> String {
    format!("/api/v3/simple/price?ids=usd-coin&vs_currencies={}&include_last_updated_at=true", CURRENCIES.join(","))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    /// Currency per USDC, × 1e6.
    pub usdc_micro: BTreeMap<String, u64>,
    pub updated_at: u64,
}

impl Table {
    pub fn json(&self) -> Value {
        json!({ "usdc_micro": self.usdc_micro, "updated_at": self.updated_at, "source": "CoinGecko", "attribution": "Price data by CoinGecko" })
    }
}

/// Parse CoinGecko's /simple/price body; every basket currency must be there.
pub fn table_from(body: &str) -> Result<Table, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("CoinGecko: {e}"))?;
    let c = v.get("usd-coin").ok_or("CoinGecko: no usd-coin")?;
    let mut usdc_micro = BTreeMap::new();
    for cur in CURRENCIES {
        let x = c.get(cur).and_then(Value::as_f64).filter(|x| x.is_finite() && *x > 0.0).ok_or(format!("CoinGecko: no {cur}"))?;
        usdc_micro.insert(cur.to_string(), (x * 1e6).round() as u64);
    }
    let updated_at = c.get("last_updated_at").and_then(Value::as_u64).ok_or("CoinGecko: no last_updated_at")?;
    Ok(Table { usdc_micro, updated_at })
}

/// At most this many mints per CoinGecko `tokens/multi` call, and per phone
/// request (a phone pads its own mints with popular ones up to it).
pub const MAX_MINTS: usize = 30;

/// A token priced by mint on CoinGecko's on-chain API.
#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub symbol: String,
    pub name: String,
    pub decimals: u8,
    pub usd: f64,
    /// The deepest of its top pools, in USD (CoinGecko's reserve); 0 if none listed.
    pub liquidity_usd: f64,
}

impl Token {
    pub fn json(&self) -> Value {
        json!({ "symbol": self.symbol, "name": self.name, "decimals": self.decimals, "usd": self.usd, "liquidity_usd": self.liquidity_usd })
    }
}

pub fn tokens_query(mints: &[String]) -> String {
    format!("/api/v3/onchain/networks/solana/tokens/multi/{}?include=top_pools", mints.join(","))
}

/// Parse `tokens/multi`: mint -> token. A token without a price is left out.
pub fn tokens_from(body: &str) -> Result<BTreeMap<String, Token>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("CoinGecko: {e}"))?;
    let data = v.get("data").and_then(Value::as_array).ok_or("CoinGecko: no data")?;
    let reserve: BTreeMap<&str, f64> = v
        .get("included")
        .and_then(Value::as_array)
        .map(|ps| {
            ps.iter()
                .filter_map(|p| {
                    let r = p.pointer("/attributes/reserve_in_usd").and_then(Value::as_str)?.parse::<f64>().ok()?;
                    Some((p.get("id")?.as_str()?, r))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    for t in data {
        let Some(a) = t.get("attributes") else { continue };
        let usd = match a.get("price_usd") {
            Some(Value::String(s)) => s.parse::<f64>().ok(),
            Some(Value::Number(n)) => n.as_f64(),
            _ => None,
        };
        let (Some(addr), Some(usd)) = (a.get("address").and_then(Value::as_str), usd.filter(|x| x.is_finite() && *x > 0.0)) else { continue };
        let text = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").chars().take(32).collect::<String>();
        let decimals = a.get("decimals").and_then(Value::as_u64).unwrap_or(0).min(18) as u8;
        let liquidity_usd = t
            .pointer("/relationships/top_pools/data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| reserve.get(p.get("id")?.as_str()?).copied())
            .filter(|r| r.is_finite() && *r > 0.0)
            .fold(0.0, f64::max);
        out.insert(addr.to_string(), Token { symbol: text("symbol"), name: text("name"), decimals, usd, liquidity_usd });
    }
    Ok(out)
}

/// CoinGecko's top Solana pools: their tokens are the shared decoy set.
pub fn popular_query() -> String {
    "/api/v3/onchain/networks/solana/pools?page=1".into()
}

/// The mints of the top pools, each once, in order of first appearance.
pub fn popular_from(body: &str) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("CoinGecko: {e}"))?;
    let data = v.get("data").and_then(Value::as_array).ok_or("CoinGecko: no data")?;
    let mut out: Vec<String> = vec![];
    for p in data {
        for side in ["base_token", "quote_token"] {
            let id = p.pointer(&format!("/relationships/{side}/data/id")).and_then(Value::as_str).unwrap_or("");
            if let Some(m) = id.strip_prefix("solana_") {
                if !out.iter().any(|x| x == m) {
                    out.push(m.to_string());
                }
            }
        }
    }
    Ok(out)
}

/// What CoinGecko's token info says a payer should know before spending a
/// token. `None` is "CoinGecko doesn't say", never "safe".
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Scan {
    /// The issuer can still mint more.
    pub mint_authority: Option<bool>,
    /// The issuer can freeze a holder's tokens.
    pub freeze_authority: Option<bool>,
    pub honeypot: Option<bool>,
    /// GeckoTerminal's trust score, 0 to 100.
    pub gt_score: Option<f64>,
    pub verified: bool,
    /// Share of the supply held by the 10 largest holders, in percent.
    pub top10_pct: Option<f64>,
}

/// Below this GeckoTerminal score a token is flagged.
const LOW_SCORE: f64 = 30.0;
/// Above this share in the top 10 wallets a token is flagged.
const CONCENTRATED_PCT: f64 = 80.0;

impl Scan {
    /// A token CoinGecko marks as a honeypot is not offered to pay with.
    pub fn blocks(&self) -> bool {
        self.honeypot == Some(true)
    }

    /// Plain-words warnings, worst first; empty when nothing stands out.
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut w = vec![];
        if self.honeypot == Some(true) {
            w.push("it may not be sellable");
        }
        if self.gt_score.is_some_and(|s| s < LOW_SCORE) {
            w.push("low trust score on CoinGecko");
        }
        if self.top10_pct.is_some_and(|p| p > CONCENTRATED_PCT) {
            w.push("10 wallets hold most of it");
        }
        if self.mint_authority == Some(true) {
            w.push("its issuer can mint more");
        }
        if self.freeze_authority == Some(true) {
            w.push("its issuer can freeze it");
        }
        w
    }

    pub fn json(&self) -> Value {
        json!({
            "gt_score": self.gt_score, "verified": self.verified, "top10_pct": self.top10_pct,
            "mint_authority": self.mint_authority, "freeze_authority": self.freeze_authority, "honeypot": self.honeypot,
            "blocks": self.blocks(), "warnings": self.warnings(),
        })
    }
}

pub fn info_query(mint: &str) -> String {
    format!("/api/v3/onchain/networks/solana/tokens/{mint}/info")
}

/// Parse `tokens/{address}/info` into a [Scan].
pub fn scan_from(body: &str) -> Result<Scan, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("CoinGecko: {e}"))?;
    let a = v.pointer("/data/attributes").ok_or("CoinGecko: no token info")?;
    // "yes"/"no" strings in practice; a bool is read the same way.
    let yes_no = |k: &str| match a.get(k) {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) if s.eq_ignore_ascii_case("yes") || s.eq_ignore_ascii_case("true") => Some(true),
        Some(Value::String(s)) if s.eq_ignore_ascii_case("no") || s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    };
    let num = |p: &str| match a.pointer(p) {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.parse::<f64>().ok(),
        _ => None,
    }
    .filter(|x| x.is_finite());
    Ok(Scan {
        mint_authority: yes_no("mint_authority"),
        freeze_authority: yes_no("freeze_authority"),
        honeypot: yes_no("is_honeypot"),
        gt_score: num("/gt_score"),
        verified: a.get("gt_verified").and_then(Value::as_bool).unwrap_or(false),
        top10_pct: num("/holders/distribution_percentage/top_10"),
    })
}
