//! A merchant's charge, as it travels in a QR code or an NFC tag, and the
//! customer-side check against CoinGecko before anything is signed.
//!
//! `vineland:charge?v=1&to=<wallet b58>&fiat=<d.dd>&cur=<iso4217>&usdc=<micro>&ref=<16 hex>&name=<urlencoded>`
//!
//! The merchant's phone quotes `usdc` from its CoinGecko table; the
//! customer's phone re-quotes from its own and refuses a quote more than 1%
//! above it, a table older than 10 minutes, or USDC off its dollar peg.

use crate::solana::{b58, key, Key};

pub const SCHEME: &str = "vineland:charge?";
/// A price table older than this is not used to pay.
pub const MAX_AGE_S: u64 = 600;
/// How far above the customer's own quote a merchant may ask (basis points).
pub const OVERQUOTE_BPS: u64 = 100;
pub const NAME_MAX: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charge {
    pub to: Key,
    pub fiat_cents: u64,
    pub cur: String,
    pub usdc: u64,
    pub refid: [u8; 8],
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peg {
    Ok,
    Warn,
    Block,
}

/// USDC's dollar price (× 1e6) against its peg: ±0.5% is fine, up to ±2%
/// pays with a warning, beyond that nothing is paid.
pub fn peg(usd_micro: u64) -> Peg {
    match usd_micro {
        995_000..=1_005_000 => Peg::Ok,
        980_001..=1_019_999 => Peg::Warn,
        _ => Peg::Block,
    }
}

/// USDC base units for `fiat_cents` at `rate_micro` (fiat per USDC × 1e6),
/// rounded up so the merchant is never short.
pub fn usdc_for(fiat_cents: u64, rate_micro: u64) -> u64 {
    if rate_micro == 0 {
        return 0;
    }
    let n = fiat_cents as u128 * 10_000_000_000u128;
    n.div_ceil(rate_micro as u128) as u64
}

fn valid_cur(c: &str) -> bool {
    c.len() == 3 && c.bytes().all(|b| b.is_ascii_lowercase())
}

fn fiat_text(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

fn fiat_cents(s: &str) -> Option<u64> {
    let (whole, frac) = s.split_once('.')?;
    if whole.is_empty() || frac.len() != 2 || !whole.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole.parse::<u64>().ok()?.checked_mul(100)?.checked_add(frac.parse().ok()?)
}

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

pub fn format(c: &Charge) -> String {
    let refhex: String = c.refid.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{SCHEME}v=1&to={}&fiat={}&cur={}&usdc={}&ref={refhex}&name={}",
        b58(&c.to),
        fiat_text(c.fiat_cents),
        c.cur,
        c.usdc,
        encode(&c.name)
    )
}

pub fn parse(uri: &str) -> Result<Charge, String> {
    let q = uri.trim().strip_prefix(SCHEME).ok_or("not a Vineland charge")?;
    let mut f = std::collections::BTreeMap::new();
    for kv in q.split('&') {
        let (k, v) = kv.split_once('=').ok_or("malformed charge")?;
        if f.insert(k, v).is_some() {
            return Err(format!("charge repeats {k}"));
        }
    }
    let get = |k: &str| f.get(k).copied().ok_or(format!("charge has no {k}"));
    if get("v")? != "1" {
        return Err("this charge needs a newer Vineland".into());
    }
    let to = key(get("to")?).map_err(|_| "the merchant's address is not valid")?;
    let fiat_cents = fiat_cents(get("fiat")?).filter(|&c| c > 0).ok_or("the amount is not valid")?;
    let cur = get("cur")?.to_string();
    if !valid_cur(&cur) {
        return Err("the currency is not valid".into());
    }
    let usdc: u64 = get("usdc")?.parse().map_err(|_| "the USDC amount is not valid")?;
    if usdc == 0 {
        return Err("the USDC amount is not valid".into());
    }
    let r = get("ref")?;
    if r.len() != 16 {
        return Err("the charge reference is not valid".into());
    }
    let mut refid = [0u8; 8];
    for (i, b) in refid.iter_mut().enumerate() {
        *b = u8::from_str_radix(&r[2 * i..2 * i + 2], 16).map_err(|_| "the charge reference is not valid")?;
    }
    let name = decode(get("name")?).ok_or("the merchant name is not valid")?;
    if name.chars().count() > NAME_MAX || name.chars().any(char::is_control) {
        return Err("the merchant name is not valid".into());
    }
    Ok(Charge { to, fiat_cents, cur, usdc, refid, name })
}

/// The customer's check, before any signature. `rate_micro`: the charge's
/// currency per USDC (× 1e6) from the customer's own table; `usd_micro`:
/// USDC in dollars (× 1e6); `age_s`: how old that table is. Returns the
/// USDC to pay (the merchant's ask) and the peg state.
pub fn check(c: &Charge, rate_micro: u64, usd_micro: u64, age_s: u64) -> Result<(u64, Peg), String> {
    if age_s > MAX_AGE_S {
        return Err(format!("prices are {} minutes old; refresh before paying", age_s / 60));
    }
    let p = peg(usd_micro);
    if p == Peg::Block {
        return Err(format!("USDC is at ${}.{:04} today, off its dollar peg; not paying", usd_micro / 1_000_000, usd_micro % 1_000_000 / 100));
    }
    if rate_micro == 0 {
        return Err(format!("no price for {}", c.cur.to_uppercase()));
    }
    let own = usdc_for(c.fiat_cents, rate_micro);
    let ceiling = own + own * OVERQUOTE_BPS / 10_000;
    if c.usdc > ceiling {
        return Err(format!(
            "the merchant asks {} USDC; CoinGecko's rate makes it {} USDC",
            usdc_text(c.usdc),
            usdc_text(own)
        ));
    }
    Ok((c.usdc, p))
}

pub fn usdc_text(micro: u64) -> String {
    let cents = micro.div_ceil(10_000);
    format!("{}.{:02}", cents / 100, cents % 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Charge {
        Charge {
            to: key("7oCJMtC8D5hhWYo8q1aAm3YUsJQyRJAEnTjzcPLh5McQ").unwrap(),
            fiat_cents: 5000,
            cur: "brl".into(),
            usdc: usdc_for(5000, 5_400_000),
            refid: [1, 2, 3, 4, 5, 6, 7, 8],
            name: "Café da Ana & Filhos".into(),
        }
    }

    #[test]
    fn round_trip() {
        let c = sample();
        let s = format(&c);
        assert!(s.starts_with("vineland:charge?v=1&to=7oCJ"), "{s}");
        assert_eq!(parse(&s), Ok(c));
    }

    #[test]
    fn rejects_bad_uris() {
        let good = format(&sample());
        for bad in [
            good.replace("vineland:charge?", "solana:"),
            good.replace("v=1", "v=2"),
            good.replace("to=7oCJ", "to=0oCJ"),
            good.replace("fiat=50.00", "fiat=50.001"),
            good.replace("fiat=50.00", "fiat=0.00"),
            good.replace("cur=brl", "cur=BRL"),
            good.replace("ref=0102030405060708", "ref=01020304"),
            good.replace("Caf", &"x".repeat(40)),
            format!("{good}&v=1"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn usdc_for_rounds_up() {
        // 50.00 BRL at 5.40 BRL per USDC = 9.259259… USDC.
        assert_eq!(usdc_for(5000, 5_400_000), 9_259_260);
        assert_eq!(usdc_for(100, 1_000_000), 1_000_000);
    }

    #[test]
    fn merchant_overquote_refused() {
        let mut c = sample();
        let own = usdc_for(5000, 5_400_000);
        c.usdc = own + own / 100;
        assert!(check(&c, 5_400_000, 1_000_000, 30).is_ok());
        c.usdc = own + own * 15 / 1000;
        let e = check(&c, 5_400_000, 1_000_000, 30).unwrap_err();
        assert!(e.contains("CoinGecko"), "{e}");
    }

    #[test]
    fn stale_table_refuses() {
        assert!(check(&sample(), 5_400_000, 1_000_000, 600).is_ok());
        assert!(check(&sample(), 5_400_000, 1_000_000, 601).is_err());
    }

    #[test]
    fn peg_bands() {
        assert_eq!(peg(995_000), Peg::Ok);
        assert_eq!(peg(1_005_000), Peg::Ok);
        assert_eq!(peg(990_000), Peg::Warn);
        assert_eq!(peg(1_015_000), Peg::Warn);
        assert_eq!(peg(970_000), Peg::Block);
        assert_eq!(peg(1_020_000), Peg::Block);
        assert!(check(&sample(), 5_400_000, 970_000, 30).is_err());
        assert_eq!(check(&sample(), 5_400_000, 990_000, 30).unwrap().1, Peg::Warn);
    }
}
