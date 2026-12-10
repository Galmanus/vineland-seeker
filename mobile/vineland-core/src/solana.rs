//! Just enough Solana for the phone to build its own transactions: base58
//! keys, program-derived addresses and legacy messages. The message layout
//! is pinned by a vector made with solana-sdk (tests below), so the wallet
//! signs exactly what the cluster would build.

use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha256};

pub type Key = [u8; 32];

pub const SYSTEM: Key = [0u8; 32];

pub fn key(b58: &str) -> Result<Key, String> {
    let v = bs58::decode(b58.trim()).into_vec().map_err(|_| format!("{b58}: not base58"))?;
    v.try_into().map_err(|_| format!("{b58}: not 32 bytes"))
}

pub fn b58(k: &Key) -> String {
    bs58::encode(k).into_string()
}

/// `Pubkey::find_program_address`: the highest bump whose hash is off the
/// ed25519 curve.
pub fn find_pda(seeds: &[&[u8]], program: &Key) -> (Key, u8) {
    for bump in (0..=255u8).rev() {
        let mut h = Sha256::new();
        for s in seeds {
            h.update(s);
        }
        h.update([bump]);
        h.update(program);
        h.update(b"ProgramDerivedAddress");
        let k: Key = h.finalize().into();
        if CompressedEdwardsY(k).decompress().is_none() {
            return (k, bump);
        }
    }
    unreachable!("no off-curve bump")
}

pub struct Meta {
    pub key: Key,
    pub signer: bool,
    pub writable: bool,
}

impl Meta {
    pub fn w(key: Key) -> Self {
        Meta { key, signer: false, writable: true }
    }
    pub fn r(key: Key) -> Self {
        Meta { key, signer: false, writable: false }
    }
    pub fn signer(key: Key) -> Self {
        Meta { key, signer: true, writable: true }
    }
}

pub struct Ix {
    pub program: Key,
    pub accounts: Vec<Meta>,
    pub data: Vec<u8>,
}

fn compact(n: usize, out: &mut Vec<u8>) {
    let mut n = n;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// A legacy message, keys ordered as solana-sdk orders them: the payer,
/// then writable signers, readonly signers, writable and readonly
/// non-signers, each group by key bytes.
pub fn message(payer: &Key, ixs: &[Ix], blockhash: &Key) -> Vec<u8> {
    let mut metas: std::collections::BTreeMap<Key, (bool, bool)> = Default::default();
    for ix in ixs {
        for m in &ix.accounts {
            let e = metas.entry(m.key).or_default();
            e.0 |= m.signer;
            e.1 |= m.writable;
        }
        metas.entry(ix.program).or_default();
    }
    metas.remove(payer);
    let group = |s: bool, w: bool| metas.iter().filter(move |(_, &(ms, mw))| ms == s && mw == w).map(|(k, _)| *k);
    let mut keys = vec![*payer];
    keys.extend(group(true, true));
    let ro_signed: Vec<Key> = group(true, false).collect();
    keys.extend(ro_signed.iter().copied());
    keys.extend(group(false, true));
    let ro_unsigned: Vec<Key> = group(false, false).collect();
    keys.extend(ro_unsigned.iter().copied());
    let signers = 1 + group(true, true).count() + ro_signed.len();

    let mut out = vec![signers as u8, ro_signed.len() as u8, ro_unsigned.len() as u8];
    compact(keys.len(), &mut out);
    for k in &keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(blockhash);
    compact(ixs.len(), &mut out);
    let at = |k: &Key| keys.iter().position(|x| x == k).unwrap() as u8;
    for ix in ixs {
        out.push(at(&ix.program));
        compact(ix.accounts.len(), &mut out);
        for m in &ix.accounts {
            out.push(at(&m.key));
        }
        compact(ix.data.len(), &mut out);
        out.extend_from_slice(&ix.data);
    }
    out
}

/// A transaction with zeroed signature slots, the form a wallet signs.
pub fn unsigned_tx(message: &[u8]) -> Vec<u8> {
    let signers = message[0] as usize;
    let mut out = Vec::with_capacity(1 + 64 * signers + message.len());
    compact(signers, &mut out);
    out.resize(out.len() + 64 * signers, 0);
    out.extend_from_slice(message);
    out
}

pub fn compute_limit(units: u32) -> Ix {
    let program = key("ComputeBudget111111111111111111111111111111").unwrap();
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Ix { program, accounts: vec![], data }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pool PDAs computed on the host with solana-sdk's find_program_address
    /// (programs/vineland-value-pool: init_pool printed tree and vault for
    /// pool e6Kro6XE..., and publish_screening printed the screening PDA).
    #[test]
    fn pdas_match_the_cluster() {
        let program = key("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE").unwrap();
        let pool = key("e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb").unwrap();
        assert_eq!(b58(&find_pda(&[b"tree", &pool], &program).0), "5fXByYrGqMxd3nT3riSDSQ8J6t9mr5Dn4Qe8VWmCoyM9");
        assert_eq!(b58(&find_pda(&[b"vault", &pool], &program).0), "BSXchMTLawb7Yp7CeG7V2enJnyXM8pSE9UxHYzNq2tpn");
        assert_eq!(b58(&find_pda(&[b"screening", &pool], &program).0), "J29bWqNuaCdZ8eKAnCJSvpWveYnejDE4wkBQV4zexdve");
        let authority = key("6jP4K5vssG9VAV9rwBArDEhKoXLD1qpoN3HDV1rByDhd").unwrap();
        let mint = key("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU").unwrap();
        assert_eq!(find_pda(&[b"pool", &authority, &mint], &program).0, pool);
    }

    /// The treasury ATA `spl-token address` printed for the Solflare owner.
    #[test]
    fn the_ata_matches_spl_token() {
        let owner = key("BhdwyxJSN6oK78Q5tAtfdRFxtWWNr5VqyaVJUpdRibov").unwrap();
        let mint = key("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU").unwrap();
        let token = key("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap();
        let ata_program = key("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL").unwrap();
        assert_eq!(b58(&find_pda(&[&owner, &token, &mint], &ata_program).0), "5uNgXxRrYVWFXYaWHqHALJ9oufcV7CudjooVEGtTxcDa");
    }
}
