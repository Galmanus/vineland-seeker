//! The sanctions tree, the one implementation the app and the publisher
//! share (the value pool's `examples/publish_screening.rs` includes this file
//! by `#[path]`). Same construction as `client/src/arch/poi.rs` and the value
//! pool's `deposit` check: an indexed tree over the sorted set with
//! 0x00..00 / 0xff..ff sentinels, so a non-member proves which gap it falls
//! in. Depends on `sha2` and `bs58` only.

use sha2::{Digest, Sha256};

const LEAF: &[u8] = b"vineland/screening/leaf/v1";
const NODE: &[u8] = b"vineland/screening/node/v1";

pub fn leaf(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(LEAF).chain_update(low).chain_update(high).finalize().into()
}

pub fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(NODE).chain_update(l).chain_update(r).finalize().into()
}

pub struct SanctionsSet {
    pub members: Vec<[u8; 32]>,
    pub depth: u8,
    levels: Vec<Vec<[u8; 32]>>,
}

/// What a deposit carries to show its depositor is not listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonMembership {
    pub low: [u8; 32],
    pub high: [u8; 32],
    pub leaf_index: u32,
    pub path: Vec<[u8; 32]>,
}

impl SanctionsSet {
    pub fn new(mut members: Vec<[u8; 32]>) -> Self {
        members.sort();
        members.dedup();
        members.retain(|m| *m != [0u8; 32] && *m != [0xffu8; 32]);
        let mut bounds = vec![[0u8; 32]];
        bounds.extend_from_slice(&members);
        bounds.push([0xffu8; 32]);
        let mut leaves: Vec<[u8; 32]> = bounds.windows(2).map(|w| leaf(&w[0], &w[1])).collect();
        let width = leaves.len().next_power_of_two().max(2);
        leaves.resize(width, [0u8; 32]);
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            levels.push(prev.chunks(2).map(|c| node(&c[0], &c[1])).collect());
        }
        let depth = (levels.len() - 1) as u8;
        SanctionsSet { members, depth, levels }
    }

    /// Parse a list file: one base58 address per line; blank lines and
    /// lines starting with `#` are ignored. Err names the first bad line.
    pub fn from_list(text: &str) -> Result<Self, String> {
        let mut members = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let v = bs58::decode(l).into_vec().map_err(|_| format!("line {}: not base58", n + 1))?;
            let a: [u8; 32] = v.try_into().map_err(|_| format!("line {}: not 32 bytes", n + 1))?;
            members.push(a);
        }
        Ok(Self::new(members))
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// The canonical list file: one base58 address per line, sorted.
    pub fn list_file(&self) -> String {
        self.members.iter().map(|m| bs58::encode(m).into_string() + "\n").collect()
    }

    /// SHA-256 of the canonical list file, published on chain with the root.
    pub fn list_hash(&self) -> [u8; 32] {
        Sha256::digest(self.list_file().as_bytes()).into()
    }

    /// `None` if `who` is listed.
    pub fn prove(&self, who: &[u8; 32]) -> Option<NonMembership> {
        let i = self.members.partition_point(|m| m < who);
        if self.members.get(i) == Some(who) {
            return None;
        }
        let low = if i == 0 { [0u8; 32] } else { self.members[i - 1] };
        let high = self.members.get(i).copied().unwrap_or([0xffu8; 32]);
        let mut idx = i;
        let mut path = vec![];
        for lvl in &self.levels[..self.levels.len() - 1] {
            path.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        Some(NonMembership { low, high, leaf_index: i as u32, path })
    }
}

/// The pool's own check (programs/vineland-value-pool `deposit`), restated.
pub fn verify(root: &[u8; 32], depth: u8, who: &[u8; 32], p: &NonMembership) -> bool {
    if p.path.len() != depth as usize || (p.leaf_index as u64) >= (1u64 << depth) {
        return false;
    }
    if !(p.low.as_slice() < who.as_slice() && who.as_slice() < p.high.as_slice()) {
        return false;
    }
    let mut h = leaf(&p.low, &p.high);
    for (lvl, sib) in p.path.iter().enumerate() {
        h = if (p.leaf_index >> lvl) & 1 == 0 { node(&h, sib) } else { node(sib, &h) };
    }
    &h == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        let mut k = [b; 32];
        k[0] = b;
        k
    }

    #[test]
    fn non_members_prove_and_members_cannot() {
        let set = SanctionsSet::new(vec![key(9), key(3), key(200)]);
        for who in [key(1), key(5), key(100), key(250)] {
            let p = set.prove(&who).expect("not listed");
            assert!(verify(&set.root(), set.depth, &who, &p));
            assert!(!verify(&set.root(), set.depth, &key(9), &p), "a proof for one gap never covers a member");
        }
        assert!(set.prove(&key(3)).is_none());
    }

    #[test]
    fn the_list_file_round_trips_and_is_order_free() {
        let a = SanctionsSet::new(vec![key(9), key(3), key(200)]);
        let b = SanctionsSet::from_list(&("# header\n\n".to_string() + &a.list_file())).unwrap();
        assert_eq!(a.root(), b.root());
        assert_eq!(a.list_hash(), b.list_hash());
        assert!(SanctionsSet::from_list("not-base58-0OIl\n").is_err());
    }

    /// The repo's devnet demo list parses and its root is stable: the same
    /// root the operator publishes on chain.
    #[test]
    fn the_devnet_demo_list_builds() {
        let text = include_str!("../../../docs/sanctions/devnet-demo-list.txt");
        let set = SanctionsSet::from_list(text).unwrap();
        assert_eq!(set.members.len(), 1024);
        assert_eq!(set.depth, 11);
        assert_eq!(set.list_file(), text, "the repo file is already canonical");
    }
}
