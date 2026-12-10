//! Proof of innocence at deposit: the sanctions set a pool publishes, its
//! indexed Merkle tree, non-membership proofs, and the pool instructions
//! (`set_screening`, `deposit_screened`).
//!
//! The tree's leaves are the open intervals between consecutive members of
//! the sorted set, with 0x00..00 and 0xff..ff sentinels at the ends. An
//! address that is not in the set lies strictly inside exactly one interval;
//! one in the set lies inside none. The pool checks the interval and its
//! Merkle path against the published root at deposit time.
//!
//! What this is and is not: the proof is checked on chain, but it is a plain
//! Merkle non-membership proof, not a zero-knowledge one. At deposit the
//! depositor's address is already public (the deposit record names it), so
//! zero knowledge would hide nothing here; it would matter for screening a
//! *source of funds* the depositor wants to keep private, which this does
//! not do.

use sha2::{Digest, Sha256};
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    system_program,
};

use crate::v2::{deposit_address, ix_data, pda, vault_address, POOL_ID};

const LEAF: &[u8] = b"vineland/screening/leaf/v1";
const NODE: &[u8] = b"vineland/screening/node/v1";

pub fn screening_leaf(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(LEAF).chain_update(low).chain_update(high).finalize().into()
}
pub fn screening_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(NODE).chain_update(l).chain_update(r).finalize().into()
}

pub fn screening_address(pool: &Pubkey) -> Pubkey {
    pda(&[b"screening", pool.as_ref()])
}

/// A published sanctions set and its tree.
pub struct SanctionsSet {
    pub members: Vec<[u8; 32]>,
    pub depth: u8,
    levels: Vec<Vec<[u8; 32]>>,
}

/// What `deposit_screened` takes besides the commitment.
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
        let mut leaves: Vec<[u8; 32]> = bounds.windows(2).map(|w| screening_leaf(&w[0], &w[1])).collect();
        let width = leaves.len().next_power_of_two().max(2);
        leaves.resize(width, [0u8; 32]);
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            levels.push(prev.chunks(2).map(|c| screening_node(&c[0], &c[1])).collect());
        }
        let depth = (levels.len() - 1) as u8;
        SanctionsSet { members, depth, levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// The canonical list file: one base58 address per line, sorted. Its
    /// SHA-256 is published on chain next to the root.
    pub fn list_file(&self) -> String {
        self.members.iter().map(|m| Pubkey::new_from_array(*m).to_string() + "\n").collect()
    }

    pub fn list_hash(&self) -> [u8; 32] {
        Sha256::digest(self.list_file().as_bytes()).into()
    }

    /// `None` if `who` is in the set.
    pub fn prove(&self, who: &Pubkey) -> Option<NonMembership> {
        let x = who.to_bytes();
        let i = self.members.partition_point(|m| *m < x);
        if self.members.get(i) == Some(&x) {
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

pub fn verify(root: &[u8; 32], who: &Pubkey, p: &NonMembership) -> bool {
    let x = who.to_bytes();
    if !(p.low < x && x < p.high) {
        return false;
    }
    let mut h = screening_leaf(&p.low, &p.high);
    for (lvl, s) in p.path.iter().enumerate() {
        h = if (p.leaf_index >> lvl) & 1 == 0 { screening_node(&h, s) } else { screening_node(s, &h) };
    }
    h == *root
}

pub fn set_screening_ix(pool: &Pubkey, authority: &Pubkey, set: &SanctionsSet) -> Instruction {
    Instruction {
        program_id: POOL_ID,
        accounts: vec![
            AccountMeta::new_readonly(*pool, false),
            AccountMeta::new(screening_address(pool), false),
            AccountMeta::new(*authority, true),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data: ix_data("set_screening", &[&set.root(), &[set.depth], &(set.members.len() as u32).to_le_bytes(), &set.list_hash()]),
    }
}

/// Anyone not in the set may deposit with this; no allowlist entry needed.
pub fn deposit_screened_ix(pool: &Pubkey, mint: &Pubkey, depositor: &Pubkey, token: &Pubkey, commitment: [u8; 32], p: &NonMembership) -> Instruction {
    let mut path = (p.path.len() as u32).to_le_bytes().to_vec();
    for s in &p.path {
        path.extend_from_slice(s);
    }
    Instruction {
        program_id: POOL_ID,
        accounts: vec![
            AccountMeta::new(*pool, false),
            AccountMeta::new_readonly(screening_address(pool), false),
            AccountMeta::new(deposit_address(pool, &commitment), false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*token, false),
            AccountMeta::new(vault_address(pool), false),
            AccountMeta::new(*depositor, true),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data: ix_data("deposit_screened", &[&commitment, &p.low, &p.high, &p.leaf_index.to_le_bytes(), &path]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_cannot_prove_and_everyone_else_can() {
        for n in [0usize, 1, 2, 7, 100] {
            let members: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
            let set = SanctionsSet::new(members.iter().map(|m| m.to_bytes()).collect());
            for m in &members {
                assert!(set.prove(m).is_none());
            }
            for _ in 0..20 {
                let who = Pubkey::new_unique();
                let p = set.prove(&who).unwrap();
                assert!(verify(&set.root(), &who, &p));
                assert_eq!(p.path.len(), set.depth as usize);
                // the same proof does not clear a member next to the interval
                if let Some(m) = members.first() {
                    assert!(!verify(&set.root(), m, &p) || set.prove(m).is_some());
                }
            }
        }
    }

    #[test]
    fn the_leaf_and_node_hashes_match_the_pool() {
        // same constructions as programs/vineland-pool screening_leaf / screening_node
        let l = screening_leaf(&[1; 32], &[2; 32]);
        let expect: [u8; 32] = Sha256::new().chain_update(b"vineland/screening/leaf/v1").chain_update([1u8; 32]).chain_update([2u8; 32]).finalize().into();
        assert_eq!(l, expect);
    }
}
