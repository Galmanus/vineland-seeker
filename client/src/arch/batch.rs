//! Route A batches on chain (`vineland-pq` OpenBatch / SettleBatch): the
//! payment list, its Merkle tree, and the instructions.

use solana_sdk::{
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    system_program,
};
use vineland_pq::{batch_leaf, batch_node, ix, BATCH_DISC, BATCH_LEN, MAX_BATCH};

pub use vineland_pq::{batch_message, batch_pda, batch_root_from_path, batch_tokens_pda};

use super::pq_vault::{FALCON_TX_CU, PQ_PROGRAM_ID};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payment {
    #[serde(with = "pk")]
    pub dest: Pubkey,
    pub amount: u64,
}

mod pk {
    use serde::{Deserialize, Deserializer, Serializer};
    use solana_sdk::pubkey::Pubkey;
    pub fn serialize<S: Serializer>(p: &Pubkey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&p.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Pubkey, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// The payments of one batch and their Merkle tree (padded with zero leaves
/// to a power of two).
pub struct BatchTree {
    pub payments: Vec<Payment>,
    levels: Vec<Vec<[u8; 32]>>,
}

impl BatchTree {
    pub fn new(payments: Vec<Payment>) -> Self {
        assert!(!payments.is_empty() && payments.len() <= MAX_BATCH);
        let width = payments.len().next_power_of_two().max(2);
        let mut lvl: Vec<[u8; 32]> = payments.iter().enumerate().map(|(i, p)| batch_leaf(i as u16, &p.dest, p.amount)).collect();
        lvl.resize(width, [0u8; 32]);
        let mut levels = vec![lvl];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            levels.push(prev.chunks(2).map(|c| batch_node(&c[0], &c[1])).collect());
        }
        BatchTree { payments, levels }
    }
    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }
    pub fn total(&self) -> u64 {
        self.payments.iter().map(|p| p.amount).sum()
    }
    pub fn leaf(&self, i: usize) -> [u8; 32] {
        self.levels[0][i]
    }
    pub fn path(&self, i: usize) -> Vec<[u8; 32]> {
        let mut idx = i;
        let mut out = Vec::new();
        for lvl in &self.levels[..self.levels.len() - 1] {
            out.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        out
    }
}

pub fn open_batch_ix(payer: &Pubkey, seq_pkh: &[u8; 32], seq_fkey: &Pubkey, batch_id: u64, tree: &BatchTree, mint: &Pubkey, sig: &[u8]) -> Vec<Instruction> {
    let (batch, _) = batch_pda(&PQ_PROGRAM_ID, seq_pkh, batch_id);
    let (btokens, _) = batch_tokens_pda(&PQ_PROGRAM_ID, &batch);
    let mut data = vec![ix::OPEN_BATCH];
    data.extend_from_slice(&batch_id.to_le_bytes());
    data.extend_from_slice(&tree.root());
    data.extend_from_slice(&(tree.payments.len() as u16).to_le_bytes());
    data.extend_from_slice(&tree.total().to_le_bytes());
    data.extend_from_slice(sig);
    vec![
        ComputeBudgetInstruction::set_compute_unit_limit(FALCON_TX_CU),
        Instruction::new_with_bytes(
            PQ_PROGRAM_ID,
            &data,
            vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(batch, false),
                AccountMeta::new(btokens, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new_readonly(*seq_fkey, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
        ),
    ]
}

/// SettleBatch for the given entry indices (pack a handful per transaction).
pub fn settle_ix(batch: &Pubkey, tree: &BatchTree, indices: &[usize]) -> Instruction {
    let (btokens, _) = batch_tokens_pda(&PQ_PROGRAM_ID, batch);
    let mut data = vec![ix::SETTLE_BATCH, indices.len() as u8];
    let mut accounts = vec![AccountMeta::new(*batch, false), AccountMeta::new(btokens, false), AccountMeta::new_readonly(spl_token::ID, false)];
    for &i in indices {
        let p = &tree.payments[i];
        data.extend_from_slice(&(i as u16).to_le_bytes());
        data.extend_from_slice(&p.amount.to_le_bytes());
        let path = tree.path(i);
        data.push(path.len() as u8);
        for s in path {
            data.extend_from_slice(&s);
        }
        accounts.push(AccountMeta::new(p.dest, false));
    }
    Instruction::new_with_bytes(PQ_PROGRAM_ID, &data, accounts)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchState {
    pub root: [u8; 32],
    pub n: u16,
    pub total: u64,
    pub paid_total: u64,
    pub paid_count: u64,
}

pub fn parse_batch(d: &[u8]) -> Option<BatchState> {
    if d.len() != BATCH_LEN || &d[..8] != BATCH_DISC {
        return None;
    }
    Some(BatchState {
        root: d[50..82].try_into().ok()?,
        n: u16::from_le_bytes([d[82], d[83]]),
        total: u64::from_le_bytes(d[84..92].try_into().ok()?),
        paid_total: u64::from_le_bytes(d[156..164].try_into().ok()?),
        paid_count: u64::from_le_bytes(d[164..172].try_into().ok()?),
    })
}

// ---- the sequencer protocol (bin/sequencer.rs) ------------------------------------

use sha2::{Digest, Sha256};

/// What an agent signs (ed25519) to submit an intent.
pub fn intent_digest(agent: &Pubkey, dest: &Pubkey, amount: u64, nonce: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vineland/intent/v1")
        .chain_update(agent)
        .chain_update(dest)
        .chain_update(amount.to_le_bytes())
        .chain_update(nonce.to_le_bytes())
        .finalize()
        .into()
}

/// What the sequencer Falcon-signs (context `vineland/preconf/v1`) as a
/// pre-confirmation: this payment is at `index` of batch `batch_id`.
pub fn preconf_digest(seq_pkh: &[u8; 32], batch_id: u64, index: u16, leaf: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vineland/preconf/v1")
        .chain_update(seq_pkh)
        .chain_update(batch_id.to_le_bytes())
        .chain_update(index.to_le_bytes())
        .chain_update(leaf)
        .finalize()
        .into()
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_reaches_the_root_and_only_for_its_own_entry() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let ps: Vec<Payment> = (0..n).map(|i| Payment { dest: Pubkey::new_unique(), amount: 100 + i as u64 }).collect();
            let t = BatchTree::new(ps.clone());
            for i in 0..n {
                assert_eq!(batch_root_from_path(t.leaf(i), i as u16, &t.path(i)), t.root());
                let forged = vineland_pq::batch_leaf(i as u16, &ps[i].dest, ps[i].amount + 1);
                assert_ne!(batch_root_from_path(forged, i as u16, &t.path(i)), t.root());
            }
        }
    }
}
