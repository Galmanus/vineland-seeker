//! The relayer's job for one Private payment, shared by the LiteSVM test and
//! `examples/relayer.rs`. Order matters for who pays when things go wrong:
//! everything is checked off chain first (proofs, root, binding), so a bad
//! request costs the relayer nothing; the buffer is closed at the end so its
//! rent comes back.

use crate::chain::Chain;
use riverrun_m31::value::{verify_transfer, TransferProof, TransferPublic};
use riverrun_m31::{verify_membership_crowd_for, CrowdMembershipProof};
use riverrun_m31_verifier::{client, staged};
use sha2::{Digest, Sha256};
use solana_sdk::{
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction, system_program,
    transaction::Transaction,
};

use serde_json::Value;
use std::str::FromStr;

pub const NUM_QUERIES: usize = 12;
pub const LOG_BLOWUP: usize = 7;
const CU_CAP: u32 = 1_400_000;
const INSERT_LEVELS: u8 = 48;
const TREE_DEPTH: usize = 127;
const ROOT_HISTORY: usize = 128;

pub fn token_program() -> Pubkey {
    solana_sdk::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
}

pub fn ata_program() -> Pubkey {
    solana_sdk::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
}

pub fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[owner.as_ref(), token_program().as_ref(), mint.as_ref()], &ata_program()).0
}

/// What the phone sends.
#[derive(Clone, Debug)]
pub struct Job {
    pub transfer: Vec<u8>,
    pub membership: Vec<u8>,
    pub root: [u8; 32],
    pub c: [u8; 32],
    pub nullifier: [u8; 32],
    pub out_pay: [u8; 32],
    pub out_change: [u8; 32],
    pub v_pub: u64,
    pub min_pay: u64,
    pub relayer_fee: u64,
    /// The recipient's wallet; the payout goes to its associated token account.
    pub recipient_owner: Pubkey,
    /// Pay into this token account instead (a Fast vault's tokens account,
    /// filled by a Private exit). It must already exist with the pool's mint.
    pub recipient_token: Option<Pubkey>,
}

impl Job {
    pub fn recipient(&self, mint: &Pubkey) -> Pubkey {
        self.recipient_token.unwrap_or_else(|| ata(&self.recipient_owner, mint))
    }
}

pub struct Relayer<'a> {
    pub chain: &'a mut dyn Chain,
    pub key: &'a Keypair,
    pub program: Pubkey,
    pub verifier: Pubkey,
    pub pool: Pubkey,
}

#[derive(Debug)]
pub struct Receipt {
    pub settle_sig: String,
    pub pay_index: u32,
    pub txs: usize,
}

fn disc(name: &str) -> Vec<u8> {
    Sha256::digest(format!("global:{name}").as_bytes())[..8].to_vec()
}

fn limbs(b: &[u8; 32]) -> [u64; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()) as u64)
}

fn l8(b: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

pub fn payout_binding(recipient: &Pubkey, relayer_token: &Pubkey, relayer_fee: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vineland/value-payout/v1")
        .chain_update(recipient)
        .chain_update(relayer_token)
        .chain_update(relayer_fee.to_le_bytes())
        .finalize()
        .into()
}

fn round8(pool: &Pubkey) -> [u64; 8] {
    let h = Sha256::new().chain_update(b"vineland/value-spend/v1").chain_update(pool).finalize();
    let r = u64::from_le_bytes(h[..8].try_into().unwrap());
    core::array::from_fn(|i| if i < 4 { (r >> (16 * i)) & 0xffff } else { 0 })
}

impl Relayer<'_> {
    fn pda(&self, seeds: &[&[u8]]) -> Pubkey {
        Pubkey::find_program_address(seeds, &self.program).0
    }

    fn send(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> Result<(), String> {
        let mut signers = vec![self.key];
        signers.extend_from_slice(extra);
        let bh = self.chain.blockhash();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&self.key.pubkey()), &signers, bh);
        self.chain.send(tx).map(|_| ()).map_err(|(e, logs)| format!("{e:?}: {}", logs.last().cloned().unwrap_or_default()))
    }

    /// The relayer's own token account for the pool's mint (fees land here).
    pub fn token(&self) -> Result<Pubkey, String> {
        let d = self.chain.account(&self.pool).ok_or("no pool")?.data;
        Ok(ata(&self.key.pubkey(), &Pubkey::new_from_array(d[40..72].try_into().unwrap())))
    }

    /// Everything that can be refused without spending: the proofs verify
    /// against this pool's action, round and the binding the relayer will
    /// settle with, and the root is one the tree computed over >= k_min.
    pub fn check(&self, job: &Job) -> Result<(), String> {
        let pool = self.chain.account(&self.pool).ok_or("no pool")?.data;
        let tree = self.chain.account(&self.pda(&[b"tree", self.pool.as_ref()])).ok_or("no tree")?.data;
        let k_min = u32::from_le_bytes(pool[112..116].try_into().unwrap());
        if let Some(t) = job.recipient_token {
            let a = self.chain.account(&t).ok_or("the recipient token account does not exist")?;
            if a.owner != token_program() || a.data.len() < 165 || a.data[..32] != pool[40..72] {
                return Err("the recipient token account is not one of this pool's mint".into());
            }
        }
        let min_amount = u64::from_le_bytes(pool[104..112].try_into().unwrap());
        let action8 = limbs(&pool[157..189].try_into().unwrap());
        // settle_transfer refuses (BelowMinimum) a payout from an exit under
        // min_amount, and RelayerFeeTooHigh past v_pub: refuse both here,
        // before a single transaction.
        if job.v_pub < min_amount {
            return Err(format!("A payment out of the pool starts at {}.{:02} USDC.", min_amount / 1_000_000, min_amount % 1_000_000 / 10_000));
        }
        job.v_pub.checked_sub(job.relayer_fee).filter(|&g| g > 0).ok_or("the relayer fee is more than the payment")?;
        let at = 8 + TREE_DEPTH * 32;
        let size = (0..ROOT_HISTORY)
            .find(|&i| tree[at + 32 * i..at + 32 * i + 32] == job.root)
            .map(|i| u32::from_le_bytes(tree[at + ROOT_HISTORY * 32 + 4 * i..at + ROOT_HISTORY * 32 + 4 * i + 4].try_into().unwrap()));
        match size {
            None => return Err("unknown or expired root".into()),
            Some(s) if s < k_min => return Err(format!("the root covers {s} leaves, under k_min {k_min}")),
            _ => {}
        }
        if job.min_pay != min_amount || job.v_pub < min_amount || job.relayer_fee >= job.v_pub {
            return Err("amounts out of range".into());
        }
        if self.chain.account(&self.pda(&[b"nullifier", self.pool.as_ref(), &job.nullifier])).is_some() {
            return Err("this note is already spent".into());
        }
        let mint = Pubkey::new_from_array(pool[40..72].try_into().unwrap());
        let binding = payout_binding(&job.recipient(&mint), &self.token()?, job.relayer_fee);
        let tp = TransferProof::from_bytes(&job.transfer).ok_or("transfer proof does not parse")?;
        let mp = CrowdMembershipProof::from_bytes(&job.membership).ok_or("membership proof does not parse")?;
        let public = TransferPublic {
            action: core::array::from_fn(|i| action8[i]),
            round: round8(&self.pool),
            c: limbs(&job.c),
            nullifier: limbs(&job.nullifier),
            out_pay: limbs(&job.out_pay),
            out_change: limbs(&job.out_change),
            v_pub: job.v_pub,
            min_pay: job.min_pay,
        };
        if !verify_transfer(&tp, &public, &binding, NUM_QUERIES, LOG_BLOWUP) {
            return Err("the transfer proof does not verify".into());
        }
        if !verify_membership_crowd_for(&binding, &mp, limbs(&job.c), limbs(&job.root), NUM_QUERIES, LOG_BLOWUP) {
            return Err("the membership proof does not verify".into());
        }
        Ok(())
    }

    /// Check, verify on chain, settle, fold, close. `on(phase, done, total)`
    /// reports real progress.
    pub fn relay(&mut self, job: &Job, on: &mut dyn FnMut(&str, usize, usize)) -> Result<Receipt, String> {
        self.check(job)?;
        let pool = self.chain.account(&self.pool).ok_or("no pool")?.data;
        let mint = Pubkey::new_from_array(pool[40..72].try_into().unwrap());
        let treasury = Pubkey::new_from_array(pool[72..104].try_into().unwrap());
        let me = self.key.pubkey();
        let relayer_token = self.token()?;
        let recipient = job.recipient(&mint);
        let binding = payout_binding(&recipient, &relayer_token, job.relayer_fee);

        // Token accounts that must exist at settle: the recipient's and ours.
        // A given recipient_token exists already (check refused it otherwise).
        for (owner, at) in [(job.recipient_owner, recipient), (me, relayer_token)] {
            if job.recipient_token == Some(at) {
                continue;
            }
            if self.chain.account(&at).is_none() {
                let ix = Instruction {
                    program_id: ata_program(),
                    accounts: vec![
                        AccountMeta::new(me, true),
                        AccountMeta::new(at, false),
                        AccountMeta::new_readonly(owner, false),
                        AccountMeta::new_readonly(mint, false),
                        AccountMeta::new_readonly(system_program::ID, false),
                        AccountMeta::new_readonly(token_program(), false),
                    ],
                    data: vec![1],
                };
                self.send(&[ix], &[])?;
            }
        }

        let mut publics = [0u32; 40];
        let action8 = l8(&pool[157..189].try_into().unwrap());
        let r = round8(&self.pool);
        let round: [u32; 8] = core::array::from_fn(|i| r[i] as u32);
        for (f, v) in [action8, round, l8(&job.c), l8(&job.nullifier), l8(&job.root)].iter().enumerate() {
            publics[f * 8..f * 8 + 8].copy_from_slice(v);
        }
        let ext = client::value_ext(&l8(&job.out_pay), &l8(&job.out_change), job.v_pub, job.min_pay);
        let buffer = Keypair::new();
        let lens = [job.transfer.len(), job.membership.len()];
        let size = client::buffer_size_value(&lens);
        let rent = self.chain.rent(size);
        let kind = staged::KIND_TRANSFER | staged::KIND_BOUND;
        let create = system_instruction::create_account(&me, &buffer.pubkey(), rent, size as u64, &self.verifier);
        let init = client::init_value(&self.verifier, &buffer.pubkey(), &me, kind, 1, &Pubkey::new_from_array(binding), &publics, &ext, &lens);
        let writes: Vec<Instruction> = [(0u8, &job.transfer), (1u8, &job.membership)]
            .iter()
            .flat_map(|(slot, bytes)| client::writes(&self.verifier, &buffer.pubkey(), &me, *slot, bytes))
            .collect();
        let plan = client::verification_plan(&self.verifier, &buffer.pubkey(), &me, kind, 2);
        let total = 1 + writes.len() + plan.len() + 1 + 6 + 1;
        let mut done = 0;
        let mut step = |phase: &str, on: &mut dyn FnMut(&str, usize, usize)| {
            done += 1;
            on(phase, done, total);
        };

        self.send(&[create, init], &[&buffer])?;
        step("buffer", on);
        let result = (|| -> Result<Receipt, String> {
            // Writes touch disjoint slices of the buffer: no order, so they
            // go out pipelined. Each batch is signed under a fresh blockhash:
            // one blockhash for all ~200 expired mid-way when the RPC was slow
            // (devnet 09/12: BlockhashNotFound at 40 of 229, twice).
            const BATCH: usize = 24;
            let me_key = self.key;
            for batch in writes.chunks(BATCH) {
                let bh = self.chain.blockhash();
                let txs: Vec<Transaction> = batch.iter().map(|ix| Transaction::new_signed_with_payer(std::slice::from_ref(ix), Some(&me), &[me_key], bh)).collect();
                let mut last = 0;
                self.chain
                    .send_many(txs, &mut |n| {
                        for _ in last..n {
                            step("writing proofs", on);
                        }
                        last = n;
                    })
                    .map_err(|(e, logs)| format!("write: {e:?}: {}", logs.last().cloned().unwrap_or_default()))?;
            }
            // Verification stages read what the previous stage wrote: in order,
            // each landed (not just sent) before the next.
            for (label, ix) in &plan {
                let bh = self.chain.blockhash();
                let ixs = [ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP), ComputeBudgetInstruction::request_heap_frame(256 * 1024), ix.clone()];
                let tx = Transaction::new_signed_with_payer(&ixs, Some(&me), &[me_key], bh);
                self.chain.send_many(vec![tx], &mut |_| {}).map_err(|(e, logs)| format!("{label}: {e:?}: {}", logs.last().cloned().unwrap_or_default()))?;
                step("verifying", on);
            }

            let leaf_count = u32::from_le_bytes(self.chain.account(&self.pool).ok_or("no pool")?.data[197..201].try_into().unwrap());
            let leaf = |i: u32| self.pda(&[b"leaf", self.pool.as_ref(), &i.to_le_bytes()]);
            let mut data = disc("settle_transfer");
            data.extend_from_slice(&job.nullifier);
            data.extend_from_slice(&job.relayer_fee.to_le_bytes());
            data.extend_from_slice(&leaf_count.to_le_bytes());
            let settle = Instruction {
                program_id: self.program,
                accounts: vec![
                    AccountMeta::new(self.pool, false),
                    AccountMeta::new_readonly(self.pda(&[b"tree", self.pool.as_ref()]), false),
                    AccountMeta::new_readonly(buffer.pubkey(), false),
                    AccountMeta::new(self.pda(&[b"nullifier", self.pool.as_ref(), &job.nullifier]), false),
                    AccountMeta::new(leaf(leaf_count), false),
                    AccountMeta::new(leaf(leaf_count + 1), false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new(self.pda(&[b"vault", self.pool.as_ref()]), false),
                    AccountMeta::new(recipient, false),
                    AccountMeta::new(relayer_token, false),
                    AccountMeta::new(treasury, false),
                    AccountMeta::new(me, true),
                    AccountMeta::new_readonly(token_program(), false),
                    AccountMeta::new_readonly(system_program::ID, false),
                ],
                data,
            };
            let bh = self.chain.blockhash();
            let tx = Transaction::new_signed_with_payer(&[ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP), settle], Some(&me), &[self.key], bh);
            let settle_sig = tx.signatures[0].to_string();
            self.chain.send(tx).map_err(|(e, logs)| format!("settle: {e:?}: {}", logs.last().cloned().unwrap_or_default()))?;
            step("settling", on);
            self.fold(on, &mut step)?;
            Ok(Receipt { settle_sig, pay_index: leaf_count, txs: 0 })
        })();
        // Close whatever happened, so the rent comes back.
        let close = client::close(&self.verifier, &buffer.pubkey(), &me, &me);
        let closed = self.send(&[close], &[]);
        let mut receipt = result?;
        closed?;
        step("closing", on);
        receipt.txs = done;
        Ok(receipt)
    }

    /// Fold every leaf the pool has into its tree (the payment's two).
    fn fold(&mut self, on: &mut dyn FnMut(&str, usize, usize), step: &mut dyn FnMut(&str, &mut dyn FnMut(&str, usize, usize))) -> Result<(), String> {
        let tree = self.pda(&[b"tree", self.pool.as_ref()]);
        let at = 8 + TREE_DEPTH * 32 + ROOT_HISTORY * 32 + ROOT_HISTORY * 4 + 32;
        for k in 0u32.. {
            let count = u32::from_le_bytes(self.chain.account(&self.pool).ok_or("no pool")?.data[197..201].try_into().unwrap());
            let inserted = u32::from_le_bytes(self.chain.account(&tree).ok_or("no tree")?.data[at..at + 4].try_into().unwrap());
            if inserted >= count {
                return Ok(());
            }
            let ix = Instruction {
                program_id: self.program,
                accounts: vec![
                    AccountMeta::new_readonly(self.pool, false),
                    AccountMeta::new(tree, false),
                    AccountMeta::new_readonly(self.pda(&[b"leaf", self.pool.as_ref(), &inserted.to_le_bytes()]), false),
                ],
                data: [disc("insert"), vec![INSERT_LEVELS]].concat(),
            };
            // Distinct compute limits: equal transactions share a signature.
            self.send(&[ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP - k), ix], &[])?;
            step("filing", on);
        }
        Ok(())
    }
}

// ---- the request body the phone sends (mobile/vineland-core pay.rs `Payment::json`)

fn unhex(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    let s = v[k].as_str().ok_or(format!("missing {k}"))?;
    if s.len() % 2 != 0 {
        return Err(format!("{k}: odd hex"));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("{k}: not hex"))).collect()
}

fn h32(v: &Value, k: &str) -> Result<[u8; 32], String> {
    unhex(v, k)?.try_into().map_err(|_| format!("{k}: not 32 bytes"))
}

pub fn parse_job(body: &[u8]) -> Result<Job, String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "body is not JSON".to_string())?;
    let num = |k: &str| v[k].as_u64().ok_or(format!("missing {k}"));
    Ok(Job {
        transfer: unhex(&v, "transfer")?,
        membership: unhex(&v, "membership")?,
        root: h32(&v, "root")?,
        c: h32(&v, "c")?,
        nullifier: h32(&v, "nullifier")?,
        out_pay: h32(&v, "out_pay")?,
        out_change: h32(&v, "out_change")?,
        v_pub: num("v_pub")?,
        min_pay: num("min_pay")?,
        relayer_fee: num("relayer_fee")?,
        recipient_owner: Pubkey::from_str(v["recipient"].as_str().ok_or("missing recipient")?).map_err(|_| "recipient: not an address")?,
        recipient_token: match v["recipient_token"].as_str() {
            None => None,
            Some(t) => Some(Pubkey::from_str(t).map_err(|_| "recipient_token: not an address")?),
        },
    })
}

