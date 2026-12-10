//! # vineland-value-pool
//!
//! Vineland on Solana with hidden amounts. A note holds any value below 2^48
//! base units of one SPL mint; its leaf is `value_leaf(inner, value, action)`,
//! a Poseidon2-M31 digest that says nothing about the value. A note is spent by
//! a 1-in-2-out transfer: one nullifier, two new opaque leaves (pay, change)
//! and an optional public amount `v_pub` that leaves the pool. The transfer
//! and the membership of the input leaf are post-quantum Circle-STARKs that
//! the riverrun M31 verifier ([`VERIFIER_ID`]) checked on chain, staged across
//! transactions, bound to this pool's contexts and to the payout accounts.
//!
//! ## Why every leaf holds real money
//!
//! The transfer AIR proves `value_in = pay + change + v_pub` with every value
//! below 2^48. That is only sound if every leaf in the tree really holds the
//! value its context says. The pool guarantees it by induction:
//! - a deposit hands over `(inner, value)`, the pool moves `value` tokens into
//!   the vault and builds the leaf itself, so a deposit leaf always matches the
//!   money received;
//! - a settled transfer appends exactly the two leaves the verified proof
//!   committed to, whose values sum (with `v_pub`) to a spent leaf's value.
//!
//! ## No exit by revealing the secret
//!
//! The fixed-note pool's `exit` revealed a note's secret and linked the exit to
//! its deposit (EXIT-01). Here leaving is a transfer with `v_pub > 0`: there is
//! one way out and it goes through the anonymity floor `k_min`. Accepted
//! failure mode: below `k_min` nothing leaves until more notes enter.
//!
//! ## Fees
//!
//! A tier table set at `initialize` (at most four `(min_gross, bps)` entries,
//! each `bps <= MAX_FEE_BPS`) prices what leaves the pool to the recipient,
//! paid to `treasury`. In-pool payments (`v_pub = 0`) pay nothing here. The
//! relayer's fee is separate and bound into the proof with the recipient.
//!
//! ## Screening at the door
//!
//! Every deposit proves the depositor's address is NOT in the pool's published
//! sanctions set: one leaf `(low, high)` of an indexed SHA-256 tree over the
//! sorted set, with `low < depositor < high`, and its path to the published
//! root. A listed address is never strictly inside an interval, so it cannot
//! deposit. Until the authority publishes a set, nobody can deposit (fail
//! closed). Screening gates entry only: no settlement reads it, so the
//! authority can refuse new money but cannot freeze notes already inside.
//!
//! What remains trusted is named: this program's and the verifier's code and
//! upgrade authorities. The pool authority sets the fee table and the floors
//! once, at `initialize`, and holds no custody.

use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount, TransferChecked};
use riverrun_m31::value::{value_leaf, ACTION_LIMBS};
use riverrun_m31::{compress, DIGEST_LEN};

mod empty;
pub use empty::EMPTY;

declare_id!("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE");

/// The riverrun M31 staged verifier. Fixed in code: an operator who could name
/// the verifier could name one that finalizes anything.
pub const VERIFIER_ID: Pubkey = pubkey!("8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo");

/// Depth of riverrun's crowd membership tree (`riverrun_m31::CROWD_DEPTH`).
pub const DEPTH: usize = 127;
/// Recent roots a transfer may name. 128 (the fixed-note pool keeps 16): to
/// evict a root a proof is in flight against, a griefer must make 128
/// deposits of at least `min_amount` each (ROOT-01).
pub const ROOT_HISTORY: usize = 128;
/// Values are two 24-bit limbs in the AIR.
pub const VALUE_LIMIT: u64 = 1 << 48;
/// No tier may take more than 10%.
pub const MAX_FEE_BPS: u16 = 1_000;
pub const MAX_TIERS: usize = 4;

// Verifier buffer layout v2 (`riverrun-m31-verifier/src/staged.rs`, mirror-pool
// branch feat/value-notes).
const B_VK: usize = 0;
const B_FINALIZED: usize = 40;
const B_ROOT: usize = 41;
const B_NULLIFIER: usize = 73;
const B_ROUND: usize = 105;
const B_ACTION: usize = 121;
const B_RECIPIENT: usize = 153;
const B_VERSION: usize = 185;
const B_KIND: usize = 186;
const B_EXT: usize = 2432;
const X_OUT_PAY: usize = 0;
const X_OUT_CHANGE: usize = 32;
const X_AMOUNT: usize = 64;
const X_MIN_PAY: usize = 72;
const EXT_LEN: usize = 80;
/// `KIND_TRANSFER | KIND_BOUND`.
const KIND_TRANSFER_BOUND: u8 = 0x84;
/// `FINAL_SETTLEABLE_TRANSFER`.
const FINAL_SETTLEABLE_TRANSFER: u8 = 3;
/// `vk_tag(KIND_TRANSFER | KIND_BOUND)`: the transfer and membership AIRs at
/// the production parameters. Pinned against the verifier crate by
/// the verifier's `value_vk_tags_are_pinned` (433aa67a...) and by this crate's
/// `transfer_vk_tag_matches_the_verifier` test.
pub const TRANSFER_VK_TAG: [u8; 32] = [
    0x43, 0x3a, 0xa6, 0x7a, 0xbc, 0x1f, 0xc2, 0x05, 0x79, 0xf7, 0xab, 0xb7, 0x6a, 0xa7, 0x31, 0xd9, 0xde, 0x5c, 0x12, 0x32, 0xc0, 0x0a, 0xe5, 0x66, 0xcd, 0x80, 0x4d, 0xa3, 0x29, 0xc5, 0x1f, 0xa7,
];

/// Deepest sanctions tree a pool accepts (2^24 intervals). A deposit carries
/// the path, so the transaction packet bounds it further: about 20 levels fit.
pub const MAX_SCREENING_DEPTH: u8 = 24;
const SCREENING_LEAF: &[u8] = b"vineland/screening/leaf/v1";
const SCREENING_NODE: &[u8] = b"vineland/screening/node/v1";

/// Domain of the leaf action (six M31 limbs, then two zero limbs).
const NOTE_DOMAIN: &[u8] = b"vineland/value-note/v1";
/// Domain of the nullifier round (a u64, as the verifier requires).
const SPEND_DOMAIN: &[u8] = b"vineland/value-spend/v1";
/// Domain of the payout binding.
const PAYOUT_DOMAIN: &[u8] = b"vineland/value-payout/v1";

#[program]
pub mod vineland_value_pool {
    use super::*;

    /// Open a pool for one SPL mint. `tiers` is the fee table, ascending by
    /// `min_gross`, the first at 0; `min_amount` is the smallest deposit, the
    /// smallest non-zero payout and the smallest pay note; `k_min` is the
    /// anonymity floor. The contexts are derived from the pool's address.
    pub fn initialize(ctx: Context<Initialize>, tiers: Vec<FeeTier>, min_amount: u64, k_min: u32) -> Result<()> {
        require!(!tiers.is_empty() && tiers.len() <= MAX_TIERS, PoolError::InvalidConfig);
        require!(tiers[0].min_gross == 0, PoolError::InvalidConfig);
        for (i, t) in tiers.iter().enumerate() {
            require!(t.bps <= MAX_FEE_BPS, PoolError::InvalidConfig);
            require!(i == 0 || t.min_gross > tiers[i - 1].min_gross, PoolError::InvalidConfig);
        }
        require!(min_amount > 0 && min_amount < VALUE_LIMIT, PoolError::InvalidConfig);
        require!(k_min >= 1, PoolError::InvalidConfig);

        let key = ctx.accounts.pool.key();
        let pool = &mut ctx.accounts.pool;
        pool.authority = ctx.accounts.authority.key();
        pool.mint = ctx.accounts.mint.key();
        pool.treasury = ctx.accounts.treasury.key();
        pool.min_amount = min_amount;
        pool.k_min = k_min;
        pool.tiers = [FeeTier::default(); MAX_TIERS];
        pool.tiers[..tiers.len()].copy_from_slice(&tiers);
        pool.num_tiers = tiers.len() as u8;
        pool.action = note_action(&key);
        pool.round = spend_round(&key);
        pool.leaf_count = 0;
        pool.escrow = 0;
        pool.bump = ctx.bumps.pool;
        pool.vault_bump = ctx.bumps.vault;
        pool.tree_bump = ctx.bumps.tree;
        ctx.accounts.tree.load_init()?;
        Ok(())
    }

    /// Publish (or replace) the sanctions set deposits are screened against:
    /// the root of the indexed tree over the sorted set, its depth, its size
    /// and the SHA-256 of the published list file, so anyone can rebuild the
    /// root from the list. Pool authority only.
    pub fn set_screening(ctx: Context<SetScreening>, root: [u8; 32], depth: u8, count: u32, list_hash: [u8; 32]) -> Result<()> {
        require!(depth > 0 && depth <= MAX_SCREENING_DEPTH, PoolError::InvalidConfig);
        let s = &mut ctx.accounts.screening;
        s.pool = ctx.accounts.pool.key();
        s.root = root;
        s.depth = depth;
        s.count = count;
        s.list_hash = list_hash;
        s.updated_slot = Clock::get()?.slot;
        s.bump = ctx.bumps.screening;
        emit!(ScreeningSet { pool: s.pool, root, count, list_hash });
        Ok(())
    }

    /// Deposit `value` tokens as one note whose public half is `inner`
    /// (`note_inner(secret)`, computed by the owner). The pool builds the leaf
    /// from `(inner, value)`, so the leaf cannot claim more than arrived. The
    /// depositor proves it is not in the sanctions set: `low < depositor <
    /// high`, and `(low, high)` is leaf `leaf_index` under the published root.
    #[allow(clippy::too_many_arguments)]
    pub fn deposit(
        ctx: Context<Deposit>,
        inner: [u8; 32],
        value: u64,
        index: u32,
        low: [u8; 32],
        high: [u8; 32],
        leaf_index: u32,
        path: Vec<[u8; 32]>,
    ) -> Result<()> {
        let screening = &ctx.accounts.screening;
        let who = ctx.accounts.depositor.key().to_bytes();
        require!(low < who && who < high, PoolError::Sanctioned);
        require!(path.len() == screening.depth as usize, PoolError::BadScreeningProof);
        require!((leaf_index as u64) < (1u64 << screening.depth), PoolError::BadScreeningProof);
        let mut h = screening_leaf(&low, &high);
        for (lvl, sib) in path.iter().enumerate() {
            h = if (leaf_index >> lvl) & 1 == 0 { screening_node(&h, sib) } else { screening_node(sib, &h) };
        }
        require!(h == screening.root, PoolError::BadScreeningProof);

        require!(value >= ctx.accounts.pool.min_amount, PoolError::BelowMinimum);
        require!(value < VALUE_LIMIT, PoolError::ValueTooLarge);
        require!(is_canonical_m31(&inner), PoolError::NonCanonical);
        let pool = &ctx.accounts.pool;
        require!(index == pool.leaf_count, PoolError::OutOfOrder);
        let leaf = value_leaf(limbs(&inner), value, action_limbs(&pool.action)).ok_or(PoolError::ValueTooLarge)?;

        let a = &ctx.accounts;
        token::transfer_checked(
            CpiContext::new(
                a.token_program.key(),
                TransferChecked {
                    from: a.depositor_token.to_account_info(),
                    mint: a.mint.to_account_info(),
                    to: a.vault.to_account_info(),
                    authority: a.depositor.to_account_info(),
                },
            ),
            value,
            a.mint.decimals,
        )?;

        let leaf = bytes(&leaf);
        let pool_key = ctx.accounts.pool.key();
        let pool = &mut ctx.accounts.pool;
        pool.leaf_count = index.checked_add(1).ok_or(PoolError::PoolFull)?;
        pool.escrow = pool.escrow.checked_add(value).ok_or(PoolError::VaultAccounting)?;
        let rec = &mut ctx.accounts.leaf_record;
        rec.pool = pool_key;
        rec.leaf = leaf;
        rec.index = index;
        rec.bump = ctx.bumps.leaf_record;
        emit!(Deposited { pool: pool_key, leaf, index, value, screening_root: ctx.accounts.screening.root });
        Ok(())
    }

    /// Fold the next leaf into the tree, at most `max_levels` levels per call.
    /// Permissionless; leaves enter strictly in index order.
    pub fn insert(ctx: Context<Insert>, max_levels: u8) -> Result<()> {
        require!(max_levels > 0, PoolError::InvalidConfig);
        let record = &ctx.accounts.leaf_record;
        let tree = &mut ctx.accounts.tree.load_mut()?;
        require!(record.index == tree.inserted, PoolError::OutOfOrder);

        let index = record.index as u64;
        let start = tree.level as usize;
        if start == 0 {
            tree.node = record.leaf;
        }
        let end = core::cmp::min(start + max_levels as usize, DEPTH);
        let mut node = limbs(&tree.node);
        for level in start..end {
            let right = level < 64 && (index >> level) & 1 == 1;
            if right {
                node = compress(limbs(&tree.filled[level]), node);
            } else {
                tree.filled[level] = bytes(&node);
                node = compress(node, limbs(&EMPTY[level]));
            }
        }
        tree.node = bytes(&node);
        tree.level = end as u32;

        if end == DEPTH {
            let size = record.index + 1;
            let slot = (tree.next_root as usize) % ROOT_HISTORY;
            tree.roots[slot] = tree.node;
            tree.root_sizes[slot] = size;
            tree.next_root = tree.next_root.wrapping_add(1);
            tree.inserted = size;
            tree.level = 0;
            emit!(RootComputed { pool: ctx.accounts.pool.key(), root: tree.node, set_size: size });
        }
        Ok(())
    }

    /// Settle a verified transfer, submitted by any relayer. The buffer must be
    /// a finalized `KIND_TRANSFER | KIND_BOUND` verification of this pool's
    /// contexts, this nullifier, a root this pool computed over at least
    /// `k_min` leaves, `min_pay == min_amount`, and bound to
    /// [`payout_binding`]`(recipient, relayer_token, relayer_fee)`.
    ///
    /// Spends the nullifier (its PDA is created here), appends `out_pay` and
    /// `out_change` as leaves `pay_index` and `pay_index + 1`, and pays `v_pub`
    /// out: `relayer_fee` to the relayer, then from the rest (`gross`) the
    /// tier fee to the treasury and `gross - fee` to the recipient. A payout
    /// to the recipient needs `v_pub` (what leaves the notes) of at least
    /// `min_amount`; the fees come out of it, so a note of exactly
    /// `min_amount` can exit. A payout of 0 (only the relayer paid) is free.
    pub fn settle_transfer(
        ctx: Context<SettleTransfer>,
        nullifier: [u8; 32],
        relayer_fee: u64,
        pay_index: u32,
    ) -> Result<()> {
        require!(is_canonical_m31(&nullifier), PoolError::NonCanonical);
        let pool = &ctx.accounts.pool;
        require!(pay_index == pool.leaf_count, PoolError::OutOfOrder);
        let bound = payout_binding(&ctx.accounts.recipient.key(), &ctx.accounts.relayer_token.key(), relayer_fee);
        let t = verified_transfer(pool, &ctx.accounts.proof, &nullifier, &bound)?;
        require_anonymity_set(&ctx.accounts.tree, pool, &t.root)?;

        let gross = t.v_pub.checked_sub(relayer_fee).ok_or(PoolError::RelayerFeeTooHigh)?;
        let fee = fee_of(gross, pool);
        let payout = gross - fee;
        require!(payout == 0 || t.v_pub >= pool.min_amount, PoolError::BelowMinimum);
        // What the notes are owed must cover what leaves, before anything moves.
        let escrow = pool.escrow.checked_sub(t.v_pub).ok_or(PoolError::VaultAccounting)?;

        for (to, amount) in [
            (ctx.accounts.recipient.to_account_info(), payout),
            (ctx.accounts.treasury.to_account_info(), fee),
            (ctx.accounts.relayer_token.to_account_info(), relayer_fee),
        ] {
            if amount > 0 {
                pay_from_vault(pool, &ctx.accounts.vault, &ctx.accounts.mint, &to, &ctx.accounts.token_program, amount)?;
            }
        }

        ctx.accounts.nullifier_record.bump = ctx.bumps.nullifier_record;
        let pool_key = ctx.accounts.pool.key();
        for (rec, leaf, index, bump) in [
            (&mut ctx.accounts.pay_record, t.out_pay, pay_index, ctx.bumps.pay_record),
            (&mut ctx.accounts.change_record, t.out_change, pay_index + 1, ctx.bumps.change_record),
        ] {
            rec.pool = pool_key;
            rec.leaf = leaf;
            rec.index = index;
            rec.bump = bump;
        }
        let pool = &mut ctx.accounts.pool;
        pool.leaf_count = pay_index.checked_add(2).ok_or(PoolError::PoolFull)?;
        pool.escrow = escrow;

        emit!(TransferSettled {
            pool: pool_key,
            nullifier,
            out_pay: t.out_pay,
            out_change: t.out_change,
            pay_index,
            v_pub: t.v_pub,
            fee,
            relayer_fee,
            recipient: ctx.accounts.recipient.key(),
        });
        Ok(())
    }
}

/// One row of the fee table: payouts of at least `min_gross` pay `bps`.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Default, Debug, PartialEq, Eq, InitSpace)]
pub struct FeeTier {
    pub min_gross: u64,
    pub bps: u16,
}

/// The Mersenne-31 prime. A limb `v` and `v + P` are one field element but two
/// encodings; without this check one nullifier would have two PDAs.
const M31_P: u32 = (1 << 31) - 1;

pub fn is_canonical_m31(digest: &[u8; 32]) -> bool {
    digest
        .chunks_exact(4)
        .all(|limb| u32::from_le_bytes([limb[0], limb[1], limb[2], limb[3]]) < M31_P)
}

/// A leaf of the sanctions tree: the open interval between two consecutive
/// members of the sorted set (the client's `arch::poi` uses the same hashes).
pub fn screening_leaf(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[SCREENING_LEAF, low, high]).to_bytes()
}

pub fn screening_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[SCREENING_NODE, l, r]).to_bytes()
}

/// The tier fee on `gross`, rounded down, in u128.
pub fn fee_of(gross: u64, pool: &Pool) -> u64 {
    let tiers = &pool.tiers[..pool.num_tiers as usize];
    let bps = tiers.iter().rev().find(|t| gross >= t.min_gross).map_or(0, |t| t.bps);
    ((gross as u128 * bps as u128) / 10_000) as u64
}

fn limbs(b: &[u8; 32]) -> [u64; DIGEST_LEN] {
    core::array::from_fn(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]) as u64)
}

fn bytes(d: &[u64; DIGEST_LEN]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, v) in d.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&(*v as u32).to_le_bytes());
    }
    b
}

fn action_limbs(action: &[u8; 32]) -> [u64; ACTION_LIMBS] {
    let l = limbs(action);
    core::array::from_fn(|i| l[i])
}

/// Six M31 limbs from a domain-separated SHA-256 of the pool address, then
/// two zero limbs (the verifier refuses an action whose limbs 6 and 7 are not
/// zero: they are where the value sits in the leaf context).
pub fn note_action(pool: &Pubkey) -> [u8; 32] {
    let h = solana_sha256_hasher::hashv(&[NOTE_DOMAIN, pool.as_ref()]).to_bytes();
    let mut out = [0u8; 32];
    for i in 0..ACTION_LIMBS {
        let mut v = u32::from_le_bytes([h[4 * i], h[4 * i + 1], h[4 * i + 2], h[4 * i + 3]]) & M31_P;
        if v == M31_P {
            v = 0;
        }
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// The nullifier round as a u64 (the verifier accepts only u64 rounds).
pub fn spend_round(pool: &Pubkey) -> u64 {
    let h = solana_sha256_hasher::hashv(&[SPEND_DOMAIN, pool.as_ref()]).to_bytes();
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// The 32 bytes a transfer's proofs are bound to: SHA-256 over the domain, the
/// recipient token account, the relayer's token account and the relayer fee.
/// A relayer cannot raise its fee, redirect it or swap the recipient without a
/// new proof, which only the note's owner can make.
pub fn payout_binding(recipient: &Pubkey, relayer_token: &Pubkey, relayer_fee: u64) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[PAYOUT_DOMAIN, recipient.as_ref(), relayer_token.as_ref(), &relayer_fee.to_le_bytes()])
        .to_bytes()
}

struct Transfer {
    root: [u8; 32],
    out_pay: [u8; 32],
    out_change: [u8; 32],
    v_pub: u64,
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

fn digest_at(buf: &[u8], at: usize) -> [u8; 32] {
    buf[at..at + 32].try_into().unwrap()
}

/// Every check on a verifier buffer a settlement relies on.
fn verified_transfer(pool: &Pool, proof: &AccountInfo, nullifier: &[u8; 32], bound: &[u8; 32]) -> Result<Transfer> {
    let buf = proof.try_borrow_data()?;
    require!(buf.len() >= B_EXT + EXT_LEN, PoolError::ProofNotVerified);
    require!(
        buf[B_VERSION] == 2
            && buf[B_KIND] == KIND_TRANSFER_BOUND
            && buf[B_FINALIZED] == FINAL_SETTLEABLE_TRANSFER
            && buf[B_VK..B_VK + 32] == TRANSFER_VK_TAG,
        PoolError::ProofNotVerified
    );
    require!(buf[B_NULLIFIER..B_NULLIFIER + 32] == *nullifier, PoolError::ProofMismatch);
    require!(buf[B_ACTION..B_ACTION + 32] == pool.action, PoolError::ProofMismatch);
    require!(buf[B_ROUND..B_ROUND + 16] == (pool.round as u128).to_le_bytes(), PoolError::ProofMismatch);
    require!(buf[B_RECIPIENT..B_RECIPIENT + 32] == *bound, PoolError::ProofMismatch);
    require!(u64_at(&buf, B_EXT + X_MIN_PAY) == pool.min_amount, PoolError::ProofMismatch);
    let v_pub = u64_at(&buf, B_EXT + X_AMOUNT);
    require!(v_pub < VALUE_LIMIT, PoolError::ProofMismatch);
    Ok(Transfer {
        root: digest_at(&buf, B_ROOT),
        out_pay: digest_at(&buf, B_EXT + X_OUT_PAY),
        out_change: digest_at(&buf, B_EXT + X_OUT_CHANGE),
        v_pub,
    })
}

/// The root must be one this pool computed recently, over at least `k_min`
/// leaves.
fn require_anonymity_set(tree: &AccountLoader<Tree>, pool: &Pool, root: &[u8; 32]) -> Result<()> {
    let size = tree.load()?.size_of(root).ok_or(PoolError::UnknownRoot)?;
    require!(size >= pool.k_min, PoolError::AnonymitySetTooSmall);
    Ok(())
}

/// Move `amount` out of the vault, signed by the pool PDA.
fn pay_from_vault<'info>(
    pool: &Account<'info, Pool>,
    vault: &Account<'info, TokenAccount>,
    mint: &Account<'info, Mint>,
    to: &AccountInfo<'info>,
    token_program: &Program<'info, Token>,
    amount: u64,
) -> Result<()> {
    let seeds: &[&[u8]] = &[b"pool", pool.authority.as_ref(), pool.mint.as_ref(), &[pool.bump]];
    token::transfer_checked(
        CpiContext::new_with_signer(
            token_program.key(),
            TransferChecked {
                from: vault.to_account_info(),
                mint: mint.to_account_info(),
                to: to.clone(),
                authority: pool.to_account_info(),
            },
            &[seeds],
        ),
        amount,
        mint.decimals,
    )
}

#[account]
#[derive(InitSpace)]
pub struct Pool {
    pub authority: Pubkey,
    pub mint: Pubkey,
    /// Token account (of `mint`) that receives the fee.
    pub treasury: Pubkey,
    pub min_amount: u64,
    pub k_min: u32,
    pub tiers: [FeeTier; MAX_TIERS],
    pub num_tiers: u8,
    /// Leaf action: six M31 limbs from this pool's address, two zero limbs.
    pub action: [u8; 32],
    /// Nullifier round, from this pool's address.
    pub round: u64,
    /// Leaves ever appended (deposits and transfer outputs): the next index.
    pub leaf_count: u32,
    /// What the notes in the pool are owed: deposits minus every `v_pub`.
    pub escrow: u64,
    pub bump: u8,
    pub vault_bump: u8,
    pub tree_bump: u8,
}

/// The leaf tree, folded on chain (the incremental Merkle frontier in
/// `filled`, a fold in progress in `node`/`level`).
#[account(zero_copy)]
pub struct Tree {
    pub filled: [[u8; 32]; DEPTH],
    pub roots: [[u8; 32]; ROOT_HISTORY],
    pub root_sizes: [u32; ROOT_HISTORY],
    pub node: [u8; 32],
    pub inserted: u32,
    pub level: u32,
    pub next_root: u32,
    pub _reserved: u32,
}

impl Tree {
    pub const SPACE: usize = 8 + core::mem::size_of::<Tree>();

    pub fn size_of(&self, root: &[u8; 32]) -> Option<u32> {
        (0..ROOT_HISTORY).find(|&i| self.root_sizes[i] > 0 && &self.roots[i] == root).map(|i| self.root_sizes[i])
    }
}

/// One per leaf, at its index. `pool` first, so a client fetches every leaf of
/// a pool with one `getProgramAccounts` memcmp at offset 8.
#[account]
#[derive(InitSpace)]
pub struct LeafRecord {
    pub pool: Pubkey,
    pub leaf: [u8; 32],
    pub index: u32,
    pub bump: u8,
}

/// The sanctions set deposits are screened against (`set_screening`).
#[account]
#[derive(InitSpace)]
pub struct Screening {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub depth: u8,
    pub count: u32,
    pub list_hash: [u8; 32],
    pub updated_slot: u64,
    pub bump: u8,
}

/// Existence means "this note is spent".
#[account]
#[derive(InitSpace)]
pub struct NullifierRecord {
    pub bump: u8,
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + Pool::INIT_SPACE,
        seeds = [b"pool", authority.key().as_ref(), mint.key().as_ref()],
        bump
    )]
    pub pool: Account<'info, Pool>,
    #[account(init, payer = authority, space = Tree::SPACE, seeds = [b"tree", pool.key().as_ref()], bump)]
    pub tree: AccountLoader<'info, Tree>,
    pub mint: Account<'info, Mint>,
    #[account(
        init,
        payer = authority,
        seeds = [b"vault", pool.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = pool,
    )]
    pub vault: Account<'info, TokenAccount>,
    #[account(token::mint = mint)]
    pub treasury: Account<'info, TokenAccount>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SetScreening<'info> {
    #[account(
        seeds = [b"pool", authority.key().as_ref(), pool.mint.as_ref()],
        bump = pool.bump,
        has_one = authority
    )]
    pub pool: Account<'info, Pool>,
    #[account(
        init_if_needed,
        payer = authority,
        space = 8 + Screening::INIT_SPACE,
        seeds = [b"screening", pool.key().as_ref()],
        bump
    )]
    pub screening: Account<'info, Screening>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(inner: [u8; 32], value: u64, index: u32)]
pub struct Deposit<'info> {
    #[account(mut, seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()], bump = pool.bump)]
    pub pool: Account<'info, Pool>,
    /// The published set. Missing means no deposit (fail closed).
    #[account(seeds = [b"screening", pool.key().as_ref()], bump = screening.bump)]
    pub screening: Account<'info, Screening>,
    #[account(
        init,
        payer = depositor,
        space = 8 + LeafRecord::INIT_SPACE,
        seeds = [b"leaf", pool.key().as_ref(), &index.to_le_bytes()],
        bump
    )]
    pub leaf_record: Account<'info, LeafRecord>,
    #[account(address = pool.mint)]
    pub mint: Account<'info, Mint>,
    #[account(mut, token::mint = pool.mint, token::authority = depositor)]
    pub depositor_token: Account<'info, TokenAccount>,
    #[account(mut, seeds = [b"vault", pool.key().as_ref()], bump = pool.vault_bump)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut)]
    pub depositor: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Insert<'info> {
    #[account(seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()], bump = pool.bump)]
    pub pool: Account<'info, Pool>,
    #[account(mut, seeds = [b"tree", pool.key().as_ref()], bump = pool.tree_bump)]
    pub tree: AccountLoader<'info, Tree>,
    #[account(
        seeds = [b"leaf", pool.key().as_ref(), &leaf_record.index.to_le_bytes()],
        bump = leaf_record.bump
    )]
    pub leaf_record: Account<'info, LeafRecord>,
}

#[derive(Accounts)]
#[instruction(nullifier: [u8; 32], relayer_fee: u64, pay_index: u32)]
pub struct SettleTransfer<'info> {
    #[account(mut, seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()], bump = pool.bump)]
    pub pool: Account<'info, Pool>,
    #[account(seeds = [b"tree", pool.key().as_ref()], bump = pool.tree_bump)]
    pub tree: AccountLoader<'info, Tree>,
    /// CHECK: a buffer of the riverrun M31 verifier; only that program can
    /// write it, and every field read is checked in `verified_transfer`.
    #[account(owner = VERIFIER_ID @ PoolError::ProofNotVerified)]
    pub proof: UncheckedAccount<'info>,
    /// `init` is the anti-replay: a spent nullifier already has this account.
    #[account(
        init,
        payer = relayer,
        space = 8 + NullifierRecord::INIT_SPACE,
        seeds = [b"nullifier", pool.key().as_ref(), nullifier.as_ref()],
        bump
    )]
    pub nullifier_record: Account<'info, NullifierRecord>,
    #[account(
        init,
        payer = relayer,
        space = 8 + LeafRecord::INIT_SPACE,
        seeds = [b"leaf", pool.key().as_ref(), &pay_index.to_le_bytes()],
        bump
    )]
    pub pay_record: Account<'info, LeafRecord>,
    #[account(
        init,
        payer = relayer,
        space = 8 + LeafRecord::INIT_SPACE,
        seeds = [b"leaf", pool.key().as_ref(), &pay_index.wrapping_add(1).to_le_bytes()],
        bump
    )]
    pub change_record: Account<'info, LeafRecord>,
    #[account(address = pool.mint)]
    pub mint: Account<'info, Mint>,
    #[account(mut, seeds = [b"vault", pool.key().as_ref()], bump = pool.vault_bump)]
    pub vault: Account<'info, TokenAccount>,
    /// Bound into the proofs through `payout_binding`.
    #[account(
        mut,
        token::mint = pool.mint,
        constraint = recipient.key() != vault.key() @ PoolError::InvalidRecipient
    )]
    pub recipient: Account<'info, TokenAccount>,
    /// The relayer's fee account, bound into the proofs with the fee.
    #[account(
        mut,
        token::mint = pool.mint,
        constraint = relayer_token.key() != vault.key() @ PoolError::InvalidRecipient
    )]
    pub relayer_token: Account<'info, TokenAccount>,
    #[account(mut, address = pool.treasury)]
    pub treasury: Account<'info, TokenAccount>,
    #[account(mut)]
    pub relayer: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[event]
pub struct Deposited {
    pub pool: Pubkey,
    pub leaf: [u8; 32],
    pub index: u32,
    pub value: u64,
    pub screening_root: [u8; 32],
}

#[event]
pub struct ScreeningSet {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub count: u32,
    pub list_hash: [u8; 32],
}

#[event]
pub struct RootComputed {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub set_size: u32,
}

#[event]
pub struct TransferSettled {
    pub pool: Pubkey,
    pub nullifier: [u8; 32],
    pub out_pay: [u8; 32],
    pub out_change: [u8; 32],
    pub pay_index: u32,
    pub v_pub: u64,
    pub fee: u64,
    pub relayer_fee: u64,
    pub recipient: Pubkey,
}

#[error_code]
pub enum PoolError {
    #[msg("fee table, minimum or floor is out of range")]
    InvalidConfig,
    #[msg("the proof buffer is not a finalized, payout-bound transfer verification by the riverrun verifier")]
    ProofNotVerified,
    #[msg("the verified proof is for another pool, nullifier, minimum or payout")]
    ProofMismatch,
    #[msg("the proof's root is not one this pool computed recently")]
    UnknownRoot,
    #[msg("leaves enter in index order")]
    OutOfOrder,
    #[msg("the anonymity set is below the pool's floor")]
    AnonymitySetTooSmall,
    #[msg("below the pool's minimum amount")]
    BelowMinimum,
    #[msg("a value must be below 2^48 base units")]
    ValueTooLarge,
    #[msg("a digest limb is not a canonical Mersenne-31 value")]
    NonCanonical,
    #[msg("the recipient cannot be the vault")]
    InvalidRecipient,
    #[msg("the relayer fee exceeds the public amount")]
    RelayerFeeTooHigh,
    #[msg("the pool is full")]
    PoolFull,
    #[msg("vault accounting underflow")]
    VaultAccounting,
    #[msg("the depositor is not strictly inside the proven interval: it may be in the sanctions set")]
    Sanctioned,
    #[msg("the non-membership path does not reach the published sanctions root")]
    BadScreeningProof,
}
