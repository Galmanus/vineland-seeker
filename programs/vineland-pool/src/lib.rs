//! # vineland-pool
//!
//! Private authorization for public money, on Solana. The payment is public; the
//! payer is not.
//!
//! An operator approves addresses (the allowlist: KYC happens at the door, before
//! a key can enter). An approved key deposits one fixed-size note of an SPL token
//! into the vault and publishes a commitment, a hash of a secret it keeps. Later
//! the note leaves the vault to a fresh account, submitted by a relayer, so the
//! depositor's key never signs the withdrawal. The chain shows
//! `relayer -> vault -> clean account`; every note is the same size, so neither
//! the amount nor the signer says which approved depositor it was. Entry is
//! attributable and auditable, exit is authorized but unlinked.
//!
//! The engine underneath is riverrun (`github.com/Galmanus/mirror-pool`): the
//! commitment, nullifier and membership root are Poseidon2-M31 digests, and
//! membership is proven with riverrun's post-quantum Circle-STARK "crowd" proofs,
//! whose public inputs carry a blinded commitment instead of the leaf.
//!
//! ## No committee, no published root
//!
//! This version trusts no signer for soundness. Two things used to be a
//! committee's job, and both are on chain now:
//!
//! - **The root.** Every deposit is folded into a depth-127 Poseidon2-M31 tree
//!   held in a program account (`insert`, permissionless, a few transactions per
//!   deposit because one fold costs more than a transaction's compute cap). The
//!   operator cannot publish a root over leaves nobody deposited, because nobody
//!   publishes roots: a withdrawal must name one this program computed.
//! - **The proof.** A withdrawal reads a buffer account owned by the riverrun
//!   M31 verifier program ([`VERIFIER_ID`]) that verified both crowd proofs on
//!   chain, staged across transactions, recipient-bound, and marked the buffer
//!   settleable. The pool checks the owner, the settleable mark, the kind, and
//!   that every public input matches this pool: action, round, root, nullifier,
//!   recipient.
//!
//! So spending a note needs no elliptic-curve signature from its owner and no
//! committee: authority is knowledge of the note's secret, proven with a
//! hash-only STARK. What remains trusted is named: the two programs' code and
//! their upgrade authorities, and the operator for the allowlist (who may
//! deposit), not for custody.
//!
//! ## Exit and withdraw are one spend
//!
//! A depositor can reclaim their note in public (`exit`), but an exit must burn
//! the same nullifier a withdrawal would, otherwise "withdraw privately, then exit
//! the deposit" pays the note twice out of everyone else's money. An exit reveals
//! the note's secret; the program recomputes the leaf and the nullifier from it
//! with the same permutation the prover uses, and the nullifier PDA is the single
//! spent-flag for both paths. The refund can only go to the depositor's own
//! token account, so revealing the secret to trigger it gives nobody else money.

use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount, TransferChecked};
use riverrun_m31::{compress, permute, CONTEXT_LEN, DIGEST_LEN, SECRET_LEN, WIDTH};

mod empty;
pub use empty::EMPTY;

/// The devnet deployment from before `withdraw_relayed` (the committee-free
/// run, the hosted dashboard).
#[cfg(not(feature = "relayed-devnet"))]
declare_id!("3W1FD5Q1ELFzVAoJUasSj3aZGmgs4zrRdgfZZV1K5VXi");
/// The devnet deployment with `withdraw_relayed` (docs/ROUTE_B_RUN.md). Build
/// with `cargo-build-sbf --arch v0 --features relayed-devnet`.
#[cfg(feature = "relayed-devnet")]
declare_id!("HSnDoCeWGgCR2TinKmAkQ37TpM3F6y9Vooy1Br51yTpv");

/// The riverrun M31 staged verifier (`programs/riverrun-m31-verifier` in
/// mirror-pool at ce5e8c7). Fixed in code: an operator who could name the
/// verifier could name one that finalizes anything.
pub const VERIFIER_ID: Pubkey = pubkey!("8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo");

/// Depth of riverrun's crowd membership tree (`riverrun_m31::CROWD_DEPTH`).
pub const DEPTH: usize = 127;
/// Recent roots a withdrawal may name, so a deposit landing between proving and
/// settling does not invalidate the proof.
pub const ROOT_HISTORY: usize = 16;

/// The protocol fee is charged on withdrawal only and capped here, so a pool
/// cannot be initialized to confiscate notes.
const MAX_FEE_BPS: u16 = 1_000;

// Verifier buffer layout (`riverrun-m31-verifier/src/staged.rs`, ce5e8c7).
const B_FINALIZED: usize = 40;
const B_ROOT: usize = 41;
const B_NULLIFIER: usize = 73;
const B_ROUND: usize = 105;
const B_ACTION: usize = 121;
const B_RECIPIENT: usize = 153;
const B_VERSION: usize = 185;
const B_KIND: usize = 186;
/// Where proof bytes start; any real buffer is at least this long.
const B_PROOFS: usize = 2432;
/// `FINAL_SETTLEABLE`: both crowd proofs verified, recipient-bound.
const FINAL_SETTLEABLE: u8 = 1;
/// `KIND_CROWD | KIND_BOUND`, the only kind a pool should accept.
const KIND_CROWD_BOUND: u8 = 0x83;

/// Domain of the leaf context (`client::note_action`).
const NOTE_DOMAIN: &[u8] = b"vineland/note/v1";
/// Domain of the nullifier context (`client::spend_round_u64`). v2: the verifier
/// accepts a round only as a u64 in 16-bit limbs, so the context is a u64.
const SPEND_DOMAIN: &[u8] = b"vineland/spend/v2";

#[program]
pub mod vineland_pool {
    use super::*;

    /// Open a pool for one SPL mint and one note size, with a protocol fee in
    /// basis points (paid to `treasury` on withdrawal) and an anonymity floor
    /// `k_min` below which no withdrawal settles. The note's contexts are derived
    /// here from the pool's own address, so nobody chooses them.
    pub fn initialize(ctx: Context<Initialize>, note_amount: u64, fee_bps: u16, k_min: u32) -> Result<()> {
        require!(note_amount > 0, PoolError::InvalidConfig);
        require!(fee_bps <= MAX_FEE_BPS, PoolError::InvalidConfig);
        require!(fee_of(note_amount, fee_bps) < note_amount, PoolError::InvalidConfig);
        require!(k_min >= 1, PoolError::InvalidConfig);

        let key = ctx.accounts.pool.key();
        let pool = &mut ctx.accounts.pool;
        pool.authority = ctx.accounts.authority.key();
        pool.mint = ctx.accounts.mint.key();
        pool.treasury = ctx.accounts.treasury.key();
        pool.note_amount = note_amount;
        pool.fee_bps = fee_bps;
        pool.k_min = k_min;
        pool.action = note_action(&key);
        pool.round = spend_round_u64(&key);
        pool.leaf_count = 0;
        pool.live_notes = 0;
        pool.exits = 0;
        pool.bump = ctx.bumps.pool;
        pool.vault_bump = ctx.bumps.vault;
        pool.tree_bump = ctx.bumps.tree;
        ctx.accounts.tree.load_init()?;
        Ok(())
    }

    /// Approve `member` to deposit. The approval is an account whose existence is
    /// the permission, so it is checkable by anyone and costs the operator rent.
    pub fn allow(ctx: Context<Allow>, member: Pubkey) -> Result<()> {
        ctx.accounts.allow_entry.member = member;
        ctx.accounts.allow_entry.bump = ctx.bumps.allow_entry;
        Ok(())
    }

    /// Withdraw an approval. It gates future deposits only: a note already in
    /// the pool stays withdrawable and exitable, so revoking cannot trap funds.
    pub fn revoke(_ctx: Context<Revoke>, _member: Pubkey) -> Result<()> {
        Ok(())
    }

    /// Deposit one note. Only an approved key may, and the entry is public on
    /// purpose: the depositor signs, the amount is the pool's fixed note, and the
    /// commitment is recorded against the depositor so they can always exit.
    /// A commitment can be deposited once (its record is a PDA). The leaf joins
    /// the tree through `insert`.
    pub fn deposit(ctx: Context<Deposit>, commitment: [u8; 32]) -> Result<()> {
        let a = ctx.accounts;
        record_deposit(
            &mut a.pool,
            &mut a.deposit_record,
            ctx.bumps.deposit_record,
            &a.mint,
            &a.depositor_token,
            &a.vault,
            &a.depositor,
            &a.token_program,
            commitment,
        )
    }

    /// Publish (or replace) the sanctions set this pool screens deposits
    /// against: the root of an indexed Merkle tree over the sorted set (see
    /// `screening_leaf`), its depth, its size and the SHA-256 of the published
    /// list file, so anyone can rebuild the root from the list. Pool
    /// authority only.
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

    /// Proof of innocence at deposit: deposit one note without an allowlist
    /// entry, by proving the depositor's address is NOT in the pool's
    /// published sanctions set. The proof is one leaf of the indexed tree,
    /// `(low, high)` with `low < depositor < high` (consecutive members of the
    /// sorted set, with 0x00..00 / 0xff..ff sentinels), and its Merkle path to
    /// the published root. A sanctioned address is never strictly inside any
    /// interval, so it cannot produce one.
    pub fn deposit_screened(
        ctx: Context<DepositScreened>,
        commitment: [u8; 32],
        low: [u8; 32],
        high: [u8; 32],
        leaf_index: u32,
        path: Vec<[u8; 32]>,
    ) -> Result<()> {
        let a = ctx.accounts;
        let who = a.depositor.key().to_bytes();
        require!(low < who && who < high, PoolError::Sanctioned);
        require!(path.len() == a.screening.depth as usize, PoolError::BadScreeningProof);
        require!((leaf_index as u64) < (1u64 << a.screening.depth), PoolError::BadScreeningProof);
        let mut h = screening_leaf(&low, &high);
        for (lvl, sib) in path.iter().enumerate() {
            h = if (leaf_index >> lvl) & 1 == 0 { screening_node(&h, sib) } else { screening_node(sib, &h) };
        }
        require!(h == a.screening.root, PoolError::BadScreeningProof);
        emit!(ScreenedDeposit { pool: a.pool.key(), commitment, screening_root: a.screening.root });
        record_deposit(
            &mut a.pool,
            &mut a.deposit_record,
            ctx.bumps.deposit_record,
            &a.mint,
            &a.depositor_token,
            &a.vault,
            &a.depositor,
            &a.token_program,
            commitment,
        )
    }

    /// Fold the next deposit into the tree, at most `max_levels` levels per call
    /// (one level is one Poseidon2-M31 compression, about 21k CU). Anyone may
    /// call it; leaves enter strictly in deposit order. When the fold reaches the
    /// top, the new root (covering every leaf up to this one) joins the history.
    pub fn insert(ctx: Context<Insert>, max_levels: u8) -> Result<()> {
        require!(max_levels > 0, PoolError::InvalidConfig);
        let record = &ctx.accounts.deposit_record;
        let tree = &mut ctx.accounts.tree.load_mut()?;
        require!(record.index == tree.inserted, PoolError::OutOfOrder);

        let index = record.index as u64;
        let start = tree.level as usize;
        if start == 0 {
            tree.node = record.commitment;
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

    /// Withdraw one note to `recipient`, submitted by any relayer. Authorized by
    /// a verifier buffer in which both crowd proofs verified on chain, bound to
    /// this recipient, against a root this program computed, with this pool's
    /// contexts and this nullifier. The root must cover at least `k_min` notes
    /// still in the set, and the nullifier must never have been spent (its PDA is
    /// created here; a second spend finds it). Pays `note - fee` to the
    /// recipient and `fee` to the treasury.
    pub fn withdraw(ctx: Context<Withdraw>, nullifier: [u8; 32]) -> Result<()> {
        require!(is_canonical_m31(&nullifier), PoolError::NonCanonical);
        let pool = &ctx.accounts.pool;
        let root = verified_root(pool, &ctx.accounts.proof, &nullifier, &ctx.accounts.recipient.key().to_bytes())?;
        require_anonymity_set(&ctx.accounts.tree, pool, &root)?;

        let note = pool.note_amount;
        let fee = fee_of(note, pool.fee_bps);
        pay_from_vault(
            pool,
            &ctx.accounts.vault,
            &ctx.accounts.mint,
            &ctx.accounts.recipient.to_account_info(),
            &ctx.accounts.token_program,
            note - fee,
        )?;
        if fee > 0 {
            pay_from_vault(
                pool,
                &ctx.accounts.vault,
                &ctx.accounts.mint,
                &ctx.accounts.treasury.to_account_info(),
                &ctx.accounts.token_program,
                fee,
            )?;
        }

        ctx.accounts.nullifier_record.bump = ctx.bumps.nullifier_record;
        let pool = &mut ctx.accounts.pool;
        pool.live_notes = pool.live_notes.checked_sub(1).ok_or(PoolError::VaultAccounting)?;

        emit!(Withdrawn { pool: pool.key(), nullifier, recipient: ctx.accounts.recipient.key() });
        Ok(())
    }

    /// Withdraw one note with the relayer's fee bound into the proof. The proofs
    /// are bound (`KIND_CROWD | KIND_BOUND`) not to the recipient alone but to
    /// [`relayed_binding`]`(recipient, relayer_token, relayer_fee)`, so the
    /// recipient's token account, the relayer's token account and the fee are
    /// all public inputs the verifier checked: a relayer cannot raise its fee,
    /// redirect it, or swap the recipient without a new proof, which only the
    /// note's owner can make. Pays `note - pool fee - relayer_fee` to the
    /// recipient, the pool fee to the treasury, and `relayer_fee` to the relayer.
    /// The payer never pays the relayer from a linkable wallet.
    pub fn withdraw_relayed(ctx: Context<WithdrawRelayed>, nullifier: [u8; 32], relayer_fee: u64) -> Result<()> {
        require!(is_canonical_m31(&nullifier), PoolError::NonCanonical);
        let pool = &ctx.accounts.pool;
        let bound = relayed_binding(&ctx.accounts.recipient.key(), &ctx.accounts.relayer_token.key(), relayer_fee);
        let root = verified_root(pool, &ctx.accounts.proof, &nullifier, &bound)?;
        require_anonymity_set(&ctx.accounts.tree, pool, &root)?;

        let note = pool.note_amount;
        let fee = fee_of(note, pool.fee_bps);
        let payout = note
            .checked_sub(fee)
            .and_then(|v| v.checked_sub(relayer_fee))
            .filter(|v| *v > 0)
            .ok_or(PoolError::RelayerFeeTooHigh)?;
        pay_from_vault(
            pool,
            &ctx.accounts.vault,
            &ctx.accounts.mint,
            &ctx.accounts.recipient.to_account_info(),
            &ctx.accounts.token_program,
            payout,
        )?;
        if fee > 0 {
            pay_from_vault(
                pool,
                &ctx.accounts.vault,
                &ctx.accounts.mint,
                &ctx.accounts.treasury.to_account_info(),
                &ctx.accounts.token_program,
                fee,
            )?;
        }
        if relayer_fee > 0 {
            pay_from_vault(
                pool,
                &ctx.accounts.vault,
                &ctx.accounts.mint,
                &ctx.accounts.relayer_token.to_account_info(),
                &ctx.accounts.token_program,
                relayer_fee,
            )?;
        }

        ctx.accounts.nullifier_record.bump = ctx.bumps.nullifier_record;
        let pool = &mut ctx.accounts.pool;
        pool.live_notes = pool.live_notes.checked_sub(1).ok_or(PoolError::VaultAccounting)?;

        emit!(WithdrawnRelayed {
            pool: pool.key(),
            nullifier,
            recipient: ctx.accounts.recipient.key(),
            relayer_token: ctx.accounts.relayer_token.key(),
            relayer_fee,
        });
        Ok(())
    }

    /// Reclaim a note in full, to the depositor's own token account, by revealing
    /// its secret. The program recomputes the leaf (must be this deposit's
    /// commitment) and the nullifier (must be the one named, whose PDA is created
    /// here), so a withdrawn note cannot also exit and an exited note cannot also
    /// be withdrawn. Anyone may submit it; the money can only go to the depositor.
    pub fn exit(ctx: Context<Exit>, secret: [u8; 32], nullifier: [u8; 32]) -> Result<()> {
        require!(!ctx.accounts.deposit_record.exited, PoolError::AlreadyExited);
        require!(is_canonical_m31(&secret), PoolError::NonCanonical);
        let pool = &ctx.accounts.pool;
        let s = limbs(&secret);
        let leaf = bytes(&digest(&s, limbs(&pool.action)));
        require!(leaf == ctx.accounts.deposit_record.commitment, PoolError::SecretMismatch);
        let spent = bytes(&digest(&s, round_limbs(pool.round)));
        require!(spent == nullifier, PoolError::SecretMismatch);

        pay_from_vault(
            pool,
            &ctx.accounts.vault,
            &ctx.accounts.mint,
            &ctx.accounts.depositor_token.to_account_info(),
            &ctx.accounts.token_program,
            pool.note_amount,
        )?;

        let commitment = ctx.accounts.deposit_record.commitment;
        ctx.accounts.deposit_record.exited = true;
        ctx.accounts.nullifier_record.bump = ctx.bumps.nullifier_record;
        let pool = &mut ctx.accounts.pool;
        pool.live_notes = pool.live_notes.checked_sub(1).ok_or(PoolError::VaultAccounting)?;
        pool.exits = pool.exits.checked_add(1).ok_or(PoolError::VaultAccounting)?;

        emit!(Exited { pool: pool.key(), commitment, nullifier });
        Ok(())
    }
}

/// The Mersenne-31 prime. Commitments, nullifiers and roots are eight M31 limbs,
/// each a u32 LE. A limb `v` and `v + P` are the same field element but
/// different bytes, so without this check one nullifier would have two PDAs and
/// one note could be spent twice.
const M31_P: u32 = (1 << 31) - 1;

pub fn is_canonical_m31(digest: &[u8; 32]) -> bool {
    digest
        .chunks_exact(4)
        .all(|limb| u32::from_le_bytes([limb[0], limb[1], limb[2], limb[3]]) < M31_P)
}

/// The fee on one note, rounded down, computed in u128 so no note size overflows.
pub fn fee_of(note_amount: u64, fee_bps: u16) -> u64 {
    ((note_amount as u128 * fee_bps as u128) / 10_000) as u64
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

/// `permute(secret ‖ context)[0..8]`: the leaf (context = action) or the
/// nullifier (context = round), exactly as `client::Note` derives them.
fn digest(secret: &[u64; SECRET_LEN], context: [u64; CONTEXT_LEN]) -> [u64; DIGEST_LEN] {
    let mut input = [0u64; WIDTH];
    input[..SECRET_LEN].copy_from_slice(secret);
    input[SECRET_LEN..].copy_from_slice(&context);
    let out = permute(input);
    core::array::from_fn(|i| out[i])
}

/// Eight M31 limbs from a domain-separated SHA-256 of the pool address (the
/// leaf context, `client::note_action`).
pub fn note_action(pool: &Pubkey) -> [u8; 32] {
    let h = solana_sha256_hasher::hashv(&[NOTE_DOMAIN, pool.as_ref()]).to_bytes();
    let mut out = [0u8; 32];
    for i in 0..8 {
        let mut v = u32::from_le_bytes([h[4 * i], h[4 * i + 1], h[4 * i + 2], h[4 * i + 3]]) & M31_P;
        if v == M31_P {
            v = 0;
        }
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// The nullifier context as a u64 (`client::spend_round_u64`).
pub fn spend_round_u64(pool: &Pubkey) -> u64 {
    let h = solana_sha256_hasher::hashv(&[SPEND_DOMAIN, pool.as_ref()]).to_bytes();
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// The verifier's round encoding: four 16-bit limbs, then zeros.
pub fn round_limbs(round: u64) -> [u64; CONTEXT_LEN] {
    let mut r = [0u64; CONTEXT_LEN];
    for (i, limb) in r.iter_mut().take(4).enumerate() {
        *limb = (round >> (16 * i)) & 0xffff;
    }
    r
}

/// Domain of the relayed-withdrawal binding.
const RELAYED_DOMAIN: &[u8] = b"vineland/relayed-payout/v1";

/// The 32 bytes a relayed withdrawal's proofs are bound to, in place of the
/// recipient: SHA-256 over the domain, the recipient token account, the
/// relayer's token account and the fee (u64 LE). The client computes the same
/// value (`vineland_client::arch::fee_binding::relayed_binding`).
/// Deepest sanctions tree a pool accepts (2^24 intervals).
pub const MAX_SCREENING_DEPTH: u8 = 24;
const SCREENING_LEAF: &[u8] = b"vineland/screening/leaf/v1";
const SCREENING_NODE: &[u8] = b"vineland/screening/node/v1";

/// A leaf of the sanctions tree: the open interval between two consecutive
/// members of the sorted set.
pub fn screening_leaf(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[SCREENING_LEAF, low, high]).to_bytes()
}

pub fn screening_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[SCREENING_NODE, l, r]).to_bytes()
}

#[allow(clippy::too_many_arguments)]
fn record_deposit<'info>(
    pool: &mut Account<'info, Pool>,
    record: &mut Account<'info, DepositRecord>,
    record_bump: u8,
    mint: &Account<'info, Mint>,
    depositor_token: &Account<'info, TokenAccount>,
    vault: &Account<'info, TokenAccount>,
    depositor: &Signer<'info>,
    token_program: &Program<'info, Token>,
    commitment: [u8; 32],
) -> Result<()> {
    require!(commitment != [0u8; 32], PoolError::InvalidCommitment);
    require!(is_canonical_m31(&commitment), PoolError::NonCanonical);
    let note = pool.note_amount;
    token::transfer_checked(
        CpiContext::new(
            token_program.key(),
            TransferChecked {
                from: depositor_token.to_account_info(),
                mint: mint.to_account_info(),
                to: vault.to_account_info(),
                authority: depositor.to_account_info(),
            },
        ),
        note,
        mint.decimals,
    )?;
    let index = pool.leaf_count;
    pool.leaf_count = index.checked_add(1).ok_or(PoolError::PoolFull)?;
    pool.live_notes = pool.live_notes.checked_add(1).ok_or(PoolError::PoolFull)?;
    record.pool = pool.key();
    record.depositor = depositor.key();
    record.commitment = commitment;
    record.index = index;
    record.exited = false;
    record.bump = record_bump;
    emit!(Deposited { pool: pool.key(), commitment, index });
    Ok(())
}

pub fn relayed_binding(recipient: &Pubkey, relayer_token: &Pubkey, relayer_fee: u64) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[RELAYED_DOMAIN, recipient.as_ref(), relayer_token.as_ref(), &relayer_fee.to_le_bytes()])
        .to_bytes()
}

/// Every check on a verifier buffer a withdrawal relies on: the riverrun
/// verifier's layout, a settleable recipient-bound crowd verification, this
/// pool's contexts, this nullifier, and `bound` as the proof-bound recipient.
/// Returns the proof's root.
fn verified_root(pool: &Pool, proof: &AccountInfo, nullifier: &[u8; 32], bound: &[u8; 32]) -> Result<[u8; 32]> {
    let buf = proof.try_borrow_data()?;
    require!(buf.len() >= B_PROOFS, PoolError::ProofNotVerified);
    require!(
        buf[B_VERSION] == 1 && buf[B_FINALIZED] == FINAL_SETTLEABLE && buf[B_KIND] == KIND_CROWD_BOUND,
        PoolError::ProofNotVerified
    );
    require!(buf[B_NULLIFIER..B_NULLIFIER + 32] == *nullifier, PoolError::ProofMismatch);
    require!(buf[B_ACTION..B_ACTION + 32] == pool.action, PoolError::ProofMismatch);
    require!(buf[B_ROUND..B_ROUND + 16] == (pool.round as u128).to_le_bytes(), PoolError::ProofMismatch);
    require!(buf[B_RECIPIENT..B_RECIPIENT + 32] == *bound, PoolError::ProofMismatch);
    let mut root = [0u8; 32];
    root.copy_from_slice(&buf[B_ROOT..B_ROOT + 32]);
    Ok(root)
}

/// The root must be one this pool computed recently, over at least `k_min`
/// notes still in the set. A set of one is not an anonymity set: the payout
/// belongs to that depositor by elimination. An exit is public (it reveals
/// which commitment left), so exited notes do not count toward the set.
fn require_anonymity_set(tree: &AccountLoader<Tree>, pool: &Pool, root: &[u8; 32]) -> Result<()> {
    let size = tree.load()?.size_of(root).ok_or(PoolError::UnknownRoot)?;
    require!(size.saturating_sub(pool.exits) >= pool.k_min, PoolError::AnonymitySetTooSmall);
    Ok(())
}

/// Move `amount` out of the vault, signed by the pool PDA (the vault's
/// authority). No member key and no operator key can move a note.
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
pub struct Pool {
    pub authority: Pubkey,
    pub mint: Pubkey,
    /// Token account (of `mint`) that receives the protocol fee.
    pub treasury: Pubkey,
    /// The fixed note. Every deposit and every payout is this size, so the
    /// amount leaving the vault says nothing about who deposited it.
    pub note_amount: u64,
    pub fee_bps: u16,
    /// Withdrawals are refused while the named root covers fewer live notes.
    pub k_min: u32,
    /// Leaf context, eight M31 limbs, derived from this pool's address.
    pub action: [u8; 32],
    /// Nullifier context, derived from this pool's address.
    pub round: u64,
    /// Deposits ever made: the next leaf index. Append-only.
    pub leaf_count: u32,
    /// Notes still in the vault: deposits minus withdrawals minus exits. The
    /// vault holds exactly `live_notes * note_amount` unless someone donates.
    pub live_notes: u32,
    /// Notes that left through `exit`, publicly linked to their commitment.
    pub exits: u32,
    pub bump: u8,
    pub vault_bump: u8,
    pub tree_bump: u8,
}

impl Pool {
    pub const SPACE: usize = 8 + 32 + 32 + 32 + 8 + 2 + 4 + 32 + 8 + 4 + 4 + 4 + 1 + 1 + 1;
}

/// The deposit tree, folded on chain. `filled[l]` is the last left node seen at
/// level `l` (the classic incremental Merkle frontier); `node` and `level` hold
/// a fold in progress, since one fold spans several transactions.
#[account(zero_copy)]
pub struct Tree {
    pub filled: [[u8; 32]; DEPTH],
    pub roots: [[u8; 32]; ROOT_HISTORY],
    pub root_sizes: [u32; ROOT_HISTORY],
    pub node: [u8; 32],
    /// Leaves fully folded in: the index of the next leaf to fold.
    pub inserted: u32,
    /// Next level of the fold in progress; 0 when none is in progress.
    pub level: u32,
    pub next_root: u32,
    pub _reserved: u32,
}

impl Tree {
    pub const SPACE: usize = 8 + core::mem::size_of::<Tree>();

    /// How many leaves `root` covers, if it is one of the recent roots.
    pub fn size_of(&self, root: &[u8; 32]) -> Option<u32> {
        (0..ROOT_HISTORY).find(|&i| self.root_sizes[i] > 0 && &self.roots[i] == root).map(|i| self.root_sizes[i])
    }
}

/// Existence is the approval.
#[account]
pub struct AllowEntry {
    pub member: Pubkey,
    pub bump: u8,
}

impl AllowEntry {
    pub const SPACE: usize = 8 + 32 + 1;
}

/// One per deposit. `pool` comes first so a client can fetch every leaf of a
/// pool with one `getProgramAccounts` memcmp at offset 8, and rebuild the tree
/// from `(index, commitment)` without parsing logs.
#[account]
pub struct DepositRecord {
    pub pool: Pubkey,
    pub depositor: Pubkey,
    pub commitment: [u8; 32],
    pub index: u32,
    pub exited: bool,
    pub bump: u8,
}

impl DepositRecord {
    pub const SPACE: usize = 8 + 32 + 32 + 32 + 4 + 1 + 1;
}

/// Existence means "this note is spent", by withdrawal or by exit.
#[account]
pub struct NullifierRecord {
    pub bump: u8,
}

impl NullifierRecord {
    pub const SPACE: usize = 8 + 1;
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = Pool::SPACE,
        seeds = [b"pool", authority.key().as_ref(), mint.key().as_ref()],
        bump
    )]
    pub pool: Account<'info, Pool>,
    #[account(
        init,
        payer = authority,
        space = Tree::SPACE,
        seeds = [b"tree", pool.key().as_ref()],
        bump
    )]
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
#[instruction(member: Pubkey)]
pub struct Allow<'info> {
    #[account(
        seeds = [b"pool", authority.key().as_ref(), pool.mint.as_ref()],
        bump = pool.bump,
        has_one = authority
    )]
    pub pool: Account<'info, Pool>,
    #[account(
        init,
        payer = authority,
        space = AllowEntry::SPACE,
        seeds = [b"allow", pool.key().as_ref(), member.as_ref()],
        bump
    )]
    pub allow_entry: Account<'info, AllowEntry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(member: Pubkey)]
pub struct Revoke<'info> {
    #[account(
        seeds = [b"pool", authority.key().as_ref(), pool.mint.as_ref()],
        bump = pool.bump,
        has_one = authority
    )]
    pub pool: Account<'info, Pool>,
    #[account(
        mut,
        close = authority,
        seeds = [b"allow", pool.key().as_ref(), member.as_ref()],
        bump = allow_entry.bump
    )]
    pub allow_entry: Account<'info, AllowEntry>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(commitment: [u8; 32])]
pub struct Deposit<'info> {
    #[account(
        mut,
        seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()],
        bump = pool.bump
    )]
    pub pool: Account<'info, Pool>,
    /// Must exist: this is the allowlist check.
    #[account(
        seeds = [b"allow", pool.key().as_ref(), depositor.key().as_ref()],
        bump = allow_entry.bump
    )]
    pub allow_entry: Account<'info, AllowEntry>,
    #[account(
        init,
        payer = depositor,
        space = DepositRecord::SPACE,
        seeds = [b"deposit", pool.key().as_ref(), commitment.as_ref()],
        bump
    )]
    pub deposit_record: Account<'info, DepositRecord>,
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

/// The sanctions set a pool screens deposits against (`set_screening`).
#[account]
pub struct Screening {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub depth: u8,
    pub count: u32,
    pub list_hash: [u8; 32],
    pub updated_slot: u64,
    pub bump: u8,
}

impl Screening {
    pub const SPACE: usize = 8 + 32 + 32 + 1 + 4 + 32 + 8 + 1;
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
        space = Screening::SPACE,
        seeds = [b"screening", pool.key().as_ref()],
        bump
    )]
    pub screening: Account<'info, Screening>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(commitment: [u8; 32])]
pub struct DepositScreened<'info> {
    #[account(
        mut,
        seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()],
        bump = pool.bump
    )]
    pub pool: Account<'info, Pool>,
    /// The published set; its absence means the pool does not screen, and
    /// this instruction then fails (no allowlist bypass).
    #[account(seeds = [b"screening", pool.key().as_ref()], bump = screening.bump)]
    pub screening: Account<'info, Screening>,
    #[account(
        init,
        payer = depositor,
        space = DepositRecord::SPACE,
        seeds = [b"deposit", pool.key().as_ref(), commitment.as_ref()],
        bump
    )]
    pub deposit_record: Account<'info, DepositRecord>,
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
    /// The leaf being folded; its seeds tie it to this pool.
    #[account(
        seeds = [b"deposit", pool.key().as_ref(), deposit_record.commitment.as_ref()],
        bump = deposit_record.bump
    )]
    pub deposit_record: Account<'info, DepositRecord>,
}

#[derive(Accounts)]
#[instruction(nullifier: [u8; 32])]
pub struct Withdraw<'info> {
    #[account(
        mut,
        seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()],
        bump = pool.bump
    )]
    pub pool: Account<'info, Pool>,
    #[account(seeds = [b"tree", pool.key().as_ref()], bump = pool.tree_bump)]
    pub tree: AccountLoader<'info, Tree>,
    /// CHECK: a buffer of the riverrun M31 verifier; only that program can write
    /// it, and every field read is checked against this pool in `withdraw`.
    #[account(owner = VERIFIER_ID @ PoolError::ProofNotVerified)]
    pub proof: UncheckedAccount<'info>,
    /// `init` is the anti-replay: a spent nullifier already has this account.
    #[account(
        init,
        payer = relayer,
        space = NullifierRecord::SPACE,
        seeds = [b"nullifier", pool.key().as_ref(), nullifier.as_ref()],
        bump
    )]
    pub nullifier_record: Account<'info, NullifierRecord>,
    #[account(address = pool.mint)]
    pub mint: Account<'info, Mint>,
    #[account(mut, seeds = [b"vault", pool.key().as_ref()], bump = pool.vault_bump)]
    pub vault: Account<'info, TokenAccount>,
    /// Bound into the proofs, so the relayer cannot swap it.
    #[account(
        mut,
        token::mint = pool.mint,
        constraint = recipient.key() != vault.key() @ PoolError::InvalidRecipient
    )]
    pub recipient: Account<'info, TokenAccount>,
    #[account(mut, address = pool.treasury)]
    pub treasury: Account<'info, TokenAccount>,
    /// Any relayer: the depositor's key never appears in a withdrawal.
    #[account(mut)]
    pub relayer: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(nullifier: [u8; 32])]
pub struct WithdrawRelayed<'info> {
    #[account(
        mut,
        seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()],
        bump = pool.bump
    )]
    pub pool: Account<'info, Pool>,
    #[account(seeds = [b"tree", pool.key().as_ref()], bump = pool.tree_bump)]
    pub tree: AccountLoader<'info, Tree>,
    /// CHECK: a buffer of the riverrun M31 verifier; only that program can write
    /// it, and every field read is checked against this pool in `withdraw`.
    #[account(owner = VERIFIER_ID @ PoolError::ProofNotVerified)]
    pub proof: UncheckedAccount<'info>,
    /// `init` is the anti-replay: a spent nullifier already has this account.
    #[account(
        init,
        payer = relayer,
        space = NullifierRecord::SPACE,
        seeds = [b"nullifier", pool.key().as_ref(), nullifier.as_ref()],
        bump
    )]
    pub nullifier_record: Account<'info, NullifierRecord>,
    #[account(address = pool.mint)]
    pub mint: Account<'info, Mint>,
    #[account(mut, seeds = [b"vault", pool.key().as_ref()], bump = pool.vault_bump)]
    pub vault: Account<'info, TokenAccount>,
    /// Bound into the proofs through `relayed_binding`.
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
    /// Any relayer: the depositor's key never appears in a withdrawal.
    #[account(mut)]
    pub relayer: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(secret: [u8; 32], nullifier: [u8; 32])]
pub struct Exit<'info> {
    #[account(
        mut,
        seeds = [b"pool", pool.authority.as_ref(), pool.mint.as_ref()],
        bump = pool.bump
    )]
    pub pool: Account<'info, Pool>,
    #[account(
        mut,
        seeds = [b"deposit", pool.key().as_ref(), deposit_record.commitment.as_ref()],
        bump = deposit_record.bump
    )]
    pub deposit_record: Account<'info, DepositRecord>,
    #[account(
        init,
        payer = payer,
        space = NullifierRecord::SPACE,
        seeds = [b"nullifier", pool.key().as_ref(), nullifier.as_ref()],
        bump
    )]
    pub nullifier_record: Account<'info, NullifierRecord>,
    #[account(address = pool.mint)]
    pub mint: Account<'info, Mint>,
    #[account(mut, seeds = [b"vault", pool.key().as_ref()], bump = pool.vault_bump)]
    pub vault: Account<'info, TokenAccount>,
    /// The refund goes to an account the depositor owns, nowhere else.
    #[account(
        mut,
        token::mint = pool.mint,
        constraint = depositor_token.owner == deposit_record.depositor @ PoolError::NotDepositorAccount
    )]
    pub depositor_token: Account<'info, TokenAccount>,
    /// Whoever submits the exit pays the nullifier record's rent.
    #[account(mut)]
    pub payer: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[event]
pub struct ScreeningSet {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub count: u32,
    pub list_hash: [u8; 32],
}

#[event]
pub struct ScreenedDeposit {
    pub pool: Pubkey,
    pub commitment: [u8; 32],
    pub screening_root: [u8; 32],
}

#[event]
pub struct Deposited {
    pub pool: Pubkey,
    pub commitment: [u8; 32],
    pub index: u32,
}

#[event]
pub struct RootComputed {
    pub pool: Pubkey,
    pub root: [u8; 32],
    pub set_size: u32,
}

#[event]
pub struct Withdrawn {
    pub pool: Pubkey,
    pub nullifier: [u8; 32],
    pub recipient: Pubkey,
}

#[event]
pub struct WithdrawnRelayed {
    pub pool: Pubkey,
    pub nullifier: [u8; 32],
    pub recipient: Pubkey,
    pub relayer_token: Pubkey,
    pub relayer_fee: u64,
}

#[event]
pub struct Exited {
    pub pool: Pubkey,
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
}

#[error_code]
pub enum PoolError {
    #[msg("note size, fee or floor is out of range")]
    InvalidConfig,
    #[msg("the proof buffer is not a finalized, recipient-bound crowd verification by the riverrun verifier")]
    ProofNotVerified,
    #[msg("the verified proof is for another pool, nullifier or recipient")]
    ProofMismatch,
    #[msg("the proof's root is not one this pool computed recently")]
    UnknownRoot,
    #[msg("leaves enter the tree in deposit order")]
    OutOfOrder,
    #[msg("the anonymity set is below the pool's floor: a withdrawal here would not be private")]
    AnonymitySetTooSmall,
    #[msg("a commitment cannot be all zeros")]
    InvalidCommitment,
    #[msg("the recipient cannot be the vault")]
    InvalidRecipient,
    #[msg("the revealed secret does not open this deposit or this nullifier")]
    SecretMismatch,
    #[msg("an exit refunds only to a token account the depositor owns")]
    NotDepositorAccount,
    #[msg("this note already exited")]
    AlreadyExited,
    #[msg("the pool is full")]
    PoolFull,
    #[msg("vault accounting underflow")]
    VaultAccounting,
    #[msg("a digest limb is not a canonical Mersenne-31 value: one field element, one encoding")]
    NonCanonical,
    #[msg("the relayer fee plus the pool fee leaves nothing for the recipient")]
    RelayerFeeTooHigh,
    #[msg("the depositor is not strictly inside the proven interval: it may be in the sanctions set")]
    Sanctioned,
    #[msg("the non-membership path does not reach the published sanctions root")]
    BadScreeningProof,
}

#[cfg(test)]
mod relayed_binding_tests {
    use super::*;

    /// The same known answer as the client's `arch::fee_binding` test, so the
    /// two sides cannot drift.
    #[test]
    fn relayed_binding_known_answer() {
        let b = relayed_binding(&Pubkey::new_from_array([0; 32]), &Pubkey::new_from_array([1; 32]), 7);
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, "b76c750b92ce8183c4203e2bbf7119d2e9f194d2862800626b6d3466109a3fd1");
    }

    /// The client (`arch::poi`) builds the sanctions tree with the same hashes.
    #[test]
    fn screening_hashes_are_domain_separated_sha256() {
        use sha2::{Digest, Sha256};
        let l: [u8; 32] = Sha256::new().chain_update(b"vineland/screening/leaf/v1").chain_update([1u8; 32]).chain_update([2u8; 32]).finalize().into();
        assert_eq!(screening_leaf(&[1; 32], &[2; 32]), l);
        let n: [u8; 32] = Sha256::new().chain_update(b"vineland/screening/node/v1").chain_update([3u8; 32]).chain_update([4u8; 32]).finalize().into();
        assert_eq!(screening_node(&[3; 32], &[4; 32]), n);
    }
}
