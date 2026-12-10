//! Shield (M3): everything the phone needs to put USDC into the value pool,
//! from the raw accounts it read to the unsigned transactions its wallet
//! signs. No randomness and no I/O here: the caller hands in the note secret
//! and the account bytes, so the same code runs in the app and, by
//! `#[path]`, in the value pool's tests against the real program.

use super::screening::SanctionsSet;
use super::solana::{compute_limit, find_pda, message, unsigned_tx, Ix, Key, Meta, SYSTEM};
use riverrun_m31::value::{note_inner, value_leaf, ACTION_LIMBS};
use sha2::{Digest, Sha256};

pub const M31_P: u64 = (1 << 31) - 1;
pub const VALUE_LIMIT: u64 = 1 << 48;
/// Levels folded per `insert`: 48 Poseidon2-M31 compressions, ~950k CU.
pub const INSERT_LEVELS: u32 = 48;
pub const INSERT_CU: u32 = 1_400_000;
pub const DEPOSIT_CU: u32 = 200_000;
pub const TREE_DEPTH: u32 = 127;
const ROOT_HISTORY: usize = 128;

pub const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// The fields of the value pool's `Pool` account the phone needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolView {
    pub authority: Key,
    pub mint: Key,
    pub min_amount: u64,
    pub k_min: u32,
    pub action: [u8; 32],
    pub leaf_count: u32,
}

/// `Pool` after the discriminator: authority, mint, treasury (32 each),
/// min_amount u64, k_min u32, tiers 4 x (u64, u16), num_tiers u8,
/// action [32], round u64, leaf_count u32, escrow u64, three bumps.
pub fn parse_pool(d: &[u8]) -> Option<PoolView> {
    if d.len() < 212 {
        return None;
    }
    Some(PoolView {
        authority: d[8..40].try_into().ok()?,
        mint: d[40..72].try_into().ok()?,
        min_amount: u64::from_le_bytes(d[104..112].try_into().ok()?),
        k_min: u32::from_le_bytes(d[112..116].try_into().ok()?),
        action: d[157..189].try_into().ok()?,
        leaf_count: u32::from_le_bytes(d[197..201].try_into().ok()?),
    })
}

/// The tree's fold cursor: leaves folded so far, and the level the next
/// leaf's fold stopped at (0 when no fold is in progress).
/// `Tree` (zero-copy): filled[127][32], roots[128][32], root_sizes[128] u32,
/// node[32], inserted, level, next_root, _reserved (u32 each).
pub fn parse_tree(d: &[u8]) -> Option<(u32, u32)> {
    let at = 8 + TREE_DEPTH as usize * 32 + ROOT_HISTORY * 32 + ROOT_HISTORY * 4 + 32;
    let inserted = u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?);
    let level = u32::from_le_bytes(d.get(at + 4..at + 8)?.try_into().ok()?);
    Some((inserted, level))
}

/// `Screening` after the discriminator: pool, root, depth, count, list_hash.
pub fn parse_screening(d: &[u8]) -> Option<([u8; 32], u8, u32, [u8; 32])> {
    if d.len() < 109 {
        return None;
    }
    Some((d[40..72].try_into().ok()?, d[72], u32::from_le_bytes(d[73..77].try_into().ok()?), d[77..109].try_into().ok()?))
}

/// `LeafRecord` after the discriminator: pool, leaf, index, bump.
pub fn parse_leaf_record(d: &[u8]) -> Option<([u8; 32], u32)> {
    if d.len() < 77 {
        return None;
    }
    Some((d[40..72].try_into().ok()?, u32::from_le_bytes(d[72..76].try_into().ok()?)))
}

/// The pool's leaf action: six M31 limbs of SHA-256("vineland/value-note/v1" ‖ pool).
pub fn note_action(pool: &Key) -> [u64; ACTION_LIMBS] {
    let h = Sha256::new().chain_update(b"vineland/value-note/v1").chain_update(pool).finalize();
    core::array::from_fn(|i| {
        let v = u32::from_le_bytes(h[4 * i..4 * i + 4].try_into().unwrap()) as u64 & M31_P;
        if v == M31_P { 0 } else { v }
    })
}

pub fn digest_bytes(d: &[u64; 8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, v) in d.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&(*v as u32).to_le_bytes());
    }
    b
}

pub fn digest_limbs(b: &[u8; 32]) -> [u64; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()) as u64)
}

/// A secret from 32 random bytes: each limb is a canonical M31 element.
/// The 2^-31 bias of masking is irrelevant next to 248 bits of secret.
pub fn secret_from(bytes: &[u8; 32]) -> [u64; 8] {
    core::array::from_fn(|i| {
        let v = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()) as u64 & M31_P;
        if v == M31_P { 0 } else { v }
    })
}

fn disc(name: &str) -> Vec<u8> {
    Sha256::digest(format!("global:{name}").as_bytes())[..8].to_vec()
}

pub fn ata(owner: &Key, mint: &Key) -> Key {
    let token = super::solana::key(TOKEN_PROGRAM).unwrap();
    find_pda(&[owner, &token, mint], &super::solana::key(ATA_PROGRAM).unwrap()).0
}

pub struct Accounts {
    pub program: Key,
    pub pool: Key,
    pub pool_data: Vec<u8>,
    pub tree_data: Vec<u8>,
    pub screening_data: Vec<u8>,
}

/// What the phone stores and sends.
#[derive(Debug)]
pub struct Shield {
    pub secret: [u64; 8],
    pub inner: [u8; 32],
    /// The leaf the pool will write at `index`; the phone later checks the
    /// LeafRecord at `index` holds exactly this.
    pub leaf: [u8; 32],
    pub index: u32,
    /// Unsigned transactions, in order: the deposit, then one per `insert`.
    pub txs: Vec<Vec<u8>>,
}

/// Build a shield of `value` base units for `depositor`. Refuses, with a
/// sentence a person can act on, when the bundled list is not the one the
/// pool published, the depositor is listed, or the amount is out of range.
pub fn plan(a: &Accounts, list: &SanctionsSet, depositor: &Key, secret: [u64; 8], value: u64, blockhash: &Key) -> Result<Shield, String> {
    let pool = parse_pool(&a.pool_data).ok_or("could not read the pool")?;
    let (inserted, level) = parse_tree(&a.tree_data).ok_or("could not read the pool's tree")?;
    let (root, depth, count, list_hash) = parse_screening(&a.screening_data).ok_or("the pool has no sanctions list yet")?;
    if (root, depth, count, list_hash) != (list.root(), list.depth, list.members.len() as u32, list.list_hash()) {
        return Err("this app's sanctions list is not the one the pool published; update the app".into());
    }
    let action = note_action(&a.pool);
    let mut want_action = [0u8; 32];
    want_action[..24].copy_from_slice(&digest_bytes(&core::array::from_fn(|i| if i < ACTION_LIMBS { action[i] } else { 0 }))[..24]);
    if pool.action != want_action {
        return Err("the pool's note action does not match its address".into());
    }
    if value < pool.min_amount {
        return Err(format!("the minimum is {} base units", pool.min_amount));
    }
    if value >= VALUE_LIMIT {
        return Err("amount too large".into());
    }
    if secret.iter().any(|&l| l >= M31_P) {
        return Err("bad secret".into());
    }
    let proof = list.prove(depositor).ok_or("this address is on the sanctions list")?;

    let inner = note_inner(secret);
    let leaf = value_leaf(inner, value, action).ok_or("amount too large")?;
    let index = pool.leaf_count;
    let p = &a.program;
    let leaf_pda = |i: u32| find_pda(&[b"leaf", &a.pool, &i.to_le_bytes()], p).0;
    let token = super::solana::key(TOKEN_PROGRAM).unwrap();

    let mut data = disc("deposit");
    data.extend_from_slice(&digest_bytes(&inner));
    data.extend_from_slice(&value.to_le_bytes());
    data.extend_from_slice(&index.to_le_bytes());
    data.extend_from_slice(&proof.low);
    data.extend_from_slice(&proof.high);
    data.extend_from_slice(&proof.leaf_index.to_le_bytes());
    data.extend_from_slice(&(proof.path.len() as u32).to_le_bytes());
    for s in &proof.path {
        data.extend_from_slice(s);
    }
    let deposit = Ix {
        program: *p,
        accounts: vec![
            Meta::w(a.pool),
            Meta::r(find_pda(&[b"screening", &a.pool], p).0),
            Meta::w(leaf_pda(index)),
            Meta::r(pool.mint),
            Meta::w(ata(depositor, &pool.mint)),
            Meta::w(find_pda(&[b"vault", &a.pool], p).0),
            Meta::signer(*depositor),
            Meta::r(token),
            Meta::r(SYSTEM),
        ],
        data,
    };
    let mut txs = vec![unsigned_tx(&message(depositor, &[compute_limit(DEPOSIT_CU), deposit], blockhash))];
    txs.extend(inserts(&a.program, &a.pool, (inserted, level), index, depositor, blockhash));
    Ok(Shield { secret, inner: digest_bytes(&inner), leaf: digest_bytes(&leaf), index, txs })
}

/// The `insert` transactions that fold every leaf from the tree's cursor
/// through `last`, in order: a backlog left by an earlier shield whose
/// inserts did not land is folded first, since leaves enter strictly in
/// order. Permissionless; `payer` pays the fees.
pub fn inserts(program: &Key, pool: &Key, cursor: (u32, u32), last: u32, payer: &Key, blockhash: &Key) -> Vec<Vec<u8>> {
    let (inserted, level) = cursor;
    let tree = find_pda(&[b"tree", pool], program).0;
    let mut txs = vec![];
    for i in inserted..=last {
        let start = if i == inserted { level } else { 0 };
        let leaf = find_pda(&[b"leaf", pool, &i.to_le_bytes()], program).0;
        for _ in 0..(TREE_DEPTH - start).div_ceil(INSERT_LEVELS) {
            let insert = Ix {
                program: *program,
                accounts: vec![Meta::r(*pool), Meta::w(tree), Meta::r(leaf)],
                data: [disc("insert"), vec![INSERT_LEVELS as u8]].concat(),
            };
            // Inserts of one leaf are otherwise byte-identical: same accounts,
            // data and blockhash give one signature, and the cluster lands
            // only one of them. The compute limit tells them apart.
            let unique = INSERT_CU - txs.len() as u32;
            txs.push(unsigned_tx(&message(payer, &[compute_limit(unique), insert], blockhash)));
        }
    }
    txs
}

/// The inserts still owed for every leaf the pool has (empty when the tree
/// has folded them all), for a shield whose deposit landed but whose fold
/// did not.
pub fn fold(program: &Key, pool: &Key, pool_data: &[u8], tree_data: &[u8], payer: &Key, blockhash: &Key) -> Result<Vec<Vec<u8>>, String> {
    let count = parse_pool(pool_data).ok_or("could not read the pool")?.leaf_count;
    let cursor = parse_tree(tree_data).ok_or("could not read the pool's tree")?;
    if cursor.0 >= count {
        return Ok(vec![]);
    }
    Ok(inserts(program, pool, cursor, count - 1, payer, blockhash))
}
