//! Pay Private (M4, STARK route): the phone proves, a relayer settles.
//!
//! The phone reads every leaf of the pool itself (it does not take them from
//! the relayer), checks the root it proves against is one the pool's tree
//! computed over at least k_min leaves, and binds both proofs to
//! `payout_binding(recipient, relayer token, relayer fee)`, so the relayer
//! can neither redirect the payout nor raise its fee. Randomness comes in
//! from the caller, so the value pool's tests run this file as is.

use super::shield::{digest_bytes, digest_limbs, note_action, parse_pool, parse_tree, M31_P, TREE_DEPTH};
use super::solana::Key;
use riverrun_m31::value::{note_inner, prove_transfer, value_leaf, TransferWitness};
use riverrun_m31::{compress, prove_membership_crowd_for, zk::Seed, PathStep, CONTEXT_LEN, CROWD_DEPTH, DIGEST_LEN};
use sha2::{Digest, Sha256};

/// Production proof parameters (the verifier's).
pub const NUM_QUERIES: usize = 12;
pub const LOG_BLOWUP: usize = 7;
const ROOT_HISTORY: usize = 128;

type D8 = [u64; DIGEST_LEN];

/// The pool's nullifier round: SHA-256("vineland/value-spend/v1" ‖ pool)[..8].
pub fn spend_round(pool: &Key) -> u64 {
    let h = Sha256::new().chain_update(b"vineland/value-spend/v1").chain_update(pool).finalize();
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

/// The round as the transfer AIR takes it: four 16-bit limbs, then zeros.
pub fn round8(r: u64) -> [u64; CONTEXT_LEN] {
    core::array::from_fn(|i| if i < 4 { (r >> (16 * i)) & 0xffff } else { 0 })
}

/// programs/vineland-value-pool `payout_binding`.
pub fn payout_binding(recipient: &Key, relayer_token: &Key, relayer_fee: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vineland/value-payout/v1")
        .chain_update(recipient)
        .chain_update(relayer_token)
        .chain_update(relayer_fee.to_le_bytes())
        .finalize()
        .into()
}

/// Every (root, size) the tree has computed, from its ring.
pub fn parse_roots(tree: &[u8]) -> Vec<([u8; 32], u32)> {
    let at = 8 + TREE_DEPTH as usize * 32;
    let sizes = at + ROOT_HISTORY * 32;
    if tree.len() < sizes + ROOT_HISTORY * 4 {
        return vec![];
    }
    (0..ROOT_HISTORY)
        .map(|i| {
            let r: [u8; 32] = tree[at + 32 * i..at + 32 * i + 32].try_into().unwrap();
            (r, u32::from_le_bytes(tree[sizes + 4 * i..sizes + 4 * i + 4].try_into().unwrap()))
        })
        .filter(|(_, s)| *s > 0)
        .collect()
}

fn empties() -> Vec<D8> {
    let mut e = vec![[0u64; DIGEST_LEN]; CROWD_DEPTH + 1];
    for k in 1..=CROWD_DEPTH {
        e[k] = compress(e[k - 1], e[k - 1]);
    }
    e
}

/// The membership path of `index` and the root, over `leaves` in index
/// order (a sparse tree: absent leaves are the empty subtree).
pub fn path_and_root(leaves: &[[u8; 32]], index: usize) -> ([PathStep; CROWD_DEPTH], [u8; 32]) {
    let empty = empties();
    let mut level: std::collections::BTreeMap<u128, D8> = leaves.iter().enumerate().map(|(i, l)| (i as u128, digest_limbs(l))).collect();
    let mut idx = index as u128;
    let mut steps = Vec::with_capacity(CROWD_DEPTH);
    for k in 0..CROWD_DEPTH {
        let get = |lvl: &std::collections::BTreeMap<u128, D8>, i: u128| lvl.get(&i).copied().unwrap_or(empty[k]);
        steps.push(PathStep { sibling: get(&level, idx ^ 1), node_on_right: idx & 1 == 1 });
        let mut parents = std::collections::BTreeMap::new();
        for &i in level.keys() {
            let p = i >> 1;
            parents.entry(p).or_insert_with(|| compress(get(&level, p << 1), get(&level, (p << 1) | 1)));
        }
        level = parents;
        idx >>= 1;
    }
    let root = level.get(&0).copied().unwrap_or(empty[CROWD_DEPTH]);
    (steps.try_into().unwrap_or_else(|_| unreachable!()), digest_bytes(&root))
}

/// The note being spent.
pub struct Spend {
    pub secret: [u64; 8],
    pub value: u64,
    pub index: u32,
}

/// The caller's randomness: secrets of the two new notes, the membership
/// blinder, and the two proof seeds.
pub struct Fresh {
    pub pay_secret: [u64; 8],
    pub change_secret: [u64; 8],
    pub blinder: [u64; 8],
    pub seeds: [[u8; 32]; 2],
}

/// What goes to the relayer, plus the change note the phone keeps.
#[derive(Debug)]
pub struct Payment {
    pub transfer: Vec<u8>,
    pub membership: Vec<u8>,
    pub root: [u8; 32],
    /// The anonymity set: how many deposits and outputs the root covers.
    pub set_size: u32,
    pub c: [u8; 32],
    pub nullifier: [u8; 32],
    pub out_pay: [u8; 32],
    pub out_change: [u8; 32],
    pub v_pub: u64,
    pub min_pay: u64,
    pub relayer_fee: u64,
    pub binding: [u8; 32],
    pub change_secret: [u64; 8],
    pub change_value: u64,
}

/// The pool's tier fee on `gross`, as the program's `fee_of`: the last tier
/// whose `min_gross` the amount reaches. Tiers are 4 × (min_gross u64, bps
/// u16) at offset 116, `num_tiers` at 156.
pub fn tier_fee(pool_data: &[u8], gross: u64) -> u64 {
    let n = (pool_data.get(156).copied().unwrap_or(0) as usize).min(4);
    let bps = (0..n)
        .rev()
        .map(|i| {
            let at = 116 + 10 * i;
            let min = u64::from_le_bytes(pool_data[at..at + 8].try_into().unwrap());
            let bps = u16::from_le_bytes(pool_data[at + 8..at + 10].try_into().unwrap());
            (min, bps)
        })
        .find(|&(min, _)| gross >= min)
        .map_or(0, |(_, b)| b);
    ((gross as u128 * bps as u128) / 10_000) as u64
}

/// The smallest note worth shielding: the pool's minimum. An exit spends
/// one whole note, and `settle_transfer` pays out any exit of at least the
/// minimum (the fees come out of it), so a note of exactly the minimum can
/// be paid out. None if the pool can't be read or `relayer_fee` eats it.
pub fn min_note(pool_data: &[u8], relayer_fee: u64) -> Option<u64> {
    let p = parse_pool(pool_data)?;
    (relayer_fee < p.min_amount).then_some(p.min_amount)
}

/// What the recipient receives from an exit of `v_pub`: the relayer's fee
/// comes off first, then the tier fee. Refuses, as `settle_transfer` would
/// (BelowMinimum), an exit under the pool's minimum.
pub fn payout(pool_data: &[u8], v_pub: u64, relayer_fee: u64) -> Result<u64, String> {
    let p = parse_pool(pool_data).ok_or("could not read the pool")?;
    if v_pub < p.min_amount {
        return Err(format!(
            "a payment out of the pool starts at {}.{:02} USDC",
            p.min_amount / 1_000_000, p.min_amount % 1_000_000 / 10_000
        ));
    }
    let gross = v_pub.checked_sub(relayer_fee).filter(|&g| g > 0).ok_or("the relayer fee is more than the payment")?;
    Ok(gross - tier_fee(pool_data, gross))
}

/// Prove an exit of `v_pub` from `note` to `recipient` (a token account of
/// the pool's mint). `leaves` is every LeafRecord the phone read, by index.
#[allow(clippy::too_many_arguments)]
pub fn prove_exit(
    pool: &Key,
    pool_data: &[u8],
    tree_data: &[u8],
    leaves: &[[u8; 32]],
    note: &Spend,
    recipient: &Key,
    relayer_token: &Key,
    relayer_fee: u64,
    v_pub: u64,
    fresh: &Fresh,
) -> Result<Payment, String> {
    let p = parse_pool(pool_data).ok_or("could not read the pool")?;
    if relayer_fee >= v_pub {
        return Err("the relayer fee is more than the payment".into());
    }
    payout(pool_data, v_pub, relayer_fee)?;
    let (inserted, _) = parse_tree(tree_data).ok_or("could not read the pool's tree")?;
    if v_pub > note.value {
        return Err("this note holds less than that".into());
    }
    if relayer_fee >= v_pub {
        return Err("the relayer fee is more than the payment".into());
    }
    if [fresh.pay_secret, fresh.change_secret, fresh.blinder].iter().flatten().any(|&l| l >= M31_P) {
        return Err("bad randomness".into());
    }
    let action = note_action(pool);
    let leaf = value_leaf(note_inner(note.secret), note.value, action).ok_or("amount too large")?;
    let folded = &leaves[..(inserted as usize).min(leaves.len())];
    if folded.len() != inserted as usize {
        return Err("the pool's leaves could not all be read; try again".into());
    }
    if note.index >= inserted {
        return Err("this note isn't filed in the pool's tree yet; finish shielding first".into());
    }
    if folded[note.index as usize] != digest_bytes(&leaf) {
        return Err("this note isn't the one at its index in the pool".into());
    }
    if inserted < p.k_min {
        return Err(format!(
            "the pool has {inserted} deposit(s); a private payment needs at least {} so it has others to hide among",
            p.k_min
        ));
    }
    let (path, root) = path_and_root(folded, note.index as usize);
    if !parse_roots(tree_data).contains(&(root, inserted)) {
        return Err("the pool's tree moved while reading it; try again".into());
    }

    let binding = payout_binding(recipient, relayer_token, relayer_fee);
    let change_value = note.value - v_pub;
    let w = TransferWitness {
        secret: note.secret,
        value: note.value,
        round: round8(spend_round(pool)),
        blinder: fresh.blinder,
        pay: (note_inner(fresh.pay_secret), 0),
        change: (note_inner(fresh.change_secret), change_value),
        v_pub,
        min_pay: p.min_amount,
    };
    let (tp, tpub, tleaf) =
        prove_transfer(&w, action, &binding, NUM_QUERIES, LOG_BLOWUP, Seed::from_bytes(fresh.seeds[0])).ok_or("the transfer doesn't add up")?;
    if tleaf != leaf {
        return Err("the prover spent a different leaf".into());
    }
    let (mp, c, mroot) = prove_membership_crowd_for(&binding, tleaf, fresh.blinder, &path, NUM_QUERIES, LOG_BLOWUP, Seed::from_bytes(fresh.seeds[1]));
    if digest_bytes(&mroot) != root || c != tpub.c {
        return Err("the two proofs disagree".into());
    }
    Ok(Payment {
        transfer: tp.to_bytes(),
        membership: mp.to_bytes(),
        root,
        set_size: inserted,
        c: digest_bytes(&c),
        nullifier: digest_bytes(&tpub.nullifier),
        out_pay: digest_bytes(&tpub.out_pay),
        out_change: digest_bytes(&tpub.out_change),
        v_pub,
        min_pay: p.min_amount,
        relayer_fee,
        binding,
        change_secret: fresh.change_secret,
        change_value,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Payment {
    /// The relayer's request body (examples/relayer.rs `relay::parse_job`).
    pub fn json(&self, recipient_owner: &str) -> String {
        format!(
            r#"{{"transfer":"{}","membership":"{}","root":"{}","c":"{}","nullifier":"{}","out_pay":"{}","out_change":"{}","v_pub":{},"min_pay":{},"relayer_fee":{},"recipient":"{}"}}"#,
            hex(&self.transfer), hex(&self.membership), hex(&self.root), hex(&self.c), hex(&self.nullifier), hex(&self.out_pay), hex(&self.out_change),
            self.v_pub, self.min_pay, self.relayer_fee, recipient_owner.trim()
        )
    }

    /// The body for an exit into a given token account (a Fast vault's), not
    /// the owner's ATA: the relayer pays into `recipient_token` as proved.
    pub fn json_into(&self, recipient_owner: &str, recipient_token: &str) -> String {
        let j = self.json(recipient_owner);
        format!(r#"{},"recipient_token":"{}"}}"#, &j[..j.len() - 1], recipient_token.trim())
    }
}

#[cfg(test)]
mod payout_tests {
    use super::*;

    /// A pool account with min 10 USDC and one 2% tier from 0.
    fn pool(min: u64) -> Vec<u8> {
        let mut d = vec![0u8; 212];
        d[104..112].copy_from_slice(&min.to_le_bytes());
        d[116..124].copy_from_slice(&0u64.to_le_bytes());
        d[124..126].copy_from_slice(&200u16.to_le_bytes());
        d[156] = 1;
        d
    }

    #[test]
    fn a_note_of_the_minimum_pays_out_after_both_fees() {
        // Devnet 09/12: a 10 USDC note could not be paid (9.70 would
        // arrive, and settle wanted 10 to arrive). The minimum is now on
        // what leaves the note; the fees come out of it.
        let d = pool(10_000_000);
        // gross 9_900_000, 2% fee 198_000.
        assert_eq!(payout(&d, 10_000_000, 100_000), Ok(9_702_000));
        assert_eq!(min_note(&d, 100_000), Some(10_000_000));
        let e = payout(&d, 9_999_999, 100_000).unwrap_err();
        assert!(e.contains("starts at 10.00"), "{e}");
        assert!(payout(&d, 10_000_000, 10_000_000).is_err());
        assert_eq!(min_note(&d, 10_000_000), None);
    }
}
