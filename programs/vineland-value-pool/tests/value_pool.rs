//! The value pool's invariants, each pinned against the compiled `.so` in
//! LiteSVM, plus one end-to-end run: real proofs, verified by the real
//! riverrun M31 verifier `.so` under the real limits, settled by this pool.
//!
//! Run: `cargo build-sbf && cargo test` from `programs/vineland-value-pool`;
//! the end-to-end test also needs the verifier's `.so`
//! (`cargo build-sbf` in mirror-pool `programs/riverrun-m31-verifier`) and runs
//! with `cargo test --release -- --ignored`.
//!
//! Every rejection test asserts the exact error, so a test cannot pass because
//! the transaction failed for an unrelated reason. Hand-built buffers are
//! written byte for byte in the verifier's v2 layout into accounts owned by
//! `VERIFIER_ID`: they pin what the pool accepts. That the verifier writes such
//! a buffer only after both proofs verify is the verifier's own tests, and the
//! end-to-end test here.

#[path = "support/chain.rs"]
mod chain;
/// The Seeker app's sanctions tree (and the publisher's), so a test pins
/// that what the phone builds is what this program accepts.
#[path = "../../../mobile/vineland-core/src/screening.rs"]
mod screening;
#[path = "../../../mobile/vineland-core/src/solana.rs"]
mod solana;
/// The Seeker app's shield planner: these tests send the exact transactions
/// it builds, so what the phone asks its wallet to sign is what lands.
#[path = "../../../mobile/vineland-core/src/shield.rs"]
mod shield;
/// The app's payment prover and the relayer's job: the Private payment
/// test runs both exactly as the phone and the relayer binary do.
#[path = "../../../mobile/vineland-core/src/pay.rs"]
mod pay;
#[path = "support/relay.rs"]
mod relay;
#[path = "support/prices.rs"]
mod prices;
#[path = "support/fast.rs"]
mod fast;
#[path = "support/starter.rs"]
mod starter;
#[path = "../../../mobile/vineland-core/src/fast.rs"]
mod fast_core;

use chain::{Chain, Rpc, Svm};
use litesvm::LiteSVM;
use riverrun_m31::value::{note_inner, prove_transfer, value_leaf, TransferPublic, TransferWitness, ACTION_LIMBS};
use riverrun_m31::{compress, prove_membership_crowd_for, zk::Seed, PathStep, CONTEXT_LEN, CROWD_DEPTH, DIGEST_LEN, SECRET_LEN};
use sha2::{Digest, Sha256};
use solana_sdk::{
    account::Account,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction, InstructionError},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction, system_program,
    transaction::{Transaction, TransactionError},
};
use std::collections::BTreeMap;

const PROGRAM_ID: Pubkey = solana_sdk::pubkey!("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE");
const VERIFIER_ID: Pubkey = solana_sdk::pubkey!("8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo");
const DECIMALS: u8 = 6;
/// 10 USDC.
const MIN: u64 = 10_000_000;
const M31_P: u64 = (1 << 31) - 1;
/// Levels folded per `insert`: 48 compressions stay under the 1.4M cap.
const LEVELS: u8 = 48;
const CU_CAP: u32 = 1_400_000;
const POOL_SO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/deploy/vineland_value_pool.so");
const PQ_SO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vineland-pq/target/deploy/vineland_pq.so");
const VERIFIER_SO: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../vendor/riverrun/programs/riverrun-m31-verifier/target/deploy/riverrun_m31_verifier.so");

// Anchor custom errors, in declaration order from 6000.
const INVALID_CONFIG: u32 = 6000;
const PROOF_NOT_VERIFIED: u32 = 6001;
const PROOF_MISMATCH: u32 = 6002;
const UNKNOWN_ROOT: u32 = 6003;
const OUT_OF_ORDER: u32 = 6004;
const ANONYMITY_SET_TOO_SMALL: u32 = 6005;
const BELOW_MINIMUM: u32 = 6006;
const VALUE_TOO_LARGE: u32 = 6007;
const NON_CANONICAL: u32 = 6008;
const RELAYER_FEE_TOO_HIGH: u32 = 6010;
const VAULT_ACCOUNTING: u32 = 6012;
const SANCTIONED: u32 = 6013;
const BAD_SCREENING_PROOF: u32 = 6014;
// Anchor framework errors.
const ACCOUNT_NOT_INITIALIZED: u32 = 3012;
const CONSTRAINT_SEEDS: u32 = 2006;

// Verifier buffer layout v2.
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
const TRANSFER_VK_TAG: &str = "433aa67abc1fc20579f7abb76aa731d9de5c1232c00ae566cd804da329c51fa7";

// `Tree` layout (zero-copy, after the 8-byte discriminator).
const T_ROOTS: usize = 8 + 127 * 32;
const T_SIZES: usize = T_ROOTS + 128 * 32;

type D8 = [u64; DIGEST_LEN];

fn disc(name: &str) -> [u8; 8] {
    Sha256::digest(format!("global:{name}").as_bytes())[..8].try_into().unwrap()
}

fn pda(seeds: &[&[u8]]) -> Pubkey {
    Pubkey::find_program_address(seeds, &PROGRAM_ID).0
}

fn code(err: &TransactionError) -> Option<u32> {
    match err {
        TransactionError::InstructionError(_, InstructionError::Custom(c)) => Some(*c),
        _ => None,
    }
}

fn enc(d: &D8) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, v) in d.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&(*v as u32).to_le_bytes());
    }
    b
}

fn dec(b: &[u8]) -> D8 {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()) as u64)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- the client's derivations, restated so the test is independent of the program

fn note_action(pool: &Pubkey) -> [u64; ACTION_LIMBS] {
    let h = Sha256::new().chain_update(b"vineland/value-note/v1").chain_update(pool.as_ref()).finalize();
    core::array::from_fn(|i| {
        let v = u32::from_le_bytes(h[4 * i..4 * i + 4].try_into().unwrap()) as u64 & M31_P;
        if v == M31_P { 0 } else { v }
    })
}

fn action8(pool: &Pubkey) -> D8 {
    let a = note_action(pool);
    core::array::from_fn(|i| if i < ACTION_LIMBS { a[i] } else { 0 })
}

fn spend_round(pool: &Pubkey) -> u64 {
    let h = Sha256::new().chain_update(b"vineland/value-spend/v1").chain_update(pool.as_ref()).finalize();
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

fn round8(r: u64) -> [u64; CONTEXT_LEN] {
    core::array::from_fn(|i| if i < 4 { (r >> (16 * i)) & 0xffff } else { 0 })
}

fn payout_binding(recipient: &Pubkey, relayer_token: &Pubkey, relayer_fee: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"vineland/value-payout/v1")
        .chain_update(recipient.as_ref())
        .chain_update(relayer_token.as_ref())
        .chain_update(relayer_fee.to_le_bytes())
        .finalize()
        .into()
}

fn empties() -> Vec<D8> {
    let mut e = vec![[0u64; DIGEST_LEN]; CROWD_DEPTH + 1];
    for k in 1..=CROWD_DEPTH {
        e[k] = compress(e[k - 1], e[k - 1]);
    }
    e
}

/// The client's sparse-tree fold over `leaves` in index order.
fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    let empty = empties();
    let mut level: BTreeMap<u128, D8> = leaves.iter().enumerate().map(|(i, l)| (i as u128, dec(l))).collect();
    for k in 0..CROWD_DEPTH {
        let get = |lvl: &BTreeMap<u128, D8>, idx: u128| lvl.get(&idx).copied().unwrap_or(empty[k]);
        let mut parents = BTreeMap::new();
        for &idx in level.keys() {
            let p = idx >> 1;
            parents.entry(p).or_insert_with(|| compress(get(&level, p << 1), get(&level, (p << 1) | 1)));
        }
        level = parents;
    }
    enc(&level.get(&0).copied().unwrap_or(empty[CROWD_DEPTH]))
}

/// The authentication path of leaf `index`, in the fold `root_of` uses.
fn path_of(leaves: &[[u8; 32]], index: usize) -> [PathStep; CROWD_DEPTH] {
    let empty = empties();
    let mut level: BTreeMap<u128, D8> = leaves.iter().enumerate().map(|(i, l)| (i as u128, dec(l))).collect();
    let mut idx = index as u128;
    let mut steps = Vec::with_capacity(CROWD_DEPTH);
    for k in 0..CROWD_DEPTH {
        let get = |lvl: &BTreeMap<u128, D8>, i: u128| lvl.get(&i).copied().unwrap_or(empty[k]);
        steps.push(PathStep { sibling: get(&level, idx ^ 1), node_on_right: idx & 1 == 1 });
        let mut parents = BTreeMap::new();
        for &i in level.keys() {
            let p = i >> 1;
            parents.entry(p).or_insert_with(|| compress(get(&level, p << 1), get(&level, (p << 1) | 1)));
        }
        level = parents;
        idx >>= 1;
    }
    steps.try_into().unwrap_or_else(|_| unreachable!())
}

// ---- the sanctions tree (client `arch::poi`), restated

fn screening_leaf(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(b"vineland/screening/leaf/v1").chain_update(low).chain_update(high).finalize().into()
}

fn screening_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(b"vineland/screening/node/v1").chain_update(l).chain_update(r).finalize().into()
}

struct Sanctions {
    members: Vec<[u8; 32]>,
    levels: Vec<Vec<[u8; 32]>>,
}

struct NonMembership {
    low: [u8; 32],
    high: [u8; 32],
    leaf_index: u32,
    path: Vec<[u8; 32]>,
}

impl Sanctions {
    fn new(mut members: Vec<[u8; 32]>) -> Self {
        members.sort();
        members.dedup();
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
        Sanctions { members, levels }
    }

    fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    fn depth(&self) -> u8 {
        (self.levels.len() - 1) as u8
    }

    /// `None` for a listed address. A listed address can still be handed a
    /// neighbouring interval by `prove_forced`, to test the program's check.
    fn prove(&self, who: &Pubkey) -> Option<NonMembership> {
        let x = who.to_bytes();
        let i = self.members.partition_point(|m| *m < x);
        if self.members.get(i) == Some(&x) {
            return None;
        }
        Some(self.interval(i))
    }

    fn interval(&self, i: usize) -> NonMembership {
        let low = if i == 0 { [0u8; 32] } else { self.members[i - 1] };
        let high = self.members.get(i).copied().unwrap_or([0xffu8; 32]);
        let mut idx = i;
        let mut path = vec![];
        for lvl in &self.levels[..self.levels.len() - 1] {
            path.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        NonMembership { low, high, leaf_index: i as u32, path }
    }
}

/// What the verifier leaves in a buffer after FINALIZE of a payout-bound
/// transfer. Tests mutate one field at a time from here.
struct Buffer {
    data: Vec<u8>,
}

impl Buffer {
    fn settleable(pool: &Pubkey, root: [u8; 32], nullifier: [u8; 32], bound: [u8; 32], v_pub: u64) -> Self {
        let mut d = vec![0u8; B_EXT + 80 + 64];
        let tag: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&TRANSFER_VK_TAG[2 * i..2 * i + 2], 16).unwrap()).collect();
        d[B_VK..B_VK + 32].copy_from_slice(&tag);
        d[B_VERSION] = 2;
        d[B_KIND] = 0x84;
        d[B_FINALIZED] = 3;
        d[B_ROOT..B_ROOT + 32].copy_from_slice(&root);
        d[B_NULLIFIER..B_NULLIFIER + 32].copy_from_slice(&nullifier);
        d[B_ROUND..B_ROUND + 16].copy_from_slice(&(spend_round(pool) as u128).to_le_bytes());
        d[B_ACTION..B_ACTION + 32].copy_from_slice(&enc(&action8(pool)));
        d[B_RECIPIENT..B_RECIPIENT + 32].copy_from_slice(&bound);
        d[B_EXT..B_EXT + 32].copy_from_slice(&enc(&[11, 12, 13, 14, 15, 16, 17, 18]));
        d[B_EXT + 32..B_EXT + 64].copy_from_slice(&enc(&[21, 22, 23, 24, 25, 26, 27, 28]));
        d[B_EXT + 64..B_EXT + 72].copy_from_slice(&v_pub.to_le_bytes());
        d[B_EXT + 72..B_EXT + 80].copy_from_slice(&MIN.to_le_bytes());
        Buffer { data: d }
    }
}

struct Env {
    chain: Box<dyn Chain>,
    authority: Keypair,
    mint: Pubkey,
    pool: Pubkey,
    tree: Pubkey,
    vault: Pubkey,
    treasury: Pubkey,
    relayer: Keypair,
    relayer_token: Pubkey,
    recipient: Pubkey,
    leaves: Vec<[u8; 32]>,
    sanctions: Sanctions,
}

#[derive(Clone, Copy)]
struct Tier(u64, u16);

impl Env {
    fn new(k_min: u32) -> Self {
        Self::with(&[Tier(0, 200)], k_min).expect("initialize")
    }

    fn with(tiers: &[Tier], k_min: u32) -> Result<Self, TransactionError> {
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("run `cargo build-sbf` first");
        Self::on(Box::new(Svm(svm)), tiers, k_min)
    }

    /// A fresh mint, token accounts and an initialized pool on `chain`,
    /// which must already run this program at `PROGRAM_ID`.
    fn on(chain: Box<dyn Chain>, tiers: &[Tier], k_min: u32) -> Result<Self, TransactionError> {
        Self::on_keys(chain, tiers, k_min, Keypair::new(), Keypair::new())
    }

    /// As `on`, with the pool authority and the relayer given (devnet: the
    /// funded operator key, so a run that dies mid-way leaves its proof
    /// buffer under a key we hold and can close).
    fn on_keys(mut chain: Box<dyn Chain>, tiers: &[Tier], k_min: u32, authority: Keypair, relayer: Keypair) -> Result<Self, TransactionError> {
        chain.airdrop(&authority.pubkey(), 100_000_000_000);
        chain.airdrop(&relayer.pubkey(), 10_000_000_000);

        let mint = Keypair::new();
        let rent = chain.rent(spl_token::state::Mint::LEN);
        let ixs = [
            system_instruction::create_account(&authority.pubkey(), &mint.pubkey(), rent, spl_token::state::Mint::LEN as u64, &spl_token::id()),
            spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &authority.pubkey(), None, DECIMALS).unwrap(),
        ];
        let tx = Transaction::new_signed_with_payer(&ixs, Some(&authority.pubkey()), &[&authority, &mint], chain.blockhash());
        chain.send(tx).unwrap();
        let mint = mint.pubkey();

        let mut env = Env {
            chain,
            authority,
            mint,
            pool: Pubkey::default(),
            tree: Pubkey::default(),
            vault: Pubkey::default(),
            treasury: Pubkey::default(),
            relayer,
            relayer_token: Pubkey::default(),
            recipient: Pubkey::default(),
            leaves: vec![],
            sanctions: Sanctions::new(vec![]),
        };
        let owner = env.authority.pubkey();
        env.treasury = env.token_account(&owner);
        let r = env.relayer.pubkey();
        env.relayer_token = env.token_account(&r);
        env.recipient = env.token_account(&Pubkey::new_unique());
        env.pool = pda(&[b"pool", owner.as_ref(), mint.as_ref()]);
        env.tree = pda(&[b"tree", env.pool.as_ref()]);
        env.vault = pda(&[b"vault", env.pool.as_ref()]);

        let mut data = disc("initialize").to_vec();
        data.extend_from_slice(&(tiers.len() as u32).to_le_bytes());
        for t in tiers {
            data.extend_from_slice(&t.0.to_le_bytes());
            data.extend_from_slice(&t.1.to_le_bytes());
        }
        data.extend_from_slice(&MIN.to_le_bytes());
        data.extend_from_slice(&k_min.to_le_bytes());
        let ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(env.pool, false),
                AccountMeta::new(env.tree, false),
                AccountMeta::new_readonly(env.mint, false),
                AccountMeta::new(env.vault, false),
                AccountMeta::new_readonly(env.treasury, false),
                AccountMeta::new(owner, true),
                AccountMeta::new_readonly(spl_token::id(), false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        };
        let a = env.authority.insecure_clone();
        env.send(&[ix], &a, &[])?;
        let listed = (0..5).map(|_| Pubkey::new_unique().to_bytes()).collect();
        env.publish(Sanctions::new(listed), &a).expect("set_screening");
        Ok(env)
    }

    fn screening(&self) -> Pubkey {
        pda(&[b"screening", self.pool.as_ref()])
    }

    fn set_screening_ix(&self, set: &Sanctions, signer: &Pubkey) -> Instruction {
        let mut data = disc("set_screening").to_vec();
        data.extend_from_slice(&set.root());
        data.push(set.depth());
        data.extend_from_slice(&(set.members.len() as u32).to_le_bytes());
        // SHA-256 of the canonical list file, as the publisher and the app compute it.
        data.extend_from_slice(&screening::SanctionsSet::new(set.members.clone()).list_hash());
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new_readonly(self.pool, false),
                AccountMeta::new(self.screening(), false),
                AccountMeta::new(*signer, true),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        }
    }

    fn publish(&mut self, set: Sanctions, signer: &Keypair) -> Result<u64, TransactionError> {
        let ix = self.set_screening_ix(&set, &signer.pubkey());
        let r = self.send(&[ix], signer, &[]);
        if r.is_ok() {
            self.sanctions = set;
        }
        r
    }

    fn send(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, TransactionError> {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP)];
        all.extend_from_slice(ixs);
        let mut signers = vec![payer];
        signers.extend_from_slice(extra);
        let bh = self.chain.blockhash();
        let tx = Transaction::new_signed_with_payer(&all, Some(&payer.pubkey()), &signers, bh);
        self.chain.send(tx).map_err(|(e, _)| e)
    }

    /// No compute-budget instruction: the verifier's WRITE chunk is sized for
    /// a one-signer, one-instruction transaction under the 1232-byte packet.
    fn send_plain(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> u64 {
        let mut signers = vec![payer];
        signers.extend_from_slice(extra);
        let bh = self.chain.blockhash();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, bh);
        let size = bincode::serialize(&tx).unwrap().len();
        assert!(size <= 1232, "transaction is {size} B, over the packet limit");
        self.chain.send(tx).unwrap_or_else(|(e, logs)| panic!("{e:?}\n{}", logs.join("\n")))
    }

    fn token_account(&mut self, owner: &Pubkey) -> Pubkey {
        let acct = Keypair::new();
        let rent = self.chain.rent(spl_token::state::Account::LEN);
        let ixs = [
            system_instruction::create_account(&self.authority.pubkey(), &acct.pubkey(), rent, spl_token::state::Account::LEN as u64, &spl_token::id()),
            spl_token::instruction::initialize_account3(&spl_token::id(), &acct.pubkey(), &self.mint, owner).unwrap(),
        ];
        let a = self.authority.insecure_clone();
        self.send(&ixs, &a, &[&acct]).unwrap();
        acct.pubkey()
    }

    fn balance(&self, account: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.chain.account(account).unwrap().data).unwrap().amount
    }

    /// `Pool` layout after the discriminator: authority, mint, treasury
    /// (96), min_amount u64, k_min u32, tiers 4 x (u64, u16), num_tiers u8,
    /// action [32], round u64, leaf_count u32, escrow u64.
    fn escrow(&self) -> u64 {
        let d = self.chain.account(&self.pool).unwrap().data;
        let at = 8 + 96 + 8 + 4 + 4 * 10 + 1 + 32 + 8 + 4;
        u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
    }

    fn leaf_pda(&self, index: u32) -> Pubkey {
        pda(&[b"leaf", self.pool.as_ref(), &index.to_le_bytes()])
    }

    fn leaf_at(&self, index: u32) -> [u8; 32] {
        let d = self.chain.account(&self.leaf_pda(index)).unwrap().data;
        d[40..72].try_into().unwrap()
    }

    /// A funded depositor: keypair and token account holding `amount`.
    fn member(&mut self, amount: u64) -> (Keypair, Pubkey) {
        let kp = Keypair::new();
        self.chain.airdrop(&kp.pubkey(), 1_000_000_000);
        let ta = self.token_account(&kp.pubkey());
        if amount > 0 {
            let ix = spl_token::instruction::mint_to(&spl_token::id(), &self.mint, &ta, &self.authority.pubkey(), &[], amount).unwrap();
            let a = self.authority.insecure_clone();
            self.send(&[ix], &a, &[]).unwrap();
        }
        (kp, ta)
    }

    fn try_deposit(&mut self, who: &Keypair, ta: &Pubkey, inner: [u8; 32], value: u64, index: u32) -> Result<u64, TransactionError> {
        let proof = self.sanctions.prove(&who.pubkey()).expect("not listed");
        self.try_deposit_with(who, ta, inner, value, index, &proof)
    }

    fn deposit_ix(&self, who: &Pubkey, ta: &Pubkey, inner: [u8; 32], value: u64, index: u32, p: &NonMembership) -> Instruction {
        let mut data = disc("deposit").to_vec();
        data.extend_from_slice(&inner);
        data.extend_from_slice(&value.to_le_bytes());
        data.extend_from_slice(&index.to_le_bytes());
        data.extend_from_slice(&p.low);
        data.extend_from_slice(&p.high);
        data.extend_from_slice(&p.leaf_index.to_le_bytes());
        data.extend_from_slice(&(p.path.len() as u32).to_le_bytes());
        for n in &p.path {
            data.extend_from_slice(n);
        }
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(self.pool, false),
                AccountMeta::new_readonly(self.screening(), false),
                AccountMeta::new(self.leaf_pda(index), false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new(*ta, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new(*who, true),
                AccountMeta::new_readonly(spl_token::id(), false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_deposit_with(
        &mut self,
        who: &Keypair,
        ta: &Pubkey,
        inner: [u8; 32],
        value: u64,
        index: u32,
        p: &NonMembership,
    ) -> Result<u64, TransactionError> {
        let ix = self.deposit_ix(&who.pubkey(), ta, inner, value, index, p);
        self.send(&[ix], who, &[])
    }

    /// Deposit a note with `inner` and `value`, then fold it in.
    fn deposit(&mut self, inner: D8, value: u64) -> [u8; 32] {
        let (who, ta) = self.member(value);
        let index = self.leaves.len() as u32;
        self.try_deposit(&who, &ta, enc(&inner), value, index).expect("deposit");
        let leaf = enc(&value_leaf(inner, value, note_action(&self.pool)).unwrap());
        self.leaves.push(leaf);
        self.insert_all();
        leaf
    }

    fn insert_all(&mut self) {
        let a = self.authority.insecure_clone();
        loop {
            let d = self.chain.account(&self.tree).unwrap().data;
            let next = u32::from_le_bytes(d[T_SIZES + 128 * 4 + 32..T_SIZES + 128 * 4 + 36].try_into().unwrap());
            if next as usize >= self.leaves.len() {
                break;
            }
            let ix = Instruction {
                program_id: PROGRAM_ID,
                accounts: vec![
                    AccountMeta::new_readonly(self.pool, false),
                    AccountMeta::new(self.tree, false),
                    AccountMeta::new_readonly(self.leaf_pda(next), false),
                ],
                data: [disc("insert").to_vec(), vec![LEVELS]].concat(),
            };
            self.send(&[ix], &a, &[]).expect("insert");
        }
    }

    fn roots(&self) -> Vec<([u8; 32], u32)> {
        let d = self.chain.account(&self.tree).unwrap().data;
        (0..128)
            .map(|i| {
                let r: [u8; 32] = d[T_ROOTS + 32 * i..T_ROOTS + 32 * i + 32].try_into().unwrap();
                let s = u32::from_le_bytes(d[T_SIZES + 4 * i..T_SIZES + 4 * i + 4].try_into().unwrap());
                (r, s)
            })
            .filter(|(_, s)| *s > 0)
            .collect()
    }

    fn put_buffer(&mut self, buf: &Buffer, owner: Pubkey) -> Pubkey {
        let key = Pubkey::new_unique();
        let lamports = self.chain.rent(buf.data.len());
        self.chain.set_account(key, Account { lamports, data: buf.data.clone(), owner, executable: false, rent_epoch: 0 });
        key
    }

    fn try_settle(&mut self, proof: &Pubkey, nullifier: [u8; 32], relayer_fee: u64, pay_index: u32) -> Result<u64, TransactionError> {
        let mut data = disc("settle_transfer").to_vec();
        data.extend_from_slice(&nullifier);
        data.extend_from_slice(&relayer_fee.to_le_bytes());
        data.extend_from_slice(&pay_index.to_le_bytes());
        let ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(self.pool, false),
                AccountMeta::new_readonly(self.tree, false),
                AccountMeta::new_readonly(*proof, false),
                AccountMeta::new(pda(&[b"nullifier", self.pool.as_ref(), &nullifier]), false),
                AccountMeta::new(self.leaf_pda(pay_index), false),
                AccountMeta::new(self.leaf_pda(pay_index.wrapping_add(1)), false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new(self.recipient, false),
                AccountMeta::new(self.relayer_token, false),
                AccountMeta::new(self.treasury, false),
                AccountMeta::new(self.relayer.pubkey(), true),
                AccountMeta::new_readonly(spl_token::id(), false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        };
        let r = self.relayer.insecure_clone();
        self.send(&[ix], &r, &[])
    }

    fn bound(&self, relayer_fee: u64) -> [u8; 32] {
        payout_binding(&self.recipient, &self.relayer_token, relayer_fee)
    }

    /// One deposit of `value`, folded in; a settleable buffer over its root.
    fn funded(value: u64, v_pub: u64, relayer_fee: u64) -> (Self, Buffer, [u8; 32]) {
        let mut env = Env::new(1);
        env.deposit([1, 2, 3, 4, 5, 6, 7, 8], value);
        let root = root_of(&env.leaves);
        let nullifier = enc(&[9, 9, 9, 9, 9, 9, 9, 9]);
        let buf = Buffer::settleable(&env.pool, root, nullifier, env.bound(relayer_fee), v_pub);
        (env, buf, nullifier)
    }
}

// ---------------------------------------------------------------- deposits

#[test]
fn a_deposit_builds_its_leaf_from_inner_and_value() {
    let mut env = Env::new(1);
    let inner = note_inner([42; SECRET_LEN]);
    let leaf = env.deposit(inner, 123_456_789);
    assert_eq!(env.leaf_at(0), leaf);
    assert_eq!(leaf, enc(&value_leaf(inner, 123_456_789, note_action(&env.pool)).unwrap()));
    assert_eq!(env.balance(&env.vault), 123_456_789);
    assert_eq!(env.escrow(), 123_456_789);
}

#[test]
fn deposits_below_the_minimum_at_2_48_or_non_canonical_are_refused() {
    let mut env = Env::new(1);
    let (who, ta) = env.member(1 << 49);
    let inner = enc(&[1; 8]);
    assert_eq!(code(&env.try_deposit(&who, &ta, inner, MIN - 1, 0).unwrap_err()), Some(BELOW_MINIMUM));
    assert_eq!(code(&env.try_deposit(&who, &ta, inner, 1 << 48, 0).unwrap_err()), Some(VALUE_TOO_LARGE));
    let mut bad = inner;
    bad[..4].copy_from_slice(&(M31_P as u32).to_le_bytes());
    assert_eq!(code(&env.try_deposit(&who, &ta, bad, MIN, 0).unwrap_err()), Some(NON_CANONICAL));
    assert_eq!(code(&env.try_deposit(&who, &ta, inner, MIN, 1).unwrap_err()), Some(OUT_OF_ORDER));
    env.try_deposit(&who, &ta, inner, MIN, 0).expect("the minimum itself is accepted");
    env.try_deposit(&who, &ta, inner, (1 << 48) - 1, 1).expect("2^48 - 1 is accepted");
}

#[test]
fn the_tree_is_folded_on_chain_and_matches_the_client() {
    let mut env = Env::new(1);
    for i in 0..3u64 {
        env.deposit([i + 1; 8], MIN + i);
    }
    let roots = env.roots();
    assert_eq!(roots.len(), 3);
    for (k, (root, size)) in roots.iter().enumerate() {
        assert_eq!(*size, k as u32 + 1);
        assert_eq!(*root, root_of(&env.leaves[..k + 1]));
    }
}

// ---------------------------------------------------------------- settlement

#[test]
fn a_settled_transfer_pays_out_spends_the_nullifier_and_appends_two_leaves() {
    let (value, v_pub, relayer_fee) = (100_000_000, 50_000_000, 500_000);
    let (mut env, buf, nullifier) = Env::funded(value, v_pub, relayer_fee);
    let proof = env.put_buffer(&buf, VERIFIER_ID);
    let cu = env.try_settle(&proof, nullifier, relayer_fee, 1).expect("settle");
    let gross = v_pub - relayer_fee;
    let fee = gross * 200 / 10_000;
    assert_eq!(env.balance(&env.recipient), gross - fee);
    assert_eq!(env.balance(&env.treasury), fee);
    assert_eq!(env.balance(&env.relayer_token), relayer_fee);
    assert_eq!(env.balance(&env.vault), value - v_pub);
    assert_eq!(env.escrow(), value - v_pub);
    assert_eq!(env.leaf_at(1), buf.data[B_EXT..B_EXT + 32]);
    assert_eq!(env.leaf_at(2), buf.data[B_EXT + 32..B_EXT + 64]);
    println!("settle_transfer: {cu} CU; recipient {}, treasury {fee}, relayer {relayer_fee}", gross - fee);

    // Replay: the nullifier PDA exists.
    assert_eq!(
        env.try_settle(&proof, nullifier, relayer_fee, 3).unwrap_err(),
        TransactionError::InstructionError(1, InstructionError::Custom(0))
    );
}

#[test]
fn an_in_pool_payment_moves_no_tokens_and_pays_no_fee() {
    let (mut env, buf, nullifier) = Env::funded(40_000_000, 0, 0);
    let proof = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&proof, nullifier, 0, 1).expect("settle");
    assert_eq!(env.balance(&env.vault), 40_000_000);
    assert_eq!((env.balance(&env.recipient), env.balance(&env.treasury)), (0, 0));
    assert_eq!(env.escrow(), 40_000_000);
    env.leaves.push(env.leaf_at(1));
    env.leaves.push(env.leaf_at(2));
    env.insert_all();
    assert_eq!(env.roots().last().unwrap().0, root_of(&env.leaves), "outputs fold into the same tree as deposits");
}

#[test]
fn only_a_finalized_payout_bound_transfer_buffer_of_the_verifier_counts() {
    let (mut env, buf, nullifier) = Env::funded(100_000_000, 20_000_000, 0);
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
        ("wrong vk tag", Box::new(|d: &mut Vec<u8>| d[B_VK] ^= 1)),
        ("layout v1", Box::new(|d: &mut Vec<u8>| d[B_VERSION] = 1)),
        ("funds kind", Box::new(|d: &mut Vec<u8>| d[B_KIND] = 0x85)),
        ("crowd kind", Box::new(|d: &mut Vec<u8>| d[B_KIND] = 0x83)),
        ("unbound transfer", Box::new(|d: &mut Vec<u8>| d[B_KIND] = 0x04)),
        ("verified only", Box::new(|d: &mut Vec<u8>| d[B_FINALIZED] = 2)),
        ("fixed-note settleable", Box::new(|d: &mut Vec<u8>| d[B_FINALIZED] = 1)),
        ("not finalized", Box::new(|d: &mut Vec<u8>| d[B_FINALIZED] = 0)),
        ("too short", Box::new(|d: &mut Vec<u8>| d.truncate(B_EXT + 79))),
    ];
    for (label, mutate) in cases {
        let mut b = Buffer { data: buf.data.clone() };
        mutate(&mut b.data);
        let proof = env.put_buffer(&b, VERIFIER_ID);
        assert_eq!(code(&env.try_settle(&proof, nullifier, 0, 1).unwrap_err()), Some(PROOF_NOT_VERIFIED), "{label}");
    }
    let foreign = env.put_buffer(&buf, Pubkey::new_unique());
    assert_eq!(code(&env.try_settle(&foreign, nullifier, 0, 1).unwrap_err()), Some(PROOF_NOT_VERIFIED), "not the verifier's");
    let proof = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&proof, nullifier, 0, 1).expect("the unmutated buffer settles");
}

#[test]
fn every_public_input_must_be_this_pools() {
    let (mut env, buf, nullifier) = Env::funded(100_000_000, 20_000_000, 300_000);
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
        ("nullifier", Box::new(|d: &mut Vec<u8>| d[B_NULLIFIER] ^= 1)),
        ("action", Box::new(|d: &mut Vec<u8>| d[B_ACTION] ^= 1)),
        ("round", Box::new(|d: &mut Vec<u8>| d[B_ROUND] ^= 1)),
        ("payout binding", Box::new(|d: &mut Vec<u8>| d[B_RECIPIENT] ^= 1)),
        ("min_pay", Box::new(|d: &mut Vec<u8>| d[B_EXT + 72] ^= 1)),
        ("v_pub at 2^48", Box::new(|d: &mut Vec<u8>| d[B_EXT + 64..B_EXT + 72].copy_from_slice(&(1u64 << 48).to_le_bytes()))),
    ];
    for (label, mutate) in cases {
        let mut b = Buffer { data: buf.data.clone() };
        mutate(&mut b.data);
        let proof = env.put_buffer(&b, VERIFIER_ID);
        assert_eq!(code(&env.try_settle(&proof, nullifier, 300_000, 1).unwrap_err()), Some(PROOF_MISMATCH), "{label}");
    }
    let proof = env.put_buffer(&buf, VERIFIER_ID);
    // The relayer cannot raise its fee: the binding covers it.
    assert_eq!(code(&env.try_settle(&proof, nullifier, 300_001, 1).unwrap_err()), Some(PROOF_MISMATCH));
    // Nor redirect the payout.
    let saved = env.recipient;
    env.recipient = env.token_account(&Pubkey::new_unique());
    assert_eq!(code(&env.try_settle(&proof, nullifier, 300_000, 1).unwrap_err()), Some(PROOF_MISMATCH));
    env.recipient = saved;
    assert_eq!(code(&env.try_settle(&proof, nullifier, 300_000, 2).unwrap_err()), Some(OUT_OF_ORDER));
    env.try_settle(&proof, nullifier, 300_000, 1).expect("the bound accounts settle");
}

#[test]
fn the_root_must_be_recent_and_cover_k_min_leaves() {
    let mut env = Env::new(2);
    env.deposit([1; 8], 50_000_000);
    let nullifier = enc(&[9; 8]);
    let one = Buffer::settleable(&env.pool, root_of(&env.leaves), nullifier, env.bound(0), MIN);
    let p = env.put_buffer(&one, VERIFIER_ID);
    assert_eq!(code(&env.try_settle(&p, nullifier, 0, 1).unwrap_err()), Some(ANONYMITY_SET_TOO_SMALL));
    let unknown = Buffer::settleable(&env.pool, enc(&[5; 8]), nullifier, env.bound(0), MIN);
    let p = env.put_buffer(&unknown, VERIFIER_ID);
    assert_eq!(code(&env.try_settle(&p, nullifier, 0, 1).unwrap_err()), Some(UNKNOWN_ROOT));
    env.deposit([2; 8], 50_000_000);
    // v_pub = 20 USDC: after the 2% fee the payout (19.6) clears the 10 USDC minimum.
    let two = Buffer::settleable(&env.pool, root_of(&env.leaves), nullifier, env.bound(0), 2 * MIN);
    let p = env.put_buffer(&two, VERIFIER_ID);
    env.try_settle(&p, nullifier, 0, 2).expect("two leaves meet k_min = 2");
}

#[test]
fn payouts_respect_the_minimum_the_relayer_fee_and_the_escrow() {
    // 0 < payout < MIN.
    let (mut env, buf, n) = Env::funded(100_000_000, 5_000_000, 0);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    assert_eq!(code(&env.try_settle(&p, n, 0, 1).unwrap_err()), Some(BELOW_MINIMUM));
    // Relayer fee above v_pub.
    let (mut env, buf, n) = Env::funded(100_000_000, 1_000, 2_000);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    assert_eq!(code(&env.try_settle(&p, n, 2_000, 1).unwrap_err()), Some(RELAYER_FEE_TOO_HIGH));
    // The minimum is on what leaves the note, not on what arrives after the
    // fees: a note of exactly MIN exits with a relayer fee (devnet 09/12:
    // 10 USDC notes could not be paid out, 9.70 arrived, under MIN).
    let (mut env, buf, n) = Env::funded(100_000_000, MIN, 100_000);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&p, n, 100_000, 1).expect("an exit of MIN pays out after fees");
    assert_eq!(env.balance(&env.recipient), MIN - 100_000 - (MIN - 100_000) * 200 / 10_000);
    // Paying only the relayer is allowed (payout 0).
    let (mut env, buf, n) = Env::funded(100_000_000, 1_000, 1_000);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&p, n, 1_000, 1).expect("relayer-only");
    assert_eq!(env.balance(&env.relayer_token), 1_000);
    // v_pub above what the notes are owed, even with donated tokens in the vault.
    let (mut env, buf, n) = Env::funded(20_000_000, 30_000_000, 0);
    let ix = spl_token::instruction::mint_to(&spl_token::id(), &env.mint, &env.vault, &env.authority.pubkey(), &[], 50_000_000).unwrap();
    let a = env.authority.insecure_clone();
    env.send(&[ix], &a, &[]).unwrap();
    let p = env.put_buffer(&buf, VERIFIER_ID);
    assert_eq!(code(&env.try_settle(&p, n, 0, 1).unwrap_err()), Some(VAULT_ACCOUNTING));
}

#[test]
fn the_fee_table_is_validated_and_tiered() {
    for bad in [vec![], vec![Tier(1, 200)], vec![Tier(0, 1_001)], vec![Tier(0, 200), Tier(0, 100)], vec![Tier(0, 1); 5]] {
        assert_eq!(code(&Env::with(&bad, 1).err().unwrap()), Some(INVALID_CONFIG));
    }
    assert_eq!(code(&Env::with(&[Tier(0, 200)], 0).err().unwrap()), Some(INVALID_CONFIG));
    // 2% below 1,000 USDC, 1% from there.
    let mut env = Env::with(&[Tier(0, 200), Tier(1_000_000_000, 100)], 1).unwrap();
    env.deposit([1; 8], 3_000_000_000);
    let n = enc(&[9; 8]);
    let buf = Buffer::settleable(&env.pool, root_of(&env.leaves), n, env.bound(0), 2_000_000_000);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&p, n, 0, 1).unwrap();
    assert_eq!(env.balance(&env.treasury), 20_000_000);
}

#[test]
fn the_vk_tag_is_the_verifiers() {
    let tag = riverrun_m31_verifier::staged::vk_tag(riverrun_m31_verifier::staged::KIND_TRANSFER | riverrun_m31_verifier::staged::KIND_BOUND);
    assert_eq!(hex(&tag), TRANSFER_VK_TAG);
}

// ---------------------------------------------------------------- end to end

/// A spend whose two proofs the verifier finished checking, with what it
/// cost to get there.
struct Verified {
    buffer: Keypair,
    public: TransferPublic,
    prove_ms: u128,
    writes: u32,
    verifies: u32,
    peak: u64,
    rent: u64,
    size: usize,
}

/// Prove `w` (transfer + membership at production parameters) against the
/// pool's current tree, where it spends leaf `spent`, and drive the verifier
/// as the relayer until the buffer is final.
fn prove_and_verify(env: &mut Env, w: &TransferWitness, spent: usize, relayer_fee: u64, seed: u64) -> Verified {
    use riverrun_m31_verifier::{client, staged};
    const NQ: usize = 12;
    const LB: usize = 7;

    let binding = env.bound(relayer_fee);
    let action = note_action(&env.pool);
    let t0 = std::time::Instant::now();
    let (tp, tpub, tleaf) = prove_transfer(w, action, &binding, NQ, LB, Seed::reproducible(seed)).expect("conserves");
    assert_eq!(enc(&tleaf), env.leaves[spent], "the witness spends leaf {spent}");
    let path = path_of(&env.leaves, spent);
    let (mp, c, mroot) = prove_membership_crowd_for(&binding, tleaf, w.blinder, &path, NQ, LB, Seed::reproducible(seed + 1));
    let prove_ms = t0.elapsed().as_millis();
    assert_eq!(enc(&mroot), root_of(&env.leaves), "the proof's root is the pool's root");
    assert_eq!(c, tpub.c);

    let l8 = |v: &[u64]| -> [u32; 8] { core::array::from_fn(|k| v.get(k).copied().unwrap_or(0) as u32) };
    let mut publics = [0u32; 40];
    for (f, v) in [l8(&action), l8(&w.round), l8(&c), l8(&tpub.nullifier), l8(&mroot)].iter().enumerate() {
        publics[f * 8..f * 8 + 8].copy_from_slice(v);
    }
    let ext = client::value_ext(&l8(&tpub.out_pay), &l8(&tpub.out_change), tpub.v_pub, tpub.min_pay);
    let (tb, mb) = (tp.to_bytes(), mp.to_bytes());

    // The relayer drives the verifier (it is the buffer's authority).
    let relayer = env.relayer.insecure_clone();
    let buffer = Keypair::new();
    let lens = [tb.len(), mb.len()];
    let size = client::buffer_size_value(&lens);
    let rent = env.chain.rent(size);
    let kind = staged::KIND_TRANSFER | staged::KIND_BOUND;
    let create = system_instruction::create_account(&relayer.pubkey(), &buffer.pubkey(), rent, size as u64, &VERIFIER_ID);
    let init = client::init_value(&VERIFIER_ID, &buffer.pubkey(), &relayer.pubkey(), kind, 1, &Pubkey::new_from_array(binding), &publics, &ext, &lens);
    env.send_plain(&[create, init], &relayer, &[&buffer]);
    let mut writes = 0;
    for (slot, bytes) in [(0u8, &tb), (1u8, &mb)] {
        for ix in client::writes(&VERIFIER_ID, &buffer.pubkey(), &relayer.pubkey(), slot, bytes) {
            env.send_plain(&[ix], &relayer, &[]);
            writes += 1;
        }
    }
    let (mut peak, mut verifies) = (0, 0);
    for (label, ix) in client::verification_plan(&VERIFIER_ID, &buffer.pubkey(), &relayer.pubkey(), kind, 2) {
        let bh = env.chain.blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP), ComputeBudgetInstruction::request_heap_frame(256 * 1024), ix],
            Some(&relayer.pubkey()),
            &[&relayer],
            bh,
        );
        let tx_size = bincode::serialize(&tx).unwrap().len();
        assert!(tx_size <= 1232, "{label}: {tx_size} B");
        let cu = env.chain.send(tx).unwrap_or_else(|(e, logs)| panic!("{label}: {e:?}\n{}", logs.join("\n")));
        assert!(cu <= CU_CAP as u64, "{label}: {cu} CU");
        peak = peak.max(cu);
        verifies += 1;
    }
    assert_eq!(env.chain.account(&buffer.pubkey()).unwrap().data[B_FINALIZED], 3);
    Verified { buffer, public: tpub, prove_ms, writes, verifies, peak, rent, size }
}

/// Settle `v` (its pay note lands at `pay_index`), fold the two new leaves
/// in, and close the buffer. Returns the settle CU.
fn settle_and_close(env: &mut Env, v: &Verified, relayer_fee: u64, pay_index: u32) -> u64 {
    use riverrun_m31_verifier::client;
    let cu = env.try_settle(&v.buffer.pubkey(), enc(&v.public.nullifier), relayer_fee, pay_index).expect("settle");
    assert_eq!(env.leaf_at(pay_index), enc(&v.public.out_pay));
    assert_eq!(env.leaf_at(pay_index + 1), enc(&v.public.out_change));
    env.leaves.push(enc(&v.public.out_pay));
    env.leaves.push(enc(&v.public.out_change));
    env.insert_all();

    let relayer = env.relayer.insecure_clone();
    let before = env.chain.account(&relayer.pubkey()).unwrap().lamports;
    let close = client::close(&VERIFIER_ID, &v.buffer.pubkey(), &relayer.pubkey(), &relayer.pubkey());
    env.send_plain(&[close], &relayer, &[]);
    let after = env.chain.account(&relayer.pubkey()).unwrap().lamports;
    assert!(after > before + v.rent - 100_000, "buffer rent returned");
    cu
}

/// Real proofs, the real verifier `.so` under the real limits, this pool.
#[test]
#[ignore = "needs the verifier .so (cargo build-sbf in mirror-pool programs/riverrun-m31-verifier); slow"]
fn a_real_transfer_verified_on_chain_settles_in_the_pool() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(VERIFIER_ID, VERIFIER_SO).expect("verifier .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 1).expect("initialize");

    let secret: [u64; SECRET_LEN] = core::array::from_fn(|i| 500 + i as u64);
    let value = 100_000_000;
    env.deposit(note_inner(secret), value);

    let (v_pub, relayer_fee) = (20_000_000u64, 500_000u64);
    let w = TransferWitness {
        secret,
        value,
        round: round8(spend_round(&env.pool)),
        blinder: [31, 32, 33, 34, 35, 36, 37, 38],
        pay: (note_inner([77; SECRET_LEN]), 30_000_000),
        change: (note_inner([88; SECRET_LEN]), value - 30_000_000 - v_pub),
        v_pub,
        min_pay: MIN,
    };
    let v = prove_and_verify(&mut env, &w, 0, relayer_fee, 7);
    let cu = settle_and_close(&mut env, &v, relayer_fee, 1);
    let gross = v_pub - relayer_fee;
    let fee = gross * 200 / 10_000;
    assert_eq!(env.balance(&env.recipient), gross - fee);
    assert_eq!(env.balance(&env.treasury), fee);
    assert_eq!(env.balance(&env.relayer_token), relayer_fee);
    assert_eq!(env.leaf_at(1), enc(&value_leaf(note_inner([77; SECRET_LEN]), 30_000_000, note_action(&env.pool)).unwrap()));
    println!(
        "end to end: {} txs, verifier peak {} CU, settle {cu} CU, buffer {} B (rent {} lamports returned on close); \
         recipient {}, treasury {fee}, relayer {relayer_fee}",
        1 + v.writes + v.verifies + 1,
        v.peak,
        v.size,
        v.rent,
        gross - fee
    );
}

/// Plan 2, Tasks 3 and 4: the same client against a real cluster running
/// the SBPF v3 builds. Deposit 25 USDC; pay 12 inside the pool with 13
/// change; the payee exits the 12 through the relayer. Each run makes its own
/// test mint and pool, so it never touches the product pool.
///
/// Local (`scripts/local-validator.sh` first):
/// `VINELAND_RPC=http://127.0.0.1:8899 cargo test --release -- --ignored on_a_validator --nocapture`
/// Devnet: also `VINELAND_FUNDER=<keypair>`; that key funds the run (no RPC
/// airdrop there) and is the pool authority and the relayer.
#[test]
#[ignore = "needs a running validator (scripts/local-validator.sh) or VINELAND_RPC"]
fn on_a_validator_deposit_pay_in_pool_then_exit() {
    let url = std::env::var("VINELAND_RPC").unwrap_or_else(|_| "http://127.0.0.1:8899".into());
    let start = std::time::Instant::now();
    let mut env = match std::env::var("VINELAND_FUNDER") {
        Ok(path) => {
            let f = solana_sdk::signature::read_keypair_file(&path).expect("funder keypair");
            let chain = Rpc::with_funder(&url, f.insecure_clone(), 20_000_000);
            Env::on_keys(Box::new(chain), &[Tier(0, 200)], 1, f.insecure_clone(), f)
        }
        Err(_) => Env::on(Box::new(Rpc::new(&url)), &[Tier(0, 200)], 1),
    }
    .expect("initialize");
    let round = round8(spend_round(&env.pool));

    let alice: [u64; SECRET_LEN] = core::array::from_fn(|i| 900 + i as u64);
    let bob = [77; SECRET_LEN];
    env.deposit(note_inner(alice), 25_000_000);
    assert_eq!(env.balance(&env.vault), 25_000_000);

    // Alice pays Bob 12 inside the pool: nothing leaves the vault, no fee.
    let w1 = TransferWitness {
        secret: alice,
        value: 25_000_000,
        round,
        blinder: [41, 42, 43, 44, 45, 46, 47, 48],
        pay: (note_inner(bob), 12_000_000),
        change: (note_inner([88; SECRET_LEN]), 13_000_000),
        v_pub: 0,
        min_pay: MIN,
    };
    let v1 = prove_and_verify(&mut env, &w1, 0, 0, 21);
    let cu1 = settle_and_close(&mut env, &v1, 0, 1);
    assert_eq!(env.balance(&env.vault), 25_000_000);
    assert_eq!(env.balance(&env.treasury), 0);
    assert_eq!(env.escrow(), 25_000_000);

    // Bob exits all 12 through the relayer.
    let relayer_fee = 500_000;
    let w2 = TransferWitness {
        secret: bob,
        value: 12_000_000,
        round,
        blinder: [51, 52, 53, 54, 55, 56, 57, 58],
        pay: (note_inner([66; SECRET_LEN]), 0),
        change: (note_inner([99; SECRET_LEN]), 0),
        v_pub: 12_000_000,
        min_pay: MIN,
    };
    let v2 = prove_and_verify(&mut env, &w2, 1, relayer_fee, 31);
    let cu2 = settle_and_close(&mut env, &v2, relayer_fee, 3);

    let gross = 12_000_000 - relayer_fee;
    let fee = gross * 200 / 10_000;
    assert_eq!(env.balance(&env.treasury), fee, "treasury: the 2% tier fee on the 12 exit");
    assert_eq!(env.balance(&env.recipient), gross - fee, "recipient: the rest after the relayer fee");
    assert_eq!(env.balance(&env.relayer_token), relayer_fee);
    assert_eq!(env.escrow(), 13_000_000, "live value: Alice's change");
    assert_eq!(env.balance(&env.vault), env.escrow(), "vault = live value");

    for (name, v, cu) in [("pay in pool", &v1, cu1), ("exit", &v2, cu2)] {
        println!(
            "{name}: prove {} ms, {} writes + {} verify txs (+ init, settle, close), verifier peak {} CU, settle {cu} CU, buffer {} B",
            v.prove_ms, v.writes, v.verifies, v.peak, v.size
        );
    }
    println!(
        "treasury {fee}, recipient {}, relayer {relayer_fee}, escrow {}; wall clock {} s",
        gross - fee,
        env.escrow(),
        start.elapsed().as_secs()
    );
}

// ---------------------------------------------------------------- screening

#[test]
fn a_listed_address_cannot_deposit() {
    let mut env = Env::new(1);
    let (who, ta) = env.member(MIN);
    let mut listed = env.sanctions.members.clone();
    listed.push(who.pubkey().to_bytes());
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(listed), &a).unwrap();
    assert!(env.sanctions.prove(&who.pubkey()).is_none(), "a member has no interval of its own");
    // The best a listed address can do is a real neighbouring interval, which
    // has it as an endpoint, not strictly inside.
    let i = env.sanctions.members.binary_search(&who.pubkey().to_bytes()).unwrap();
    for k in [i, i + 1] {
        let p = env.sanctions.interval(k);
        assert_eq!(code(&env.try_deposit_with(&who, &ta, enc(&[1; 8]), MIN, 0, &p).unwrap_err()), Some(SANCTIONED), "interval {k}");
    }
}

#[test]
fn a_forged_screening_proof_is_refused() {
    let mut env = Env::new(1);
    let (who, ta) = env.member(MIN);
    let good = env.sanctions.prove(&who.pubkey()).unwrap();
    let inner = enc(&[1; 8]);
    let mut p = env.sanctions.prove(&who.pubkey()).unwrap();
    p.path[0][0] ^= 1;
    assert_eq!(code(&env.try_deposit_with(&who, &ta, inner, MIN, 0, &p).unwrap_err()), Some(BAD_SCREENING_PROOF), "sibling");
    let mut p = env.sanctions.prove(&who.pubkey()).unwrap();
    p.path.pop();
    assert_eq!(code(&env.try_deposit_with(&who, &ta, inner, MIN, 0, &p).unwrap_err()), Some(BAD_SCREENING_PROOF), "depth");
    let mut p = env.sanctions.prove(&who.pubkey()).unwrap();
    p.leaf_index += 1 << env.sanctions.depth();
    assert_eq!(code(&env.try_deposit_with(&who, &ta, inner, MIN, 0, &p).unwrap_err()), Some(BAD_SCREENING_PROOF), "index range");
    // A made-up interval that contains the depositor but is not in the tree.
    let p = NonMembership { low: [0; 32], high: [0xff; 32], leaf_index: good.leaf_index, path: good.path.clone() };
    assert_eq!(code(&env.try_deposit_with(&who, &ta, inner, MIN, 0, &p).unwrap_err()), Some(BAD_SCREENING_PROOF), "fake interval");
    env.try_deposit_with(&who, &ta, inner, MIN, 0, &good).expect("the real proof deposits");
}

#[test]
fn no_published_set_means_no_deposit_and_only_the_authority_publishes() {
    let mut env = Env::new(1);
    let stranger = Keypair::new();
    env.chain.airdrop(&stranger.pubkey(), 1_000_000_000);
    let set = Sanctions::new(vec![]);
    let ix = env.set_screening_ix(&set, &stranger.pubkey());
    assert_eq!(code(&env.send(&[ix], &stranger, &[]).unwrap_err()), Some(CONSTRAINT_SEEDS));

    // Fail closed: wipe the screening account and try to deposit.
    let key = env.screening();
    env.chain.set_account(key, Account { lamports: 0, data: vec![], owner: system_program::ID, executable: false, rent_epoch: 0 });
    let (who, ta) = env.member(MIN);
    let p = env.sanctions.prove(&who.pubkey()).unwrap();
    assert_eq!(code(&env.try_deposit_with(&who, &ta, enc(&[1; 8]), MIN, 0, &p).unwrap_err()), Some(ACCOUNT_NOT_INITIALIZED));
}

#[test]
fn listing_an_address_later_never_freezes_notes_already_inside() {
    let mut env = Env::new(1);
    let (who, ta) = env.member(100_000_000);
    env.try_deposit(&who, &ta, enc(&[1; 8]), 100_000_000, 0).unwrap();
    env.leaves.push(enc(&value_leaf([1; 8], 100_000_000, note_action(&env.pool)).unwrap()));
    env.insert_all();
    let mut listed = env.sanctions.members.clone();
    listed.push(who.pubkey().to_bytes());
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(listed), &a).unwrap();
    let n = enc(&[9; 8]);
    let buf = Buffer::settleable(&env.pool, root_of(&env.leaves), n, env.bound(0), 50_000_000);
    let p = env.put_buffer(&buf, VERIFIER_ID);
    env.try_settle(&p, n, 0, 1).expect("settlement does not read the screening set");
}

/// A list the size of a real sanctions list (10,000 addresses, depth 14)
/// still fits a deposit, with its compute-budget instruction, in one packet.
#[test]
fn a_real_sized_sanctions_path_fits_one_packet() {
    let mut env = Env::new(1);
    let listed = (0..10_000).map(|_| Pubkey::new_unique().to_bytes()).collect();
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(listed), &a).unwrap();
    assert_eq!(env.sanctions.depth(), 14);
    let (who, ta) = env.member(MIN);
    let p = env.sanctions.prove(&who.pubkey()).unwrap();
    let ix = env.deposit_ix(&who.pubkey(), &ta, enc(&[1; 8]), MIN, 0, &p);
    let tx = Transaction::new_signed_with_payer(
        &[ComputeBudgetInstruction::set_compute_unit_limit(CU_CAP), ix],
        Some(&who.pubkey()),
        &[&who],
        env.chain.blockhash(),
    );
    let size = bincode::serialize(&tx).unwrap().len();
    let cu = env.chain.send(tx).expect("deposit");
    println!("depth-14 screened deposit: {size} B, {cu} CU");
    assert!(size <= 1232, "{size} B over the packet limit");
}

/// The phone's screening code (mobile/vineland-core) and the publisher build
/// the same tree as this file's reference, and a non-membership proof the
/// phone makes passes the program's own check in a real deposit.
#[test]
fn the_apps_screening_proof_is_what_the_program_accepts() {
    let mut env = Env::new(1);
    let listed: Vec<[u8; 32]> = (0..37).map(|_| Pubkey::new_unique().to_bytes()).collect();
    let app = screening::SanctionsSet::new(listed.clone());
    let reference = Sanctions::new(listed);
    assert_eq!(app.root(), reference.root());
    assert_eq!(app.depth, reference.depth());
    let a = env.authority.insecure_clone();
    env.publish(reference, &a).unwrap();

    let (who, ta) = env.member(MIN);
    let p = app.prove(&who.pubkey().to_bytes()).expect("not listed");
    assert!(screening::verify(&app.root(), app.depth, &who.pubkey().to_bytes(), &p));
    let p = NonMembership { low: p.low, high: p.high, leaf_index: p.leaf_index, path: p.path };
    env.try_deposit_with(&who, &ta, enc(&[1; 8]), MIN, 0, &p).expect("the program accepts the app's proof");
}

impl Env {
    /// A token account at the depositor's associated address, as a wallet
    /// holding USDC has (LiteSVM: written directly).
    fn ata_with(&mut self, owner: &Pubkey, amount: u64) -> Pubkey {
        let at = Pubkey::new_from_array(shield::ata(&owner.to_bytes(), &self.mint.to_bytes()));
        let mut data = vec![0u8; spl_token::state::Account::LEN];
        spl_token::state::Account { mint: self.mint, owner: *owner, amount, state: spl_token::state::AccountState::Initialized, ..Default::default() }
            .pack_into_slice(&mut data);
        let lamports = self.chain.rent(data.len());
        self.chain.set_account(at, Account { lamports, data, owner: spl_token::id(), executable: false, rent_epoch: 0 });
        at
    }

    fn app_accounts(&self) -> shield::Accounts {
        shield::Accounts {
            program: PROGRAM_ID.to_bytes(),
            pool: self.pool.to_bytes(),
            pool_data: self.chain.account(&self.pool).unwrap().data,
            tree_data: self.chain.account(&self.tree).unwrap().data,
            screening_data: self.chain.account(&pda(&[b"screening", self.pool.as_ref()])).unwrap().data,
        }
    }

    /// Sign and send what the app built, in order. Each message is the app's
    /// bytes, only re-dated (LiteSVM keeps one blockhash). Returns CU per tx.
    fn send_app(&mut self, who: &Keypair, txs: &[Vec<u8>]) -> Vec<u64> {
        txs.iter()
            .map(|raw| {
                assert_eq!(raw[0], 1, "one signer: the depositor");
                assert!(raw.len() <= 1232, "{} bytes is over the packet limit", raw.len());
                let mut msg: solana_sdk::message::Message = bincode::deserialize(&raw[65..]).expect("a legacy message");
                assert_eq!(msg.serialize(), raw[65..].to_vec(), "the app's message is canonical");
                assert_eq!(msg.account_keys[0], who.pubkey());
                let bh = self.chain.blockhash();
                msg.recent_blockhash = bh;
                self.chain.send(Transaction::new(&[who], msg, bh)).unwrap_or_else(|(e, logs)| panic!("{e:?}\n{}", logs.join("\n")))
            })
            .collect()
    }
}

fn app_set(env: &Env) -> screening::SanctionsSet {
    screening::SanctionsSet::new(env.sanctions.members.clone())
}

/// The phone's whole shield, sent as the wallet would: deposit then the
/// inserts. The leaf lands at the pool's next index, the tree folds it, and
/// the root is the one a prover will need.
#[test]
fn a_shield_built_by_the_app_lands_and_is_folded() {
    let mut env = Env::new(1);
    let listed: Vec<[u8; 32]> = (0..37).map(|_| Pubkey::new_unique().to_bytes()).collect();
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(listed), &a).unwrap();
    let who = Keypair::new();
    env.chain.airdrop(&who.pubkey(), 1_000_000_000);
    let ta = env.ata_with(&who.pubkey(), 25_000_000);

    let secret = shield::secret_from(&[7u8; 32]);
    let plan = shield::plan(&env.app_accounts(), &app_set(&env), &who.pubkey().to_bytes(), secret, 25_000_000, &[1u8; 32]).unwrap();
    assert_eq!(plan.index, 0);
    assert_eq!(plan.txs.len(), 1 + 3, "deposit, then 127 levels at 48 per insert");
    // A wallet sends these with one blockhash: two equal transactions have
    // one signature and the cluster lands only one (seen on devnet 09/12,
    // tree stuck at level 48).
    let distinct: std::collections::BTreeSet<&Vec<u8>> = plan.txs.iter().collect();
    assert_eq!(distinct.len(), plan.txs.len(), "every transaction in a plan is distinct");
    let cu = env.send_app(&who, &plan.txs);
    println!("shield CU: deposit {} inserts {:?}; tx bytes {:?}", cu[0], &cu[1..], plan.txs.iter().map(|t| t.len()).collect::<Vec<_>>());

    assert_eq!(env.leaf_at(0), plan.leaf);
    assert_eq!(plan.leaf, enc(&value_leaf(dec(&plan.inner), 25_000_000, note_action(&env.pool)).unwrap()));
    assert_eq!(plan.inner, enc(&note_inner(secret)));
    assert_eq!(env.balance(&ta), 0);
    assert_eq!(env.balance(&env.vault), 25_000_000);
    let tree = env.chain.account(&env.tree).unwrap().data;
    assert_eq!(shield::parse_tree(&tree), Some((1, 0)));
    assert!(env.roots().contains(&(root_of(&[plan.leaf]), 1)));
}

/// A shield after another deposit whose inserts never landed (and one whose
/// fold stopped half way) folds that backlog first, then its own leaf.
#[test]
fn a_shield_folds_any_backlog_first() {
    let mut env = Env::new(1);
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(vec![Pubkey::new_unique().to_bytes()]), &a).unwrap();
    let (other, ota) = env.member(MIN);
    env.try_deposit(&other, &ota, enc(&[3; 8]), MIN, 0).unwrap();
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![AccountMeta::new_readonly(env.pool, false), AccountMeta::new(env.tree, false), AccountMeta::new_readonly(env.leaf_pda(0), false)],
        data: [disc("insert").to_vec(), vec![48]].concat(),
    };
    env.send(&[ix], &a, &[]).unwrap();
    assert_eq!(shield::parse_tree(&env.chain.account(&env.tree).unwrap().data), Some((0, 48)));

    let who = Keypair::new();
    env.chain.airdrop(&who.pubkey(), 1_000_000_000);
    env.ata_with(&who.pubkey(), MIN);
    let plan = shield::plan(&env.app_accounts(), &app_set(&env), &who.pubkey().to_bytes(), shield::secret_from(&[9u8; 32]), MIN, &[1u8; 32]).unwrap();
    assert_eq!(plan.index, 1);
    assert_eq!(plan.txs.len(), 1 + 2 + 3, "the rest of leaf 0 (79 levels), then leaf 1");
    // The deposit alone first, as the phone sends it; then the fold it reads back.
    env.send_app(&who, &plan.txs[..1]);
    let acc = env.app_accounts();
    let fold = shield::fold(&acc.program, &acc.pool, &acc.pool_data, &acc.tree_data, &who.pubkey().to_bytes(), &[1u8; 32]).unwrap();
    assert_eq!(fold, plan.txs[1..].to_vec(), "folding after the deposit is the same inserts the plan had");
    env.send_app(&who, &fold);
    assert_eq!(shield::parse_tree(&env.chain.account(&env.tree).unwrap().data), Some((2, 0)));
    let acc = env.app_accounts();
    assert!(shield::fold(&acc.program, &acc.pool, &acc.pool_data, &acc.tree_data, &who.pubkey().to_bytes(), &[1u8; 32]).unwrap().is_empty());
    let leaf0 = env.leaf_at(0);
    assert!(env.roots().contains(&(root_of(&[leaf0, plan.leaf]), 2)));
}

/// The planner refuses before the wallet is ever asked: a listed depositor,
/// a list that is not the published one, and an amount under the minimum.
#[test]
fn the_planner_refuses_what_the_pool_would_refuse() {
    let mut env = Env::new(1);
    let who = Keypair::new();
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(vec![who.pubkey().to_bytes(), Pubkey::new_unique().to_bytes()]), &a).unwrap();
    let acc = env.app_accounts();
    let set = app_set(&env);
    let s = shield::secret_from(&[1u8; 32]);
    let me = who.pubkey().to_bytes();
    assert!(shield::plan(&acc, &set, &me, s, MIN, &[1; 32]).unwrap_err().contains("sanctions list"));
    let other = Pubkey::new_unique().to_bytes();
    let stale = screening::SanctionsSet::new(vec![me]);
    assert!(shield::plan(&acc, &stale, &other, s, MIN, &[1; 32]).unwrap_err().contains("not the one the pool published"));
    assert!(shield::plan(&acc, &set, &other, s, MIN - 1, &[1; 32]).unwrap_err().contains("minimum"));
    assert!(shield::plan(&acc, &set, &other, s, MIN, &[1; 32]).is_ok());
}

/// Pay Private end to end with the app's own code: two shields (k_min 2),
/// the phone proves an exit from the first note, the relayer checks, verifies
/// on chain, settles, files the two new leaves and closes the buffer. The
/// recipient (no token account before) gets the payout less both fees; the
/// change note is a leaf the phone can rebuild; a replay is refused off chain.
#[test]
#[ignore = "needs the verifier .so; slow (real proofs)"]
fn a_private_payment_proved_by_the_app_is_relayed_and_paid() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(VERIFIER_ID, VERIFIER_SO).expect("verifier .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 2).expect("initialize");
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(vec![Pubkey::new_unique().to_bytes()]), &a).unwrap();

    let mut notes = vec![];
    for (seed, value) in [(7u8, 25_000_000u64), (8u8, 10_000_000u64)] {
        let who = Keypair::new();
        env.chain.airdrop(&who.pubkey(), 1_000_000_000);
        env.ata_with(&who.pubkey(), value);
        let secret = shield::secret_from(&[seed; 32]);
        let plan = shield::plan(&env.app_accounts(), &app_set(&env), &who.pubkey().to_bytes(), secret, value, &[1u8; 32]).unwrap();
        env.send_app(&who, &plan.txs);
        notes.push((secret, value, plan.index));
        if notes.len() == 1 {
            // One deposit is under k_min 2: the phone refuses before proving.
            let acc = env.app_accounts();
            let leaves = vec![env.leaf_at(0)];
            let fresh = pay::Fresh { pay_secret: [1; 8], change_secret: [2; 8], blinder: [3; 8], seeds: [[4; 32], [5; 32]] };
            let e = pay::prove_exit(&acc.pool, &acc.pool_data, &acc.tree_data, &leaves, &pay::Spend { secret, value, index: 0 }, &[9; 32], &[9; 32], 0, 12_000_000, &fresh)
                .unwrap_err();
            assert!(e.contains("needs at least 2"), "{e}");
        }
    }

    let relayer = env.relayer.insecure_clone();
    let relayer_token = relay::ata(&relayer.pubkey(), &env.mint);
    let to = Pubkey::new_unique();
    let recipient = relay::ata(&to, &env.mint);
    let (v_pub, fee) = (12_000_000u64, 100_000u64);
    let (secret, value, index) = notes[0];
    let acc = env.app_accounts();
    let leaves = vec![env.leaf_at(0), env.leaf_at(1)];
    let fresh = pay::Fresh { pay_secret: [11; 8], change_secret: [12; 8], blinder: [13; 8], seeds: [[14; 32], [15; 32]] };
    let t0 = std::time::Instant::now();
    let p = pay::prove_exit(&acc.pool, &acc.pool_data, &acc.tree_data, &leaves, &pay::Spend { secret, value, index }, &recipient.to_bytes(), &relayer_token.to_bytes(), fee, v_pub, &fresh)
        .unwrap();
    let prove_ms = t0.elapsed().as_millis();
    assert_eq!((p.set_size, p.change_value), (2, 13_000_000));

    // Through the wire: the phone's JSON, parsed as the relayer parses it.
    let job = relay::parse_job(p.json(&to.to_string()).as_bytes()).unwrap();
    assert_eq!((job.transfer.len(), job.recipient_owner), (p.transfer.len(), to));
    let mut last = (String::new(), 0, 0);
    let receipt = {
        let mut r = relay::Relayer { chain: env.chain.as_mut(), key: &relayer, program: PROGRAM_ID, verifier: VERIFIER_ID, pool: env.pool };
        r.relay(&job, &mut |phase, done, total| last = (phase.to_string(), done, total)).unwrap()
    };
    println!("private payment: prove {prove_ms} ms on the host, {} relayer txs, last {:?}", receipt.txs, last);
    assert_eq!(last.1, last.2, "progress ends at its total");

    // The tier fee is on what is left after the relayer's cut.
    let treasury_fee = (v_pub - fee) * 200 / 10_000;
    assert_eq!(env.balance(&recipient), v_pub - treasury_fee - fee);
    assert_eq!(env.balance(&relayer_token), fee);
    assert_eq!(env.balance(&env.treasury), treasury_fee);
    assert_eq!(env.leaf_at(receipt.pay_index + 1), p.out_change);
    let action = note_action(&env.pool);
    assert_eq!(p.out_change, enc(&value_leaf(note_inner(p.change_secret), p.change_value, action).unwrap()));
    assert_eq!(shield::parse_tree(&env.chain.account(&env.tree).unwrap().data), Some((4, 0)), "both new leaves filed");

    let r = relay::Relayer { chain: env.chain.as_mut(), key: &relayer, program: PROGRAM_ID, verifier: VERIFIER_ID, pool: env.pool };
    assert_eq!(r.check(&job).unwrap_err(), "this note is already spent");
}

/// Move to Fast (plan 7): a Private exit pays into the tokens account of the
/// person's Fast vault instead of a wallet's ATA, through the app's JSON
/// (`recipient_token`); the vault then pays a merchant on a Falcon signature.
/// A note of exactly the minimum moves: the payout lands after both fees.
#[test]
#[ignore = "needs the verifier and vineland-pq .so; slow (real proofs)"]
fn a_private_exit_fills_a_fast_vault_that_then_pays_on_a_phone_signature() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(VERIFIER_ID, VERIFIER_SO).expect("verifier .so");
    svm.add_program_from_file(fast::PQ_PROGRAM, PQ_SO).expect("vineland-pq .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 2).expect("initialize");
    let a = env.authority.insecure_clone();
    env.publish(Sanctions::new(vec![Pubkey::new_unique().to_bytes()]), &a).unwrap();
    let mut notes = vec![];
    for (seed, value) in [(21u8, MIN), (22u8, 15_000_000u64)] {
        let who = Keypair::new();
        env.chain.airdrop(&who.pubkey(), 1_000_000_000);
        env.ata_with(&who.pubkey(), value);
        let secret = shield::secret_from(&[seed; 32]);
        let plan = shield::plan(&env.app_accounts(), &app_set(&env), &who.pubkey().to_bytes(), secret, value, &[1u8; 32]).unwrap();
        env.send_app(&who, &plan.txs);
        notes.push((secret, value, plan.index));
    }

    let relayer = env.relayer.insecure_clone();
    let pq = fast::PQ_PROGRAM.to_bytes();
    let (sk, pk) = fast_core::keygen();
    let (vault_id, salt) = ([31u8; 32], [32u8; 32]);
    let pkh = fast_core::pk_hash(&pk);
    let opened = fast::open(env.chain.as_mut(), &relayer, &pk, &vault_id, &fast_core::auth(&salt, &pkh), &env.mint).unwrap();

    // The phone proves an exit of its whole MIN note into the vault.
    let relayer_token = relay::ata(&relayer.pubkey(), &env.mint);
    let fee = 100_000u64;
    let (secret, value, index) = notes[0];
    let acc = env.app_accounts();
    let leaves = vec![env.leaf_at(0), env.leaf_at(1)];
    let fresh = pay::Fresh { pay_secret: [41; 8], change_secret: [42; 8], blinder: [43; 8], seeds: [[44; 32], [45; 32]] };
    let p = pay::prove_exit(&acc.pool, &acc.pool_data, &acc.tree_data, &leaves, &pay::Spend { secret, value, index }, &opened.tokens.to_bytes(), &relayer_token.to_bytes(), fee, value, &fresh)
        .unwrap();
    let job = relay::parse_job(p.json_into(&opened.vault.to_string(), &opened.tokens.to_string()).as_bytes()).unwrap();
    assert_eq!(job.recipient_token, Some(opened.tokens));
    let mut r = relay::Relayer { chain: env.chain.as_mut(), key: &relayer, program: PROGRAM_ID, verifier: VERIFIER_ID, pool: env.pool };
    r.relay(&job, &mut |_, _, _| {}).unwrap();
    let payout = pay::payout(&env.chain.account(&env.pool).unwrap().data, value, fee).unwrap();
    assert_eq!(env.balance(&opened.tokens), payout);
    assert_eq!(payout, 9_702_000);

    // Fast: any amount, even under the pool's minimum, on a phone signature.
    let merchant = Pubkey::new_unique();
    let dest = relay::ata(&merchant, &env.mint);
    let (nonce, _) = fast::parse_vault(&env.chain.account(&opened.vault).unwrap().data).unwrap();
    let amount = 1_250_000u64;
    let sig = fast_core::sign(&sk, &fast_core::spend_message(&pq, &opened.vault.to_bytes(), nonce, &dest.to_bytes(), amount)).unwrap();
    fast::spend(env.chain.as_mut(), &relayer, &fast::Spend { vault: opened.vault, pk_hash: pkh, to: merchant, amount, salt, sig }).unwrap();
    assert_eq!(env.balance(&dest), amount);
    assert_eq!(env.balance(&opened.tokens), payout - amount);
}

/// Devnet 09/12: a 10 USDC note could not be paid out (settle wanted 10 to
/// arrive after the fees). The minimum is on the exit now: an exit of MIN
/// passes the relayer's amount check (and goes on to the root), one under
/// MIN is refused before any transaction.
#[test]
fn an_exit_of_the_minimum_passes_and_one_under_it_is_refused_before_any_transaction() {
    let mut env = Env::new(1);
    let acc = env.app_accounts();
    let fee = 100_000u64;
    assert_eq!(pay::payout(&acc.pool_data, MIN, fee), Ok(MIN - fee - (MIN - fee) * 200 / 10_000));

    let relayer = Keypair::new();
    let job = |v_pub: u64| relay::Job {
        transfer: vec![],
        membership: vec![],
        root: [0; 32],
        c: [0; 32],
        nullifier: [0; 32],
        out_pay: [0; 32],
        out_change: [0; 32],
        v_pub,
        min_pay: MIN,
        relayer_fee: fee,
        recipient_owner: Pubkey::new_unique(),
        recipient_token: None,
    };
    let r = relay::Relayer { chain: env.chain.as_mut(), key: &relayer, program: PROGRAM_ID, verifier: VERIFIER_ID, pool: env.pool };
    let e = r.check(&job(MIN)).unwrap_err();
    assert!(e.contains("root"), "{e}");
    let e = r.check(&job(MIN - 1)).unwrap_err();
    assert!(e.contains("starts at") || e.contains("out of range"), "{e}");
}

#[test]
fn an_exit_into_a_given_token_account_needs_one_of_the_pools_mint() {
    let mut env = Env::new(1);
    let other_mint = Keypair::new();
    let a = env.authority.insecure_clone();
    let rent = env.chain.rent(spl_token::state::Mint::LEN);
    let ixs = [
        system_instruction::create_account(&a.pubkey(), &other_mint.pubkey(), rent, spl_token::state::Mint::LEN as u64, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &other_mint.pubkey(), &a.pubkey(), None, DECIMALS).unwrap(),
    ];
    env.send(&ixs, &a, &[&other_mint]).unwrap();
    let foreign = Keypair::new();
    let rent = env.chain.rent(spl_token::state::Account::LEN);
    let ixs = [
        system_instruction::create_account(&a.pubkey(), &foreign.pubkey(), rent, spl_token::state::Account::LEN as u64, &spl_token::id()),
        spl_token::instruction::initialize_account3(&spl_token::id(), &foreign.pubkey(), &other_mint.pubkey(), &a.pubkey()).unwrap(),
    ];
    env.send(&ixs, &a, &[&foreign]).unwrap();
    let ours = env.recipient;

    let job = |t: Pubkey| relay::Job {
        transfer: vec![],
        membership: vec![],
        root: [0; 32],
        c: [0; 32],
        nullifier: [0; 32],
        out_pay: [0; 32],
        out_change: [0; 32],
        v_pub: 20_000_000,
        min_pay: MIN,
        relayer_fee: 100_000,
        recipient_owner: Pubkey::new_unique(),
        recipient_token: Some(t),
    };
    let relayer = Keypair::new();
    let r = relay::Relayer { chain: env.chain.as_mut(), key: &relayer, program: PROGRAM_ID, verifier: VERIFIER_ID, pool: env.pool };
    assert!(r.check(&job(Pubkey::new_unique())).unwrap_err().contains("does not exist"));
    assert!(r.check(&job(foreign.pubkey())).unwrap_err().contains("mint"));
    // One of the pool's mint passes this check and goes on to the root.
    assert!(r.check(&job(ours)).unwrap_err().contains("root"));
    assert_eq!(job(ours).recipient(&Pubkey::new_unique()), ours);
}

#[test]
fn coingecko_simple_price_parses_into_the_table() {
    let body = include_str!("fixtures/coingecko_simple_price.json");
    let t = prices::table_from(body).unwrap();
    assert_eq!(t.usdc_micro.len(), 12);
    assert_eq!(t.usdc_micro["brl"], 5_700_000);
    assert_eq!(t.usdc_micro["usd"], 999_920);
    assert!(t.updated_at > 1_700_000_000);
    assert!(prices::table_from(&body.replace("\"brl\"", "\"xxx\"")).is_err(), "a missing basket currency is refused");
    assert!(prices::table_from(r#"{"bitcoin":{"usd":1}}"#).is_err());
}

/// Fast (plan 7): the relayer opens a Falcon-keyed vineland-pq vault and pays
/// every fee, so the person's wallet is never next to it; it moves tokens
/// only on a signature made on the phone, once per nonce, for exactly the
/// destination and amount signed.
#[test]
fn a_fast_vault_opened_by_the_relayer_pays_a_merchant_once_on_a_phone_signature() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(fast::PQ_PROGRAM, PQ_SO).expect("run `cargo build-sbf` in programs/vineland-pq");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 1).unwrap();
    let relayer = env.relayer.insecure_clone();
    let pq = fast::PQ_PROGRAM.to_bytes();

    // On the phone: a Falcon key, a random vault id and salt.
    let (sk, pk) = fast_core::keygen();
    let (vault_id, salt) = ([7u8; 32], [9u8; 32]);
    let pkh = fast_core::pk_hash(&pk);
    let opened = fast::open(env.chain.as_mut(), &relayer, &pk, &vault_id, &fast_core::auth(&salt, &pkh), &env.mint).unwrap();
    assert_eq!(opened.vault.to_bytes(), fast_core::vault_pda(&pq, &vault_id));
    assert_eq!(opened.tokens.to_bytes(), fast_core::tokens_pda(&pq, &opened.vault.to_bytes()));
    let vd = env.chain.account(&opened.vault).unwrap().data;
    assert_eq!(&vd[114..146], relayer.pubkey().as_ref(), "the vault's creator is the relayer, not the person");
    assert!(fast::open(env.chain.as_mut(), &relayer, &pk, &vault_id, &[0; 32], &env.mint).is_err(), "a vault opens once");

    // Fill it (on devnet: a Private exit to the tokens account).
    let ix = spl_token::instruction::mint_to(&spl_token::id(), &env.mint, &opened.tokens, &env.authority.pubkey(), &[], 25_000_000).unwrap();
    let a = env.authority.insecure_clone();
    env.send(&[ix], &a, &[]).unwrap();

    let merchant = Pubkey::new_unique();
    let dest = relay::ata(&merchant, &env.mint);
    let (nonce, mint) = fast::parse_vault(&vd).unwrap();
    assert_eq!((nonce, mint), (0, env.mint));
    let amount = 12_340_000u64;
    let sig = fast_core::sign(&sk, &fast_core::spend_message(&pq, &opened.vault.to_bytes(), nonce, &dest.to_bytes(), amount)).unwrap();
    let s = fast::Spend { vault: opened.vault, pk_hash: pkh, to: merchant, amount, salt, sig: sig.clone() };
    fast::spend(env.chain.as_mut(), &relayer, &s).unwrap();
    assert_eq!(env.balance(&dest), amount);
    assert_eq!(env.balance(&opened.tokens), 25_000_000 - amount);

    assert!(fast::spend(env.chain.as_mut(), &relayer, &s).is_err(), "a signature pays once");
    let other = fast::Spend { amount: 1_000_000, ..s };
    assert!(fast::spend(env.chain.as_mut(), &relayer, &other).is_err(), "a signature pays only the amount signed");
    let sig1 = fast_core::sign(&sk, &fast_core::spend_message(&pq, &opened.vault.to_bytes(), 1, &dest.to_bytes(), 1_000_000)).unwrap();
    let elsewhere = fast::Spend { vault: opened.vault, pk_hash: pkh, to: Pubkey::new_unique(), amount: 1_000_000, salt, sig: sig1.clone() };
    assert!(fast::spend(env.chain.as_mut(), &relayer, &elsewhere).is_err(), "a signature pays only the destination signed");
    let wrong_salt = fast::Spend { vault: opened.vault, pk_hash: pkh, to: merchant, amount: 1_000_000, salt: [1; 32], sig: sig1.clone() };
    assert!(fast::spend(env.chain.as_mut(), &relayer, &wrong_salt).is_err(), "the salt behind the vault's auth is needed");
    let ok = fast::Spend { vault: opened.vault, pk_hash: pkh, to: merchant, amount: 1_000_000, salt, sig: sig1 };
    fast::spend(env.chain.as_mut(), &relayer, &ok).unwrap();
    assert_eq!(env.balance(&dest), amount + 1_000_000);
    assert!(fast::spend(env.chain.as_mut(), &relayer, &fast::Spend { amount: 99_000_000, ..ok }).unwrap_err().contains("holds"));
}

/// Starter funds (the judge path): an empty wallet gets SOL and USDC once;
/// a wallet with either, or a relayer short of USDC, gets nothing.
#[test]
fn starter_funds_reach_an_empty_wallet_once() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 1).unwrap();
    let relayer = env.relayer.insecure_clone();
    let src = relay::ata(&relayer.pubkey(), &env.mint);
    let a = env.authority.insecure_clone();
    let ixs = [
        starter::create_ata_idempotent(&a.pubkey(), &relayer.pubkey(), &env.mint),
        spl_token::instruction::mint_to(&spl_token::id(), &env.mint, &src, &a.pubkey(), &[], 30_000_000).unwrap(),
    ];
    env.send(&ixs, &a, &[]).unwrap();

    let judge = Pubkey::new_unique();
    starter::grant(env.chain.as_mut(), &relayer, &judge, &env.mint, 50_000_000, 12_000_000, None).unwrap();
    assert_eq!(env.chain.account(&judge).unwrap().lamports, 50_000_000);
    assert_eq!(env.balance(&relay::ata(&judge, &env.mint)), 12_000_000);
    assert_eq!(env.balance(&src), 18_000_000);
    assert!(starter::grant(env.chain.as_mut(), &relayer, &judge, &env.mint, 50_000_000, 12_000_000, None).is_err(), "once per wallet");

    let rich = Pubkey::new_unique();
    env.chain.airdrop(&rich, 1_000_000);
    assert!(starter::grant(env.chain.as_mut(), &relayer, &rich, &env.mint, 50_000_000, 12_000_000, None).unwrap_err().contains("SOL"));
    let another = Pubkey::new_unique();
    assert!(starter::grant(env.chain.as_mut(), &relayer, &another, &env.mint, 50_000_000, 20_000_000, None).unwrap_err().contains("out of"));
    assert!(starter::grant(env.chain.as_mut(), &relayer, &relayer.pubkey(), &env.mint, 1, 1, None).is_err());
}

/// The exposure screen (plan 7): long-tail token prices by mint, from
/// CoinGecko's on-chain API, and the popular mints every phone shares as
/// decoys.
#[test]
fn coingecko_tokens_by_mint_parse_and_refuse_junk() {
    let body = include_str!("fixtures/coingecko_tokens_multi.json");
    let t = prices::tokens_from(body).unwrap();
    assert_eq!(t.len(), 3);
    let bonk = &t["DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"];
    assert_eq!(bonk.symbol, "Bonk");
    assert!(bonk.usd > 0.0 && bonk.usd < 0.001, "a long-tail price keeps its small digits");
    assert_eq!(t["So11111111111111111111111111111111111111112"].decimals, 9);
    // Liquidity is the deepest of the token's top pools (CoinGecko's reserve).
    assert_eq!(bonk.liquidity_usd.round(), 185_561.0);
    assert!(t["So11111111111111111111111111111111111111112"].liquidity_usd > bonk.liquidity_usd);
    // A token with no pool listed has no liquidity, not an error.
    let no_pools = body.replace("\"included\"", "\"ignored\"");
    assert_eq!(prices::tokens_from(&no_pools).unwrap()["DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"].liquidity_usd, 0.0);
    // A token CoinGecko has no price for is left out, not priced at zero.
    let none = body.replacen("\"price_usd\": \"1.0016656287\"", "\"price_usd\": null", 1);
    assert_eq!(prices::tokens_from(&none).unwrap().len(), 2);
    assert!(prices::tokens_from("{}").is_err());

    let q = prices::tokens_query(&["A".into(), "B".into()]);
    assert_eq!(q, "/api/v3/onchain/networks/solana/tokens/multi/A,B?include=top_pools");

    let pools = prices::popular_from(include_str!("fixtures/coingecko_solana_pools.json")).unwrap();
    assert!(pools.contains(&"So11111111111111111111111111111111111111112".to_string()));
    let mut sorted = pools.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), pools.len(), "each mint once");
}

/// Agent allowance: the phone Falcon-signs an agent's rules (a cap per
/// window, the shops it may pay, an expiry) and the relayer files them. The
/// agent then pays on its own ed25519 key, and vineland-pq enforces the
/// rules: inside the cap it pays, past it, to another shop, or after a
/// revoke it is refused on chain.
#[test]
fn an_agent_pays_inside_its_falcon_signed_rules_and_is_refused_outside_them() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(fast::PQ_PROGRAM, PQ_SO).expect("vineland-pq .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 1).unwrap();
    let relayer = env.relayer.insecure_clone();
    let pq = fast::PQ_PROGRAM.to_bytes();
    let (sk, pk) = fast_core::keygen();
    let (vault_id, salt) = ([51u8; 32], [52u8; 32]);
    let pkh = fast_core::pk_hash(&pk);
    let opened = fast::open(env.chain.as_mut(), &relayer, &pk, &vault_id, &fast_core::auth(&salt, &pkh), &env.mint).unwrap();
    let a = env.authority.insecure_clone();
    env.send(&[spl_token::instruction::mint_to(&spl_token::id(), &env.mint, &opened.tokens, &a.pubkey(), &[], 10_000_000).unwrap()], &a, &[]).unwrap();

    let agent = Keypair::new();
    let shop = Pubkey::new_unique();
    let other = Pubkey::new_unique();
    let (cap, window, expiry) = (2_000_000u64, 86_400i64, 4_000_000_000i64);
    let nonce = |env: &Env| fast::parse_vault(&env.chain.account(&opened.vault).unwrap().data).unwrap().0;
    let m = fast_core::grant_message(&pq, &opened.vault.to_bytes(), nonce(&env), &agent.pubkey().to_bytes(), cap, window, expiry, &[shop.to_bytes()]);
    let g = fast::Grant { vault: opened.vault, pk_hash: pkh, salt, agent: agent.pubkey(), cap, window, expiry, providers: vec![shop], sig: fast_core::sign(&sk, &m).unwrap() };
    fast::grant(env.chain.as_mut(), &relayer, &g).unwrap();
    let s = fast::parse_session(&env.chain.account(&fast::session_pda(&opened.vault, &agent.pubkey())).unwrap().data).unwrap();
    assert_eq!((s.cap, s.spent, s.revoked, s.providers.clone()), (cap, 0, false, vec![shop]));

    // A replayed grant is refused: the signature was over the old nonce.
    assert!(fast::grant(env.chain.as_mut(), &relayer, &g).is_err());

    // Inside the cap: paid, on the agent's key, fees on the relayer.
    fast::agent_pay(env.chain.as_mut(), &relayer, &agent, &opened.vault, &shop, 1_500_000).unwrap();
    assert_eq!(env.balance(&relay::ata(&shop, &env.mint)), 1_500_000);
    // Past the cap in this window: refused on chain.
    let e = fast::agent_pay(env.chain.as_mut(), &relayer, &agent, &opened.vault, &shop, 600_000).unwrap_err();
    assert!(e.contains("over its cap"), "{e}");
    // A shop the owner never allowed: refused on chain.
    let e = fast::agent_pay(env.chain.as_mut(), &relayer, &agent, &opened.vault, &other, 100_000).unwrap_err();
    assert!(e.contains("not allowed"), "{e}");
    assert_eq!(env.balance(&opened.tokens), 8_500_000);

    // Revoked with another Falcon signature: the agent can't pay at all.
    let session = fast::session_pda(&opened.vault, &agent.pubkey());
    let m = fast_core::revoke_message(&pq, &opened.vault.to_bytes(), nonce(&env), &session.to_bytes());
    fast::revoke(env.chain.as_mut(), &relayer, &opened.vault, &pkh, &salt, &agent.pubkey(), &fast_core::sign(&sk, &m).unwrap()).unwrap();
    let e = fast::agent_pay(env.chain.as_mut(), &relayer, &agent, &opened.vault, &shop, 100_000).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    assert_eq!(env.balance(&relay::ata(&shop, &env.mint)), 1_500_000);
}

/// The judge path in seconds: the starter kit also puts a little USDC in the
/// phone's (empty) Fast vault, in the same transaction, so a judge can pay
/// Fast and try an agent allowance before any proof is made.
#[test]
fn starter_funds_also_fill_an_empty_fast_vault_in_the_same_transaction() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, POOL_SO).expect("pool .so");
    svm.add_program_from_file(fast::PQ_PROGRAM, PQ_SO).expect("vineland-pq .so");
    let mut env = Env::on(Box::new(Svm(svm)), &[Tier(0, 200)], 1).unwrap();
    let relayer = env.relayer.insecure_clone();
    let src = relay::ata(&relayer.pubkey(), &env.mint);
    let a = env.authority.insecure_clone();
    env.send(&[
        starter::create_ata_idempotent(&a.pubkey(), &relayer.pubkey(), &env.mint),
        spl_token::instruction::mint_to(&spl_token::id(), &env.mint, &src, &a.pubkey(), &[], 30_000_000).unwrap(),
    ], &a, &[]).unwrap();
    let open = |env: &mut Env, seed: u8| {
        let (_, pk) = fast_core::keygen();
        let pkh = fast_core::pk_hash(&pk);
        fast::open(env.chain.as_mut(), &relayer, &pk, &[seed; 32], &fast_core::auth(&[seed; 32], &pkh), &env.mint).unwrap()
    };
    let v = open(&mut env, 61);

    let judge = Pubkey::new_unique();
    starter::grant(env.chain.as_mut(), &relayer, &judge, &env.mint, 50_000_000, 12_000_000, Some((v.vault, 3_000_000))).unwrap();
    assert_eq!(env.balance(&relay::ata(&judge, &env.mint)), 12_000_000);
    assert_eq!(env.balance(&v.tokens), 3_000_000);
    assert_eq!(env.balance(&src), 15_000_000);

    // A vault that already holds USDC gets nothing, and neither does the
    // wallet: the whole kit is one transaction.
    let other = Pubkey::new_unique();
    let e = starter::grant(env.chain.as_mut(), &relayer, &other, &env.mint, 50_000_000, 12_000_000, Some((v.vault, 3_000_000))).unwrap_err();
    assert!(e.contains("Fast vault"), "{e}");
    assert!(env.chain.account(&other).is_none());
    // Not a vault at all: refused.
    let e = starter::grant(env.chain.as_mut(), &relayer, &other, &env.mint, 50_000_000, 12_000_000, Some((Pubkey::new_unique(), 3_000_000))).unwrap_err();
    assert!(e.contains("Fast vault"), "{e}");
    // Short of USDC for both: refused before sending.
    let w = open(&mut env, 62);
    let e = starter::grant(env.chain.as_mut(), &relayer, &other, &env.mint, 50_000_000, 12_000_000, Some((w.vault, 3_000_001))).unwrap_err();
    assert!(e.contains("out of"), "{e}");
}

/// Scan before you pay: CoinGecko's token info (real responses, 10 Dec)
/// read into what a payer should know before spending a token.
#[test]
fn coingecko_token_info_reads_into_a_scan() {
    let bonk = prices::scan_from(include_str!("fixtures/coingecko_token_info_bonk.json")).unwrap();
    assert_eq!((bonk.mint_authority, bonk.freeze_authority, bonk.honeypot, bonk.verified), (Some(false), Some(false), None, true));
    assert_eq!(bonk.gt_score.map(|s| s.round() as i64), Some(59));
    assert_eq!(bonk.top10_pct.map(|p| p.round() as i64), Some(41));
    assert!(bonk.warnings().is_empty(), "{:?}", bonk.warnings());
    let usdc = prices::scan_from(include_str!("fixtures/coingecko_token_info_usdc.json")).unwrap();
    assert_eq!((usdc.mint_authority, usdc.freeze_authority), (Some(true), Some(true)));
    assert_eq!(usdc.warnings(), vec!["its issuer can mint more", "its issuer can freeze it"]);
    let bad = prices::scan_from(r#"{"data":{"attributes":{"is_honeypot":true,"gt_score":12.5,"holders":{"distribution_percentage":{"top_10":"91.2"}}}}}"#).unwrap();
    assert!(bad.blocks());
    assert_eq!(bad.warnings(), vec!["it may not be sellable", "low trust score on CoinGecko", "10 wallets hold most of it"]);
    let quiet = prices::scan_from(r#"{"data":{"attributes":{"is_honeypot":"no"}}}"#).unwrap();
    assert_eq!(quiet.honeypot, Some(false));
    assert!(!quiet.blocks() && quiet.warnings().is_empty());
    assert!(prices::scan_from("{}").is_err());
}
