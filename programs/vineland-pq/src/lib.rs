//! vineland-pq: post-quantum custody for Vineland on Solana.
//!
//! * **Falcon vaults.** A vault holds SPL tokens in a PDA token account whose
//!   only spend path is a Falcon-512 signature verified *inside this program*
//!   (no syscall exists; SIMD-0416/0461 are closed). The vault stores
//!   `auth = SHA256("vineland/pq/auth/v1" || salt || SHA256(falcon_pk))`.
//!   Any fee payer may submit the spend (gas abstraction): authority is the
//!   Falcon signature, not the Solana signer.
//! * **ML-KEM stealth vaults.** For a stealth payment the sender encapsulates
//!   to the recipient's ML-KEM-768 key, derives `vault_id` and `salt` from the
//!   shared secret, opens the vault with `auth` bound to the recipient's
//!   Falcon key, and publishes the ML-KEM ciphertext in the vault account so
//!   the recipient can find it by scanning. The sender knows the salt but not
//!   the Falcon secret key, so only the recipient can spend.
//! * **Agent sessions.** The vault owner grants an agent (an ordinary ed25519
//!   Solana key) a session by Falcon-signing its rules: a cap per time window,
//!   an allowlist of provider wallets and an expiry. The program enforces the
//!   rules on every agent spend; the owner can revoke with another Falcon
//!   signature.
//!
//! Every Falcon-authorised action signs a SHA-256 digest that binds this
//! program id, the vault, the vault's monotonically increasing nonce and the
//! action's arguments, so signatures do not replay across vaults, actions or
//! deployments.

#![allow(deprecated)]
extern crate alloc;

pub mod falcon;

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    program_pack::Pack,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};

solana_program::declare_id!("J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6");

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

// ---------------------------------------------------------------- layouts

pub const KEY_DISC: &[u8; 8] = b"VNPQKEY1";
pub const KEY_LEN: usize = 8 + 32 + 64 + 2 * falcon::N; // 1128

pub const VAULT_DISC: &[u8; 8] = b"VNPQVLT1";
/// ML-KEM-768 ciphertext length: the stealth announcement.
pub const ANN_MAX: usize = 1088;
pub const VAULT_LEN: usize = 148 + ANN_MAX; // 1236

pub const SESSION_DISC: &[u8; 8] = b"VNPQSES1";
pub const MAX_PROVIDERS: usize = 4;
pub const SESSION_LEN: usize = 115 + 32 * MAX_PROVIDERS; // 243

pub const BATCH_DISC: &[u8; 8] = b"VNPQBAT1";
/// Payments per batch (one bit each in the paid bitmap).
pub const MAX_BATCH: usize = 256;
pub const BATCH_LEN: usize = 172;

mod off {
    // FalconKey
    pub const K_PKH: usize = 8;
    pub const K_HK: usize = 40;
    pub const K_H: usize = 104;
    // Vault
    pub const V_BUMP: usize = 8;
    pub const V_TBUMP: usize = 9;
    pub const V_ID: usize = 10;
    pub const V_MINT: usize = 42;
    pub const V_AUTH: usize = 74;
    pub const V_NONCE: usize = 106;
    pub const V_CREATOR: usize = 114;
    pub const V_ANNLEN: usize = 146;
    pub const V_ANN: usize = 148;
    // Session
    pub const S_BUMP: usize = 8;
    pub const S_REVOKED: usize = 9;
    pub const S_VAULT: usize = 10;
    pub const S_AGENT: usize = 42;
    pub const S_CAP: usize = 74;
    pub const S_WINDOW: usize = 82;
    pub const S_EXPIRY: usize = 90;
    pub const S_WSTART: usize = 98;
    pub const S_SPENT: usize = 106;
    pub const S_N: usize = 114;
    pub const S_PROV: usize = 115;
    // Batch
    pub const B_BUMP: usize = 8;
    pub const B_TBUMP: usize = 9;
    pub const B_SEQ: usize = 10;
    pub const B_ID: usize = 42;
    pub const B_ROOT: usize = 50;
    pub const B_N: usize = 82;
    pub const B_TOTAL: usize = 84;
    pub const B_MINT: usize = 92;
    pub const B_PAID: usize = 124;
    pub const B_PAIDTOTAL: usize = 156;
    pub const B_COUNT: usize = 164;
}

// ---------------------------------------------------------------- errors

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PqError {
    BadInstruction = 0x5100,
    BadKey,
    BadAccount,
    AuthMismatch,
    BadFalconSignature,
    AnnouncementFull,
    NotCreator,
    SessionExpired,
    SessionRevoked,
    OverCap,
    ProviderNotAllowed,
    BadRules,
    WrongMint,
    BadMerkleProof,
    AlreadyPaid,
    BatchOverdrawn,
}

impl From<PqError> for ProgramError {
    fn from(e: PqError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

// ---------------------------------------------------------------- digests

pub fn pk_hash(pk: &[u8]) -> [u8; 32] {
    hashv(&[pk]).to_bytes()
}

pub fn auth_commitment(salt: &[u8; 32], pk_hash: &[u8; 32]) -> [u8; 32] {
    hashv(&[b"vineland/pq/auth/v1", salt, pk_hash]).to_bytes()
}

pub fn spend_message(program: &Pubkey, vault: &Pubkey, nonce: u64, dest: &Pubkey, amount: u64) -> [u8; 32] {
    hashv(&[
        b"vineland/pq/spend/v1",
        program.as_ref(),
        vault.as_ref(),
        &nonce.to_le_bytes(),
        dest.as_ref(),
        &amount.to_le_bytes(),
    ])
    .to_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn grant_message(
    program: &Pubkey,
    vault: &Pubkey,
    nonce: u64,
    agent: &Pubkey,
    cap: u64,
    window: i64,
    expiry: i64,
    providers: &[Pubkey],
) -> [u8; 32] {
    let mut flat = alloc::vec::Vec::with_capacity(32 * providers.len());
    for p in providers {
        flat.extend_from_slice(p.as_ref());
    }
    hashv(&[
        b"vineland/pq/grant/v1",
        program.as_ref(),
        vault.as_ref(),
        &nonce.to_le_bytes(),
        agent.as_ref(),
        &cap.to_le_bytes(),
        &window.to_le_bytes(),
        &expiry.to_le_bytes(),
        &[providers.len() as u8],
        &flat,
    ])
    .to_bytes()
}

pub fn revoke_message(program: &Pubkey, vault: &Pubkey, nonce: u64, session: &Pubkey) -> [u8; 32] {
    hashv(&[b"vineland/pq/revoke/v1", program.as_ref(), vault.as_ref(), &nonce.to_le_bytes(), session.as_ref()])
        .to_bytes()
}

/// What a sequencer Falcon-signs to open a batch on chain.
pub fn batch_message(program: &Pubkey, seq_pkh: &[u8; 32], batch_id: u64, root: &[u8; 32], n: u16, total: u64, mint: &Pubkey) -> [u8; 32] {
    hashv(&[
        b"vineland/pq/batch/v1",
        program.as_ref(),
        seq_pkh,
        &batch_id.to_le_bytes(),
        root,
        &n.to_le_bytes(),
        &total.to_le_bytes(),
        mint.as_ref(),
    ])
    .to_bytes()
}

/// A batch payment leaf: (position, destination token account, amount).
pub fn batch_leaf(index: u16, dest: &Pubkey, amount: u64) -> [u8; 32] {
    hashv(&[b"vineland/pq/batch-leaf/v1", &index.to_le_bytes(), dest.as_ref(), &amount.to_le_bytes()]).to_bytes()
}

pub fn batch_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    hashv(&[b"vineland/pq/batch-node/v1", l, r]).to_bytes()
}

/// Walk a Merkle path (siblings bottom-up, `index` bits pick the side).
pub fn batch_root_from_path(leaf: [u8; 32], index: u16, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut h = leaf;
    for (lvl, s) in siblings.iter().enumerate() {
        h = if (index >> lvl) & 1 == 0 { batch_node(&h, s) } else { batch_node(s, &h) };
    }
    h
}

// ---------------------------------------------------------------- PDAs

pub fn key_pda(program: &Pubkey, pk_hash: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"fkey", pk_hash], program)
}
pub fn vault_pda(program: &Pubkey, vault_id: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"vault", vault_id], program)
}
pub fn tokens_pda(program: &Pubkey, vault: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"tokens", vault.as_ref()], program)
}
pub fn session_pda(program: &Pubkey, vault: &Pubkey, agent: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"session", vault.as_ref(), agent.as_ref()], program)
}

pub fn batch_pda(program: &Pubkey, seq_pkh: &[u8; 32], batch_id: u64) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"batch", seq_pkh, &batch_id.to_le_bytes()], program)
}
pub fn batch_tokens_pda(program: &Pubkey, batch: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"btokens", batch.as_ref()], program)
}

// ---------------------------------------------------------------- helpers

fn rd<const L: usize>(d: &[u8], o: usize) -> [u8; L] {
    d[o..o + L].try_into().unwrap()
}
fn rd_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(rd(d, o))
}
fn rd_i64(d: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(rd(d, o))
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        if self.0.len() < n {
            return Err(PqError::BadInstruction.into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const L: usize>(&mut self) -> Result<[u8; L], ProgramError> {
        Ok(self.take(L)?.try_into().unwrap())
    }
    fn u64(&mut self) -> Result<u64, ProgramError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn i64(&mut self) -> Result<i64, ProgramError> {
        Ok(i64::from_le_bytes(self.arr()?))
    }
    fn done(&self) -> ProgramResult {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(PqError::BadInstruction.into())
        }
    }
}

/// Create a PDA account even if someone pre-funded its address.
fn create_pda<'a>(
    payer: &AccountInfo<'a>,
    target: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    owner: &Pubkey,
    space: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    let rent = Rent::get()?.minimum_balance(space);
    if target.lamports() == 0 {
        invoke_signed(
            &system_instruction::create_account(payer.key, target.key, rent, space as u64, owner),
            &[payer.clone(), target.clone(), system.clone()],
            &[seeds],
        )
    } else {
        if target.owner != &system_program::ID || target.data_len() != 0 {
            return Err(ProgramError::AccountAlreadyInitialized);
        }
        let need = rent.saturating_sub(target.lamports());
        if need > 0 {
            invoke(
                &system_instruction::transfer(payer.key, target.key, need),
                &[payer.clone(), target.clone(), system.clone()],
            )?;
        }
        invoke_signed(&system_instruction::allocate(target.key, space as u64), &[target.clone(), system.clone()], &[seeds])?;
        invoke_signed(&system_instruction::assign(target.key, owner), &[target.clone(), system.clone()], &[seeds])
    }
}

fn check_owned(acc: &AccountInfo, program: &Pubkey, disc: &[u8; 8], len: usize) -> ProgramResult {
    if acc.owner != program {
        return Err(PqError::BadAccount.into());
    }
    let d = acc.try_borrow_data()?;
    if d.len() != len || &d[..8] != disc {
        return Err(PqError::BadAccount.into());
    }
    Ok(())
}

/// Check that `fkey` is a registered Falcon key whose commitment under `salt`
/// is the vault's `auth`, then verify `sig` over `msg` with it.
fn falcon_authorise(
    program: &Pubkey,
    vault_data: &[u8],
    fkey: &AccountInfo,
    salt: &[u8; 32],
    msg32: &[u8; 32],
    sig: &[u8],
) -> ProgramResult {
    check_owned(fkey, program, KEY_DISC, KEY_LEN)?;
    let kd = fkey.try_borrow_data()?;
    let pkh: [u8; 32] = rd(&kd, off::K_PKH);
    if auth_commitment(salt, &pkh) != rd::<32>(vault_data, off::V_AUTH) {
        return Err(PqError::AuthMismatch.into());
    }
    let hk: [u8; 64] = rd(&kd, off::K_HK);
    let h: alloc::vec::Vec<u16> =
        kd[off::K_H..off::K_H + 2 * falcon::N].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    if !falcon::verify(&h, &hk, msg32, sig) {
        return Err(PqError::BadFalconSignature.into());
    }
    Ok(())
}

fn bump_nonce(vault_data: &mut [u8]) -> u64 {
    let n = rd_u64(vault_data, off::V_NONCE);
    vault_data[off::V_NONCE..off::V_NONCE + 8].copy_from_slice(&(n + 1).to_le_bytes());
    n
}

fn transfer_from_vault<'a>(
    program: &Pubkey,
    vault: &AccountInfo<'a>,
    vault_data: &[u8],
    tokens: &AccountInfo<'a>,
    dest: &AccountInfo<'a>,
    token_program: &AccountInfo<'a>,
    amount: u64,
) -> ProgramResult {
    if token_program.key != &spl_token::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let tb = [vault_data[off::V_TBUMP]];
    let expect = Pubkey::create_program_address(&[b"tokens", vault.key.as_ref(), &tb], program)?;
    if &expect != tokens.key {
        return Err(PqError::BadAccount.into());
    }
    let id: [u8; 32] = rd(vault_data, off::V_ID);
    let vb = [vault_data[off::V_BUMP]];
    invoke_signed(
        &spl_token::instruction::transfer(&spl_token::ID, tokens.key, dest.key, vault.key, &[], amount)?,
        &[tokens.clone(), dest.clone(), vault.clone(), token_program.clone()],
        &[&[b"vault", &id, &vb]],
    )
}

// ---------------------------------------------------------------- dispatch

pub mod ix {
    pub const REGISTER_KEY: u8 = 0;
    pub const OPEN_VAULT: u8 = 1;
    pub const ANNOUNCE: u8 = 2;
    pub const SPEND: u8 = 3;
    pub const GRANT_SESSION: u8 = 4;
    pub const SESSION_SPEND: u8 = 5;
    pub const REVOKE_SESSION: u8 = 6;
    pub const OPEN_BATCH: u8 = 7;
    pub const SETTLE_BATCH: u8 = 8;
}

pub fn process_instruction(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(PqError::BadInstruction)?;
    let mut r = Reader(rest);
    match tag {
        ix::REGISTER_KEY => register_key(program, accounts, &mut r),
        ix::OPEN_VAULT => open_vault(program, accounts, &mut r),
        ix::ANNOUNCE => announce(program, accounts, r.0),
        ix::SPEND => spend(program, accounts, &mut r),
        ix::GRANT_SESSION => grant_session(program, accounts, &mut r),
        ix::SESSION_SPEND => session_spend(program, accounts, &mut r),
        ix::REVOKE_SESSION => revoke_session(program, accounts, &mut r),
        ix::OPEN_BATCH => open_batch(program, accounts, &mut r),
        ix::SETTLE_BATCH => settle_batch(program, accounts, &mut r),
        _ => Err(PqError::BadInstruction.into()),
    }
}

/// Decode a Falcon-512 key once and store h + hashed key under PDA(pk hash).
fn register_key(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let fkey = next_account_info(it)?;
    let system = next_account_info(it)?;
    let pk = r.take(falcon::PK_LEN)?;
    r.done()?;
    let k = falcon::decode_key(pk).ok_or(PqError::BadKey)?;
    let pkh = pk_hash(pk);
    let (addr, bump) = key_pda(program, &pkh);
    if &addr != fkey.key {
        return Err(PqError::BadAccount.into());
    }
    create_pda(payer, fkey, system, program, KEY_LEN, &[b"fkey", &pkh, &[bump]])?;
    let mut d = fkey.try_borrow_mut_data()?;
    d[..8].copy_from_slice(KEY_DISC);
    d[off::K_PKH..off::K_PKH + 32].copy_from_slice(&pkh);
    d[off::K_HK..off::K_HK + 64].copy_from_slice(&k.hashed_key);
    for (i, c) in k.h.iter().enumerate() {
        d[off::K_H + 2 * i..off::K_H + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    msg!("falcon key registered");
    Ok(())
}

/// Open a vault: PDA ["vault", vault_id] and its token account PDA
/// ["tokens", vault] for `mint` (SPL Token only). The vault stores `auth`, a
/// commitment SHA256(salt ‖ pk_hash) to the Falcon key that may spend it, so
/// the key itself is not revealed until the first spend. Anyone may pay to
/// open one (the relayer does, for phones); opening moves no tokens.
fn open_vault(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let tokens = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let system = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let vault_id: [u8; 32] = r.arr()?;
    let auth: [u8; 32] = r.arr()?;
    let ann = r.0;
    if ann.len() > ANN_MAX {
        return Err(PqError::AnnouncementFull.into());
    }
    if token_program.key != &spl_token::ID || mint.owner != &spl_token::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (vaddr, vbump) = vault_pda(program, &vault_id);
    let (taddr, tbump) = tokens_pda(program, &vaddr);
    if &vaddr != vault.key || &taddr != tokens.key {
        return Err(PqError::BadAccount.into());
    }
    create_pda(payer, vault, system, program, VAULT_LEN, &[b"vault", &vault_id, &[vbump]])?;
    create_pda(payer, tokens, system, &spl_token::ID, spl_token::state::Account::LEN, &[
        b"tokens",
        vault.key.as_ref(),
        &[tbump],
    ])?;
    invoke(
        &spl_token::instruction::initialize_account3(&spl_token::ID, tokens.key, mint.key, vault.key)?,
        &[tokens.clone(), mint.clone()],
    )?;
    let mut d = vault.try_borrow_mut_data()?;
    d[..8].copy_from_slice(VAULT_DISC);
    d[off::V_BUMP] = vbump;
    d[off::V_TBUMP] = tbump;
    d[off::V_ID..off::V_ID + 32].copy_from_slice(&vault_id);
    d[off::V_MINT..off::V_MINT + 32].copy_from_slice(mint.key.as_ref());
    d[off::V_AUTH..off::V_AUTH + 32].copy_from_slice(&auth);
    d[off::V_CREATOR..off::V_CREATOR + 32].copy_from_slice(payer.key.as_ref());
    d[off::V_ANNLEN..off::V_ANNLEN + 2].copy_from_slice(&(ann.len() as u16).to_le_bytes());
    d[off::V_ANN..off::V_ANN + ann.len()].copy_from_slice(ann);
    msg!("vault opened");
    Ok(())
}

/// Append the rest of the stealth announcement (an ML-KEM ciphertext does not
/// fit in the opening transaction). Only the vault's creator may write, and
/// only until the announcement holds a full ciphertext.
fn announce(program: &Pubkey, accounts: &[AccountInfo], bytes: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    let creator = next_account_info(it)?;
    let vault = next_account_info(it)?;
    check_owned(vault, program, VAULT_DISC, VAULT_LEN)?;
    let mut d = vault.try_borrow_mut_data()?;
    if !creator.is_signer || creator.key.as_ref() != &d[off::V_CREATOR..off::V_CREATOR + 32] {
        return Err(PqError::NotCreator.into());
    }
    let len = u16::from_le_bytes(rd(&d, off::V_ANNLEN)) as usize;
    if len + bytes.len() > ANN_MAX {
        return Err(PqError::AnnouncementFull.into());
    }
    d[off::V_ANN + len..off::V_ANN + len + bytes.len()].copy_from_slice(bytes);
    d[off::V_ANNLEN..off::V_ANNLEN + 2].copy_from_slice(&((len + bytes.len()) as u16).to_le_bytes());
    Ok(())
}

/// Spend from a vault on a Falcon-512 signature over
/// `spend_message(program, vault, nonce, dest, amount)`. The key account must
/// match the vault's `auth` commitment under `salt`; the nonce is bumped before
/// the transfer, so a signature is good for exactly one spend. No ed25519
/// signer is needed: whoever relays the transaction cannot change `dest` or
/// `amount` without breaking the signature.
fn spend(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let tokens = next_account_info(it)?;
    let fkey = next_account_info(it)?;
    let dest = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let amount = r.u64()?;
    let salt: [u8; 32] = r.arr()?;
    let sig = r.take(falcon::SIG_LEN)?;
    r.done()?;
    check_owned(vault, program, VAULT_DISC, VAULT_LEN)?;
    let mut vd = vault.try_borrow_mut_data()?;
    let nonce = rd_u64(&vd, off::V_NONCE);
    let m = spend_message(program, vault.key, nonce, dest.key, amount);
    falcon_authorise(program, &vd, fkey, &salt, &m, sig)?;
    bump_nonce(&mut vd);
    let snapshot: alloc::vec::Vec<u8> = vd[..off::V_ANN].to_vec();
    drop(vd);
    transfer_from_vault(program, vault, &snapshot, tokens, dest, token_program, amount)?;
    msg!("falcon-authorised spend {} (nonce {})", amount, nonce);
    Ok(())
}

/// File an agent's allowance: the vault's Falcon key signs
/// `grant_message` over the agent's ed25519 key, a cap per rolling window, the
/// window length, an expiry and 1..=MAX_PROVIDERS allowed provider wallets.
/// The session PDA is ["session", vault, agent]; a later grant for the same
/// agent (a fresh nonce, a fresh signature) replaces the rules and resets the
/// window. Refused: no providers, zero cap, non-positive window, past expiry.
fn grant_session(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let fkey = next_account_info(it)?;
    let session = next_account_info(it)?;
    let system = next_account_info(it)?;
    let salt: [u8; 32] = r.arr()?;
    let agent = Pubkey::new_from_array(r.arr()?);
    let cap = r.u64()?;
    let window = r.i64()?;
    let expiry = r.i64()?;
    let n = r.arr::<1>()?[0] as usize;
    if n == 0 || n > MAX_PROVIDERS || cap == 0 || window <= 0 {
        return Err(PqError::BadRules.into());
    }
    let mut providers = alloc::vec::Vec::with_capacity(n);
    for _ in 0..n {
        providers.push(Pubkey::new_from_array(r.arr()?));
    }
    let sig = r.take(falcon::SIG_LEN)?;
    r.done()?;
    let now = Clock::get()?.unix_timestamp;
    if expiry <= now {
        return Err(PqError::BadRules.into());
    }
    check_owned(vault, program, VAULT_DISC, VAULT_LEN)?;
    let mut vd = vault.try_borrow_mut_data()?;
    let nonce = rd_u64(&vd, off::V_NONCE);
    let m = grant_message(program, vault.key, nonce, &agent, cap, window, expiry, &providers);
    falcon_authorise(program, &vd, fkey, &salt, &m, sig)?;
    bump_nonce(&mut vd);
    drop(vd);
    let (saddr, sbump) = session_pda(program, vault.key, &agent);
    if &saddr != session.key {
        return Err(PqError::BadAccount.into());
    }
    if session.owner == program {
        // re-grant: the Falcon signature over a fresh nonce replaces the rules
        check_owned(session, program, SESSION_DISC, SESSION_LEN)?;
    } else {
        create_pda(payer, session, system, program, SESSION_LEN, &[
            b"session",
            vault.key.as_ref(),
            agent.as_ref(),
            &[sbump],
        ])?;
    }
    let mut d = session.try_borrow_mut_data()?;
    d.fill(0);
    d[..8].copy_from_slice(SESSION_DISC);
    d[off::S_BUMP] = sbump;
    d[off::S_VAULT..off::S_VAULT + 32].copy_from_slice(vault.key.as_ref());
    d[off::S_AGENT..off::S_AGENT + 32].copy_from_slice(agent.as_ref());
    d[off::S_CAP..off::S_CAP + 8].copy_from_slice(&cap.to_le_bytes());
    d[off::S_WINDOW..off::S_WINDOW + 8].copy_from_slice(&window.to_le_bytes());
    d[off::S_EXPIRY..off::S_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
    d[off::S_WSTART..off::S_WSTART + 8].copy_from_slice(&now.to_le_bytes());
    d[off::S_N] = n as u8;
    for (i, p) in providers.iter().enumerate() {
        d[off::S_PROV + 32 * i..off::S_PROV + 32 * i + 32].copy_from_slice(p.as_ref());
    }
    msg!("session granted: cap {} per {}s, {} providers, expiry {}", cap, window, n, expiry);
    Ok(())
}

/// The agent pays on its own ed25519 signature, with no Falcon signature,
/// only inside the rules the owner signed: not revoked, before expiry, to a
/// token account of the vault's mint owned by an allowed provider, and with
/// this window's total at or under the cap (a new window starts once the
/// current one has elapsed). Every refusal is a distinct PqError.
fn session_spend(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let agent = next_account_info(it)?;
    let session = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let tokens = next_account_info(it)?;
    let dest = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let amount = r.u64()?;
    r.done()?;
    if !agent.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_owned(session, program, SESSION_DISC, SESSION_LEN)?;
    check_owned(vault, program, VAULT_DISC, VAULT_LEN)?;
    let vd = vault.try_borrow_data()?;
    let mut sd = session.try_borrow_mut_data()?;
    if &sd[off::S_VAULT..off::S_VAULT + 32] != vault.key.as_ref()
        || &sd[off::S_AGENT..off::S_AGENT + 32] != agent.key.as_ref()
    {
        return Err(PqError::BadAccount.into());
    }
    if sd[off::S_REVOKED] != 0 {
        return Err(PqError::SessionRevoked.into());
    }
    let now = Clock::get()?.unix_timestamp;
    if now >= rd_i64(&sd, off::S_EXPIRY) {
        return Err(PqError::SessionExpired.into());
    }
    // provider allowlist: the destination must be a token account of the
    // vault's mint owned by an allowlisted provider wallet
    if dest.owner != &spl_token::ID {
        return Err(PqError::ProviderNotAllowed.into());
    }
    let dacc = spl_token::state::Account::unpack(&dest.try_borrow_data()?)?;
    if dacc.mint.as_ref() != &vd[off::V_MINT..off::V_MINT + 32] {
        return Err(PqError::WrongMint.into());
    }
    let n = sd[off::S_N] as usize;
    let allowed = (0..n).any(|i| &sd[off::S_PROV + 32 * i..off::S_PROV + 32 * i + 32] == dacc.owner.as_ref());
    if !allowed {
        return Err(PqError::ProviderNotAllowed.into());
    }
    // rolling cap: a new window starts once the current one has elapsed
    let window = rd_i64(&sd, off::S_WINDOW);
    let mut wstart = rd_i64(&sd, off::S_WSTART);
    let mut spent = rd_u64(&sd, off::S_SPENT);
    if now >= wstart.saturating_add(window) {
        wstart = now;
        spent = 0;
    }
    let cap = rd_u64(&sd, off::S_CAP);
    let new_spent = spent.checked_add(amount).ok_or(PqError::OverCap)?;
    if new_spent > cap {
        msg!("refused: {} + {} > cap {} in this window", spent, amount, cap);
        return Err(PqError::OverCap.into());
    }
    sd[off::S_WSTART..off::S_WSTART + 8].copy_from_slice(&wstart.to_le_bytes());
    sd[off::S_SPENT..off::S_SPENT + 8].copy_from_slice(&new_spent.to_le_bytes());
    drop(sd);
    let snapshot: alloc::vec::Vec<u8> = vd[..off::V_ANN].to_vec();
    drop(vd);
    transfer_from_vault(program, vault, &snapshot, tokens, dest, token_program, amount)?;
    msg!("session spend {} ({} of {} used this window)", amount, new_spent, cap);
    Ok(())
}

/// Revoke an agent's allowance on a Falcon signature over
/// `revoke_message(program, vault, nonce, session)`. Takes effect in the same
/// slot: every later `session_spend` fails with SessionRevoked. The session
/// account stays (marked revoked); a new grant can reuse it.
fn revoke_session(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let fkey = next_account_info(it)?;
    let session = next_account_info(it)?;
    let salt: [u8; 32] = r.arr()?;
    let sig = r.take(falcon::SIG_LEN)?;
    r.done()?;
    check_owned(vault, program, VAULT_DISC, VAULT_LEN)?;
    check_owned(session, program, SESSION_DISC, SESSION_LEN)?;
    let mut vd = vault.try_borrow_mut_data()?;
    let mut sd = session.try_borrow_mut_data()?;
    if &sd[off::S_VAULT..off::S_VAULT + 32] != vault.key.as_ref() {
        return Err(PqError::BadAccount.into());
    }
    let nonce = rd_u64(&vd, off::V_NONCE);
    let m = revoke_message(program, vault.key, nonce, session.key);
    falcon_authorise(program, &vd, fkey, &salt, &m, sig)?;
    bump_nonce(&mut vd);
    sd[off::S_REVOKED] = 1;
    msg!("session revoked");
    Ok(())
}

/// A Route A batch: the sequencer Falcon-signs the Merkle root of the batch's
/// payments, verified here, and the batch gets an escrow token account. The
/// escrow is funded by ONE shielded-pool withdrawal whose STARK proof is
/// bound to the escrow address (pool `withdraw_relayed`), after the root is
/// fixed, so the proof pays exactly this list of payments.
fn open_batch(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?;
    let batch = next_account_info(it)?;
    let btokens = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let fkey = next_account_info(it)?;
    let system = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let batch_id = r.u64()?;
    let root: [u8; 32] = r.arr()?;
    let n = u16::from_le_bytes(r.arr()?);
    let total = r.u64()?;
    let sig = r.take(falcon::SIG_LEN)?;
    r.done()?;
    if n == 0 || n as usize > MAX_BATCH || total == 0 {
        return Err(PqError::BadRules.into());
    }
    if token_program.key != &spl_token::ID || mint.owner != &spl_token::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    check_owned(fkey, program, KEY_DISC, KEY_LEN)?;
    let (seq_pkh, hk, h) = {
        let kd = fkey.try_borrow_data()?;
        let h: alloc::vec::Vec<u16> =
            kd[off::K_H..off::K_H + 2 * falcon::N].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        (rd::<32>(&kd, off::K_PKH), rd::<64>(&kd, off::K_HK), h)
    };
    let m = batch_message(program, &seq_pkh, batch_id, &root, n, total, mint.key);
    if !falcon::verify(&h, &hk, &m, sig) {
        return Err(PqError::BadFalconSignature.into());
    }
    let (baddr, bbump) = batch_pda(program, &seq_pkh, batch_id);
    let (taddr, tbump) = batch_tokens_pda(program, &baddr);
    if &baddr != batch.key || &taddr != btokens.key {
        return Err(PqError::BadAccount.into());
    }
    let idb = batch_id.to_le_bytes();
    create_pda(payer, batch, system, program, BATCH_LEN, &[b"batch", &seq_pkh, &idb, &[bbump]])?;
    create_pda(payer, btokens, system, &spl_token::ID, spl_token::state::Account::LEN, &[b"btokens", batch.key.as_ref(), &[tbump]])?;
    invoke(
        &spl_token::instruction::initialize_account3(&spl_token::ID, btokens.key, mint.key, batch.key)?,
        &[btokens.clone(), mint.clone()],
    )?;
    let mut d = batch.try_borrow_mut_data()?;
    d[..8].copy_from_slice(BATCH_DISC);
    d[off::B_BUMP] = bbump;
    d[off::B_TBUMP] = tbump;
    d[off::B_SEQ..off::B_SEQ + 32].copy_from_slice(&seq_pkh);
    d[off::B_ID..off::B_ID + 8].copy_from_slice(&idb);
    d[off::B_ROOT..off::B_ROOT + 32].copy_from_slice(&root);
    d[off::B_N..off::B_N + 2].copy_from_slice(&n.to_le_bytes());
    d[off::B_TOTAL..off::B_TOTAL + 8].copy_from_slice(&total.to_le_bytes());
    d[off::B_MINT..off::B_MINT + 32].copy_from_slice(mint.key.as_ref());
    msg!("batch {} opened: {} payments, total {}", batch_id, n, total);
    Ok(())
}

/// Pay batch entries out of the escrow. Permissionless: each entry carries
/// its Merkle path to the sequencer-signed root; a bitmap stops double pays.
/// Data: count u8, then per entry: index u16, amount u64, depth u8, siblings.
/// Accounts: batch, escrow, token program, then one destination per entry.
fn settle_batch(program: &Pubkey, accounts: &[AccountInfo], r: &mut Reader) -> ProgramResult {
    let batch = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let btokens = accounts.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
    let token_program = accounts.get(2).ok_or(ProgramError::NotEnoughAccountKeys)?;
    if token_program.key != &spl_token::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    check_owned(batch, program, BATCH_DISC, BATCH_LEN)?;
    let count = r.arr::<1>()?[0] as usize;
    if accounts.len() != 3 + count {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (seq_pkh, idb, bbump, tbump, root, n, total) = {
        let d = batch.try_borrow_data()?;
        (
            rd::<32>(&d, off::B_SEQ),
            rd::<8>(&d, off::B_ID),
            d[off::B_BUMP],
            d[off::B_TBUMP],
            rd::<32>(&d, off::B_ROOT),
            u16::from_le_bytes(rd(&d, off::B_N)),
            rd_u64(&d, off::B_TOTAL),
        )
    };
    let expect = Pubkey::create_program_address(&[b"btokens", batch.key.as_ref(), &[tbump]], program)?;
    if &expect != btokens.key {
        return Err(PqError::BadAccount.into());
    }
    for (k, dest) in accounts[3..].iter().enumerate() {
        let index = u16::from_le_bytes(r.arr()?);
        let amount = r.u64()?;
        let depth = r.arr::<1>()?[0] as usize;
        if depth > 8 || index >= n {
            return Err(PqError::BadMerkleProof.into());
        }
        let mut sib = alloc::vec::Vec::with_capacity(depth);
        for _ in 0..depth {
            sib.push(r.arr::<32>()?);
        }
        if batch_root_from_path(batch_leaf(index, dest.key, amount), index, &sib) != root {
            return Err(PqError::BadMerkleProof.into());
        }
        {
            let mut d = batch.try_borrow_mut_data()?;
            let (byte, bit) = (off::B_PAID + index as usize / 8, 1u8 << (index % 8));
            if d[byte] & bit != 0 {
                return Err(PqError::AlreadyPaid.into());
            }
            d[byte] |= bit;
            let paid = rd_u64(&d, off::B_PAIDTOTAL).checked_add(amount).ok_or(PqError::BatchOverdrawn)?;
            if paid > total {
                return Err(PqError::BatchOverdrawn.into());
            }
            d[off::B_PAIDTOTAL..off::B_PAIDTOTAL + 8].copy_from_slice(&paid.to_le_bytes());
            let c = rd_u64(&d, off::B_COUNT) + 1;
            d[off::B_COUNT..off::B_COUNT + 8].copy_from_slice(&c.to_le_bytes());
        }
        invoke_signed(
            &spl_token::instruction::transfer(&spl_token::ID, btokens.key, dest.key, batch.key, &[], amount)?,
            &[btokens.clone(), dest.clone(), batch.clone(), token_program.clone()],
            &[&[b"batch", &seq_pkh, &idb, &[bbump]]],
        )?;
        let _ = k;
    }
    r.done()?;
    msg!("batch settled {} entries", count);
    Ok(())
}
