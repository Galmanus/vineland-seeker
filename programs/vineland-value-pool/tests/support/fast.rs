//! Fast payments for the relayer: a Falcon-keyed vault of vineland-pq
//! (programs/vineland-pq) that the relayer opens and pays the fees for, so
//! the person's wallet never appears next to it. The relayer holds no key
//! that can move the vault's tokens: every spend carries a Falcon signature
//! made on the phone over (vault, nonce, destination, amount).

use crate::chain::Chain;
use crate::relay::{ata, ata_program, token_program};
use sha2::{Digest, Sha256};
use solana_sdk::{
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_program,
    transaction::Transaction,
};

pub const PQ_PROGRAM: Pubkey = solana_sdk::pubkey!("J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6");
pub const PK_LEN: usize = 897;
pub const SIG_LEN: usize = 666;
/// Falcon verify is ~490k CU (vineland-pq); the client uses 600k.
const FALCON_CU: u32 = 600_000;

pub fn pk_hash(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}
pub fn key_pda(pkh: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[b"fkey", pkh], &PQ_PROGRAM).0
}
pub fn vault_pda(vault_id: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[b"vault", vault_id], &PQ_PROGRAM).0
}
pub fn tokens_pda(vault: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"tokens", vault.as_ref()], &PQ_PROGRAM).0
}

/// Nonce and mint of a vault account (vineland-pq offsets 106 and 42).
pub fn parse_vault(d: &[u8]) -> Option<(u64, Pubkey)> {
    if d.len() < 148 || &d[..8] != b"VNPQVLT1" {
        return None;
    }
    Some((u64::from_le_bytes(d[106..114].try_into().ok()?), Pubkey::new_from_array(d[42..74].try_into().ok()?)))
}

/// SPL token account balance (amount at offset 64).
pub fn token_amount(d: &[u8]) -> Option<u64> {
    (d.len() >= 72).then(|| u64::from_le_bytes(d[64..72].try_into().unwrap()))
}

pub struct Opened {
    pub vault: Pubkey,
    pub tokens: Pubkey,
    pub fkey: Pubkey,
}

fn send(chain: &mut dyn Chain, payer: &Keypair, ixs: &[Instruction]) -> Result<(), String> {
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &[payer], chain.blockhash());
    chain.send(tx).map(|_| ()).map_err(|(e, logs)| format!("{e:?}: {}", logs.last().cloned().unwrap_or_default()))
}

/// Register the Falcon key (once per key) and open a vault for it, paid by
/// the relayer. `auth` is SHA256("vineland/pq/auth/v1" ‖ salt ‖ pk_hash),
/// computed on the phone: the relayer never sees the salt until a spend.
pub fn open(chain: &mut dyn Chain, payer: &Keypair, pk: &[u8], vault_id: &[u8; 32], auth: &[u8; 32], mint: &Pubkey) -> Result<Opened, String> {
    if pk.len() != PK_LEN {
        return Err("pk: not a Falcon-512 public key".into());
    }
    let fkey = key_pda(&pk_hash(pk));
    let vault = vault_pda(vault_id);
    let tokens = tokens_pda(&vault);
    if chain.account(&vault).is_some() {
        return Err("this vault is already open".into());
    }
    if chain.account(&fkey).is_none() {
        let mut data = vec![0u8];
        data.extend_from_slice(pk);
        let ix = Instruction::new_with_bytes(
            PQ_PROGRAM,
            &data,
            vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(fkey, false), AccountMeta::new_readonly(system_program::ID, false)],
        );
        send(chain, payer, &[ComputeBudgetInstruction::set_compute_unit_limit(400_000), ix])?;
    }
    let mut data = vec![1u8];
    data.extend_from_slice(vault_id);
    data.extend_from_slice(auth);
    let ix = Instruction::new_with_bytes(
        PQ_PROGRAM,
        &data,
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(vault, false),
            AccountMeta::new(tokens, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new_readonly(token_program(), false),
        ],
    );
    send(chain, payer, &[ix])?;
    Ok(Opened { vault, tokens, fkey })
}

pub struct Spend {
    pub vault: Pubkey,
    pub pk_hash: [u8; 32],
    /// The merchant's wallet; the tokens go to its associated token account.
    pub to: Pubkey,
    pub amount: u64,
    pub salt: [u8; 32],
    pub sig: Vec<u8>,
}

/// Relay one Falcon-signed spend: create the merchant's token account if it
/// is missing and spend, in one transaction, so a bad signature costs the
/// relayer nothing but the refused simulation.
pub fn spend(chain: &mut dyn Chain, payer: &Keypair, s: &Spend) -> Result<String, String> {
    if s.sig.len() != SIG_LEN || s.amount == 0 {
        return Err("bad spend".into());
    }
    let v = chain.account(&s.vault).ok_or("no such vault")?;
    if v.owner != PQ_PROGRAM {
        return Err("no such vault".into());
    }
    let (_, mint) = parse_vault(&v.data).ok_or("no such vault")?;
    let tokens = tokens_pda(&s.vault);
    let have = chain.account(&tokens).and_then(|a| token_amount(&a.data)).unwrap_or(0);
    if have < s.amount {
        return Err(format!("the vault holds {have}, under {}", s.amount));
    }
    let dest = ata(&s.to, &mint);
    let me = payer.pubkey();
    let mut ixs = vec![ComputeBudgetInstruction::set_compute_unit_limit(FALCON_CU)];
    if chain.account(&dest).is_none() {
        ixs.push(Instruction {
            program_id: ata_program(),
            accounts: vec![
                AccountMeta::new(me, true),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(s.to, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(token_program(), false),
            ],
            data: vec![1],
        });
    }
    let mut data = vec![3u8];
    data.extend_from_slice(&s.amount.to_le_bytes());
    data.extend_from_slice(&s.salt);
    data.extend_from_slice(&s.sig);
    ixs.push(Instruction::new_with_bytes(
        PQ_PROGRAM,
        &data,
        vec![
            AccountMeta::new(s.vault, false),
            AccountMeta::new(tokens, false),
            AccountMeta::new_readonly(key_pda(&s.pk_hash), false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(token_program(), false),
        ],
    ));
    let tx = Transaction::new_signed_with_payer(&ixs, Some(&me), &[payer], chain.blockhash());
    let size = bincode::serialize(&tx).map_err(|e| e.to_string())?.len();
    if size > 1232 {
        return Err(format!("spend transaction is {size} B, over the packet limit"));
    }
    let sig = tx.signatures[0].to_string();
    chain.send(tx).map(|_| sig).map_err(|(e, logs)| format!("{e:?}: {}", logs.last().cloned().unwrap_or_default()))
}

// ---------------------------------------------------------------- agent allowance

/// vineland-pq caps one Falcon-signed grant at this many shops.
pub const MAX_PROVIDERS: usize = 4;
const SESSION_LEN: usize = 115 + 32 * MAX_PROVIDERS;

pub fn session_pda(vault: &Pubkey, agent: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"session", vault.as_ref(), agent.as_ref()], &PQ_PROGRAM).0
}

/// An agent's rules as the vault's owner signed them on the phone.
pub struct Grant {
    pub vault: Pubkey,
    pub pk_hash: [u8; 32],
    pub salt: [u8; 32],
    pub agent: Pubkey,
    /// Micro-USDC the agent may spend per window.
    pub cap: u64,
    pub window: i64,
    /// Unix seconds; the program refuses one already past.
    pub expiry: i64,
    pub providers: Vec<Pubkey>,
    pub sig: Vec<u8>,
}

/// A session as the program keeps it (vineland-pq session layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub revoked: bool,
    pub agent: Pubkey,
    pub cap: u64,
    pub window: i64,
    pub expiry: i64,
    pub window_start: i64,
    pub spent: u64,
    pub providers: Vec<Pubkey>,
}

pub fn parse_session(d: &[u8]) -> Option<Session> {
    if d.len() != SESSION_LEN || &d[..8] != b"VNPQSES1" {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let n = (d[114] as usize).min(MAX_PROVIDERS);
    Some(Session {
        revoked: d[9] != 0,
        agent: Pubkey::new_from_array(d[42..74].try_into().ok()?),
        cap: u(74),
        window: u(82) as i64,
        expiry: u(90) as i64,
        window_start: u(98) as i64,
        spent: u(106),
        providers: (0..n).map(|i| Pubkey::new_from_array(d[115 + 32 * i..147 + 32 * i].try_into().unwrap())).collect(),
    })
}

/// vineland-pq's custom errors in words a phone can show (PqError, 0x5100..).
fn pq_reason(e: String) -> String {
    for (code, words) in [
        (0x5103, "the Falcon signature doesn't match this vault"),
        (0x5104, "the Falcon signature is invalid (a stale nonce?)"),
        (0x5107, "the agent's allowance has expired"),
        (0x5108, "the agent's allowance was revoked"),
        (0x5109, "the agent is over its cap for this window"),
        (0x510a, "that shop is not allowed for this agent"),
        (0x510b, "the rules are invalid"),
    ] {
        if e.contains(&format!("Custom({code})")) {
            return format!("refused on chain: {words}");
        }
    }
    e
}

fn send_signed(chain: &mut dyn Chain, payer: &Keypair, extra: &[&Keypair], ixs: &[Instruction]) -> Result<String, String> {
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, chain.blockhash());
    let size = bincode::serialize(&tx).map_err(|e| e.to_string())?.len();
    if size > 1232 {
        return Err(format!("transaction is {size} B, over the packet limit"));
    }
    let sig = tx.signatures[0].to_string();
    chain.send(tx).map(|_| sig).map_err(|(e, logs)| pq_reason(format!("{e:?}: {}", logs.last().cloned().unwrap_or_default())))
}

fn check_vault(chain: &dyn Chain, vault: &Pubkey) -> Result<Pubkey, String> {
    let v = chain.account(vault).ok_or("no such vault")?;
    if v.owner != PQ_PROGRAM {
        return Err("no such vault".into());
    }
    Ok(parse_vault(&v.data).ok_or("no such vault")?.1)
}

/// File an agent's rules; the relayer pays the session account's rent.
pub fn grant(chain: &mut dyn Chain, payer: &Keypair, g: &Grant) -> Result<String, String> {
    if g.sig.len() != SIG_LEN || g.cap == 0 || g.window <= 0 || g.providers.is_empty() || g.providers.len() > MAX_PROVIDERS {
        return Err("bad grant".into());
    }
    check_vault(chain, &g.vault)?;
    let mut data = vec![4u8];
    data.extend_from_slice(&g.salt);
    data.extend_from_slice(g.agent.as_ref());
    data.extend_from_slice(&g.cap.to_le_bytes());
    data.extend_from_slice(&g.window.to_le_bytes());
    data.extend_from_slice(&g.expiry.to_le_bytes());
    data.push(g.providers.len() as u8);
    for p in &g.providers {
        data.extend_from_slice(p.as_ref());
    }
    data.extend_from_slice(&g.sig);
    let ix = Instruction::new_with_bytes(
        PQ_PROGRAM,
        &data,
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(g.vault, false),
            AccountMeta::new_readonly(key_pda(&g.pk_hash), false),
            AccountMeta::new(session_pda(&g.vault, &g.agent), false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
    );
    send_signed(chain, payer, &[], &[ComputeBudgetInstruction::set_compute_unit_limit(FALCON_CU), ix])
}

/// Revoke an agent on the owner's Falcon signature over (vault, nonce, session).
pub fn revoke(chain: &mut dyn Chain, payer: &Keypair, vault: &Pubkey, pk_hash: &[u8; 32], salt: &[u8; 32], agent: &Pubkey, sig: &[u8]) -> Result<String, String> {
    if sig.len() != SIG_LEN {
        return Err("bad revoke".into());
    }
    check_vault(chain, vault)?;
    let mut data = vec![6u8];
    data.extend_from_slice(salt);
    data.extend_from_slice(sig);
    let ix = Instruction::new_with_bytes(
        PQ_PROGRAM,
        &data,
        vec![AccountMeta::new(*vault, false), AccountMeta::new_readonly(key_pda(pk_hash), false), AccountMeta::new(session_pda(vault, agent), false)],
    );
    send_signed(chain, payer, &[], &[ComputeBudgetInstruction::set_compute_unit_limit(FALCON_CU), ix])
}

/// The agent pays [amount] to [shop]'s token account on its own key; the
/// relayer pays the fee and creates the shop's account if missing. The
/// program checks the rules; nothing here can widen them.
pub fn agent_pay(chain: &mut dyn Chain, payer: &Keypair, agent: &Keypair, vault: &Pubkey, shop: &Pubkey, amount: u64) -> Result<String, String> {
    if amount == 0 {
        return Err("bad amount".into());
    }
    let mint = check_vault(chain, vault)?;
    let dest = ata(shop, &mint);
    let me = payer.pubkey();
    let mut ixs = vec![];
    if chain.account(&dest).is_none() {
        ixs.push(Instruction {
            program_id: ata_program(),
            accounts: vec![
                AccountMeta::new(me, true),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(*shop, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(token_program(), false),
            ],
            data: vec![1],
        });
    }
    let mut data = vec![5u8];
    data.extend_from_slice(&amount.to_le_bytes());
    ixs.push(Instruction::new_with_bytes(
        PQ_PROGRAM,
        &data,
        vec![
            AccountMeta::new_readonly(agent.pubkey(), true),
            AccountMeta::new(session_pda(vault, &agent.pubkey()), false),
            AccountMeta::new_readonly(*vault, false),
            AccountMeta::new(tokens_pda(vault), false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(token_program(), false),
        ],
    ));
    send_signed(chain, payer, &[agent], &ixs)
}
