//! Client for the on-chain `vineland-pq` program (programs/vineland-pq):
//! Falcon-512 vaults verified in-program, ML-KEM stealth vaults and
//! Falcon-granted agent sessions. Builds the instructions, the messages the
//! program expects to be signed, and reads the accounts back.

use sha2::{Digest, Sha256};
use solana_sdk::{
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    system_program,
};
use vineland_pq::{falcon, ix, ANN_MAX, KEY_LEN, SESSION_LEN, VAULT_DISC, VAULT_LEN};

use super::pq::{FalconKeypair, OneTimeSecret, StealthKeys, StealthMetaAddress};

pub use vineland_pq::{
    auth_commitment, grant_message, key_pda, pk_hash, revoke_message, session_pda, spend_message, tokens_pda,
    vault_pda, PqError, ID as PQ_PROGRAM_ID, MAX_PROVIDERS,
};

/// Compute budget for a transaction that runs one Falcon verification
/// (measured in LiteSVM, see tests/pq_vault.rs, with headroom).
pub const FALCON_TX_CU: u32 = 600_000;

/// Bytes of the ML-KEM ciphertext carried by OpenVault; the rest goes in one
/// Announce (an ML-KEM-768 ciphertext is 1088 bytes, more than fits next to
/// six accounts in a 1232-byte packet).
pub const OPEN_ANN_CHUNK: usize = 640;

fn sb(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

pub fn register_key_ix(payer: &Pubkey, pk: &[u8]) -> Instruction {
    let (fkey, _) = key_pda(&PQ_PROGRAM_ID, &pk_hash(pk));
    let mut data = vec![ix::REGISTER_KEY];
    data.extend_from_slice(pk);
    Instruction::new_with_bytes(
        PQ_PROGRAM_ID,
        &data,
        vec![AccountMeta::new(*payer, true), AccountMeta::new(fkey, false), AccountMeta::new_readonly(system_program::ID, false)],
    )
}

/// OpenVault (+ Announce if `announcement` is longer than one chunk).
pub fn open_vault_ixs(payer: &Pubkey, vault_id: &[u8; 32], auth: &[u8; 32], mint: &Pubkey, announcement: &[u8]) -> Vec<Vec<Instruction>> {
    assert!(announcement.len() <= ANN_MAX);
    let (vault, _) = vault_pda(&PQ_PROGRAM_ID, vault_id);
    let (tokens, _) = tokens_pda(&PQ_PROGRAM_ID, &vault);
    let first = announcement.len().min(OPEN_ANN_CHUNK);
    let mut data = vec![ix::OPEN_VAULT];
    data.extend_from_slice(vault_id);
    data.extend_from_slice(auth);
    data.extend_from_slice(&announcement[..first]);
    let open = Instruction::new_with_bytes(
        PQ_PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(vault, false),
            AccountMeta::new(tokens, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
    );
    let mut txs = vec![vec![open]];
    if announcement.len() > first {
        let mut data = vec![ix::ANNOUNCE];
        data.extend_from_slice(&announcement[first..]);
        txs.push(vec![Instruction::new_with_bytes(
            PQ_PROGRAM_ID,
            &data,
            vec![AccountMeta::new_readonly(*payer, true), AccountMeta::new(vault, false)],
        )]);
    }
    txs
}

pub fn spend_ix(vault: &Pubkey, fkey: &Pubkey, dest: &Pubkey, amount: u64, salt: &[u8; 32], sig: &[u8]) -> Vec<Instruction> {
    let (tokens, _) = tokens_pda(&PQ_PROGRAM_ID, vault);
    let mut data = vec![ix::SPEND];
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(salt);
    data.extend_from_slice(sig);
    vec![
        ComputeBudgetInstruction::set_compute_unit_limit(FALCON_TX_CU),
        Instruction::new_with_bytes(
            PQ_PROGRAM_ID,
            &data,
            vec![
                AccountMeta::new(*vault, false),
                AccountMeta::new(tokens, false),
                AccountMeta::new_readonly(*fkey, false),
                AccountMeta::new(*dest, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
        ),
    ]
}

/// The rules an owner grants an agent.
#[derive(Clone, Debug)]
pub struct SessionRules {
    pub agent: Pubkey,
    pub cap: u64,
    pub window_secs: i64,
    pub expiry: i64,
    pub providers: Vec<Pubkey>,
}

#[allow(clippy::too_many_arguments)]
pub fn grant_ix(payer: &Pubkey, vault: &Pubkey, fkey: &Pubkey, salt: &[u8; 32], rules: &SessionRules, sig: &[u8]) -> Vec<Instruction> {
    let (session, _) = session_pda(&PQ_PROGRAM_ID, vault, &rules.agent);
    let mut data = vec![ix::GRANT_SESSION];
    data.extend_from_slice(salt);
    data.extend_from_slice(rules.agent.as_ref());
    data.extend_from_slice(&rules.cap.to_le_bytes());
    data.extend_from_slice(&rules.window_secs.to_le_bytes());
    data.extend_from_slice(&rules.expiry.to_le_bytes());
    data.push(rules.providers.len() as u8);
    for p in &rules.providers {
        data.extend_from_slice(p.as_ref());
    }
    data.extend_from_slice(sig);
    vec![
        ComputeBudgetInstruction::set_compute_unit_limit(FALCON_TX_CU),
        Instruction::new_with_bytes(
            PQ_PROGRAM_ID,
            &data,
            vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(*vault, false),
                AccountMeta::new_readonly(*fkey, false),
                AccountMeta::new(session, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
        ),
    ]
}

pub fn session_spend_ix(agent: &Pubkey, vault: &Pubkey, dest: &Pubkey, amount: u64) -> Instruction {
    let (session, _) = session_pda(&PQ_PROGRAM_ID, vault, agent);
    let (tokens, _) = tokens_pda(&PQ_PROGRAM_ID, vault);
    let mut data = vec![ix::SESSION_SPEND];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction::new_with_bytes(
        PQ_PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new_readonly(*agent, true),
            AccountMeta::new(session, false),
            AccountMeta::new_readonly(*vault, false),
            AccountMeta::new(tokens, false),
            AccountMeta::new(*dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
    )
}

pub fn revoke_ix(vault: &Pubkey, fkey: &Pubkey, session: &Pubkey, salt: &[u8; 32], sig: &[u8]) -> Vec<Instruction> {
    let mut data = vec![ix::REVOKE_SESSION];
    data.extend_from_slice(salt);
    data.extend_from_slice(sig);
    vec![
        ComputeBudgetInstruction::set_compute_unit_limit(FALCON_TX_CU),
        Instruction::new_with_bytes(
            PQ_PROGRAM_ID,
            &data,
            vec![AccountMeta::new(*vault, false), AccountMeta::new_readonly(*fkey, false), AccountMeta::new(*session, false)],
        ),
    ]
}

// ---- reading accounts -------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub vault_id: [u8; 32],
    pub mint: Pubkey,
    pub auth: [u8; 32],
    pub nonce: u64,
    pub creator: Pubkey,
    pub announcement: Vec<u8>,
}

pub fn parse_vault(d: &[u8]) -> Option<VaultState> {
    if d.len() != VAULT_LEN || &d[..8] != VAULT_DISC {
        return None;
    }
    let len = u16::from_le_bytes([d[146], d[147]]) as usize;
    Some(VaultState {
        vault_id: d[10..42].try_into().ok()?,
        mint: Pubkey::new_from_array(d[42..74].try_into().ok()?),
        auth: d[74..106].try_into().ok()?,
        nonce: u64::from_le_bytes(d[106..114].try_into().ok()?),
        creator: Pubkey::new_from_array(d[114..146].try_into().ok()?),
        announcement: d[148..148 + len.min(ANN_MAX)].to_vec(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub revoked: bool,
    pub vault: Pubkey,
    pub agent: Pubkey,
    pub cap: u64,
    pub window_secs: i64,
    pub expiry: i64,
    pub window_start: i64,
    pub spent_in_window: u64,
    pub providers: Vec<Pubkey>,
}

pub fn parse_session(d: &[u8]) -> Option<SessionState> {
    if d.len() != SESSION_LEN || &d[..8] != vineland_pq::SESSION_DISC {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let n = d[114] as usize;
    Some(SessionState {
        revoked: d[9] != 0,
        vault: Pubkey::new_from_array(d[10..42].try_into().ok()?),
        agent: Pubkey::new_from_array(d[42..74].try_into().ok()?),
        cap: u(74),
        window_secs: u(82) as i64,
        expiry: u(90) as i64,
        window_start: u(98) as i64,
        spent_in_window: u(106),
        providers: (0..n.min(MAX_PROVIDERS)).map(|i| Pubkey::new_from_array(d[115 + 32 * i..147 + 32 * i].try_into().unwrap())).collect(),
    })
}

pub fn is_registered_key(d: &[u8]) -> bool {
    d.len() == KEY_LEN && &d[..8] == vineland_pq::KEY_DISC
}

// ---- owners -----------------------------------------------------------------------

/// Whoever controls a vault: a Falcon key and the vault's salt (zero for a
/// plain vault, derived from the ML-KEM secret for a stealth vault).
pub struct VaultOwner<'a> {
    pub falcon: &'a FalconKeypair,
    pub salt: [u8; 32],
}

impl VaultOwner<'_> {
    pub fn pk_hash(&self) -> [u8; 32] {
        pk_hash(&self.falcon.public.0)
    }
    pub fn fkey(&self) -> Pubkey {
        key_pda(&PQ_PROGRAM_ID, &self.pk_hash()).0
    }
    pub fn auth(&self) -> [u8; 32] {
        auth_commitment(&self.salt, &self.pk_hash())
    }
    fn sign(&self, m: &[u8; 32]) -> Vec<u8> {
        self.falcon.sign(falcon::CONTEXT, m)
    }
    /// Falcon-sign and build a spend. `nonce` is the vault's current nonce.
    pub fn spend(&self, vault: &Pubkey, nonce: u64, dest: &Pubkey, amount: u64) -> Vec<Instruction> {
        let sig = self.sign(&spend_message(&PQ_PROGRAM_ID, vault, nonce, dest, amount));
        spend_ix(vault, &self.fkey(), dest, amount, &self.salt, &sig)
    }
    pub fn grant(&self, payer: &Pubkey, vault: &Pubkey, nonce: u64, rules: &SessionRules) -> Vec<Instruction> {
        let m = grant_message(&PQ_PROGRAM_ID, vault, nonce, &rules.agent, rules.cap, rules.window_secs, rules.expiry, &rules.providers);
        grant_ix(payer, vault, &self.fkey(), &self.salt, rules, &self.sign(&m))
    }
    pub fn revoke(&self, vault: &Pubkey, nonce: u64, agent: &Pubkey) -> Vec<Instruction> {
        let (session, _) = session_pda(&PQ_PROGRAM_ID, vault, agent);
        let sig = self.sign(&revoke_message(&PQ_PROGRAM_ID, vault, nonce, &session));
        revoke_ix(vault, &self.fkey(), &session, &self.salt, &sig)
    }
}

// ---- stealth ----------------------------------------------------------------------

/// What a recipient publishes once: an ML-KEM-768 key to receive with and the
/// hash of the Falcon-512 key that will spend.
#[derive(Clone, Debug)]
pub struct PqMetaAddress {
    pub kem: StealthMetaAddress,
    pub falcon_pk_hash: [u8; 32],
}

/// One stealth vault: id and salt derived from the ML-KEM shared secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthVault {
    pub vault_id: [u8; 32],
    pub salt: [u8; 32],
}

impl StealthVault {
    pub fn from_secret(s: &OneTimeSecret) -> Self {
        let d = |label: &str| -> [u8; 32] { Sha256::new().chain_update(sb(label)).chain_update(s.0).finalize().into() };
        StealthVault { vault_id: d("vineland/pq/stealth/vault-id/v1"), salt: d("vineland/pq/stealth/salt/v1") }
    }
    pub fn address(&self) -> Pubkey {
        vault_pda(&PQ_PROGRAM_ID, &self.vault_id).0
    }
    pub fn tokens(&self) -> Pubkey {
        tokens_pda(&PQ_PROGRAM_ID, &self.address()).0
    }
}

/// Payer side. Returns the vault and the transactions that open it with the
/// ciphertext announced on chain; pay into `vault.tokens()` afterwards (any
/// SPL transfer, or a pool withdrawal whose proof is bound to it).
pub fn send_stealth(payer: &Pubkey, to: &PqMetaAddress, mint: &Pubkey) -> Result<(StealthVault, Vec<Vec<Instruction>>), super::pq::StealthError> {
    let (ann, secret) = super::pq::send_to(&to.kem)?;
    let v = StealthVault::from_secret(&secret);
    let auth = auth_commitment(&v.salt, &to.falcon_pk_hash);
    let txs = open_vault_ixs(payer, &v.vault_id, &auth, mint, &ann.ct);
    Ok((v, txs))
}

/// Recipient side: does this vault (address, data) belong to us?
pub fn scan_vault(keys: &StealthKeys, address: &Pubkey, data: &[u8]) -> Option<StealthVault> {
    let st = parse_vault(data)?;
    if st.announcement.len() != ANN_MAX {
        return None;
    }
    let v = StealthVault::from_secret(&keys.decapsulate(&st.announcement)?);
    (v.address() == *address).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recipient_finds_and_controls_a_stealth_vault() {
        let (alice_kem, alice_falcon) = (StealthKeys::generate(), FalconKeypair::generate());
        let bob_kem = StealthKeys::generate();
        let meta = PqMetaAddress { kem: alice_kem.meta.clone(), falcon_pk_hash: pk_hash(&alice_falcon.public.0) };
        let payer = Pubkey::new_unique();
        let (v, txs) = send_stealth(&payer, &meta, &Pubkey::new_unique()).unwrap();
        // rebuild the account data the program would hold
        let mut d = vec![0u8; VAULT_LEN];
        d[..8].copy_from_slice(VAULT_DISC);
        d[10..42].copy_from_slice(&v.vault_id);
        let open = &txs[0][0].data;
        let ann: Vec<u8> = [&open[65..], &txs[1][0].data[1..]].concat();
        assert_eq!(ann.len(), 1088);
        d[146..148].copy_from_slice(&(ann.len() as u16).to_le_bytes());
        d[148..].copy_from_slice(&ann);
        assert_eq!(scan_vault(&alice_kem, &v.address(), &d), Some(v.clone()));
        assert_eq!(scan_vault(&bob_kem, &v.address(), &d), None);
        // the auth committed on chain is Alice's Falcon key under the salt
        let auth: [u8; 32] = open[33..65].try_into().unwrap();
        assert_eq!(auth, VaultOwner { falcon: &alice_falcon, salt: v.salt }.auth());
        // two payments: unrelated vaults
        let (v2, _) = send_stealth(&payer, &meta, &Pubkey::new_unique()).unwrap();
        assert_ne!(v.vault_id, v2.vault_id);
    }
}
