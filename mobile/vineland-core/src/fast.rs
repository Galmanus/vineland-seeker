//! Fast: a Falcon-512 vault on `vineland-pq` (programs/vineland-pq). The
//! phone holds the signing key; the relayer opens the vault and submits
//! spends, so the public wallet never touches it. Every formula here mirrors
//! programs/vineland-pq/src/lib.rs (digests at :142-160, PDAs at :228-237)
//! and is proven against the program in the value-pool LiteSVM tests.

use crate::solana::{find_pda, Key};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, DomainContext, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use sha2::{Digest, Sha256};

/// FN-DSA context of every vineland-pq signature (programs/vineland-pq/src/falcon.rs:27).
pub const CONTEXT: &[u8] = b"vineland-pq/v1";
pub const PK_LEN: usize = 897;
pub const SIG_LEN: usize = 666;

/// The OS randomness, for key generation and signing nonces.
struct Os;

impl rand_core::RngCore for Os {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS randomness");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for Os {}

/// A fresh Falcon-512 key pair: (signing key, public key of PK_LEN bytes).
pub fn keygen() -> (Vec<u8>, Vec<u8>) {
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    kg.keygen(FN_DSA_LOGN_512, &mut Os, &mut sk, &mut pk);
    (sk, pk)
}

/// Falcon signature over the 32-byte message, context CONTEXT, raw hash id.
pub fn sign(sk: &[u8], m: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut k = SigningKeyStandard::decode(sk).ok_or("bad Falcon signing key")?;
    let mut sig = vec![0u8; signature_size(k.get_logn())];
    k.sign(&mut Os, &DomainContext(CONTEXT), &HASH_ID_RAW, m, &mut sig);
    Ok(sig)
}

pub fn verify(pk: &[u8], m: &[u8; 32], sig: &[u8]) -> bool {
    VerifyingKeyStandard::decode(pk).is_some_and(|vk| vk.verify(sig, &DomainContext(CONTEXT), &HASH_ID_RAW, m))
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn pk_hash(pk: &[u8]) -> [u8; 32] {
    sha(&[pk])
}

pub fn auth(salt: &[u8; 32], pk_hash: &[u8; 32]) -> [u8; 32] {
    sha(&[b"vineland/pq/auth/v1", salt, pk_hash])
}

pub fn spend_message(program: &Key, vault: &Key, nonce: u64, dest: &Key, amount: u64) -> [u8; 32] {
    sha(&[b"vineland/pq/spend/v1", program, vault, &nonce.to_le_bytes(), dest, &amount.to_le_bytes()])
}

/// What the owner Falcon-signs to let an agent spend: vineland-pq
/// `grant_message` (programs/vineland-pq/src/lib.rs), field for field.
#[allow(clippy::too_many_arguments)]
pub fn grant_message(program: &Key, vault: &Key, nonce: u64, agent: &Key, cap: u64, window: i64, expiry: i64, providers: &[Key]) -> [u8; 32] {
    let flat: Vec<u8> = providers.iter().flat_map(|p| p.iter().copied()).collect();
    sha(&[
        b"vineland/pq/grant/v1",
        program,
        vault,
        &nonce.to_le_bytes(),
        agent,
        &cap.to_le_bytes(),
        &window.to_le_bytes(),
        &expiry.to_le_bytes(),
        &[providers.len() as u8],
        &flat,
    ])
}

/// What the owner Falcon-signs to revoke an agent's session.
pub fn revoke_message(program: &Key, vault: &Key, nonce: u64, session: &Key) -> [u8; 32] {
    sha(&[b"vineland/pq/revoke/v1", program, vault, &nonce.to_le_bytes(), session])
}

pub fn session_pda(program: &Key, vault: &Key, agent: &Key) -> Key {
    find_pda(&[b"session", vault, agent], program).0
}

pub fn key_pda(program: &Key, pk_hash: &[u8; 32]) -> Key {
    find_pda(&[b"fkey", pk_hash], program).0
}

pub fn vault_pda(program: &Key, vault_id: &[u8; 32]) -> Key {
    find_pda(&[b"vault", vault_id], program).0
}

pub fn tokens_pda(program: &Key, vault: &Key) -> Key {
    find_pda(&[b"tokens", vault], program).0
}

/// The vault's spend nonce (offset 106, programs/vineland-pq/src/lib.rs:81)
/// and its token mint (offset 42), from the vault account's data.
pub fn parse_vault(d: &[u8]) -> Option<(u64, Key)> {
    if d.len() < 148 || &d[..8] != b"VNPQVLT1" {
        return None;
    }
    Some((u64::from_le_bytes(d[106..114].try_into().ok()?), d[42..74].try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_verifies_under_the_context() {
        let (sk, pk) = keygen();
        assert_eq!(pk.len(), PK_LEN);
        let m = spend_message(&[1; 32], &[2; 32], 0, &[3; 32], 1_000_000);
        let sig = sign(&sk, &m).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify(&pk, &m, &sig));
        let other = spend_message(&[1; 32], &[2; 32], 1, &[3; 32], 1_000_000);
        assert!(!verify(&pk, &other, &sig), "a signature is bound to its nonce");
        let (_, pk2) = keygen();
        assert!(!verify(&pk2, &m, &sig));
    }

    #[test]
    fn digests_bind_every_field() {
        let base = spend_message(&[1; 32], &[2; 32], 7, &[3; 32], 9);
        assert_ne!(base, spend_message(&[1; 32], &[2; 32], 7, &[3; 32], 10));
        assert_ne!(base, spend_message(&[1; 32], &[2; 32], 7, &[4; 32], 9));
        assert_ne!(base, spend_message(&[1; 32], &[5; 32], 7, &[3; 32], 9));
        assert_ne!(auth(&[0; 32], &[1; 32]), auth(&[1; 32], &[1; 32]));
    }
}
