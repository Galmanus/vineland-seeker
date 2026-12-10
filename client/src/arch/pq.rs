//! Post-quantum pieces on the client: FN-DSA (Falcon-512) signatures and
//! ML-KEM-768 one-time payment secrets.
//!
//! What is real here: key generation, signing and verification with the
//! `fn-dsa` crate (Falcon-512, FIPS 206 draft), and encapsulation and
//! decapsulation with RustCrypto's `ml-kem` (FIPS 203). Neither crate has an
//! independent audit, per their own READMEs.
//!
//! On chain, `programs/vineland-pq` verifies these Falcon signatures inside
//! the program (Solana has no Falcon syscall: SIMD-0416, renumbered
//! SIMD-0461, was closed unmerged) and holds ML-KEM stealth vaults that only
//! the recipient's Falcon key can spend; [`super::pq_vault`] is its client.
//!
//! A note derived only from a [`OneTimeSecret`] ([`OneTimeSecret::note`]) is
//! known to both payer and recipient; use a stealth vault (or
//! [`StealthKeys::payout_wallet`], which mixes in a seed only the recipient
//! holds) for value only the recipient may move.

use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    DecapsulationKey768, EncapsulationKey768, MlKem768,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use rand::RngCore;
use solana_sdk::{pubkey::Pubkey, signature::Keypair, signer::keypair::keypair_from_seed};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::{Note, M31_P};
use riverrun_m31::SECRET_LEN;

// ---- Falcon-512 -------------------------------------------------------------------

/// A Falcon-512 key pair (FN-DSA, logn = 9).
pub struct FalconKeypair {
    sign_key: Vec<u8>,
    pub public: FalconPublicKey,
}

impl Drop for FalconKeypair {
    fn drop(&mut self) {
        self.sign_key.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalconPublicKey(#[serde(with = "hex")] pub Vec<u8>);

/// Every Vineland signature is domain-separated by purpose, so a signature
/// over a session grant can never be replayed as a receipt and vice versa.
pub mod domain {
    pub const SESSION_GRANT: &[u8] = b"vineland/session-grant/v1";
    pub const SPEND_AUTH: &[u8] = b"vineland/spend-auth/v1";
}

impl FalconKeypair {
    pub fn generate() -> Self {
        let mut kg = KeyPairGeneratorStandard::default();
        let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sign_key, &mut vrfy_key);
        FalconKeypair { sign_key, public: FalconPublicKey(vrfy_key) }
    }

    /// Signing key and public key, for a service that keeps its key across
    /// restarts (the Route A sequencer). Store the bytes as a secret.
    pub fn to_bytes(&self) -> (Vec<u8>, Vec<u8>) {
        (self.sign_key.clone(), self.public.0.clone())
    }

    pub fn from_bytes(sign_key: &[u8], public: &[u8]) -> Option<Self> {
        SigningKeyStandard::decode(sign_key)?;
        VerifyingKeyStandard::decode(public)?;
        let k = FalconKeypair { sign_key: sign_key.to_vec(), public: FalconPublicKey(public.to_vec()) };
        let probe = k.sign(b"probe", b"probe");
        k.public.verify(b"probe", b"probe", &probe).then_some(k)
    }

    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut sk = SigningKeyStandard::decode(&self.sign_key).expect("own signing key decodes");
        let mut sig = vec![0u8; signature_size(sk.get_logn())];
        sk.sign(&mut OsRng, &DomainContext(domain), &HASH_ID_RAW, msg, &mut sig);
        sig
    }
}

impl FalconPublicKey {
    pub fn verify(&self, domain: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        match VerifyingKeyStandard::decode(&self.0) {
            Some(vk) => vk.verify(sig, &DomainContext(domain), &HASH_ID_RAW, msg),
            None => false,
        }
    }

    /// A 32-byte handle for maps and commitments.
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

// ---- ML-KEM-768 one-time secrets ("stealth" delivery) ----------------------------

/// What a recipient publishes once: an ML-KEM-768 encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthMetaAddress {
    #[serde(with = "hex")]
    pub ek: Vec<u8>,
}

/// What the recipient keeps.
pub struct StealthKeys {
    dk: DecapsulationKey768,
    /// Never leaves the recipient: what makes the payout wallet theirs alone.
    spend_seed: [u8; 32],
    pub meta: StealthMetaAddress,
}

impl Drop for StealthKeys {
    fn drop(&mut self) {
        self.spend_seed.zeroize();
    }
}

/// What the payer publishes (or hands over) with a payment: the ML-KEM
/// ciphertext and a one-byte view tag so the recipient can skip most
/// announcements without a full decapsulation check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    #[serde(with = "hex")]
    pub ct: Vec<u8>,
    pub view_tag: u8,
}

/// The 32-byte secret both payer and recipient derive for one payment.
///
/// Known to BOTH sides. Use it to deliver or derive a note's data to the
/// recipient privately; do not treat a note or wallet derived only from it as
/// spendable only by the recipient (the payer can derive it too).
#[derive(Clone)]
pub struct OneTimeSecret(pub [u8; 32]);

impl PartialEq for OneTimeSecret {
    /// Constant time: a secret comparison must not leak where it differs.
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for OneTimeSecret {}

impl core::fmt::Debug for OneTimeSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OneTimeSecret(<redacted>)")
    }
}

impl Drop for OneTimeSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StealthError {
    BadMetaAddress,
    BadCiphertext,
}

fn kdf(label: &[u8], ss: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vineland/stealth/v1/");
    h.update(label);
    h.update(ss);
    h.finalize().into()
}

impl StealthKeys {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut spend_seed = [0u8; 32];
        OsRng.fill_bytes(&mut spend_seed);
        StealthKeys { meta: StealthMetaAddress { ek: ek.to_bytes().to_vec() }, dk, spend_seed }
    }

    /// Scans one announcement: `None` if it is not for us (view tag or
    /// ciphertext mismatch).
    pub fn scan(&self, a: &Announcement) -> Option<OneTimeSecret> {
        let ss = self.dk.decapsulate_slice(&a.ct).ok()?;
        if kdf(b"view-tag", &ss)[0] != a.view_tag {
            return None;
        }
        Some(OneTimeSecret(kdf(b"secret", &ss)))
    }

    /// Decapsulate an on-chain announcement (a bare ML-KEM ciphertext, as a
    /// stealth vault stores it). ML-KEM's implicit rejection returns an
    /// unrelated secret for a ciphertext that is not ours, so the caller
    /// confirms ownership by re-deriving the vault address
    /// ([`crate::arch::pq_vault::StealthVault::from_secret`]).
    pub fn decapsulate(&self, ct: &[u8]) -> Option<OneTimeSecret> {
        let ss = self.dk.decapsulate_slice(ct).ok()?;
        Some(OneTimeSecret(kdf(b"secret", &ss)))
    }

    /// The one-time payout wallet for a payment found by [`StealthKeys::scan`].
    /// Derived from the shared secret AND this recipient's spend seed, so the
    /// payer, who knows only the shared secret, can neither derive its address
    /// nor sign for it. Distinct per payment.
    pub fn payout_wallet(&self, s: &OneTimeSecret) -> Keypair {
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&s.0);
        input[32..].copy_from_slice(&self.spend_seed);
        let mut seed = kdf(b"wallet", &input);
        input.zeroize();
        let kp = keypair_from_seed(&seed).expect("a 32-byte seed is always accepted");
        seed.zeroize();
        kp
    }
}

/// Payer side: a fresh one-time secret for `to`, and the announcement that
/// lets the recipient find it.
pub fn send_to(to: &StealthMetaAddress) -> Result<(Announcement, OneTimeSecret), StealthError> {
    let key = <&[u8; 1184]>::try_from(to.ek.as_slice()).map_err(|_| StealthError::BadMetaAddress)?;
    let ek = EncapsulationKey768::new(key.into()).map_err(|_| StealthError::BadMetaAddress)?;
    let (ct, ss) = ek.encapsulate();
    let a = Announcement { ct: ct.to_vec(), view_tag: kdf(b"view-tag", &ss)[0] };
    Ok((a, OneTimeSecret(kdf(b"secret", &ss))))
}

impl OneTimeSecret {
    /// A Vineland note secret (eight canonical M31 elements) for `pool`,
    /// expanded from this secret by rejection sampling.
    pub fn note(&self, pool: &Pubkey) -> Note {
        let mut out = [0u64; SECRET_LEN];
        let mut filled = 0;
        let mut counter = 0u32;
        while filled < SECRET_LEN {
            let block = Sha256::new()
                .chain_update(b"vineland/stealth/v1/note")
                .chain_update(self.0)
                .chain_update(pool.as_ref())
                .chain_update(counter.to_le_bytes())
                .finalize();
            for w in block.as_chunks::<4>().0 {
                let v = u32::from_le_bytes(*w) as u64 & M31_P;
                if v != M31_P && filled < SECRET_LEN {
                    out[filled] = v;
                    filled += 1;
                }
            }
            counter += 1;
        }
        Note { pool: pool.to_string(), secret: out }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signer::Signer;

    #[test]
    fn falcon_signs_and_verifies_with_domain_separation() {
        let k = FalconKeypair::generate();
        assert_eq!(k.public.0.len(), 897, "Falcon-512 public key");
        let sig = k.sign(domain::SESSION_GRANT, b"grant");
        assert_eq!(sig.len(), 666, "Falcon-512 signature");
        assert!(k.public.verify(domain::SESSION_GRANT, b"grant", &sig));
        assert!(!k.public.verify(domain::SPEND_AUTH, b"grant", &sig), "other domain");
        assert!(!k.public.verify(domain::SESSION_GRANT, b"grant!", &sig), "other message");
        let other = FalconKeypair::generate();
        assert!(!other.public.verify(domain::SESSION_GRANT, b"grant", &sig), "other key");
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!k.public.verify(domain::SESSION_GRANT, b"grant", &bad), "tampered");
    }

    #[test]
    fn ml_kem_one_time_secrets_reach_only_the_recipient() {
        let alice = StealthKeys::generate();
        let bob = StealthKeys::generate();
        assert_eq!(alice.meta.ek.len(), 1184, "ML-KEM-768 encapsulation key");
        let (a, payer_secret) = send_to(&alice.meta).unwrap();
        assert_eq!(a.ct.len(), 1088, "ML-KEM-768 ciphertext");
        assert_eq!(alice.scan(&a), Some(payer_secret.clone()));
        // Bob cannot recover it: ML-KEM's implicit rejection gives him an
        // unrelated key, which fails the view tag (1 in 256 passes) and then
        // never equals the payer's secret.
        assert_ne!(bob.scan(&a), Some(payer_secret.clone()));
        // two payments to the same recipient share nothing visible
        let (a2, s2) = send_to(&alice.meta).unwrap();
        assert_ne!(a.ct, a2.ct);
        assert_ne!(payer_secret, s2);
        let w1 = alice.payout_wallet(&payer_secret).pubkey();
        assert_eq!(alice.payout_wallet(&alice.scan(&a).unwrap()).pubkey(), w1, "the recipient re-derives it");
        assert_ne!(w1, alice.payout_wallet(&s2).pubkey(), "one wallet per payment");
        // the payer holds the same shared secret but not Alice's spend seed
        assert_ne!(bob.payout_wallet(&payer_secret).pubkey(), w1);
    }

    #[test]
    fn a_one_time_secret_derives_a_canonical_note_and_a_wallet_deterministically() {
        let s = OneTimeSecret([7; 32]);
        let pool = Pubkey::new_unique();
        let (n1, n2) = (s.note(&pool), s.note(&pool));
        assert_eq!(n1.secret, n2.secret);
        assert!(n1.secret.iter().all(|&v| v < M31_P));
        assert_ne!(s.note(&Pubkey::new_unique()).secret, n1.secret, "bound to the pool");
        assert_eq!(n1.commitment(), n2.commitment());
        assert_eq!(format!("{s:?}"), "OneTimeSecret(<redacted>)");
    }

    #[test]
    fn malformed_meta_addresses_are_refused() {
        assert_eq!(send_to(&StealthMetaAddress { ek: vec![0; 10] }).unwrap_err(), StealthError::BadMetaAddress);
    }
}
