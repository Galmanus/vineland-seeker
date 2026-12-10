//! Falcon-512 (FN-DSA, logn = 9) signature verification that runs inside a
//! Solana program.
//!
//! There is no Falcon syscall or precompile on Solana: the SIMD proposals for
//! one (SIMD-0416 / SIMD-0461) are closed, so this is plain in-program code
//! built on `fn-dsa-comm` (the arithmetic and SHAKE256 of the reference
//! `fn-dsa` crate). The steps are exactly `fn_dsa_vrfy::verify_inner`, but
//! every polynomial lives on the heap: the reference verifier keeps ~4 KB of
//! arrays on the stack and an SBF frame is 4 KB.
//!
//! Key decoding (897-byte key -> h in internal form + the 64-byte hashed key)
//! is done once, when a key is registered, so a spend only pays for
//! hash-to-point, one NTT, one inverse NTT and the norm check.

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;
use fn_dsa_comm::{codec, mq, DomainContext, HASH_ID_RAW};

pub const LOGN: u32 = 9;
pub const N: usize = 1 << LOGN;
/// Encoded Falcon-512 verifying key.
pub const PK_LEN: usize = 897;
/// Falcon-512 signature: header byte, 40-byte nonce, compressed s2.
pub const SIG_LEN: usize = 666;
/// FN-DSA domain-separation context every Vineland signature uses.
pub const CONTEXT: &[u8] = b"vineland-pq/v1";

/// A decoded verifying key: h (internal representation) and SHAKE256(pk).
pub struct DecodedKey {
    pub h: Vec<u16>,
    pub hashed_key: [u8; 64],
}

pub fn decode_key(pk: &[u8]) -> Option<DecodedKey> {
    if pk.len() != PK_LEN || pk[0] != LOGN as u8 {
        return None;
    }
    let mut h = vec![0u16; N];
    codec::modq_decode(&pk[1..], &mut h)?;
    mq::mqpoly_ext_to_int(LOGN, &mut h);
    Some(DecodedKey { h, hashed_key: fn_dsa_comm::hashed_vrfykey_from_vrfykey(pk) })
}

/// Verify `sig` over the raw message `msg` (FN-DSA "pure" mode, context
/// `CONTEXT`). `h` is the decoded key in internal representation.
pub fn verify(h: &[u16], hashed_key: &[u8; 64], msg: &[u8], sig: &[u8]) -> bool {
    if h.len() != N || sig.len() != SIG_LEN || sig[0] != 0x30 + LOGN as u8 {
        return false;
    }
    let mu = fn_dsa_comm::compute_mu(hashed_key, &DomainContext(CONTEXT), &HASH_ID_RAW, msg);

    let mut s2 = vec![0i16; N];
    // comp_decode enforces the L-infinity bound on s2.
    if !codec::comp_decode(&sig[41..], &mut s2) {
        return false;
    }
    let norm2 = mq::signed_poly_sqnorm(LOGN, &s2);

    let mut t1 = vec![0u16; N];
    fn_dsa_comm::hash_to_point(&sig[1..41], &mu, &mut t1);
    mq::mqpoly_ext_to_int(LOGN, &mut t1);

    let mut t2 = vec![0u16; N];
    mq::mqpoly_signed_to_ext(LOGN, &s2, &mut t2);
    mq::mqpoly_ext_to_int(LOGN, &mut t2);
    mq::mqpoly_int_to_NTT(LOGN, &mut t2);

    // s1 = c - s2*h
    mq::mqpoly_mul_ntt(LOGN, &mut t2, h);
    mq::mqpoly_NTT_to_int(LOGN, &mut t2);
    mq::mqpoly_sub_int(LOGN, &mut t1, &t2);
    mq::mqpoly_int_to_ext(LOGN, &mut t1);

    let norm1 = mq::mqpoly_sqnorm_binf(LOGN, &t1);
    norm1 < norm2.wrapping_neg() && (norm1 + norm2) <= mq::SQBETA[LOGN as usize]
}

#[cfg(test)]
mod tests {
    use super::*;
    use fn_dsa::{
        signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
        SigningKeyStandard, VerifyingKey, VerifyingKey512, FN_DSA_LOGN_512,
    };

    fn keypair() -> (Vec<u8>, Vec<u8>) {
        let mut kg = KeyPairGeneratorStandard::default();
        let mut sk = vec![0u8; fn_dsa::sign_key_size(FN_DSA_LOGN_512)];
        let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        kg.keygen(FN_DSA_LOGN_512, &mut rand::rngs::OsRng, &mut sk, &mut vk);
        (sk, vk)
    }

    fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut s = SigningKeyStandard::decode(sk).unwrap();
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
        s.sign(&mut rand::rngs::OsRng, &DomainContext(CONTEXT), &HASH_ID_RAW, msg, &mut sig);
        sig
    }

    #[test]
    fn agrees_with_reference_verifier() {
        for i in 0..12u8 {
            let (sk, vk) = keypair();
            let msg = [i; 32];
            let sig = sign(&sk, &msg);
            let k = decode_key(&vk).unwrap();
            let refk = VerifyingKey512::decode(&vk).unwrap();
            assert!(refk.verify(&sig, &DomainContext(CONTEXT), &HASH_ID_RAW, &msg));
            assert!(verify(&k.h, &k.hashed_key, &msg, &sig));
            // wrong message, wrong context, flipped signature bits, other key
            assert!(!verify(&k.h, &k.hashed_key, &[i ^ 1; 32], &sig));
            for pos in [1usize, 20, 41, 200, 665] {
                let mut bad = sig.clone();
                bad[pos] ^= 0x04;
                assert_eq!(
                    verify(&k.h, &k.hashed_key, &msg, &bad),
                    refk.verify(&bad, &DomainContext(CONTEXT), &HASH_ID_RAW, &msg),
                    "pos {pos}"
                );
                assert!(!verify(&k.h, &k.hashed_key, &msg, &bad));
            }
            let (_, vk2) = keypair();
            let k2 = decode_key(&vk2).unwrap();
            assert!(!verify(&k2.h, &k2.hashed_key, &msg, &sig));
            let mut other_ctx = vec![0u8; SIG_LEN];
            let mut s = SigningKeyStandard::decode(&sk).unwrap();
            s.sign(&mut rand::rngs::OsRng, &DomainContext(b"other"), &HASH_ID_RAW, &msg, &mut other_ctx);
            assert!(!verify(&k.h, &k.hashed_key, &msg, &other_ctx));
        }
    }

    #[test]
    fn rejects_malformed_keys_and_sigs() {
        let (sk, vk) = keypair();
        assert!(decode_key(&vk[..896]).is_none());
        let mut bad = vk.clone();
        bad[0] = 10;
        assert!(decode_key(&bad).is_none());
        let k = decode_key(&vk).unwrap();
        let sig = sign(&sk, b"m");
        assert!(!verify(&k.h, &k.hashed_key, b"m", &sig[..665]));
        let mut hdr = sig.clone();
        hdr[0] = 0x3a;
        assert!(!verify(&k.h, &k.hashed_key, b"m", &hdr));
    }
}
