//! The relayer's fee, bound into the proof.
//!
//! The crowd proofs are recipient-bound: the verifier seeds their transcript
//! with 32 bytes declared at INIT (`B_RECIPIENT`), so a proof made for other
//! bytes never finalizes. For a relayed withdrawal those 32 bytes are
//! [`relayed_binding`]`(recipient, relayer_token, relayer_fee)` instead of the
//! recipient alone, and the pool's `withdraw_relayed` recomputes the same hash
//! from its accounts and argument. So the fee and where it goes are public
//! inputs the chain verified: the relayer cannot raise the fee, send it
//! elsewhere, or change the recipient without a new proof, and only the note's
//! owner can make one. No circuit change was needed.

use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    system_program,
};

use crate::v2::{ix_data, nullifier_address, tree_address, vault_address, POOL_ID};

/// Domain of the binding; the pool program uses the same bytes.
pub const RELAYED_DOMAIN: &[u8] = b"vineland/relayed-payout/v1";

/// SHA-256(domain || recipient || relayer_token || fee as u64 LE), exactly as
/// `vineland_pool::relayed_binding` computes it on chain.
pub fn relayed_binding(recipient: &Pubkey, relayer_token: &Pubkey, relayer_fee: u64) -> Pubkey {
    use sha2::{Digest, Sha256};
    let h: [u8; 32] = Sha256::new()
        .chain_update(RELAYED_DOMAIN)
        .chain_update(recipient)
        .chain_update(relayer_token)
        .chain_update(relayer_fee.to_le_bytes())
        .finalize()
        .into();
    Pubkey::new_from_array(h)
}

/// The pool's `withdraw_relayed`: same accounts as `withdraw`, plus the
/// relayer's token account after the recipient.
#[allow(clippy::too_many_arguments)]
pub fn withdraw_relayed_ix(
    pool: &Pubkey,
    mint: &Pubkey,
    treasury: &Pubkey,
    buffer: &Pubkey,
    recipient: &Pubkey,
    relayer_token: &Pubkey,
    relayer: &Pubkey,
    nullifier: [u8; 32],
    relayer_fee: u64,
) -> Instruction {
    Instruction {
        program_id: POOL_ID,
        accounts: vec![
            AccountMeta::new(*pool, false),
            AccountMeta::new_readonly(tree_address(pool), false),
            AccountMeta::new_readonly(*buffer, false),
            AccountMeta::new(nullifier_address(pool, &nullifier), false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(vault_address(pool), false),
            AccountMeta::new(*recipient, false),
            AccountMeta::new(*relayer_token, false),
            AccountMeta::new(*treasury, false),
            AccountMeta::new(*relayer, true),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data: ix_data("withdraw_relayed", &[&nullifier, &relayer_fee.to_le_bytes()]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binding_commits_to_every_field() {
        let (r, t) = (Pubkey::new_unique(), Pubkey::new_unique());
        let b = relayed_binding(&r, &t, 5_000);
        assert_eq!(b, relayed_binding(&r, &t, 5_000));
        assert_ne!(b, relayed_binding(&r, &t, 5_001));
        assert_ne!(b, relayed_binding(&t, &r, 5_000));
        assert_ne!(b, relayed_binding(&r, &Pubkey::new_unique(), 5_000));
        assert_ne!(b, r);
    }

    #[test]
    fn known_answer() {
        // Python: hashlib.sha256(b"vineland/relayed-payout/v1" + bytes(32) + bytes([1])*32 + (7).to_bytes(8, "little")).hexdigest()
        let b = relayed_binding(&Pubkey::new_from_array([0; 32]), &Pubkey::new_from_array([1; 32]), 7);
        assert_eq!(hex::encode(b.to_bytes()), "b76c750b92ce8183c4203e2bbf7119d2e9f194d2862800626b6d3466109a3fd1");
    }
}
