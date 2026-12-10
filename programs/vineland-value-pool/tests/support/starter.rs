//! Starter funds for a judge's (or anyone's) empty devnet wallet: a little
//! SOL for fees and enough of the pool's USDC to Shield and pay Private once.
//! Devnet only. Once per wallet is read from the chain: a wallet that already
//! has a token account for the mint, or SOL of its own, gets nothing.

use crate::chain::Chain;
use crate::relay::{ata, ata_program, token_program};
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction, system_program,
    transaction::Transaction,
};

/// The associated token account of `owner`, created if missing (paid by `payer`).
pub fn create_ata_idempotent(payer: &Pubkey, owner: &Pubkey, mint: &Pubkey) -> Instruction {
    Instruction {
        program_id: ata_program(),
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(ata(owner, mint), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(system_program::id(), false),
            AccountMeta::new_readonly(token_program(), false),
        ],
        data: vec![1],
    }
}

/// Send `lamports` and `micro` of `mint` (6 decimals) from `payer` to `owner`,
/// unless `owner` already has SOL or a token account for `mint`. With
/// `fast = Some((vault, micro))`, also put `micro` into that vineland-pq
/// vault's token account if it is empty: in the same transaction, so the
/// vault is filled only on a wallet's one grant.
pub fn grant(chain: &mut dyn Chain, payer: &Keypair, owner: &Pubkey, mint: &Pubkey, lamports: u64, micro: u64, fast: Option<(Pubkey, u64)>) -> Result<(), String> {
    if owner == &payer.pubkey() || owner == &Pubkey::default() {
        return Err("not a wallet".into());
    }
    if chain.account(&ata(owner, mint)).is_some() {
        return Err("this wallet already holds USDC; starter funds are for empty wallets".into());
    }
    if chain.account(owner).map(|a| a.lamports).unwrap_or(0) > 0 {
        return Err("this wallet already has SOL; starter funds are for empty wallets".into());
    }
    let vault_tokens = match fast {
        Some((vault, m)) if m > 0 => {
            let v = chain.account(&vault).filter(|a| a.owner == crate::fast::PQ_PROGRAM).ok_or("that isn't a Fast vault")?;
            let (_, vmint) = crate::fast::parse_vault(&v.data).ok_or("that isn't a Fast vault")?;
            if &vmint != mint {
                return Err("that Fast vault holds another token".into());
            }
            let tokens = crate::fast::tokens_pda(&vault);
            if chain.account(&tokens).and_then(|a| crate::fast::token_amount(&a.data)).ok_or("that isn't a Fast vault")? > 0 {
                return Err("that Fast vault already holds USDC; starter funds are for empty ones".into());
            }
            Some((tokens, m))
        }
        _ => None,
    };
    let src = ata(&payer.pubkey(), mint);
    let have = chain.account(&src).and_then(|a| crate::fast::token_amount(&a.data)).unwrap_or(0);
    if have < micro.saturating_add(vault_tokens.map(|v| v.1).unwrap_or(0)) {
        return Err("the relayer is out of starter USDC; try again later".into());
    }
    let mut ixs = vec![
        system_instruction::transfer(&payer.pubkey(), owner, lamports),
        create_ata_idempotent(&payer.pubkey(), owner, mint),
        spl_token::instruction::transfer_checked(&token_program(), &src, mint, &ata(owner, mint), &payer.pubkey(), &[], micro, 6)
            .map_err(|e| e.to_string())?,
    ];
    if let Some((tokens, m)) = vault_tokens {
        ixs.push(spl_token::instruction::transfer_checked(&token_program(), &src, mint, &tokens, &payer.pubkey(), &[], m, 6).map_err(|e| e.to_string())?);
    }
    let tx = Transaction::new_signed_with_payer(&ixs, Some(&payer.pubkey()), &[payer], chain.blockhash());
    chain.send(tx).map(|_| ()).map_err(|(e, logs)| format!("{e:?}: {}", logs.last().cloned().unwrap_or_default()))
}
