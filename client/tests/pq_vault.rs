//! The on-chain vineland-pq program (built from programs/vineland-pq) under
//! LiteSVM: Falcon-512 verified inside the program gating a vault, ML-KEM
//! stealth vaults only the recipient can spend, and agent sessions whose
//! rules (cap per window, provider allowlist, expiry, revocation) the program
//! enforces. Nothing is mocked: real Falcon signatures, real ML-KEM, the real
//! SPL Token program.
//!
//!   (cd programs/vineland-pq && cargo-build-sbf --arch v0)
//!   cargo test --release --test pq_vault -- --nocapture

use litesvm::LiteSVM;
use solana_sdk::{
    clock::Clock,
    instruction::{Instruction, InstructionError},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction,
    transaction::{Transaction, TransactionError},
};
use vineland_client::arch::pq::{FalconKeypair, StealthKeys};
use vineland_client::arch::pq_vault::*;

struct Chain(LiteSVM);

impl Chain {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let so = concat!(env!("CARGO_MANIFEST_DIR"), "/../programs/vineland-pq/target/deploy/vineland_pq.so");
        svm.add_program_from_file(PQ_PROGRAM_ID, so).expect("build programs/vineland-pq with cargo-build-sbf --arch v0");
        Chain(svm)
    }
    fn send(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, TransactionError> {
        let mut signers = vec![payer];
        signers.extend_from_slice(extra);
        self.0.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, self.0.latest_blockhash());
        let size = bincode::serialize(&tx).unwrap().len();
        assert!(size <= 1232, "transaction is {size} bytes, over the packet limit");
        self.0.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|f| {
            if std::env::var("PQ_LOGS").is_ok() {
                eprintln!("{:#?}", f.meta.logs);
            }
            f.err
        })
    }
    fn token(&self, k: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.0.get_account(k).unwrap().data).unwrap().amount
    }
    fn nonce(&self, vault: &Pubkey) -> u64 {
        parse_vault(&self.0.get_account(vault).unwrap().data).unwrap().nonce
    }
    fn set_time(&mut self, t: i64) {
        let mut c: Clock = self.0.get_sysvar();
        c.unix_timestamp = t;
        self.0.set_sysvar(&c);
    }
    fn mint(&mut self, payer: &Keypair) -> Pubkey {
        let m = Keypair::new();
        let rent = self.0.minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN);
        self.send(
            &[
                system_instruction::create_account(&payer.pubkey(), &m.pubkey(), rent, spl_token::state::Mint::LEN as u64, &spl_token::ID),
                spl_token::instruction::initialize_mint2(&spl_token::ID, &m.pubkey(), &payer.pubkey(), None, 6).unwrap(),
            ],
            payer,
            &[&m],
        )
        .unwrap();
        m.pubkey()
    }
    fn token_account(&mut self, payer: &Keypair, mint: &Pubkey, owner: &Pubkey) -> Pubkey {
        let a = Keypair::new();
        let rent = self.0.minimum_balance_for_rent_exemption(spl_token::state::Account::LEN);
        self.send(
            &[
                system_instruction::create_account(&payer.pubkey(), &a.pubkey(), rent, spl_token::state::Account::LEN as u64, &spl_token::ID),
                spl_token::instruction::initialize_account3(&spl_token::ID, &a.pubkey(), mint, owner).unwrap(),
            ],
            payer,
            &[&a],
        )
        .unwrap();
        a.pubkey()
    }
    fn mint_to(&mut self, payer: &Keypair, mint: &Pubkey, to: &Pubkey, amount: u64) {
        self.send(&[spl_token::instruction::mint_to(&spl_token::ID, mint, to, &payer.pubkey(), &[], amount).unwrap()], payer, &[]).unwrap();
    }
}

fn custom(e: TransactionError) -> u32 {
    match e {
        TransactionError::InstructionError(_, InstructionError::Custom(c)) => c,
        other => panic!("expected a custom program error, got {other:?}"),
    }
}

fn setup() -> (Chain, Keypair, Pubkey) {
    let mut c = Chain::new();
    let payer = Keypair::new();
    c.0.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let mint = c.mint(&payer);
    (c, payer, mint)
}

#[test]
fn a_falcon_signature_verified_on_chain_is_the_only_way_to_spend_a_vault() {
    let (mut c, payer, mint) = setup();
    let owner_key = FalconKeypair::generate();
    let owner = VaultOwner { falcon: &owner_key, salt: [0; 32] };
    let cu_reg = c.send(&[register_key_ix(&payer.pubkey(), &owner_key.public.0)], &payer, &[]).unwrap();
    // registering twice is refused (the PDA exists)
    assert!(c.send(&[register_key_ix(&payer.pubkey(), &owner_key.public.0)], &payer, &[]).is_err());

    let vault_id = [9u8; 32];
    for tx in open_vault_ixs(&payer.pubkey(), &vault_id, &owner.auth(), &mint, &[]) {
        c.send(&tx, &payer, &[]).unwrap();
    }
    let (vault, _) = vault_pda(&PQ_PROGRAM_ID, &vault_id);
    let (tokens, _) = tokens_pda(&PQ_PROGRAM_ID, &vault);
    c.mint_to(&payer, &mint, &tokens, 1_000_000);
    let dest = c.token_account(&payer, &mint, &Pubkey::new_unique());

    // a valid Falcon spend, submitted by an unrelated fee payer (gas abstraction)
    let relayer = Keypair::new();
    c.0.airdrop(&relayer.pubkey(), 1_000_000_000).unwrap();
    let ixs = owner.spend(&vault, 0, &dest, 250_000);
    let cu = c.send(&ixs, &relayer, &[]).unwrap();
    println!("register_key: {cu_reg} CU; Falcon-verified spend: {cu} CU");
    assert!(cu < FALCON_TX_CU as u64);
    assert_eq!(c.token(&dest), 250_000);
    assert_eq!(c.nonce(&vault), 1);

    // replay of the same signed spend: the nonce moved, so the digest differs
    assert_eq!(custom(c.send(&ixs, &relayer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    // a signature over one amount does not authorise another
    let mut tampered = owner.spend(&vault, 1, &dest, 1);
    let data = &mut tampered[1].data;
    data[1..9].copy_from_slice(&999_999u64.to_le_bytes());
    assert_eq!(custom(c.send(&tampered, &relayer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    // nor another destination
    let thief_dest = c.token_account(&payer, &mint, &relayer.pubkey());
    let mut redirected = owner.spend(&vault, 1, &dest, 1);
    redirected[1].accounts[3].pubkey = thief_dest;
    assert_eq!(custom(c.send(&redirected, &relayer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    // another registered Falcon key cannot spend (auth commitment mismatch)
    let thief_key = FalconKeypair::generate();
    c.send(&[register_key_ix(&payer.pubkey(), &thief_key.public.0)], &payer, &[]).unwrap();
    let thief = VaultOwner { falcon: &thief_key, salt: [0; 32] };
    assert_eq!(custom(c.send(&thief.spend(&vault, 1, &thief_dest, 1), &relayer, &[]).unwrap_err()), PqError::AuthMismatch as u32);
    // a corrupted signature fails verification
    let mut bad = owner.spend(&vault, 1, &dest, 1);
    let n = bad[1].data.len();
    bad[1].data[n - 100] ^= 0x10;
    assert_eq!(custom(c.send(&bad, &relayer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    // the plain SPL path is closed: the vault PDA can only sign through the program
    // (nobody holds a key for it, so a direct transfer has no valid owner signature)
    let mut direct = spl_token::instruction::transfer(&spl_token::ID, &tokens, &thief_dest, &vault, &[], 1).unwrap();
    direct.accounts[2].is_signer = false;
    assert!(c.send(&[direct], &relayer, &[]).is_err());
    // the next honest spend still works
    c.send(&owner.spend(&vault, 1, &dest, 50_000), &relayer, &[]).unwrap();
    assert_eq!(c.token(&dest), 300_000);
    assert_eq!(c.token(&tokens), 700_000);
}

#[test]
fn a_stealth_vault_is_found_and_spent_only_by_its_recipient() {
    let (mut c, sender, mint) = setup();
    let (alice_kem, alice_falcon) = (StealthKeys::generate(), FalconKeypair::generate());
    let bob_kem = StealthKeys::generate();
    c.send(&[register_key_ix(&sender.pubkey(), &alice_falcon.public.0)], &sender, &[]).unwrap();
    let meta = PqMetaAddress { kem: alice_kem.meta.clone(), falcon_pk_hash: pk_hash(&alice_falcon.public.0) };

    let (v, txs) = send_stealth(&sender.pubkey(), &meta, &mint).unwrap();
    assert_eq!(txs.len(), 2, "open + announce");
    for tx in &txs {
        c.send(tx, &sender, &[]).unwrap();
    }
    // only the creator may write the announcement, and only up to one ciphertext
    let stranger = Keypair::new();
    c.0.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let mut grief = txs[1].clone();
    grief[0].accounts[0].pubkey = stranger.pubkey();
    assert_eq!(custom(c.send(&grief, &stranger, &[]).unwrap_err()), PqError::NotCreator as u32);
    assert_eq!(custom(c.send(&txs[1], &sender, &[]).unwrap_err()), PqError::AnnouncementFull as u32);

    c.mint_to(&sender, &mint, &v.tokens(), 500_000);

    // the recipient scans program accounts and finds it; Bob does not
    let acct = c.0.get_account(&v.address()).unwrap();
    let found = scan_vault(&alice_kem, &v.address(), &acct.data).expect("alice finds her vault");
    assert_eq!(found, v);
    assert!(scan_vault(&bob_kem, &v.address(), &acct.data).is_none());

    // the sender knows the salt (it derived it) but not Alice's Falcon secret:
    // with its own Falcon key the commitment does not match
    let sender_falcon = FalconKeypair::generate();
    c.send(&[register_key_ix(&sender.pubkey(), &sender_falcon.public.0)], &sender, &[]).unwrap();
    let sender_dest = c.token_account(&sender, &mint, &sender.pubkey());
    let as_sender = VaultOwner { falcon: &sender_falcon, salt: v.salt };
    assert_eq!(custom(c.send(&as_sender.spend(&v.address(), 0, &sender_dest, 1), &sender, &[]).unwrap_err()), PqError::AuthMismatch as u32);

    // Alice spends with her Falcon key and the salt she re-derived
    let alice_dest = c.token_account(&sender, &mint, &Pubkey::new_unique());
    let alice = VaultOwner { falcon: &alice_falcon, salt: found.salt };
    let cu = c.send(&alice.spend(&v.address(), 0, &alice_dest, 500_000), &sender, &[]).unwrap();
    println!("stealth spend: {cu} CU");
    assert_eq!(c.token(&alice_dest), 500_000);
}

#[test]
fn an_agent_session_enforces_cap_window_allowlist_expiry_and_revocation_on_chain() {
    let (mut c, payer, mint) = setup();
    c.set_time(1_000_000);
    let owner_key = FalconKeypair::generate();
    let owner = VaultOwner { falcon: &owner_key, salt: [0; 32] };
    c.send(&[register_key_ix(&payer.pubkey(), &owner_key.public.0)], &payer, &[]).unwrap();
    let vault_id = [3u8; 32];
    for tx in open_vault_ixs(&payer.pubkey(), &vault_id, &owner.auth(), &mint, &[]) {
        c.send(&tx, &payer, &[]).unwrap();
    }
    let (vault, _) = vault_pda(&PQ_PROGRAM_ID, &vault_id);
    let (tokens, _) = tokens_pda(&PQ_PROGRAM_ID, &vault);
    c.mint_to(&payer, &mint, &tokens, 100_000_000);

    let agent = Keypair::new();
    c.0.airdrop(&agent.pubkey(), 1_000_000_000).unwrap();
    let (provider, other_provider, stranger) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
    let provider_ta = c.token_account(&payer, &mint, &provider);
    let other_ta = c.token_account(&payer, &mint, &other_provider);
    let stranger_ta = c.token_account(&payer, &mint, &stranger);
    // 20 USDC (6 decimals) per hour, two verified providers, 1 day
    let rules = SessionRules {
        agent: agent.pubkey(),
        cap: 20_000_000,
        window_secs: 3600,
        expiry: 1_000_000 + 86_400,
        providers: vec![provider, other_provider, Pubkey::new_unique(), Pubkey::new_unique()],
    };
    // a grant needs the owner's Falcon signature: one signed for other rules is refused
    let mut forged = owner.grant(&payer.pubkey(), &vault, 0, &SessionRules { cap: 1, ..rules.clone() });
    forged[1].data[1 + 32 + 32..1 + 32 + 32 + 8].copy_from_slice(&rules.cap.to_le_bytes());
    assert_eq!(custom(c.send(&forged, &payer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    let cu = c.send(&owner.grant(&payer.pubkey(), &vault, 0, &rules), &payer, &[]).unwrap();
    println!("Falcon-signed session grant: {cu} CU");
    let (session, _) = session_pda(&PQ_PROGRAM_ID, &vault, &agent.pubkey());

    // allowed: 15 to an allowlisted provider
    c.send(&[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 15_000_000)], &agent, &[]).unwrap();
    assert_eq!(c.token(&provider_ta), 15_000_000);
    // refused: 6 more would make 21 > 20 in this window
    assert_eq!(
        custom(c.send(&[session_spend_ix(&agent.pubkey(), &vault, &other_ta, 6_000_000)], &agent, &[]).unwrap_err()),
        PqError::OverCap as u32
    );
    // allowed: 5 more, exactly at the cap, to the other provider
    c.send(&[session_spend_ix(&agent.pubkey(), &vault, &other_ta, 5_000_000)], &agent, &[]).unwrap();
    // refused: a provider that is not on the allowlist, even for 1
    c.set_time(1_000_000 + 4000);
    assert_eq!(
        custom(c.send(&[session_spend_ix(&agent.pubkey(), &vault, &stranger_ta, 1)], &agent, &[]).unwrap_err()),
        PqError::ProviderNotAllowed as u32
    );
    // a new window: allowed again
    c.send(&[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 20_000_000)], &agent, &[]).unwrap();
    let s = parse_session(&c.0.get_account(&session).unwrap().data).unwrap();
    assert_eq!((s.spent_in_window, s.window_start), (20_000_000, 1_004_000));
    // only the agent can use the session
    let impostor = Keypair::new();
    c.0.airdrop(&impostor.pubkey(), 1_000_000_000).unwrap();
    let mut imp = session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 1);
    imp.accounts[0].pubkey = impostor.pubkey();
    assert_eq!(custom(c.send(&[imp], &impostor, &[]).unwrap_err()), PqError::BadAccount as u32);
    // expiry
    c.set_time(rules.expiry);
    assert_eq!(
        custom(c.send(&[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 1)], &agent, &[]).unwrap_err()),
        PqError::SessionExpired as u32
    );
    // revoke (Falcon-signed) before expiry also stops it
    c.set_time(1_000_000 + 10_000);
    c.send(&[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 1)], &agent, &[]).unwrap();
    let nonce = c.nonce(&vault);
    c.send(&owner.revoke(&vault, nonce, &agent.pubkey()), &payer, &[]).unwrap();
    assert_eq!(
        custom(c.send(&[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 1)], &agent, &[]).unwrap_err()),
        PqError::SessionRevoked as u32
    );
    assert_eq!(c.token(&tokens), 100_000_000 - 40_000_001);
}

#[test]
fn a_route_a_batch_opens_with_a_falcon_signed_root_and_pays_each_entry_once() {
    use vineland_client::arch::batch::*;
    let (mut c, payer, mint) = setup();
    let seq_key = FalconKeypair::generate();
    c.send(&[register_key_ix(&payer.pubkey(), &seq_key.public.0)], &payer, &[]).unwrap();
    let pkh = pk_hash(&seq_key.public.0);
    let (fkey, _) = key_pda(&PQ_PROGRAM_ID, &pkh);
    let mut dests = vec![];
    for _ in 0..6 {
        dests.push(c.token_account(&payer, &mint, &Pubkey::new_unique()));
    }
    let tree = BatchTree::new(dests.iter().enumerate().map(|(i, d)| Payment { dest: *d, amount: 1000 * (i as u64 + 1) }).collect());
    let id = 77u64;
    let sign = |t: &BatchTree, id: u64| {
        seq_key.sign(vineland_pq::falcon::CONTEXT, &batch_message(&PQ_PROGRAM_ID, &pkh, id, &t.root(), t.payments.len() as u16, t.total(), &mint))
    };
    // a root the sequencer did not sign is refused
    let other = BatchTree::new(vec![Payment { dest: dests[0], amount: 21_000 }]);
    let mut forged = open_batch_ix(&payer.pubkey(), &pkh, &fkey, id, &other, &mint, &sign(&tree, id));
    forged[1].data[9..41].copy_from_slice(&other.root());
    assert_eq!(custom(c.send(&forged, &payer, &[]).unwrap_err()), PqError::BadFalconSignature as u32);
    let cu = c.send(&open_batch_ix(&payer.pubkey(), &pkh, &fkey, id, &tree, &mint, &sign(&tree, id)), &payer, &[]).unwrap();
    println!("OpenBatch: {cu} CU");
    let (batch, _) = batch_pda(&PQ_PROGRAM_ID, &pkh, id);
    let (escrow, _) = batch_tokens_pda(&PQ_PROGRAM_ID, &batch);
    c.mint_to(&payer, &mint, &escrow, tree.total());

    // a forged amount or another destination does not match the root
    let mut more = settle_ix(&batch, &tree, &[0]);
    more.data[4..12].copy_from_slice(&5_000u64.to_le_bytes());
    assert_eq!(custom(c.send(&[more], &payer, &[]).unwrap_err()), PqError::BadMerkleProof as u32);
    let mut swapped = settle_ix(&batch, &tree, &[0]);
    swapped.accounts[3].pubkey = dests[5];
    assert_eq!(custom(c.send(&[swapped], &payer, &[]).unwrap_err()), PqError::BadMerkleProof as u32);

    let cu = c.send(&[settle_ix(&batch, &tree, &[0, 1, 2, 3])], &payer, &[]).unwrap();
    println!("SettleBatch x4: {cu} CU");
    // paying an entry twice is refused
    assert_eq!(custom(c.send(&[settle_ix(&batch, &tree, &[3, 4])], &payer, &[]).unwrap_err()), PqError::AlreadyPaid as u32);
    c.send(&[settle_ix(&batch, &tree, &[4, 5])], &payer, &[]).unwrap();
    for (i, d) in dests.iter().enumerate() {
        assert_eq!(c.token(d), 1000 * (i as u64 + 1));
    }
    assert_eq!(c.token(&escrow), 0);
    let st = parse_batch(&c.0.get_account(&batch).unwrap().data).unwrap();
    assert_eq!((st.paid_count, st.paid_total, st.total), (6, tree.total(), tree.total()));
}
