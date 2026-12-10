//! Runs the post-quantum layer against a cluster (devnet by default) with the
//! deployed `vineland-pq` program, and writes every signature to
//! `docs/PQ_DEVNET_RUN.md`:
//!
//! 1. Falcon-512 verified in-program: register a key, open a vault, a spend
//!    authorised only by a Falcon signature (submitted by a fee payer that is
//!    not the owner), then a replay and a forged-destination spend, both
//!    refused on chain.
//! 2. ML-KEM stealth vault: the sender opens a vault for the recipient's
//!    meta-address and announces the ciphertext on chain; the recipient finds
//!    it with getProgramAccounts + decapsulation and spends it with Falcon; the
//!    sender's own attempt to spend is refused on chain.
//! 3. Agent session: the owner grants an agent 20 tokens per hour to one
//!    provider, Falcon-signed and verified on chain; an allowed spend, a
//!    refused over-cap spend, a refused non-allowlisted spend, a Falcon-signed
//!    revoke, and a refused spend after it.
//!
//! Refusals are sent with preflight skipped so they land as failed
//! transactions with their own signatures.
//!
//!   cargo run --release --bin pq_run

use std::fmt::Write as _;
use std::time::Duration;

use solana_client::rpc_config::{RpcProgramAccountsConfig, RpcSendTransactionConfig};
use solana_client::rpc_filter::RpcFilterType;
use solana_sdk::{
    instruction::Instruction,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair, Signature, Signer},
    system_instruction,
    transaction::Transaction,
};
use vineland_client::arch::pq::{FalconKeypair, StealthKeys};
use vineland_client::arch::pq_vault::*;
use vineland_client::v2::{token_account_ixs, Rpc, DEVNET_URL};

fn link(kind: &str, id: &str) -> String {
    format!("https://explorer.solana.com/{kind}/{id}?cluster=devnet")
}

struct Run {
    rpc: Rpc,
    log: String,
}

impl Run {
    fn ok(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Signature {
        match self.rpc.land(ixs, payer, extra) {
            Ok((sig, size)) => {
                let cu = self.cu(&sig);
                println!("  ok      {label:<58} {sig} ({size} B, {cu} CU)");
                let _ = writeln!(self.log, "| {label} | landed | {cu} | [`{}`]({}) |", short(&sig), link("tx", &sig.to_string()));
                sig
            }
            Err(e) => {
                eprintln!("  FAIL    {label}: {e}");
                std::process::exit(1);
            }
        }
    }

    /// Send a transaction that the program must refuse; it lands as failed.
    fn refused(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, expect: PqError) -> Signature {
        let bh = self.rpc.client.get_latest_blockhash().unwrap();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &[payer], bh);
        let sig = self
            .rpc
            .client
            .send_transaction_with_config(&tx, RpcSendTransactionConfig { skip_preflight: true, ..Default::default() })
            .expect("send");
        let status = loop {
            std::thread::sleep(Duration::from_millis(800));
            if let Ok(Some(s)) = self.rpc.client.get_signature_status(&sig) {
                break s;
            }
        };
        let err = status.expect_err("this transaction must be refused by the program");
        let code = format!("{err:?}");
        assert!(code.contains(&format!("Custom({})", expect as u32)), "{label}: expected {expect:?}, got {code}");
        let cu = self.cu(&sig);
        println!("  refused {label:<58} {sig} ({expect:?})");
        let _ = writeln!(self.log, "| {label} | **refused: `{expect:?}`** (0x{:x}) | {cu} | [`{}`]({}) |", expect as u32, short(&sig), link("tx", &sig.to_string()));
        sig
    }

    fn cu(&self, sig: &Signature) -> String {
        use solana_client::rpc_config::RpcTransactionConfig;
        use solana_sdk::commitment_config::CommitmentConfig;
        for _ in 0..10 {
            let cfg = RpcTransactionConfig {
                commitment: Some(CommitmentConfig::confirmed()),
                max_supported_transaction_version: Some(0),
                ..Default::default()
            };
            if let Ok(t) = self.rpc.client.get_transaction_with_config(sig, cfg) {
                if let Some(m) = t.transaction.meta {
                    let cu: Option<u64> = m.compute_units_consumed.into();
                    return cu.map(|c| c.to_string()).unwrap_or_default();
                }
            }
            std::thread::sleep(Duration::from_millis(700));
        }
        String::new()
    }

    fn token(&self, k: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.rpc.client.get_account_data(k).unwrap()).unwrap().amount
    }
    fn nonce(&self, vault: &Pubkey) -> u64 {
        parse_vault(&self.rpc.client.get_account_data(vault).unwrap()).unwrap().nonce
    }
    fn section(&mut self, title: &str) {
        let _ = write!(self.log, "\n### {title}\n\n| step | result | CU | signature |\n|---|---|---|---|\n");
    }
}

fn short(s: &Signature) -> String {
    let s = s.to_string();
    format!("{}…{}", &s[..8], &s[s.len() - 6..])
}

fn main() {
    let url = std::env::var("VINELAND_RPC").unwrap_or_else(|_| DEVNET_URL.to_string());
    assert!(url.contains("devnet"), "this runner writes devnet explorer links; point it at devnet");
    let home = std::env::var("HOME").unwrap();
    let payer = read_keypair_file(format!("{home}/.config/solana/id.json")).expect("~/.config/solana/id.json");
    let mut run = Run { rpc: Rpc::new(&url), log: String::new() };
    let before = run.rpc.client.get_balance(&payer.pubkey()).unwrap();
    let ta_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(165).unwrap();
    let mint_rent = run.rpc.client.get_minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN).unwrap();
    println!("program {PQ_PROGRAM_ID}\npayer   {}", payer.pubkey());

    // A relayer that is NOT the vault owner submits Falcon-authorised spends.
    let relayer = Keypair::new();
    let agent = Keypair::new();
    let mint = Keypair::new();
    run.section("Setup");
    run.ok(
        "fund relayer and agent (fees only)",
        &[
            system_instruction::transfer(&payer.pubkey(), &relayer.pubkey(), 30_000_000),
            system_instruction::transfer(&payer.pubkey(), &agent.pubkey(), 5_000_000),
        ],
        &payer,
        &[],
    );
    run.ok(
        "test dollar mint (6 decimals)",
        &[
            system_instruction::create_account(&payer.pubkey(), &mint.pubkey(), mint_rent, spl_token::state::Mint::LEN as u64, &spl_token::ID),
            spl_token::instruction::initialize_mint2(&spl_token::ID, &mint.pubkey(), &payer.pubkey(), None, 6).unwrap(),
        ],
        &payer,
        &[&mint],
    );
    let mint = mint.pubkey();
    let new_ta = |run: &mut Run, label: &str, owner: &Pubkey| -> Pubkey {
        let kp = Keypair::new();
        run.ok(label, &token_account_ixs(&payer.pubkey(), &kp.pubkey(), &mint, owner, ta_rent), &payer, &[&kp]);
        kp.pubkey()
    };

    // ---- 1. Falcon on chain --------------------------------------------------------
    run.section("1. Falcon-512 verified in-program, authorising a vault spend");
    let owner_key = FalconKeypair::generate();
    let owner = VaultOwner { falcon: &owner_key, salt: [0; 32] };
    run.ok("register owner Falcon-512 key (897 B, decoded on chain)", &[register_key_ix(&payer.pubkey(), &owner_key.public.0)], &payer, &[]);
    let mut vault_id = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut vault_id);
    for tx in open_vault_ixs(&payer.pubkey(), &vault_id, &owner.auth(), &mint, &[]) {
        run.ok("open Falcon vault", &tx, &payer, &[]);
    }
    let (vault, _) = vault_pda(&PQ_PROGRAM_ID, &vault_id);
    let (vtokens, _) = tokens_pda(&PQ_PROGRAM_ID, &vault);
    run.ok(
        "fund vault with 100 test dollars",
        &[spl_token::instruction::mint_to(&spl_token::ID, &mint, &vtokens, &payer.pubkey(), &[], 100_000_000).unwrap()],
        &payer,
        &[],
    );
    let dest_owner = Keypair::new().pubkey();
    let dest = new_ta(&mut run, "destination token account", &dest_owner);
    let spend0 = owner.spend(&vault, 0, &dest, 25_000_000);
    run.ok("Falcon-signed spend of 25, submitted by the relayer", &spend0, &relayer, &[]);
    assert_eq!(run.token(&dest), 25_000_000);
    run.refused("replay of the same signed spend", &spend0, &relayer, PqError::BadFalconSignature);
    let thief_ta = new_ta(&mut run, "relayer's own token account", &relayer.pubkey());
    let mut redirected = owner.spend(&vault, 1, &dest, 1_000_000);
    redirected[1].accounts[3].pubkey = thief_ta;
    run.refused("valid signature, destination swapped by the relayer", &redirected, &relayer, PqError::BadFalconSignature);
    let thief_key = FalconKeypair::generate();
    run.ok("register a second (thief) Falcon key", &[register_key_ix(&relayer.pubkey(), &thief_key.public.0)], &relayer, &[]);
    let thief = VaultOwner { falcon: &thief_key, salt: [0; 32] };
    run.refused("spend signed by a different Falcon key", &thief.spend(&vault, 1, &thief_ta, 1_000_000), &relayer, PqError::AuthMismatch);
    assert_eq!(run.token(&vtokens), 75_000_000);

    // ---- 2. Stealth ---------------------------------------------------------------
    run.section("2. ML-KEM-768 stealth vault, spendable only by the recipient");
    let (alice_kem, alice_falcon) = (StealthKeys::generate(), FalconKeypair::generate());
    run.ok("recipient registers her Falcon key (once)", &[register_key_ix(&payer.pubkey(), &alice_falcon.public.0)], &payer, &[]);
    let meta = PqMetaAddress { kem: alice_kem.meta.clone(), falcon_pk_hash: pk_hash(&alice_falcon.public.0) };
    let sender = Keypair::new();
    run.ok("fund sender (fees + rent)", &[system_instruction::transfer(&payer.pubkey(), &sender.pubkey(), 30_000_000)], &payer, &[]);
    let sender_ta = new_ta(&mut run, "sender token account", &sender.pubkey());
    run.ok(
        "sender holds 40 test dollars",
        &[spl_token::instruction::mint_to(&spl_token::ID, &mint, &sender_ta, &payer.pubkey(), &[], 40_000_000).unwrap()],
        &payer,
        &[],
    );
    let (sv, txs) = send_stealth(&sender.pubkey(), &meta, &mint).unwrap();
    let labels = ["sender opens stealth vault (ciphertext part 1)", "sender announces ciphertext part 2 (1088 B total)"];
    for (tx, l) in txs.iter().zip(labels) {
        run.ok(l, tx, &sender, &[]);
    }
    run.ok(
        "sender pays 40 into the stealth vault",
        &[spl_token::instruction::transfer(&spl_token::ID, &sender_ta, &sv.tokens(), &sender.pubkey(), &[], 40_000_000).unwrap()],
        &sender,
        &[],
    );
    // recipient scans every vault of the program
    let accounts = run
        .rpc
        .client
        .get_program_accounts_with_config(
            &PQ_PROGRAM_ID,
            RpcProgramAccountsConfig {
                filters: Some(vec![RpcFilterType::DataSize(vineland_pq::VAULT_LEN as u64)]),
                // the public devnet RPC refuses getProgramAccounts without an explicit encoding
                account_config: solana_client::rpc_config::RpcAccountInfoConfig {
                    encoding: Some(solana_account_decoder_client_types::UiAccountEncoding::Base64),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("getProgramAccounts");
    let mine: Vec<(Pubkey, StealthVault)> =
        accounts.iter().filter_map(|(k, a)| scan_vault(&alice_kem, k, &a.data).map(|v| (*k, v))).collect();
    println!("  recipient scanned {} vaults, {} hers", accounts.len(), mine.len());
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].0, sv.address());
    let _ = writeln!(run.log, "| recipient scans {} program vaults (getProgramAccounts) and decapsulates: finds {} | off chain | | vault [`{}`]({}) |", accounts.len(), mine.len(), sv.address(), link("address", &sv.address().to_string()));
    let sender_falcon = FalconKeypair::generate();
    run.ok("sender registers its own Falcon key", &[register_key_ix(&sender.pubkey(), &sender_falcon.public.0)], &sender, &[]);
    let as_sender = VaultOwner { falcon: &sender_falcon, salt: sv.salt };
    run.refused("sender (knows the salt) tries to spend the stealth vault", &as_sender.spend(&sv.address(), 0, &sender_ta, 40_000_000), &sender, PqError::AuthMismatch);
    let alice = VaultOwner { falcon: &alice_falcon, salt: mine[0].1.salt };
    let alice_ta = new_ta(&mut run, "recipient's destination account", &Keypair::new().pubkey());
    run.ok("recipient spends 40 with Falcon (relayer pays the fee)", &alice.spend(&sv.address(), 0, &alice_ta, 40_000_000), &relayer, &[]);
    assert_eq!(run.token(&alice_ta), 40_000_000);

    // ---- 3. Agent session -----------------------------------------------------------
    run.section("3. Agent session: Falcon-signed grant, rules enforced on chain");
    let provider = Keypair::new().pubkey();
    let provider_ta = new_ta(&mut run, "allowlisted provider account", &provider);
    let stranger_ta = new_ta(&mut run, "non-allowlisted account", &Keypair::new().pubkey());
    let now = run.rpc.client.get_block_time(run.rpc.client.get_slot().unwrap()).unwrap_or(0);
    let rules = SessionRules {
        agent: agent.pubkey(),
        cap: 20_000_000,
        window_secs: 3600,
        expiry: now + 86_400,
        providers: vec![provider],
    };
    let nonce = run.nonce(&vault);
    run.ok("owner grants agent 20/hour to 1 provider, 24 h (Falcon verified)", &owner.grant(&payer.pubkey(), &vault, nonce, &rules), &payer, &[]);
    run.ok("agent pays provider 15 (allowed)", &[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 15_000_000)], &agent, &[]);
    run.refused("agent pays provider 6 more (21 > 20 cap)", &[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 6_000_000)], &agent, PqError::OverCap);
    run.refused("agent pays a non-allowlisted account 1", &[session_spend_ix(&agent.pubkey(), &vault, &stranger_ta, 1_000_000)], &agent, PqError::ProviderNotAllowed);
    run.ok("agent pays provider 5 (exactly at cap, allowed)", &[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 5_000_000)], &agent, &[]);
    let nonce = run.nonce(&vault);
    run.ok("owner revokes the session (Falcon verified)", &owner.revoke(&vault, nonce, &agent.pubkey()), &payer, &[]);
    run.refused("agent tries again after revocation", &[session_spend_ix(&agent.pubkey(), &vault, &provider_ta, 1)], &agent, PqError::SessionRevoked);
    assert_eq!(run.token(&provider_ta), 20_000_000);

    let after = run.rpc.client.get_balance(&payer.pubkey()).unwrap();
    let spent = before - after;
    println!("\npayer spent {} lamports ({:.6} SOL, includes rent held by the accounts created)", spent, spent as f64 / 1e9);

    let mut doc = String::new();
    let _ = write!(
        doc,
        "# vineland-pq on devnet\n\nProgram [`{p}`]({pl}) (source: `programs/vineland-pq`, built with `cargo-build-sbf --arch v0`).\n\n\
        Falcon-512 is verified **inside the program**: Solana has no Falcon syscall or precompile, and the proposals for one (SIMD-0416 / SIMD-0461) were closed, so the verifier is ordinary SBF code (`programs/vineland-pq/src/falcon.rs`, the arithmetic of the `fn-dsa` reference implementation over heap buffers). One verification costs about 490k compute units, so it fits in a single transaction (limit 1.4M) and needs no staging buffer: the 897-byte key is decoded once into a key account, and the 666-byte signature rides in the spend transaction.\n\n\
        Generated by `cargo run --release --bin pq_run` on {date}. Refusals were sent with preflight skipped so they are on chain as failed transactions.\n\n\
        Mint (test dollar): [`{m}`]({ml}). Payer spent {sol:.6} SOL in this run (fees + rent of the accounts it created).\n",
        p = PQ_PROGRAM_ID,
        pl = link("address", &PQ_PROGRAM_ID.to_string()),
        date = chrono_like_now(),
        m = mint,
        ml = link("address", &mint.to_string()),
        sol = spent as f64 / 1e9,
    );
    doc.push_str(&run.log);
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/PQ_DEVNET_RUN.md");
    std::fs::write(path, doc).expect("write docs/PQ_DEVNET_RUN.md");
    println!("wrote {path}");
}

fn chrono_like_now() -> String {
    let out = std::process::Command::new("date").arg("-u").arg("+%Y-%m-%d %H:%M UTC").output().ok();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}
