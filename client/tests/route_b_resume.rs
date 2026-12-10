//! Route B through the arch module, against the real programs: the pool built
//! from this repository and the verifier binary deployed on devnet, executed by
//! LiteSVM. Nothing is mocked. It checks three things the unit tests cannot:
//!
//! 1. `arch::buffer::progress` reads the real verifier's buffer correctly
//!    (the mirrored per-slot offsets): after a dropped WRITE and a crash in the
//!    middle of verification, the steps it says are missing are exactly the
//!    ones that were not sent, and sending only those finalizes the buffer.
//! 2. The relayer fee is bound into the proof: `withdraw_relayed` refuses a
//!    higher fee, another fee account, and the plain `withdraw`, and pays the
//!    bound split.
//! 3. CLOSE returns the buffer rent.
//!
//!   (cd programs/vineland-pool && cargo-build-sbf --arch v0)
//!   solana program dump -u devnet 8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo /tmp/riverrun_m31_verifier.so
//!   RIVERRUN_VERIFIER_SO=/tmp/riverrun_m31_verifier.so cargo test --release --test route_b_resume -- --ignored --nocapture

use litesvm::LiteSVM;
use riverrun_m31_verifier::client as staged_client;
use solana_sdk::{
    instruction::{Instruction, InstructionError},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction,
    transaction::{Transaction, TransactionError},
};
use vineland_client::arch::{
    buffer::progress,
    fee_binding::{relayed_binding, withdraw_relayed_ix},
    route_b::{plan_direct, Step},
    router::{decide, Payer, PaymentRequest, Route, RouterPolicy, Trust},
};
use vineland_client::v2::{self, POOL_ID, VERIFIER_ID};
use vineland_client::{prove_withdraw_bound, Note, Tree};

const NOTE: u64 = 1_000_000;
const FEE_BPS: u16 = 197;
const POOL_FEE: u64 = 19_700;
const RELAYER_FEE: u64 = 25_000;
/// Anchor numbers custom errors from 6000: InvalidConfig, ProofNotVerified, ProofMismatch.
const PROOF_MISMATCH: u32 = 6002;

struct Chain(LiteSVM);

impl Chain {
    fn send(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, TransactionError> {
        let mut signers = vec![payer];
        signers.extend_from_slice(extra);
        self.0.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, self.0.latest_blockhash());
        self.0.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|f| f.err)
    }

    fn token(&self, k: &Pubkey) -> u64 {
        spl_token::state::Account::unpack(&self.0.get_account(k).unwrap().data).unwrap().amount
    }

    fn data(&self, k: &Pubkey) -> Option<Vec<u8>> {
        self.0.get_account(k).filter(|a| a.lamports > 0).map(|a| a.data)
    }
}

#[test]
#[ignore = "proves at production parameters and needs both .so files: run with --release"]
fn route_b_resumes_from_the_chain_and_pays_a_proof_bound_relayer_fee() {
    let mut svm = LiteSVM::new();
    let pool_so = std::env::var("VINELAND_POOL_V2_SO")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../programs/vineland-pool/target/deploy/vineland_pool.so").into());
    svm.add_program_from_file(POOL_ID, &pool_so).expect("pool .so (build with cargo-build-sbf --arch v0)");
    svm.add_program_from_file(VERIFIER_ID, std::env::var("RIVERRUN_VERIFIER_SO").expect("RIVERRUN_VERIFIER_SO")).expect("verifier .so");
    let mut c = Chain(svm);

    let (operator, relayer) = (Keypair::new(), Keypair::new());
    c.0.airdrop(&operator.pubkey(), 10_000_000_000).unwrap();
    c.0.airdrop(&relayer.pubkey(), 10_000_000_000).unwrap();
    let ta_rent = c.0.minimum_balance_for_rent_exemption(spl_token::state::Account::LEN);
    let mint_rent = c.0.minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN);

    let (mint, treasury) = (Keypair::new(), Keypair::new());
    let mut ixs = vec![
        system_instruction::create_account(&operator.pubkey(), &mint.pubkey(), mint_rent, spl_token::state::Mint::LEN as u64, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &operator.pubkey(), None, 6).unwrap(),
    ];
    ixs.extend(v2::token_account_ixs(&operator.pubkey(), &treasury.pubkey(), &mint.pubkey(), &operator.pubkey(), ta_rent));
    c.send(&ixs, &operator, &[&mint, &treasury]).unwrap();
    let mint = mint.pubkey();
    c.send(&[v2::initialize_ix(&operator.pubkey(), &mint, &treasury.pubkey(), NOTE, FEE_BPS, 3)], &operator, &[]).unwrap();
    let pool = v2::pool_address(&operator.pubkey(), &mint);

    let notes: Vec<Note> = (0..3).map(|_| Note::new(&pool)).collect();
    for n in &notes {
        let (m, ta) = (Keypair::new(), Keypair::new());
        c.0.airdrop(&m.pubkey(), 1_000_000_000).unwrap();
        let mut ixs = v2::token_account_ixs(&operator.pubkey(), &ta.pubkey(), &mint, &m.pubkey(), ta_rent);
        ixs.push(spl_token::instruction::mint_to(&spl_token::id(), &mint, &ta.pubkey(), &operator.pubkey(), &[], NOTE).unwrap());
        ixs.push(v2::allow_ix(&pool, &operator.pubkey(), &m.pubkey()));
        c.send(&ixs, &operator, &[&ta]).unwrap();
        c.send(&[v2::deposit_ix(&pool, &mint, &m.pubkey(), &ta.pubkey(), n.commitment())], &m, &[]).unwrap();
        for _ in 0..3 {
            c.send(&v2::insert_ixs(&pool, n.commitment()), &relayer, &[]).unwrap();
        }
    }
    let tree = Tree::new(notes.iter().enumerate().map(|(i, n)| (i as u32, n.leaf())));

    // The router: a large treasury payment, so Route B even if Route A existed.
    let policy = RouterPolicy { direct_threshold: NOTE, route_a_enabled: true };
    let d = decide(&policy, &PaymentRequest { amount: NOTE, payer: Payer::Human, trust: Trust::AcceptSequencer, needs_instant: false }, true);
    assert_eq!(d.route, Route::DirectL1);

    // The recipient's and the relayer's token accounts, then the proof bound to both and the fee.
    let (clean_ta, relayer_ta, other_ta) = (Keypair::new(), Keypair::new(), Keypair::new());
    for (ta, owner) in [(&clean_ta, Keypair::new().pubkey()), (&relayer_ta, relayer.pubkey()), (&other_ta, relayer.pubkey())] {
        c.send(&v2::token_account_ixs(&relayer.pubkey(), &ta.pubkey(), &mint, &owner, ta_rent), &relayer, &[ta]).unwrap();
    }
    let bound = relayed_binding(&clean_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE);
    let bundle = prove_withdraw_bound(&notes[1], &tree, 1, &bound);

    let buffer = Keypair::new();
    let plan = plan_direct(&VERIFIER_ID, &relayer.pubkey(), &buffer.pubkey(), &bundle).unwrap();
    assert_eq!(plan.counts.verification_txs(), 213);
    let auth = relayer.pubkey();

    // First pass: everything up to index 200, except WRITE #30, which is "dropped".
    let crash_at = 200;
    assert!(matches!(plan.steps[30], Step::Write { .. }));
    assert!(matches!(plan.steps[crash_at], Step::Queries { .. }), "{:?}", plan.steps[crash_at]);
    // SEAL needs every byte, so stop the first pass before SEAL; the second pass is after the resend.
    let seal = plan.steps.iter().position(|s| *s == Step::Seal).unwrap();
    for (k, t) in plan.txs.iter().enumerate().take(seal) {
        if k == 30 {
            continue;
        }
        let extra: Vec<&Keypair> = if t.buffer_signs { vec![&buffer] } else { vec![] };
        c.send(&t.instructions, &relayer, &extra).unwrap_or_else(|e| panic!("{}: {e:?}", t.label));
    }
    // Crash. A new relayer process knows only the bundle and the buffer address.
    let p = progress(c.data(&buffer.pubkey()).as_deref(), &plan, &bundle, &auth).unwrap();
    let mut want: Vec<usize> = vec![30];
    want.extend(seal..plan.txs.len());
    assert_eq!(p.remaining(), want, "exactly the dropped WRITE and everything from SEAL on");
    for k in p.remaining().into_iter().filter(|&k| k < crash_at) {
        let t = &plan.txs[k];
        c.send(&t.instructions, &relayer, &[]).unwrap_or_else(|e| panic!("{}: {e:?}", t.label));
    }
    // Crash again, in the middle of the QUERIES stages: this checks the stage
    // flags and query bitmap offsets against the real verifier.
    let p = progress(c.data(&buffer.pubkey()).as_deref(), &plan, &bundle, &auth).unwrap();
    assert!(p.sealed && !p.finalized);
    assert_eq!(p.remaining(), (crash_at..plan.txs.len()).collect::<Vec<_>>());
    for k in p.remaining() {
        let t = &plan.txs[k];
        c.send(&t.instructions, &relayer, &[]).unwrap_or_else(|e| panic!("{}: {e:?}", t.label));
    }
    let p = progress(c.data(&buffer.pubkey()).as_deref(), &plan, &bundle, &auth).unwrap();
    assert!(p.finalized && p.remaining().is_empty());

    // The fee is bound: any other fee, fee account, or the unbound withdraw is refused.
    let nf = bundle.nullifier_bytes();
    let w = |recipient: &Pubkey, fee_ta: &Pubkey, fee: u64| {
        withdraw_relayed_ix(&pool, &mint, &treasury.pubkey(), &buffer.pubkey(), recipient, fee_ta, &auth, nf, fee)
    };
    let mismatch = TransactionError::InstructionError(0, InstructionError::Custom(PROOF_MISMATCH));
    assert_eq!(c.send(&[w(&clean_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE + 1)], &relayer, &[]), Err(mismatch.clone()));
    assert_eq!(c.send(&[w(&clean_ta.pubkey(), &other_ta.pubkey(), RELAYER_FEE)], &relayer, &[]), Err(mismatch.clone()));
    assert_eq!(c.send(&[w(&other_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE)], &relayer, &[]), Err(mismatch.clone()));
    let plain = v2::withdraw_ix(&pool, &mint, &treasury.pubkey(), &buffer.pubkey(), &clean_ta.pubkey(), &auth, nf);
    assert_eq!(c.send(&[plain], &relayer, &[]), Err(mismatch));

    let cu = c.send(&[w(&clean_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE)], &relayer, &[]).expect("withdraw_relayed");
    println!("withdraw_relayed: {cu} CU");
    assert_eq!(c.token(&clean_ta.pubkey()), NOTE - POOL_FEE - RELAYER_FEE);
    assert_eq!(c.token(&relayer_ta.pubkey()), RELAYER_FEE);
    assert_eq!(c.token(&treasury.pubkey()), POOL_FEE);
    assert!(c.send(&[w(&clean_ta.pubkey(), &relayer_ta.pubkey(), RELAYER_FEE)], &relayer, &[]).is_err(), "no replay");

    let before = c.0.get_balance(&auth).unwrap();
    c.send(&[staged_client::close(&VERIFIER_ID, &buffer.pubkey(), &auth, &auth)], &relayer, &[]).unwrap();
    let refund = c.0.get_balance(&auth).unwrap() as i128 - before as i128;
    println!("CLOSE refunded {refund} lamports (rent {})", plan.buffer_rent_lamports);
    assert!(refund > 0);
    assert!(c.data(&buffer.pubkey()).is_none());
}
