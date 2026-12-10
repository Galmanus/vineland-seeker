//! Proof of innocence at deposit, against the pool built from this repository
//! (programs/vineland-pool, `cargo-build-sbf --arch v0`) under LiteSVM: the
//! operator publishes a sanctions set; anyone outside it deposits without an
//! allowlist entry by proving non-membership on chain; a listed address
//! cannot; forged proofs and a stale root are refused.

use litesvm::LiteSVM;
use solana_sdk::{
    instruction::{Instruction, InstructionError},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_instruction,
    transaction::{Transaction, TransactionError},
};
use vineland_client::arch::poi::*;
use vineland_client::v2::{self, token_account_ixs, POOL_ID};
use vineland_client::Note;

/// Anchor numbers custom errors from 6000, in declaration order.
const SANCTIONED: u32 = 6015;
const BAD_SCREENING_PROOF: u32 = 6016;
const NOTE: u64 = 1_000_000;

struct Chain(LiteSVM);
impl Chain {
    fn send(&mut self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, TransactionError> {
        let mut signers = vec![payer];
        signers.extend_from_slice(extra);
        self.0.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, self.0.latest_blockhash());
        assert!(bincode::serialize(&tx).unwrap().len() <= 1232);
        self.0.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|f| f.err)
    }
}

fn custom(e: TransactionError) -> u32 {
    match e {
        TransactionError::InstructionError(_, InstructionError::Custom(c)) => c,
        other => panic!("expected a custom error, got {other:?}"),
    }
}

#[test]
fn only_addresses_outside_the_published_set_can_deposit_with_a_screening_proof() {
    let mut svm = LiteSVM::new();
    let so = std::env::var("VINELAND_POOL_V2_SO")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../programs/vineland-pool/target/deploy/vineland_pool.so").into());
    svm.add_program_from_file(POOL_ID, &so).expect("pool .so");
    let mut c = Chain(svm);
    let operator = Keypair::new();
    c.0.airdrop(&operator.pubkey(), 10_000_000_000).unwrap();
    let ta_rent = c.0.minimum_balance_for_rent_exemption(165);
    let mint_rent = c.0.minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN);
    let (mint, treasury) = (Keypair::new(), Keypair::new());
    let mut ixs = vec![
        system_instruction::create_account(&operator.pubkey(), &mint.pubkey(), mint_rent, 82, &spl_token::id()),
        spl_token::instruction::initialize_mint2(&spl_token::id(), &mint.pubkey(), &operator.pubkey(), None, 6).unwrap(),
    ];
    ixs.extend(token_account_ixs(&operator.pubkey(), &treasury.pubkey(), &mint.pubkey(), &operator.pubkey(), ta_rent));
    c.send(&ixs, &operator, &[&mint, &treasury]).unwrap();
    c.send(&[v2::initialize_ix(&operator.pubkey(), &mint.pubkey(), &treasury.pubkey(), NOTE, 197, 3)], &operator, &[]).unwrap();
    let pool = v2::pool_address(&operator.pubkey(), &mint.pubkey());

    let mut people = vec![];
    for _ in 0..3 {
        let k = Keypair::new();
        c.0.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
        let ta = Keypair::new();
        let mut ixs = token_account_ixs(&operator.pubkey(), &ta.pubkey(), &mint.pubkey(), &k.pubkey(), ta_rent);
        ixs.push(spl_token::instruction::mint_to(&spl_token::id(), &mint.pubkey(), &ta.pubkey(), &operator.pubkey(), &[], 2 * NOTE).unwrap());
        c.send(&ixs, &operator, &[&ta]).unwrap();
        people.push((k, ta.pubkey()));
    }
    let (clean, listed, other) = (&people[0], &people[1], &people[2]);

    // before a set is published, the screened path does not exist
    let empty = SanctionsSet::new(vec![]);
    let p = empty.prove(&clean.0.pubkey()).unwrap();
    let n0 = Note::new(&pool);
    assert!(c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &clean.0.pubkey(), &clean.1, n0.commitment(), &p)], &clean.0, &[]).is_err());

    // a set of 500 addresses including `listed`
    let mut members: Vec<[u8; 32]> = (0..499).map(|_| Pubkey::new_unique().to_bytes()).collect();
    members.push(listed.0.pubkey().to_bytes());
    let set = SanctionsSet::new(members);
    // only the pool authority may publish
    let mut not_auth = set_screening_ix(&pool, &other.0.pubkey(), &set);
    not_auth.accounts[2].pubkey = other.0.pubkey();
    assert!(c.send(&[not_auth], &other.0, &[]).is_err());
    c.send(&[set_screening_ix(&pool, &operator.pubkey(), &set)], &operator, &[]).unwrap();

    // a clean address deposits with no allowlist entry
    let p = set.prove(&clean.0.pubkey()).unwrap();
    let cu = c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &clean.0.pubkey(), &clean.1, n0.commitment(), &p)], &clean.0, &[]).unwrap();
    println!("deposit_screened (depth {}): {cu} CU", set.depth);
    // the plain path still needs the allowlist
    let n1 = Note::new(&pool);
    assert!(c.send(&[v2::deposit_ix(&pool, &mint.pubkey(), &other.0.pubkey(), &other.1, n1.commitment())], &other.0, &[]).is_err());

    // a listed address has no interval; borrowing a neighbour's is refused
    assert!(set.prove(&listed.0.pubkey()).is_none());
    let borrowed = set.prove(&clean.0.pubkey()).unwrap();
    assert_eq!(
        custom(c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &listed.0.pubkey(), &listed.1, n1.commitment(), &borrowed)], &listed.0, &[]).unwrap_err()),
        SANCTIONED
    );
    // the interval right next to it, which `listed` bounds, does not contain it either
    let x = listed.0.pubkey().to_bytes();
    let i = set.members.binary_search(&x).unwrap();
    let below = NonMembership { low: if i == 0 { [0; 32] } else { set.members[i - 1] }, high: x, ..set.prove(&Pubkey::new_from_array(x)).unwrap_or(borrowed.clone()) };
    assert_eq!(
        custom(c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &listed.0.pubkey(), &listed.1, n1.commitment(), &below)], &listed.0, &[]).unwrap_err()),
        SANCTIONED
    );
    // a made-up interval that contains it does not reach the root
    let fake = NonMembership { low: [0; 32], high: [0xff; 32], ..borrowed.clone() };
    assert_eq!(
        custom(c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &listed.0.pubkey(), &listed.1, n1.commitment(), &fake)], &listed.0, &[]).unwrap_err()),
        BAD_SCREENING_PROOF
    );
    // a proof against a superseded root: `other` proves under the old set, then the set is updated to list `other`
    let stale = set.prove(&other.0.pubkey()).unwrap();
    let mut m2 = set.members.clone();
    m2.push(other.0.pubkey().to_bytes());
    let set2 = SanctionsSet::new(m2);
    c.send(&[set_screening_ix(&pool, &operator.pubkey(), &set2)], &operator, &[]).unwrap();
    let err = custom(c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &other.0.pubkey(), &other.1, n1.commitment(), &stale)], &other.0, &[]).unwrap_err());
    assert!(err == BAD_SCREENING_PROOF, "stale root refused, got {err}");
    // and the clean depositor proves again under the new root
    let n2 = Note::new(&pool);
    let p2 = set2.prove(&clean.0.pubkey()).unwrap();
    c.send(&[deposit_screened_ix(&pool, &mint.pubkey(), &clean.0.pubkey(), &clean.1, n2.commitment(), &p2)], &clean.0, &[]).unwrap();
}
