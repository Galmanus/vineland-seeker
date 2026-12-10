//! Value-carrying notes.
//!
//! A note's leaf context (the eight limbs after the secret) becomes
//! `[v_lo, v_hi, action[0..6]]`: the value in two 24-bit limbs and the first
//! six limbs of the pool's action. The leaf is still
//! `permute(secret ‖ context)[0..8]`, so `CrowdMembershipAir` proves a value
//! note's membership unchanged.
//!
//! Limbs are 24 bits so every value equation this module states holds over
//! the integers: the largest sum is below 2^26, far under p = 2^31 - 1, so
//! nothing can wrap modulo p.

use alloc::vec::Vec;
use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_vectorized_trace_rows, VectorizedPoseidon2Air};
use p3_uni_stark::{prove, verify_with_known_quotient_chunks, Proof, SubAirBuilder};

use crate::binding::{CONTEXT_LEN, SECRET_LEN};
use crate::crowd::{
    constants, single_width, to_field, Cols, LinearLayers, Val, BINDING_DEGREE_BITS, BLINDER_LEN,
    HALF_FULL_ROUNDS, LOG_ROWS, PARTIAL_ROUNDS, SBOX_DEGREE, SBOX_REGISTERS,
};
use crate::membership::{compress, DIGEST_LEN};
use crate::permutation::{permute, WIDTH};
use crate::zk::{make_zk_config_bound, Seed, ZkConfig};

/// Bits per value limb.
pub const VALUE_LIMB_BITS: usize = 24;
/// Limbs per value: values are below 2^48.
pub const VALUE_LIMBS: usize = 2;
/// Action limbs left in the context after the value.
pub const ACTION_LIMBS: usize = CONTEXT_LEN - VALUE_LIMBS;

const LIMB_MASK: u64 = (1 << VALUE_LIMB_BITS) - 1;

/// `v` as `[lo, hi]` 24-bit limbs, or `None` if `v >= 2^48`.
pub fn split_value(v: u64) -> Option<[u64; VALUE_LIMBS]> {
    if v >> (VALUE_LIMB_BITS * VALUE_LIMBS) != 0 {
        return None;
    }
    Some([v & LIMB_MASK, v >> VALUE_LIMB_BITS])
}

/// The value of `[lo, hi]`, or `None` if a limb is not below 2^24.
pub fn join_value(l: [u64; VALUE_LIMBS]) -> Option<u64> {
    if l.iter().any(|x| *x > LIMB_MASK) {
        return None;
    }
    Some(l[0] | (l[1] << VALUE_LIMB_BITS))
}

/// The leaf context of a note: `[v_lo, v_hi, action[0..6]]`.
pub fn note_context(value: u64, action: [u64; ACTION_LIMBS]) -> Option<[u64; CONTEXT_LEN]> {
    let v = split_value(value)?;
    let mut ctx = [0u64; CONTEXT_LEN];
    ctx[..VALUE_LIMBS].copy_from_slice(&v);
    ctx[VALUE_LIMBS..].copy_from_slice(&action);
    Some(ctx)
}

/// Context of the note-inner hash. Its last limb is 1, which no nullifier
/// context has (the round uses limbs 0..4 only), so `inner` and a nullifier of
/// the same secret are different hashes.
pub const INNER_DOMAIN: [u64; CONTEXT_LEN] = [0, 0, 0, 0, 0, 0, 0, 1];

/// `permute(secret ‖ INNER_DOMAIN)[0..8]`: the note's public half. A depositor
/// hands the pool `inner` and the amount, and the pool builds the leaf itself
/// ([`value_leaf`]), so the value inside a leaf is the value deposited.
pub fn note_inner(secret: [u64; SECRET_LEN]) -> [u64; DIGEST_LEN] {
    digest_of(pack(secret, INNER_DOMAIN))
}

/// `permute(inner ‖ note_context(value, action))[0..8]`.
pub fn value_leaf(inner: [u64; DIGEST_LEN], value: u64, action: [u64; ACTION_LIMBS]) -> Option<[u64; DIGEST_LEN]> {
    let mut input = [0u64; WIDTH];
    input[..DIGEST_LEN].copy_from_slice(&inner);
    input[DIGEST_LEN..].copy_from_slice(&note_context(value, action)?);
    let out = permute(input);
    Some(core::array::from_fn(|i| out[i]))
}

fn pack(secret: [u64; SECRET_LEN], context: [u64; CONTEXT_LEN]) -> [u64; WIDTH] {
    let mut out = [0u64; WIDTH];
    out[..SECRET_LEN].copy_from_slice(&secret);
    out[SECRET_LEN..].copy_from_slice(&context);
    out
}

fn digest_of(input: [u64; WIDTH]) -> [u64; DIGEST_LEN] {
    let out = permute(input);
    core::array::from_fn(|i| out[i])
}

fn limb_bits(limb: u64) -> impl Iterator<Item = Val> {
    (0..VALUE_LIMB_BITS).map(move |i| Val::from_u64((limb >> i) & 1))
}

// ---------------------------------------------------------------------------
// The 1-in-2-out transfer relation.
// ---------------------------------------------------------------------------

/// Poseidon2 blocks per row. The instance spans two rows so the trace stays
/// narrow enough for one Solana transaction per verification stage (a
/// six-block row, 1146 columns, ran the verifier out of its 256 KB heap):
/// row 0 holds the input inner, the input leaf and the nullifier; row 1 the
/// commitment, the pay leaf and the change leaf. Every constraint below is a
/// first-row constraint over rows 0 and 1; rows 2.. only carry valid hashes.
const TRANSFER_VECTOR_LEN: usize = 3;
/// Row 0 extras: 24 bits for each of pay lo/hi and change lo/hi, then the
/// carry as two bits (`carry = c0 + 2 c1`).
const ROW0_EXTRA: usize = 4 * VALUE_LIMB_BITS + 2;
/// Row 1 extras: 24 bits for each of v_pub lo/hi and of `e` lo/hi (the
/// pay-minimum gadget), the borrow and the selector `z` (`z = 0` forces a
/// zero pay note), then `e_lo, e_hi`.
const ROW1_EXTRA: usize = 4 * VALUE_LIMB_BITS + 2 + VALUE_LIMBS;
const TRANSFER_EXTRA: usize = if ROW0_EXTRA > ROW1_EXTRA { ROW0_EXTRA } else { ROW1_EXTRA };
/// Extras `[0, BOOL_COLS)` are bits in both row layouts, so one ungated
/// booleanity check per column covers every row (a first-row-gated check per
/// row layout cost the OOD stage past the 1.4M CU cap).
const BOOL_COLS: usize = 4 * VALUE_LIMB_BITS + 2;

/// Public values: `action(6) | round(8) | C(8) | nullifier(8) | out_pay(8) |
/// out_change(8) | v_pub_lo | v_pub_hi | min_pay_lo | min_pay_hi`.
pub const TRANSFER_NUM_PUBLIC_VALUES: usize = ACTION_LIMBS + CONTEXT_LEN + 4 * DIGEST_LEN + 2 * VALUE_LIMBS;
const P_ACTION: usize = 0;
const P_ROUND: usize = P_ACTION + ACTION_LIMBS;
const P_C: usize = P_ROUND + CONTEXT_LEN;
const P_NULLIFIER: usize = P_C + DIGEST_LEN;
const P_OUT_PAY: usize = P_NULLIFIER + DIGEST_LEN;
const P_OUT_CHANGE: usize = P_OUT_PAY + DIGEST_LEN;
const P_V_PUB: usize = P_OUT_CHANGE + DIGEST_LEN;
const P_MIN_PAY: usize = P_V_PUB + VALUE_LIMBS;

/// log2 of the quotient-chunk count for [`TransferAir`] under ZK, pinned by
/// `the_pinned_value_chunk_counts_match_the_symbolic_pass`.
pub const TRANSFER_LOG_NUM_QUOTIENT_CHUNKS: usize = 3;

type TransferInnerAir = VectorizedPoseidon2Air<
    Val,
    LinearLayers,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL_ROUNDS,
    PARTIAL_ROUNDS,
    TRANSFER_VECTOR_LEN,
>;

/// Spend one value note into a payment note and a change note, plus an
/// optional public amount, over the first two rows of the trace.
pub(crate) struct TransferAir {
    inner: TransferInnerAir,
}

impl TransferAir {
    pub(crate) fn new() -> Self {
        Self { inner: TransferInnerAir::new(constants()) }
    }
}

impl BaseAir<Val> for TransferAir {
    fn width(&self) -> usize {
        TRANSFER_VECTOR_LEN * single_width() + TRANSFER_EXTRA
    }

    fn num_public_values(&self) -> usize {
        TRANSFER_NUM_PUBLIC_VALUES
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let w = single_width();
        let inner_width = TRANSFER_VECTOR_LEN * w;
        let mut sub: SubAirBuilder<AB, TransferInnerAir, Val> = SubAirBuilder::new(builder, 0..inner_width);
        self.inner.eval(&mut sub);

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let a = |k: usize| -> &Cols<AB::Var> { local[k * w..(k + 1) * w].borrow() };
        let b = |k: usize| -> &Cols<AB::Var> { next[k * w..(k + 1) * w].borrow() };
        let (inner_in, leaf_in, nullifier) = (a(0), a(1), a(2));
        let (commit, pay, change) = (b(0), b(1), b(2));
        let out = |c: &Cols<AB::Var>| c.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
        let x0 = &local[inner_width..];
        let x1 = &next[inner_width..];

        let pis: Vec<AB::PublicVar> = builder.public_values().to_vec();
        let pi = |i: usize| -> AB::Expr { pis[i].into() };
        let mut eq = |l: AB::Expr, r: AB::Expr| builder.when_first_row().assert_eq(l, r);

        // One secret drives the input note's inner and its nullifier; the
        // leaf is built from that inner.
        let inner_out = out(inner_in);
        for i in 0..SECRET_LEN {
            eq(inner_in.inputs[i].into(), nullifier.inputs[i].into());
            eq(inner_in.inputs[SECRET_LEN + i].into(), AB::Expr::from_u64(INNER_DOMAIN[i]));
            eq(leaf_in.inputs[i].into(), inner_out[i].into());
        }
        for i in 0..CONTEXT_LEN {
            eq(nullifier.inputs[SECRET_LEN + i].into(), pi(P_ROUND + i));
        }
        // All three notes belong to this pool.
        for c in [leaf_in, pay, change] {
            for i in 0..ACTION_LIMBS {
                eq(c.inputs[SECRET_LEN + VALUE_LIMBS + i].into(), pi(P_ACTION + i));
            }
        }
        let (leaf_out, null_out, commit_out, pay_out, change_out) =
            (out(leaf_in), out(nullifier), out(commit), out(pay), out(change));
        for i in 0..DIGEST_LEN {
            eq(null_out[i].into(), pi(P_NULLIFIER + i));
            eq(commit.inputs[i].into(), leaf_out[i].into());
            eq(commit_out[i].into(), pi(P_C + i));
            eq(pay_out[i].into(), pi(P_OUT_PAY + i));
            eq(change_out[i].into(), pi(P_OUT_CHANGE + i));
        }

        // Booleanity, every row, both layouts.
        for i in 0..BOOL_COLS {
            builder.assert_bool(x0[i].into());
        }
        // Range: a limb is the sum of 24 (boolean) columns.
        let mut bits_of = |cols: &[AB::Var], limb: AB::Expr| {
            let mut sum = AB::Expr::ZERO;
            for (i, c) in cols.iter().enumerate() {
                let bit: AB::Expr = (*c).into();
                sum += bit * AB::Expr::from_u64(1 << i);
            }
            builder.when_first_row().assert_eq(sum, limb);
        };
        let v = |c: &Cols<AB::Var>, j: usize| -> AB::Expr { c.inputs[SECRET_LEN + j].into() };
        let lb = VALUE_LIMB_BITS;
        bits_of(&x0[0..lb], v(pay, 0));
        bits_of(&x0[lb..2 * lb], v(pay, 1));
        bits_of(&x0[2 * lb..3 * lb], v(change, 0));
        bits_of(&x0[3 * lb..4 * lb], v(change, 1));
        bits_of(&x1[0..lb], pi(P_V_PUB));
        bits_of(&x1[lb..2 * lb], pi(P_V_PUB + 1));
        let e: [AB::Expr; VALUE_LIMBS] = [x1[BOOL_COLS].into(), x1[BOOL_COLS + 1].into()];
        bits_of(&x1[2 * lb..3 * lb], e[0].clone());
        bits_of(&x1[3 * lb..4 * lb], e[1].clone());

        // Conservation over the integers (every term < 2^26 < p).
        let c0: AB::Expr = x0[4 * lb].into();
        let c1: AB::Expr = x0[4 * lb + 1].into();
        let carry = c0 + c1 * AB::Expr::TWO;
        let mut eq = |l: AB::Expr, r: AB::Expr| builder.when_first_row().assert_eq(l, r);
        eq(
            v(leaf_in, 0) + carry.clone() * AB::Expr::from_u64(1 << VALUE_LIMB_BITS),
            v(pay, 0) + v(change, 0) + pi(P_V_PUB),
        );
        eq(v(leaf_in, 1), v(pay, 1) + v(change, 1) + pi(P_V_PUB + 1) + carry);

        // The pay note is 0 or at least `min_pay`: with `z = 1`,
        // `pay = min_pay + e` over the integers with `e` in range; with `z = 0`,
        // `pay = 0`. `min_pay` limbs are below 2^24 (the verifier checks the
        // public), so no term reaches p.
        let mborrow: AB::Expr = x1[4 * lb].into();
        let z: AB::Expr = x1[4 * lb + 1].into();
        eq(
            v(pay, 0) + mborrow.clone() * AB::Expr::from_u64(1 << VALUE_LIMB_BITS),
            z.clone() * pi(P_MIN_PAY) + e[0].clone(),
        );
        eq(v(pay, 1), z.clone() * pi(P_MIN_PAY + 1) + e[1].clone() + mborrow.clone());
        builder.when_first_row().assert_zero((AB::Expr::ONE - z.clone()) * v(pay, 0));
        builder.when_first_row().assert_zero((AB::Expr::ONE - z) * v(pay, 1));
    }
}

/// A transfer proof.
pub struct TransferProof {
    pub(crate) inner: Proof<ZkConfig>,
}

impl TransferProof {
    pub fn degree_bits(&self) -> usize {
        self.inner.degree_bits
    }

    #[cfg(feature = "wire")]
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(&self.inner).expect("Proof is always serializable")
    }

    #[cfg(feature = "wire")]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bincode::deserialize(bytes).ok().map(|inner| Self { inner })
    }

    #[cfg(feature = "wire-postcard")]
    pub fn to_postcard(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.inner).expect("Proof is always serializable")
    }

    #[cfg(feature = "wire-postcard")]
    pub fn from_postcard(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok().map(|inner| Self { inner })
    }
}

/// What the payer knows.
pub struct TransferWitness {
    pub secret: [u64; SECRET_LEN],
    pub value: u64,
    pub round: [u64; CONTEXT_LEN],
    pub blinder: [u64; BLINDER_LEN],
    /// (inner, value) of the payment note: the recipient's [`note_inner`].
    pub pay: ([u64; DIGEST_LEN], u64),
    /// (inner, value) of the change note.
    pub change: ([u64; DIGEST_LEN], u64),
    /// Leaves the pool in the clear (unshield + fees); 0 for an in-pool payment.
    pub v_pub: u64,
    /// The pool's minimum: the pay note must be 0 or at least this.
    pub min_pay: u64,
}

/// What everyone sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferPublic {
    pub action: [u64; ACTION_LIMBS],
    pub round: [u64; CONTEXT_LEN],
    pub c: [u64; DIGEST_LEN],
    pub nullifier: [u64; DIGEST_LEN],
    pub out_pay: [u64; DIGEST_LEN],
    pub out_change: [u64; DIGEST_LEN],
    pub v_pub: u64,
    pub min_pay: u64,
}

impl TransferPublic {
    fn values(&self) -> Option<Vec<Val>> {
        let v_pub = split_value(self.v_pub)?;
        let mut pis = Vec::with_capacity(TRANSFER_NUM_PUBLIC_VALUES);
        pis.extend(self.action.iter().map(|x| Val::from_u64(*x)));
        pis.extend(self.round.iter().map(|x| Val::from_u64(*x)));
        for d in [self.c, self.nullifier, self.out_pay, self.out_change] {
            pis.extend(d.iter().map(|x| Val::from_u64(*x)));
        }
        pis.extend(v_pub.iter().map(|x| Val::from_u64(*x)));
        pis.extend(split_value(self.min_pay)?.iter().map(|x| Val::from_u64(*x)));
        Some(pis)
    }
}

/// Every cell the trace is built from, unchecked: the honest prover fills it
/// from a [`TransferWitness`]; tests fill it by hand to play a cheating prover.
#[derive(Clone, Copy)]
pub(crate) struct TransferCells {
    pub secret: [u64; SECRET_LEN],
    /// Honestly `note_inner(secret)`; a cheating prover may put anything.
    pub in_inner: [u64; DIGEST_LEN],
    /// Honestly `INNER_DOMAIN`.
    pub inner_pad: [u64; CONTEXT_LEN],
    /// Honestly `secret`: the secret the nullifier is hashed from.
    pub nullifier_secret: [u64; SECRET_LEN],
    /// Honestly `None`: the leaf the commitment opens to (default: the input leaf).
    pub committed_leaf: Option<[u64; DIGEST_LEN]>,
    /// Honestly `None`: raw row-0 extras in place of the honest bit columns.
    pub raw_row0_extra: Option<[u64; TRANSFER_EXTRA]>,
    pub in_ctx: [u64; CONTEXT_LEN],
    pub round: [u64; CONTEXT_LEN],
    pub blinder: [u64; BLINDER_LEN],
    pub pay_inner: [u64; DIGEST_LEN],
    pub pay_ctx: [u64; CONTEXT_LEN],
    pub change_inner: [u64; DIGEST_LEN],
    pub change_ctx: [u64; CONTEXT_LEN],
    pub v_pub: [u64; VALUE_LIMBS],
    pub carry: u64,
    pub min_pay: [u64; VALUE_LIMBS],
    /// Pay-minimum gadget: `e`, borrow, selector.
    pub e: [u64; VALUE_LIMBS],
    pub mborrow: u64,
    pub z: u64,
}

/// Prove whatever `cells` say, at `2^log_rows` rows. Publics are computed
/// from the cells (action from the input note's context), so a cheating
/// prover's proof fails only on the constraints it actually breaks.
pub(crate) fn prove_transfer_cells(
    cells: &TransferCells,
    binding: &[u8; 32],
    num_queries: usize,
    log_blowup: usize,
    log_rows: usize,
    seed: Seed,
) -> (TransferProof, TransferPublic, [u64; DIGEST_LEN]) {
    let inner_input = pack(cells.secret, cells.inner_pad);
    let leaf_input = pack(cells.in_inner, cells.in_ctx);
    let nullifier_input = pack(cells.nullifier_secret, cells.round);
    let leaf = cells.committed_leaf.unwrap_or_else(|| digest_of(leaf_input));
    let mut commit_input = [0u64; WIDTH];
    commit_input[..DIGEST_LEN].copy_from_slice(&leaf);
    commit_input[DIGEST_LEN..].copy_from_slice(&cells.blinder);
    let pay_input = pack(cells.pay_inner, cells.pay_ctx);
    let change_input = pack(cells.change_inner, cells.change_ctx);

    // Rows alternate A = (inner, leaf, nullifier) and B = (commitment, pay,
    // change); only rows 0 and 1 are constrained beyond hash validity.
    let rows = 1usize << log_rows;
    let mut inputs: Vec<[Val; WIDTH]> = Vec::with_capacity(TRANSFER_VECTOR_LEN * rows);
    for r in 0..rows {
        let row = if r % 2 == 0 { [inner_input, leaf_input, nullifier_input] } else { [commit_input, pay_input, change_input] };
        for input in row {
            inputs.push(to_field(input));
        }
    }
    let poseidon: RowMajorMatrix<Val> = generate_vectorized_trace_rows::<
        Val,
        LinearLayers,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        TRANSFER_VECTOR_LEN,
    >(inputs, &constants(), 0);

    let mut x0: Vec<Val> = Vec::with_capacity(TRANSFER_EXTRA);
    for limb in [cells.pay_ctx[0], cells.pay_ctx[1], cells.change_ctx[0], cells.change_ctx[1]] {
        x0.extend(limb_bits(limb));
    }
    x0.push(Val::from_u64(cells.carry & 1));
    x0.push(Val::from_u64((cells.carry >> 1) & 1));
    x0.resize(TRANSFER_EXTRA, Val::ZERO);
    if let Some(raw) = cells.raw_row0_extra {
        x0 = raw.iter().map(|x| Val::from_u64(*x)).collect();
    }
    let mut x1: Vec<Val> = Vec::with_capacity(TRANSFER_EXTRA);
    for limb in [cells.v_pub[0], cells.v_pub[1], cells.e[0], cells.e[1]] {
        x1.extend(limb_bits(limb));
    }
    x1.push(Val::from_u64(cells.mborrow & 1));
    x1.push(Val::from_u64(cells.z & 1));
    x1.extend(cells.e.iter().map(|x| Val::from_u64(*x)));
    debug_assert_eq!(x1.len(), TRANSFER_EXTRA);

    let inner_width = TRANSFER_VECTOR_LEN * single_width();
    let width = inner_width + TRANSFER_EXTRA;
    let mut values = Vec::with_capacity(rows * width);
    for r in 0..rows {
        values.extend_from_slice(&poseidon.values[r * inner_width..(r + 1) * inner_width]);
        values.extend_from_slice(if r % 2 == 0 { &x0 } else { &x1 });
    }
    let trace = RowMajorMatrix::new(values, width);

    let mut action = [0u64; ACTION_LIMBS];
    action.copy_from_slice(&cells.in_ctx[VALUE_LIMBS..]);
    let public = TransferPublic {
        action,
        round: cells.round,
        c: compress(leaf, cells.blinder),
        nullifier: digest_of(nullifier_input),
        out_pay: digest_of(pay_input),
        out_change: digest_of(change_input),
        v_pub: cells.v_pub[0] | (cells.v_pub[1] << VALUE_LIMB_BITS),
        min_pay: cells.min_pay[0] | (cells.min_pay[1] << VALUE_LIMB_BITS),
    };
    let mut pis: Vec<Val> = Vec::with_capacity(TRANSFER_NUM_PUBLIC_VALUES);
    pis.extend(public.action.iter().map(|x| Val::from_u64(*x)));
    pis.extend(public.round.iter().map(|x| Val::from_u64(*x)));
    for d in [public.c, public.nullifier, public.out_pay, public.out_change] {
        pis.extend(d.iter().map(|x| Val::from_u64(*x)));
    }
    pis.extend(cells.v_pub.iter().map(|x| Val::from_u64(*x)));
    pis.extend(cells.min_pay.iter().map(|x| Val::from_u64(*x)));

    let config = make_zk_config_bound(num_queries, log_blowup, seed, Some(binding));
    let proof = prove(&config, &TransferAir::new(), trace, &pis);
    (TransferProof { inner: proof }, public, leaf)
}

/// Fill the pay-minimum gadget for `pay` against `z * min`. Honest when `pay`
/// is 0 (`z = 0`) or at least `min` (`z = 1`); otherwise the cells it returns
/// break a constraint, which is what the cheating-prover tests rely on.
pub(crate) fn min_gadget(pay: [u64; VALUE_LIMBS], min: [u64; VALUE_LIMBS], z: u64) -> ([u64; VALUE_LIMBS], u64, u64) {
    const P: u64 = (1 << 31) - 1;
    let (t_lo, t_hi) = (z * min[0], z * min[1]);
    let mborrow = u64::from(pay[0] < t_lo);
    let e_lo = (pay[0] + (mborrow << VALUE_LIMB_BITS) + P - t_lo) % P;
    let e_hi = (pay[1] + 2 * P - t_hi - mborrow) % P;
    ([e_lo, e_hi], mborrow, z)
}

/// Prove a transfer. `None` unless `value = pay + change + v_pub` with every
/// value below 2^48. Returns the proof, its publics, and the input leaf (the
/// caller feeds the same leaf and blinder to `prove_membership_crowd_for`).
pub fn prove_transfer(
    w: &TransferWitness,
    action: [u64; ACTION_LIMBS],
    binding: &[u8; 32],
    num_queries: usize,
    log_blowup: usize,
    seed: Seed,
) -> Option<(TransferProof, TransferPublic, [u64; DIGEST_LEN])> {
    let total = w.pay.1.checked_add(w.change.1)?.checked_add(w.v_pub)?;
    if total != w.value {
        return None;
    }
    let (v_in, pay, change, v_pub) = (split_value(w.value)?, split_value(w.pay.1)?, split_value(w.change.1)?, split_value(w.v_pub)?);
    let lo_sum = pay[0] + change[0] + v_pub[0];
    // value = sum, so the low limbs differ by a whole number of 2^24 steps.
    let carry = (lo_sum - v_in[0]) >> VALUE_LIMB_BITS;
    if w.pay.1 != 0 && w.pay.1 < w.min_pay {
        return None;
    }
    let min_pay = split_value(w.min_pay)?;
    let (e, mborrow, z) = min_gadget(pay, min_pay, u64::from(w.pay.1 != 0));
    let cells = TransferCells {
        secret: w.secret,
        in_inner: note_inner(w.secret),
        inner_pad: INNER_DOMAIN,
        nullifier_secret: w.secret,
        committed_leaf: None,
        raw_row0_extra: None,
        in_ctx: note_context(w.value, action)?,
        round: w.round,
        blinder: w.blinder,
        pay_inner: w.pay.0,
        pay_ctx: note_context(w.pay.1, action)?,
        change_inner: w.change.0,
        change_ctx: note_context(w.change.1, action)?,
        v_pub,
        carry,
        min_pay,
        e,
        mborrow,
        z,
    };
    Some(prove_transfer_cells(&cells, binding, num_queries, log_blowup, LOG_ROWS, seed))
}

/// Verify a transfer proof against its publics and the 32-byte binding its
/// transcript was seeded with. Rejects any trace height but production's.
pub fn verify_transfer(
    proof: &TransferProof,
    public: &TransferPublic,
    binding: &[u8; 32],
    num_queries: usize,
    log_blowup: usize,
) -> bool {
    if proof.inner.degree_bits != BINDING_DEGREE_BITS {
        return false;
    }
    let Some(pis) = public.values() else { return false };
    let config = make_zk_config_bound(num_queries, log_blowup, Seed::reproducible(0), Some(binding));
    verify_with_known_quotient_chunks(&config, &TransferAir::new(), &proof.inner, &pis, None, TRANSFER_LOG_NUM_QUOTIENT_CHUNKS)
        .is_ok()
}

// ---------------------------------------------------------------------------
// Proof of funds: a note in the tree holds at least `threshold`.
// ---------------------------------------------------------------------------

/// Poseidon2 blocks per row: inner, leaf, commitment.
const FUNDS_VECTOR_LEN: usize = 3;
/// Extra columns: d_lo, d_hi, 24 bits per limb of d and of the threshold, borrow.
const FUNDS_EXTRA: usize = VALUE_LIMBS + 2 * VALUE_LIMBS * VALUE_LIMB_BITS + 1;
/// Public values: `action(6) | C(8) | t_lo | t_hi`.
pub const FUNDS_NUM_PUBLIC_VALUES: usize = ACTION_LIMBS + DIGEST_LEN + VALUE_LIMBS;
/// log2 of the quotient-chunk count for [`FundsAir`] under ZK.
pub const FUNDS_LOG_NUM_QUOTIENT_CHUNKS: usize = 3;

type FundsInnerAir = VectorizedPoseidon2Air<
    Val,
    LinearLayers,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL_ROUNDS,
    PARTIAL_ROUNDS,
    FUNDS_VECTOR_LEN,
>;

/// `value - threshold = d >= 0` for the value inside a committed note. The
/// value limbs are in range by induction (every note entering the tree was
/// range-checked); `d` and the public threshold are range-checked here.
pub(crate) struct FundsAir {
    inner: FundsInnerAir,
}

impl FundsAir {
    pub(crate) fn new() -> Self {
        Self { inner: FundsInnerAir::new(constants()) }
    }
}

impl BaseAir<Val> for FundsAir {
    fn width(&self) -> usize {
        FUNDS_VECTOR_LEN * single_width() + FUNDS_EXTRA
    }

    fn num_public_values(&self) -> usize {
        FUNDS_NUM_PUBLIC_VALUES
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for FundsAir {
    fn eval(&self, builder: &mut AB) {
        let w = single_width();
        let inner_width = FUNDS_VECTOR_LEN * w;
        let mut sub: SubAirBuilder<AB, FundsInnerAir, Val> = SubAirBuilder::new(builder, 0..inner_width);
        self.inner.eval(&mut sub);

        let main = builder.main();
        let row = main.current_slice();
        let inner: &Cols<AB::Var> = row[..w].borrow();
        let leaf: &Cols<AB::Var> = row[w..2 * w].borrow();
        let commit: &Cols<AB::Var> = row[2 * w..3 * w].borrow();
        let extra = &row[inner_width..];
        let pis: Vec<AB::PublicVar> = builder.public_values().to_vec();
        let pi = |i: usize| -> AB::Expr { pis[i].into() };

        for i in 0..ACTION_LIMBS {
            builder.assert_eq(leaf.inputs[SECRET_LEN + VALUE_LIMBS + i].into(), pi(i));
        }
        let inner_out = inner.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
        for i in 0..SECRET_LEN {
            builder.assert_eq(inner.inputs[SECRET_LEN + i].into(), AB::Expr::from_u64(INNER_DOMAIN[i]));
            builder.assert_eq(leaf.inputs[i].into(), inner_out[i].into());
        }
        let leaf_out = leaf.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
        let commit_out = commit.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
        for i in 0..DIGEST_LEN {
            builder.assert_eq(commit.inputs[i].into(), leaf_out[i].into());
            builder.assert_eq(commit_out[i].into(), pi(ACTION_LIMBS + i));
        }

        let d: [AB::Expr; VALUE_LIMBS] = [extra[0].into(), extra[1].into()];
        let t: [AB::Expr; VALUE_LIMBS] = [pi(ACTION_LIMBS + DIGEST_LEN), pi(ACTION_LIMBS + DIGEST_LEN + 1)];
        let ranged = [d[0].clone(), d[1].clone(), t[0].clone(), t[1].clone()];
        for (r, limb) in ranged.iter().enumerate() {
            let mut sum = AB::Expr::ZERO;
            for i in 0..VALUE_LIMB_BITS {
                let bit: AB::Expr = extra[VALUE_LIMBS + r * VALUE_LIMB_BITS + i].into();
                builder.assert_bool(bit.clone());
                sum += bit * AB::Expr::from_u64(1 << i);
            }
            builder.assert_eq(sum, limb.clone());
        }
        let borrow: AB::Expr = extra[FUNDS_EXTRA - 1].into();
        builder.assert_bool(borrow.clone());
        let v = |j: usize| -> AB::Expr { leaf.inputs[SECRET_LEN + j].into() };
        builder.assert_eq(v(0) + borrow.clone() * AB::Expr::from_u64(1 << VALUE_LIMB_BITS), t[0].clone() + d[0].clone());
        builder.assert_eq(v(1), t[1].clone() + d[1].clone() + borrow);
    }
}

/// A proof-of-funds proof.
pub struct FundsProof {
    pub(crate) inner: Proof<ZkConfig>,
}

impl FundsProof {
    pub fn degree_bits(&self) -> usize {
        self.inner.degree_bits
    }

    #[cfg(feature = "wire")]
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(&self.inner).expect("Proof is always serializable")
    }

    #[cfg(feature = "wire")]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bincode::deserialize(bytes).ok().map(|inner| Self { inner })
    }

    #[cfg(feature = "wire-postcard")]
    pub fn to_postcard(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.inner).expect("Proof is always serializable")
    }

    #[cfg(feature = "wire-postcard")]
    pub fn from_postcard(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok().map(|inner| Self { inner })
    }
}

/// What the verifier of a proof of funds sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundsPublic {
    pub action: [u64; ACTION_LIMBS],
    pub c: [u64; DIGEST_LEN],
    pub threshold: u64,
}

fn funds_values(action: &[u64; ACTION_LIMBS], c: &[u64; DIGEST_LEN], t: [u64; VALUE_LIMBS]) -> Vec<Val> {
    let mut pis = Vec::with_capacity(FUNDS_NUM_PUBLIC_VALUES);
    pis.extend(action.iter().map(|x| Val::from_u64(*x)));
    pis.extend(c.iter().map(|x| Val::from_u64(*x)));
    pis.extend(t.iter().map(|x| Val::from_u64(*x)));
    pis
}

/// Unchecked cells for the funds trace (the cheating-prover harness).
#[derive(Clone, Copy)]
pub(crate) struct FundsCells {
    pub secret: [u64; SECRET_LEN],
    /// Honestly `note_inner(secret)`.
    pub inner: [u64; DIGEST_LEN],
    pub ctx: [u64; CONTEXT_LEN],
    pub blinder: [u64; BLINDER_LEN],
    pub t: [u64; VALUE_LIMBS],
    pub d: [u64; VALUE_LIMBS],
    pub borrow: u64,
}

pub(crate) fn prove_funds_cells(
    cells: &FundsCells,
    binding: &[u8; 32],
    num_queries: usize,
    log_blowup: usize,
    seed: Seed,
) -> (FundsProof, FundsPublic, [u64; DIGEST_LEN]) {
    let inner_input = pack(cells.secret, INNER_DOMAIN);
    let leaf_input = pack(cells.inner, cells.ctx);
    let leaf = digest_of(leaf_input);
    let mut commit_input = [0u64; WIDTH];
    commit_input[..DIGEST_LEN].copy_from_slice(&leaf);
    commit_input[DIGEST_LEN..].copy_from_slice(&cells.blinder);

    let rows = 1usize << LOG_ROWS;
    let mut inputs: Vec<[Val; WIDTH]> = Vec::with_capacity(FUNDS_VECTOR_LEN * rows);
    for _ in 0..rows {
        inputs.push(to_field(inner_input));
        inputs.push(to_field(leaf_input));
        inputs.push(to_field(commit_input));
    }
    let poseidon: RowMajorMatrix<Val> = generate_vectorized_trace_rows::<
        Val,
        LinearLayers,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
        FUNDS_VECTOR_LEN,
    >(inputs, &constants(), 0);

    let mut extra: Vec<Val> = Vec::with_capacity(FUNDS_EXTRA);
    extra.extend(cells.d.iter().map(|x| Val::from_u64(*x)));
    for limb in [cells.d[0], cells.d[1], cells.t[0], cells.t[1]] {
        extra.extend(limb_bits(limb));
    }
    extra.push(Val::from_u64(cells.borrow & 1));

    let inner_width = FUNDS_VECTOR_LEN * single_width();
    let width = inner_width + FUNDS_EXTRA;
    let mut values = Vec::with_capacity(rows * width);
    for r in 0..rows {
        values.extend_from_slice(&poseidon.values[r * inner_width..(r + 1) * inner_width]);
        values.extend_from_slice(&extra);
    }
    let mut action = [0u64; ACTION_LIMBS];
    action.copy_from_slice(&cells.ctx[VALUE_LIMBS..]);
    let c = compress(leaf, cells.blinder);
    let pis = funds_values(&action, &c, cells.t);
    let config = make_zk_config_bound(num_queries, log_blowup, seed, Some(binding));
    let proof = prove(&config, &FundsAir::new(), RowMajorMatrix::new(values, width), &pis);
    let public = FundsPublic { action, c, threshold: cells.t[0] | (cells.t[1] << VALUE_LIMB_BITS) };
    (FundsProof { inner: proof }, public, leaf)
}

/// Prove that the note `(secret, value)` of this pool holds at least
/// `threshold`. `None` if it does not or a value is out of range. The
/// `binding` (verifier nonce, price date, pool) seeds the transcript; build it
/// in the client. Returns the leaf for `prove_membership_crowd_for`.
#[allow(clippy::too_many_arguments)]
pub fn prove_funds(
    secret: [u64; SECRET_LEN],
    value: u64,
    action: [u64; ACTION_LIMBS],
    blinder: [u64; BLINDER_LEN],
    threshold: u64,
    binding: &[u8; 32],
    num_queries: usize,
    log_blowup: usize,
    seed: Seed,
) -> Option<(FundsProof, FundsPublic, [u64; DIGEST_LEN])> {
    let d = split_value(value.checked_sub(threshold)?)?;
    let (v, t) = (split_value(value)?, split_value(threshold)?);
    let borrow = u64::from(v[0] < t[0]);
    let cells = FundsCells { secret, inner: note_inner(secret), ctx: note_context(value, action)?, blinder, t, d, borrow };
    Some(prove_funds_cells(&cells, binding, num_queries, log_blowup, seed))
}

/// Verify a proof of funds. Rejects any trace height but production's.
pub fn verify_funds(proof: &FundsProof, public: &FundsPublic, binding: &[u8; 32], num_queries: usize, log_blowup: usize) -> bool {
    if proof.inner.degree_bits != BINDING_DEGREE_BITS {
        return false;
    }
    let Some(t) = split_value(public.threshold) else { return false };
    let pis = funds_values(&public.action, &public.c, t);
    let config = make_zk_config_bound(num_queries, log_blowup, Seed::reproducible(0), Some(binding));
    verify_with_known_quotient_chunks(&config, &FundsAir::new(), &proof.inner, &pis, None, FUNDS_LOG_NUM_QUOTIENT_CHUNKS).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u64; SECRET_LEN] = [11, 22, 33, 44, 55, 66, 77, 88];
    const ACTION: [u64; ACTION_LIMBS] = [101, 202, 303, 404, 505, 606];

    use crate::crowd::{prove_membership_crowd_for, verify_membership_crowd_for, CROWD_DEPTH};
    use crate::membership::PathStep;

    const NQ: usize = 12;
    const LB: usize = 7;
    const BINDING: [u8; 32] = [7u8; 32];
    const ROUND: [u64; CONTEXT_LEN] = [3, 0, 0, 0, 0, 0, 0, 0];
    const BLINDER: [u64; BLINDER_LEN] = [9, 8, 7, 6, 5, 4, 3, 2];
    const PAY_INNER: [u64; DIGEST_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];
    const CHANGE_INNER: [u64; DIGEST_LEN] = [8, 7, 6, 5, 4, 3, 2, 1];
    /// 10 USDC in 6-decimal base units.
    const MIN_PAY: u64 = 10_000_000;

    fn path() -> [PathStep; CROWD_DEPTH] {
        core::array::from_fn(|i| PathStep {
            sibling: core::array::from_fn(|j| ((i * 31 + j * 7 + 1) as u64) % ((1 << 31) - 1)),
            node_on_right: i % 3 == 0,
        })
    }

    fn witness(value: u64, pay: u64, change: u64, v_pub: u64) -> TransferWitness {
        TransferWitness {
            secret: SECRET,
            value,
            round: ROUND,
            blinder: BLINDER,
            pay: (PAY_INNER, pay),
            change: (CHANGE_INNER, change),
            v_pub,
            min_pay: MIN_PAY,
        }
    }

    #[test]
    fn honest_transfer_verifies_and_composes_with_membership() {
        for (value, pay, change, v_pub) in
            [
                (100_000_000, 25_000_000, 70_000_000, 5_000_000),
                ((1 << 24) + MIN_PAY + 5, MIN_PAY, (1 << 24) + 5, 0),
                ((1 << 48) - 1, (1 << 47), (1 << 47) - 1, 0),
                (30_000_000, 0, 18_000_000, 12_000_000), // exit: no pay note
            ]
        {
            let t0 = std::time::Instant::now();
            let (proof, public, leaf) =
                prove_transfer(&witness(value, pay, change, v_pub), ACTION, &BINDING, NQ, LB, Seed::reproducible(1)).expect("conserves");
            let ms = t0.elapsed().as_millis();
            // The pool rebuilds every leaf from (inner, value) alone.
            assert_eq!(leaf, value_leaf(note_inner(SECRET), value, ACTION).unwrap());
            assert_eq!(public.out_pay, value_leaf(PAY_INNER, pay, ACTION).unwrap());
            assert_eq!(public.out_change, value_leaf(CHANGE_INNER, change, ACTION).unwrap());
            assert_eq!(public.v_pub, v_pub);
            assert!(verify_transfer(&proof, &public, &BINDING, NQ, LB), "honest transfer {value} rejected");
            let (mproof, c, root) = prove_membership_crowd_for(&BINDING, leaf, BLINDER, &path(), NQ, LB, Seed::reproducible(2));
            assert_eq!(c, public.c, "membership and transfer must publish the same C");
            assert!(verify_membership_crowd_for(&BINDING, &mproof, c, root, NQ, LB));
            #[cfg(feature = "wire-postcard")]
            std::println!("transfer {value}: prove {ms} ms, proof {} B", proof.to_postcard().len());
            #[cfg(not(feature = "wire-postcard"))]
            std::println!("transfer {value}: prove {ms} ms");
        }
    }


    // ---- Kill-criterion negative tests: a cheating prover fills the cells.
    const P: u64 = (1 << 31) - 1;
    const LBN: usize = 2; // small blowup: soundness of the constraints, not of FRI, is under test

    fn ctx(lo: u64, hi: u64, action: [u64; ACTION_LIMBS]) -> [u64; CONTEXT_LEN] {
        let mut c = [0u64; CONTEXT_LEN];
        c[0] = lo;
        c[1] = hi;
        c[VALUE_LIMBS..].copy_from_slice(&action);
        c
    }

    fn cells(v_in: (u64, u64), pay: (u64, u64), change: (u64, u64), v_pub: (u64, u64), carry: u64) -> TransferCells {
        TransferCells {
            secret: SECRET,
            in_inner: note_inner(SECRET),
            inner_pad: INNER_DOMAIN,
            nullifier_secret: SECRET,
            committed_leaf: None,
            raw_row0_extra: None,
            in_ctx: ctx(v_in.0, v_in.1, ACTION),
            round: ROUND,
            blinder: BLINDER,
            pay_inner: PAY_INNER,
            pay_ctx: ctx(pay.0, pay.1, ACTION),
            change_inner: CHANGE_INNER,
            change_ctx: ctx(change.0, change.1, ACTION),
            v_pub: [v_pub.0, v_pub.1],
            carry,
            // Minimum 0 with z = 1: e = pay, so the tests above exercise only
            // the constraints they name.
            min_pay: [0, 0],
            e: [pay.0, pay.1],
            mborrow: 0,
            z: 1,
        }
    }

    fn with_min(mut c: TransferCells, min: u64, z: u64) -> TransferCells {
        c.min_pay = split_value(min).unwrap();
        let (e, mborrow, z) = min_gadget([c.pay_ctx[0], c.pay_ctx[1]], c.min_pay, z);
        c.e = e;
        c.mborrow = mborrow;
        c.z = z;
        c
    }

    fn accepts(c: &TransferCells) -> bool {
        let (proof, public, _) = prove_transfer_cells(c, &BINDING, NQ, LBN, LOG_ROWS, Seed::reproducible(5));
        verify_transfer(&proof, &public, &BINDING, NQ, LBN)
    }

    #[test]
    fn the_cheating_harness_accepts_an_honest_assignment() {
        // Control: without this, every rejection below could be a harness bug.
        assert!(accepts(&cells((100, 0), (60, 0), (30, 0), (10, 0), 0)));
        assert!(accepts(&cells((5, 1), ((1 << 24) - 1, 0), (6, 0), (0, 0), 1)));
    }

    #[test]
    fn inflation_by_one_is_rejected() {
        assert!(!accepts(&cells((100, 0), (60, 0), (41, 0), (0, 0), 0)));
    }

    #[test]
    fn inflation_in_high_limb_is_rejected() {
        // Low limbs balance; only the high-limb equation can catch 2^24 extra.
        assert!(!accepts(&cells((0, 1), (0, 2), (0, 0), (0, 0), 0)));
        assert!(!accepts(&cells((7, 1), (7, 1), (0, 1), (0, 0), 0)));
    }

    #[test]
    fn limb_wrap_is_rejected() {
        // lo: 10 + 1*2^24 = (2^24 + 10); hi: 0 = (p - 1) + 1 mod p. Only the range check stops it.
        assert!(!accepts(&cells((10, 0), ((1 << 24) + 10, P - 1), (0, 0), (0, 0), 1)));
    }

    #[test]
    fn field_wrap_is_rejected() {
        // lo: 10 = (p - 1) + 11 mod p.
        assert!(!accepts(&cells((10, 0), (P - 1, 0), (11, 0), (0, 0), 0)));
    }

    #[test]
    fn changed_v_pub_after_proving_is_rejected() {
        let (proof, mut public, _) = prove_transfer_cells(&cells((100, 0), (60, 0), (30, 0), (10, 0), 0), &BINDING, NQ, LBN, LOG_ROWS, Seed::reproducible(5));
        assert!(verify_transfer(&proof, &public, &BINDING, NQ, LBN));
        public.v_pub += 1;
        assert!(!verify_transfer(&proof, &public, &BINDING, NQ, LBN));
    }

    #[test]
    fn changed_binding_is_rejected() {
        let (proof, public, _) = prove_transfer_cells(&cells((100, 0), (60, 0), (30, 0), (10, 0), 0), &BINDING, NQ, LBN, LOG_ROWS, Seed::reproducible(5));
        assert!(!verify_transfer(&proof, &public, &[8u8; 32], NQ, LBN));
    }

    #[test]
    fn foreign_action_output_is_rejected() {
        let mut c = cells((100, 0), (60, 0), (40, 0), (0, 0), 0);
        c.pay_ctx = ctx(60, 0, [1, 1, 1, 1, 1, 1]);
        assert!(!accepts(&c));
    }

    #[test]
    fn zero_input_positive_output_is_rejected() {
        assert!(!accepts(&cells((0, 0), (5, 0), (0, 0), (0, 0), 0)));
        assert!(!accepts(&cells((0, 0), (0, 0), (0, 0), (1, 0), 0)));
    }

    #[test]
    fn wrong_degree_is_rejected() {
        let (proof, public, _) = prove_transfer_cells(&cells((100, 0), (60, 0), (40, 0), (0, 0), 0), &BINDING, NQ, LBN, LOG_ROWS + 1, Seed::reproducible(5));
        assert_ne!(proof.degree_bits(), BINDING_DEGREE_BITS);
        assert!(!verify_transfer(&proof, &public, &BINDING, NQ, LBN));
    }


    // ---- Proof of funds.
    fn funds_cells(value: (u64, u64), t: (u64, u64), d: (u64, u64), borrow: u64) -> FundsCells {
        FundsCells { secret: SECRET, inner: note_inner(SECRET), ctx: ctx(value.0, value.1, ACTION), blinder: BLINDER, t: [t.0, t.1], d: [d.0, d.1], borrow }
    }

    fn funds_accepts(c: &FundsCells) -> bool {
        let (proof, public, _) = prove_funds_cells(c, &BINDING, NQ, LBN, Seed::reproducible(6));
        verify_funds(&proof, &public, &BINDING, NQ, LBN)
    }

    #[test]
    fn funds_at_threshold_verifies() {
        let (proof, public, _) = prove_funds(SECRET, 5_000_000, ACTION, BLINDER, 5_000_000, &BINDING, NQ, LB, Seed::reproducible(3)).unwrap();
        assert_eq!(public.threshold, 5_000_000);
        assert!(verify_funds(&proof, &public, &BINDING, NQ, LB));
    }

    #[test]
    fn funds_above_threshold_verifies_and_composes_with_membership() {
        let value = (1 << 30) + 7; // crosses the limb boundary with a borrow
        let threshold = (1 << 24) + 9;
        let (proof, public, leaf) = prove_funds(SECRET, value, ACTION, BLINDER, threshold, &BINDING, NQ, LB, Seed::reproducible(3)).unwrap();
        assert!(verify_funds(&proof, &public, &BINDING, NQ, LB));
        let (mproof, c, root) = prove_membership_crowd_for(&BINDING, leaf, BLINDER, &path(), NQ, LB, Seed::reproducible(4));
        assert_eq!(c, public.c);
        assert!(verify_membership_crowd_for(&BINDING, &mproof, c, root, NQ, LB));
    }

    #[test]
    fn honest_prover_refuses_funds_below_threshold() {
        assert!(prove_funds(SECRET, 99, ACTION, BLINDER, 100, &BINDING, NQ, LB, Seed::reproducible(3)).is_none());
    }

    #[test]
    fn funds_harness_accepts_an_honest_assignment() {
        assert!(funds_accepts(&funds_cells((100, 0), (40, 0), (60, 0), 0)));
        assert!(funds_accepts(&funds_cells((5, 1), (10, 0), ((1 << 24) - 5, 0), 1)));
    }

    #[test]
    fn funds_below_threshold_is_rejected() {
        // value 99 < t 100: d = -1 as a field element, which no 24-bit decomposition can hold.
        assert!(!funds_accepts(&funds_cells((99, 0), (100, 0), (P - 1, 0), 0)));
        // ... or hide the deficit in a wrapped high limb.
        assert!(!funds_accepts(&funds_cells((99, 0), (100, 0), ((1 << 24) - 1, P - 1), 1)));
    }

    #[test]
    fn funds_below_threshold_with_ranged_difference_is_rejected() {
        // Every cell in range, only the low-limb equation can catch it: 99 != 100 + d_lo.
        for d_lo in [0, 1, 5, (1 << 24) - 1] {
            assert!(!funds_accepts(&funds_cells((99, 0), (100, 0), (d_lo, 0), 0)), "d_lo = {d_lo}");
        }
    }

    #[test]
    fn funds_threshold_wide_limb_is_rejected() {
        assert!(!funds_accepts(&funds_cells((100, 0), (P - 1, 0), (101, 0), 0)));
    }

    #[test]
    fn funds_proof_for_other_binding_is_rejected() {
        let (proof, public, _) = prove_funds(SECRET, 500, ACTION, BLINDER, 100, &BINDING, NQ, LB, Seed::reproducible(3)).unwrap();
        assert!(!verify_funds(&proof, &public, &[9u8; 32], NQ, LB));
        let mut raised = public;
        raised.threshold = 501;
        assert!(!verify_funds(&proof, &raised, &BINDING, NQ, LB));
    }

    #[test]
    fn the_pinned_value_chunk_counts_match_the_symbolic_pass() {
        use crate::zk::make_zk_config_tuned;
        use p3_uni_stark::{get_log_num_quotient_chunks, AirLayout, StarkGenericConfig};
        let config = make_zk_config_tuned(4, 1, Seed::reproducible(0));
        assert_eq!(config.is_zk(), 1);
        let layout = |width: usize, publics: usize| AirLayout {
            preprocessed_width: 0,
            main_width: width,
            num_public_values: publics,
            num_periodic_columns: 0,
            ..Default::default()
        };
        let air = TransferAir::new();
        let l = layout(BaseAir::<Val>::width(&air), BaseAir::<Val>::num_public_values(&air));
        assert_eq!(TRANSFER_LOG_NUM_QUOTIENT_CHUNKS, get_log_num_quotient_chunks::<Val, TransferAir>(&air, l, config.is_zk()));
        let air = FundsAir::new();
        let l = layout(BaseAir::<Val>::width(&air), BaseAir::<Val>::num_public_values(&air));
        assert_eq!(FUNDS_LOG_NUM_QUOTIENT_CHUNKS, get_log_num_quotient_chunks::<Val, FundsAir>(&air, l, config.is_zk()));
    }

    #[test]
    fn leaf_from_a_foreign_inner_is_rejected() {
        // Spend someone else's (bigger) note: their inner in the leaf, my secret
        // for the nullifier. The inner block ties the two.
        let mut c = cells((100, 0), (60, 0), (40, 0), (0, 0), 0);
        c.in_inner = note_inner([5; SECRET_LEN]);
        assert!(!accepts(&c));
    }

    #[test]
    fn funds_leaf_from_a_foreign_inner_is_rejected() {
        let mut c = funds_cells((100, 0), (40, 0), (60, 0), 0);
        c.inner = note_inner([5; SECRET_LEN]);
        assert!(!funds_accepts(&c));
    }

    #[test]
    fn inner_and_nullifier_of_one_secret_differ() {
        let round: [u64; CONTEXT_LEN] = [0; CONTEXT_LEN];
        assert_ne!(note_inner(SECRET), digest_of(pack(SECRET, round)));
    }

    #[test]
    fn pay_minimum_harness_accepts_honest_assignments() {
        assert!(accepts(&with_min(cells((100, 0), (60, 0), (40, 0), (0, 0), 0), 50, 1)));
        assert!(accepts(&with_min(cells((100, 0), (60, 0), (40, 0), (0, 0), 0), 60, 1)));
        // Borrow across the limb: pay = 2^24 + 3 >= min = 10.
        assert!(accepts(&with_min(cells((0, 2), (3, 1), ((1 << 24) - 3, 0), (0, 0), 1), 10, 1)));
        // Exit shape: no pay note, z = 0.
        assert!(accepts(&with_min(cells((100, 0), (0, 0), (40, 0), (60, 0), 0), 50, 0)));
    }

    #[test]
    fn pay_below_minimum_is_rejected() {
        assert!(!accepts(&with_min(cells((100, 0), (49, 0), (51, 0), (0, 0), 0), 50, 1)));
        assert!(!accepts(&with_min(cells((5, 1), (5, 1), (0, 0), (0, 0), 0), 6 + (1 << 24), 1)));
    }

    #[test]
    fn pay_below_minimum_without_borrow_is_rejected() {
        // The cheater skips the borrow so the high limbs balance; only the
        // low-limb equation (49 = 50 + e_lo) can catch it.
        for e_lo in [0, 5, (1 << 24) - 1] {
            let mut c = with_min(cells((100, 0), (49, 0), (51, 0), (0, 0), 0), 50, 1);
            c.mborrow = 0;
            c.e = [e_lo, 0];
            assert!(!accepts(&c), "e_lo = {e_lo}");
        }
    }

    #[test]
    fn pay_below_minimum_in_high_limb_is_rejected() {
        // Low limbs made to balance with an in-range e_lo; e_hi = 0. Only the
        // high-limb equation can catch it.
        let mut c = with_min(cells((60, 0), (60, 0), (0, 0), (0, 0), 0), 1 << 24, 1);
        c.mborrow = 0;
        c.e = [60, 0];
        assert!(!accepts(&c));
        let mut c = with_min(cells((5, 1), (5, 1), (0, 0), (0, 0), 0), 6 + (1 << 24), 1);
        c.mborrow = 1;
        c.e = [(1 << 24) - 1, 0];
        assert!(!accepts(&c));
    }

    #[test]
    fn nonzero_pay_cannot_dodge_the_minimum_with_z_zero() {
        assert!(!accepts(&with_min(cells((100, 0), (5, 0), (95, 0), (0, 0), 0), 50, 0)));
        assert!(!accepts(&with_min(cells((0, 1), (0, 1), (0, 0), (0, 0), 0), 50, 0)));
    }

    #[test]
    fn changed_min_pay_after_proving_is_rejected() {
        let c = with_min(cells((100, 0), (60, 0), (40, 0), (0, 0), 0), 50, 1);
        let (proof, mut public, _) = prove_transfer_cells(&c, &BINDING, NQ, LBN, LOG_ROWS, Seed::reproducible(5));
        assert!(verify_transfer(&proof, &public, &BINDING, NQ, LBN));
        public.min_pay = 40;
        assert!(!verify_transfer(&proof, &public, &BINDING, NQ, LBN));
    }

    #[test]
    fn honest_prover_refuses_pay_below_minimum() {
        assert!(prove_transfer(&witness(MIN_PAY * 2, MIN_PAY - 1, MIN_PAY + 1, 0), ACTION, &BINDING, NQ, LB, Seed::reproducible(1)).is_none());
    }

    /// Measured in the verifier program's LiteSVM tests at production
    /// parameters: a 573-column proof (FundsAir) peaks at 1,302,094 CU per
    /// stage transaction; a 1146-column one ran out of the 256 KB heap in
    /// TRANSCRIPT. Keep every value AIR at or under the proven-good width.
    #[test]
    fn value_air_widths_fit_the_on_chain_budget() {
        const PROVEN_GOOD: usize = 576;
        let t = BaseAir::<Val>::width(&TransferAir::new());
        let f = BaseAir::<Val>::width(&FundsAir::new());
        std::println!("transfer width {t}, funds width {f}");
        assert!(t <= PROVEN_GOOD && f <= PROVEN_GOOD, "transfer {t}, funds {f}");
    }

    #[test]
    fn commitment_to_another_leaf_is_rejected() {
        // Spend a fabricated 1,000,000 note while C (what membership checks)
        // opens to a real, poorer leaf of the tree: inflation unless the
        // commitment is tied to the spent leaf.
        let mut c = cells((1_000_000, 0), (600_000, 0), (400_000, 0), (0, 0), 0);
        c.committed_leaf = Some(value_leaf(note_inner([5; SECRET_LEN]), 10, ACTION).unwrap());
        assert!(!accepts(&c));
    }

    #[test]
    fn nullifier_from_another_secret_is_rejected() {
        // A fresh nullifier for the same note would let it be spent twice.
        let mut c = cells((100, 0), (60, 0), (40, 0), (0, 0), 0);
        c.nullifier_secret = [6; SECRET_LEN];
        assert!(!accepts(&c));
    }

    #[test]
    fn inner_under_another_domain_is_rejected() {
        let mut c = cells((100, 0), (60, 0), (40, 0), (0, 0), 0);
        c.inner_pad = [0; CONTEXT_LEN];
        c.in_inner = digest_of(pack(SECRET, c.inner_pad));
        assert!(!accepts(&c));
    }

    #[test]
    fn non_boolean_bit_columns_are_rejected() {
        // Field wrap on the change note (10 = 0 + (p - 1) + 11, 11 leaving in
        // the clear) with a "bit" column holding p - 1: the change limb
        // recomposes and the pay note is 0, so only booleanity stops it.
        let mut c = cells((10, 0), (0, 0), (P - 1, 0), (11, 0), 0);
        let mut raw = [0u64; TRANSFER_EXTRA];
        raw[2 * VALUE_LIMB_BITS] = P - 1; // change lo = (p - 1) * 2^0
        c.raw_row0_extra = Some(raw);
        assert!(!accepts(&c));
        // Control: the same shape with an honest 11-unit change is accepted.
        assert!(accepts(&cells((22, 0), (0, 0), (11, 0), (11, 0), 0)));
    }

    #[test]
    fn non_conserving_witness_is_refused_by_the_honest_prover() {
        assert!(prove_transfer(&witness(100, 60, 50, 0), ACTION, &BINDING, NQ, LB, Seed::reproducible(1)).is_none());
        assert!(prove_transfer(&witness(1 << 48, 1 << 47, 1 << 47, 0), ACTION, &BINDING, NQ, LB, Seed::reproducible(1)).is_none());
    }

    #[test]
    fn split_join_round_trips() {
        for v in [0u64, 1, (1 << 24) - 1, 1 << 24, (1 << 24) + 5, (1 << 48) - 1] {
            let l = split_value(v).expect("in range");
            assert!(l.iter().all(|x| *x < 1 << 24), "limb out of range for {v}");
            assert_eq!(join_value(l), Some(v));
        }
    }

    #[test]
    fn split_refuses_2_pow_48() {
        assert_eq!(split_value(1 << 48), None);
        assert_eq!(split_value(u64::MAX), None);
    }

    #[test]
    fn join_refuses_wide_limb() {
        assert_eq!(join_value([1 << 24, 0]), None);
        assert_eq!(join_value([0, 1 << 24]), None);
    }

    #[test]
    fn value_leaf_matches_permute_of_context() {
        let ctx = note_context(1_000_000, ACTION).unwrap();
        assert_eq!(ctx[..VALUE_LIMBS], split_value(1_000_000).unwrap());
        assert_eq!(ctx[VALUE_LIMBS..], ACTION);
        let inner = note_inner(SECRET);
        let mut input = [0u64; WIDTH];
        input[..DIGEST_LEN].copy_from_slice(&inner);
        input[DIGEST_LEN..].copy_from_slice(&ctx);
        let out = permute(input);
        assert_eq!(value_leaf(inner, 1_000_000, ACTION).unwrap(), core::array::from_fn(|i| out[i]));
    }

    #[test]
    fn value_leaf_differs_by_value() {
        let inner = note_inner(SECRET);
        assert_ne!(value_leaf(inner, 1, ACTION), value_leaf(inner, 2, ACTION));
        assert_eq!(value_leaf(inner, 1 << 48, ACTION), None);
    }
}
