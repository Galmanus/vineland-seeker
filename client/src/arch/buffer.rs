//! Resume a Route B run from the verifier buffer on chain.
//!
//! The source of truth for how far a verification got is the buffer account
//! itself: the riverrun verifier writes its progress there (sealed flag, per
//! slot stage flags and query bitmap, finalized flag) and the proof bytes sit
//! in the account's data. [`progress`] reads that account and marks each
//! transaction of a [`DirectPlan`] as done or not, so a relayer that crashed
//! (or whose transactions were dropped) sends only what is missing. Nothing is
//! kept in memory or on disk; a restarted relayer needs the bundle, the buffer
//! address and the chain.
//!
//! Layout: the pool-facing prefix and bookkeeping offsets are the verifier's
//! public `staged::B_*` constants. The per-slot header offsets (`S_LEN`,
//! `S_FLAGS`, `S_BITMAP`) and the flag bits are private in the verifier at the
//! pinned revision (`ce5e8c7`), so they are mirrored here; the LiteSVM test
//! `tests/route_b_resume.rs` checks them against the real verifier binary.

use riverrun_m31_verifier::{client::WRITE_CHUNK, staged};
use solana_sdk::pubkey::Pubkey;

use super::route_b::{DirectPlan, Step};
use crate::BoundWithdraw;

const S_LEN: usize = 0;
const S_FLAGS: usize = 4;
const S_BITMAP: usize = 8;
const FLAG_TRANSCRIPT: u8 = 1;
const FLAG_OOD: u8 = 2;
const FLAG_QUOTIENT: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeError {
    /// The account exists but is not a buffer of this layout.
    NotABuffer,
    /// It is a buffer, but for another authority, kind, recipient or proof:
    /// resuming would pay to verify something else.
    ForeignBuffer(&'static str),
    /// SEAL landed while some WRITE had not: the verifier froze and indexed
    /// the wrong bytes, so this buffer can never finalize. CLOSE it (rent
    /// back) and start over with a new buffer. [`Progress::ready_to_seal`]
    /// exists to prevent this.
    SealedOverOtherBytes,
}

/// What the chain says about one plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// One flag per plan transaction, in plan order.
    pub done: Vec<bool>,
    pub sealed: bool,
    pub finalized: bool,
}

impl Progress {
    /// Every WRITE of `plan` is on chain byte for byte. A relayer must check
    /// this right before SEAL: the verifier seals whatever the account holds.
    pub fn ready_to_seal(&self, plan: &DirectPlan) -> bool {
        plan.steps.iter().zip(&self.done).all(|(s, d)| *d || !matches!(s, Step::Write { .. } | Step::CreateInit))
    }

    /// Plan indices still to send, in order.
    pub fn remaining(&self) -> Vec<usize> {
        self.done.iter().enumerate().filter(|(_, d)| !**d).map(|(i, _)| i).collect()
    }
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

fn slot_base(slot: u8) -> usize {
    staged::B_SLOTS + slot as usize * staged::SLOT_LEN
}

/// Reads the buffer's data (`None` if the account does not exist) against the
/// plan built for `b` with authority `authority`.
pub fn progress(data: Option<&[u8]>, plan: &DirectPlan, b: &BoundWithdraw, authority: &Pubkey) -> Result<Progress, ResumeError> {
    let Some(d) = data else {
        return Ok(Progress { done: vec![false; plan.steps.len()], sealed: false, finalized: false });
    };
    if d.len() < staged::B_PROOFS || d[staged::B_VERSION] != 1 {
        return Err(ResumeError::NotABuffer);
    }
    if d[staged::B_AUTHORITY..staged::B_AUTHORITY + 32] != authority.to_bytes() {
        return Err(ResumeError::ForeignBuffer("authority"));
    }
    if d[staged::B_KIND] != staged::KIND_CROWD | staged::KIND_BOUND {
        return Err(ResumeError::ForeignBuffer("kind"));
    }
    if d[staged::B_RECIPIENT..staged::B_RECIPIENT + 32] != b.recipient().to_bytes() {
        return Err(ResumeError::ForeignBuffer("recipient"));
    }
    if d.len() != plan.buffer_len {
        return Err(ResumeError::ForeignBuffer("size"));
    }
    let proofs = [&b.binding, &b.membership];
    let mut start = staged::B_PROOFS;
    let mut ranges = [0..0, 0..0];
    for (s, p) in proofs.iter().enumerate() {
        let len = u32_at(d, slot_base(s as u8) + S_LEN).ok_or(ResumeError::NotABuffer)? as usize;
        if len != p.len() {
            return Err(ResumeError::ForeignBuffer("slot length"));
        }
        ranges[s] = start..start + len;
        start += len;
    }
    let sealed = d[staged::B_SEALED] != 0;
    let finalized = d[staged::B_FINALIZED] != 0;
    let flags = |s: u8| d[slot_base(s) + S_FLAGS];
    let bitmap = |s: u8| u64_at(d, slot_base(s) + S_BITMAP).unwrap_or(0);

    let mut done = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let ok = finalized
            || match step {
                Step::CreateInit => true,
                Step::Write { slot, chunk } => {
                    let s = *slot as usize;
                    let from = chunk * WRITE_CHUNK;
                    let to = (from + WRITE_CHUNK).min(proofs[s].len());
                    sealed || d.get(ranges[s].start + from..ranges[s].start + to) == proofs[s].get(from..to)
                }
                Step::Seal => sealed,
                Step::Transcript(s) => flags(*s) & FLAG_TRANSCRIPT != 0,
                Step::Quotient(s) => flags(*s) & FLAG_QUOTIENT != 0,
                Step::Ood(s) => flags(*s) & FLAG_OOD != 0,
                Step::Queries { slot, positions } => positions.iter().all(|p| *p < 64 && bitmap(*slot) & (1u64 << p) != 0),
                Step::Finalize => finalized,
            };
        done.push(ok);
    }
    if sealed && !(0..2).all(|s: usize| d.get(ranges[s].clone()) == Some(proofs[s].as_slice())) {
        // Sealed over other bytes: verification would not be of this proof.
        return Err(ResumeError::SealedOverOtherBytes);
    }
    Ok(Progress { done, sealed, finalized })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::route_b::tests::production_shaped_plan;
    use solana_sdk::signer::Signer;

    /// A buffer as INIT leaves it: header fields only, proof region zero.
    fn initialized(plan: &DirectPlan, b: &BoundWithdraw, authority: &Pubkey) -> Vec<u8> {
        let mut d = vec![0u8; plan.buffer_len];
        d[staged::B_VERSION] = 1;
        d[staged::B_KIND] = staged::KIND_CROWD | staged::KIND_BOUND;
        d[staged::B_AUTHORITY..staged::B_AUTHORITY + 32].copy_from_slice(authority.as_ref());
        d[staged::B_RECIPIENT..staged::B_RECIPIENT + 32].copy_from_slice(b.recipient().as_ref());
        d[slot_base(0)..slot_base(0) + 4].copy_from_slice(&(b.binding.len() as u32).to_le_bytes());
        d[slot_base(1)..slot_base(1) + 4].copy_from_slice(&(b.membership.len() as u32).to_le_bytes());
        d
    }

    #[test]
    fn a_missing_account_means_start_from_the_top() {
        let (plan, b, a, _) = production_shaped_plan();
        let p = progress(None, &plan, &b, &a.pubkey()).unwrap();
        assert_eq!(p.remaining().len(), 213);
    }

    #[test]
    fn written_chunks_are_recognized_byte_for_byte() {
        let (plan, b, a, _) = production_shaped_plan();
        let mut d = initialized(&plan, &b, &a.pubkey());
        // chunks 0 and 2 of slot 0 landed, chunk 1 did not
        let p0 = staged::B_PROOFS;
        d[p0..p0 + WRITE_CHUNK].copy_from_slice(&b.binding[..WRITE_CHUNK]);
        d[p0 + 2 * WRITE_CHUNK..p0 + 3 * WRITE_CHUNK].copy_from_slice(&b.binding[2 * WRITE_CHUNK..3 * WRITE_CHUNK]);
        let p = progress(Some(&d), &plan, &b, &a.pubkey()).unwrap();
        assert_eq!(&p.remaining()[..3], &[2, 4, 5], "create+INIT (0), chunk 0 (1), chunk 2 (3) are done");
        assert!(!p.ready_to_seal(&plan));
        // a chunk with one wrong byte is not done
        d[p0 + 5] ^= 0xff;
        assert!(!progress(Some(&d), &plan, &b, &a.pubkey()).unwrap().done[1]);
    }

    #[test]
    fn stage_flags_and_query_bits_mark_verification_steps() {
        let (plan, b, a, _) = production_shaped_plan();
        let mut d = initialized(&plan, &b, &a.pubkey());
        let p0 = staged::B_PROOFS;
        d[p0..p0 + b.binding.len()].copy_from_slice(&b.binding);
        d[p0 + b.binding.len()..].copy_from_slice(&b.membership);
        assert!(progress(Some(&d), &plan, &b, &a.pubkey()).unwrap().ready_to_seal(&plan));
        d[staged::B_SEALED] = 1;
        d[slot_base(0) + S_FLAGS] = FLAG_TRANSCRIPT | FLAG_QUOTIENT;
        d[slot_base(0) + S_BITMAP..slot_base(0) + S_BITMAP + 8].copy_from_slice(&0b0111u64.to_le_bytes());
        let p = progress(Some(&d), &plan, &b, &a.pubkey()).unwrap();
        let left: Vec<&Step> = p.remaining().iter().map(|&i| &plan.steps[i]).collect();
        assert_eq!(left[0], &Step::Ood(0));
        assert_eq!(left[1], &Step::Queries { slot: 0, positions: vec![2, 3] }, "[0,1] done; [2,3] has only bit 2");
        assert_eq!(left.last(), Some(&&Step::Finalize));
        d[staged::B_FINALIZED] = 1;
        assert!(progress(Some(&d), &plan, &b, &a.pubkey()).unwrap().remaining().is_empty());
    }

    #[test]
    fn foreign_buffers_are_refused() {
        let (plan, b, a, _) = production_shaped_plan();
        let d = initialized(&plan, &b, &a.pubkey());
        assert_eq!(progress(Some(&d), &plan, &b, &Pubkey::new_unique()), Err(ResumeError::ForeignBuffer("authority")));
        let mut other = d.clone();
        other[staged::B_RECIPIENT] ^= 1;
        assert_eq!(progress(Some(&other), &plan, &b, &a.pubkey()), Err(ResumeError::ForeignBuffer("recipient")));
        let mut sealed_other = d.clone();
        sealed_other[staged::B_SEALED] = 1;
        assert_eq!(progress(Some(&sealed_other), &plan, &b, &a.pubkey()), Err(ResumeError::SealedOverOtherBytes));
        assert_eq!(progress(Some(&d[..100]), &plan, &b, &a.pubkey()), Err(ResumeError::NotABuffer));
    }
}
