//! The Route B relayer loop as a library: read the verifier buffer on chain,
//! send the steps it lacks, never SEAL before every WRITE is on chain, repeat
//! until the buffer is finalized. `bin/route_b_run.rs` inlines the same loop
//! (with a deliberate drop for its resume demo); the Route A sequencer uses
//! this one.

use solana_sdk::signature::{Keypair, Signature, Signer};

use super::buffer::progress;
use super::route_b::{DirectPlan, Step};
use crate::v2::Rpc;
use crate::BoundWithdraw;

/// Drive the staged verification to FINALIZE. `on_tx(index, label, sig)` is
/// called for every landed transaction. Returns the number of passes.
pub fn relay_staged(
    rpc: &Rpc,
    plan: &DirectPlan,
    bundle: &BoundWithdraw,
    relayer: &Keypair,
    buffer: &Keypair,
    on_tx: &mut dyn FnMut(usize, &str, Signature),
) -> Result<usize, String> {
    let read = || -> Result<_, String> {
        let data = rpc.client.get_account(&buffer.pubkey()).ok().map(|a| a.data);
        progress(data.as_deref(), plan, bundle, &relayer.pubkey()).map_err(|e| format!("buffer: {e:?}"))
    };
    let mut passes = 0;
    loop {
        let p = read()?;
        if p.finalized {
            return Ok(passes);
        }
        passes += 1;
        if passes > 4 {
            return Err("no progress after 4 passes".into());
        }
        for k in p.remaining() {
            let t = &plan.txs[k];
            if plan.steps[k] == Step::Seal && !read()?.ready_to_seal(plan) {
                break;
            }
            let extra: Vec<&Keypair> = if t.buffer_signs { vec![buffer] } else { vec![] };
            match rpc.land(&t.instructions, relayer, &extra) {
                Ok((sig, _)) => on_tx(k, &t.label, sig),
                Err(_) => break, // re-read the chain on the next pass
            }
        }
    }
}
