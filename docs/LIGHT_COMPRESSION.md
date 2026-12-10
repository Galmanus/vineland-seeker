# Light Protocol ZK compression: not built

The architecture sketch stores note history as compressed accounts via
Light Protocol. This branch does not do it. Why, concretely:

1. **Indexer and prover.** Writing a compressed account needs a validity
   proof (Groth16) over Light's state trees, served by the Photon indexer
   and Light's prover. On devnet those are offered through a ZK-compression
   RPC (Helius) that needs an API key; the public `api.devnet.solana.com`
   does not serve them. This box has no such key, and running the full
   Photon indexer + prover locally against devnet is a separate deployment.
2. **Toolchain.** The pool is Anchor 1.1.2; Light's `light-sdk` pins its
   own Anchor/Solana crate versions, so CPI from the pool needs a
   dependency alignment that is its own piece of work.
3. **What it would change.** The pool already keeps only the Poseidon2-M31
   tree on chain (one zero-copy account) plus one small `DepositRecord` and
   one `NullifierRecord` per note. Compression would move those per-note
   records into Light's trees; the verifier and the tree root stay as they
   are.

To build it: get a ZK-compression RPC endpoint for devnet, add `light-sdk`
behind a feature, and replace `DepositRecord`/`NullifierRecord` creation
with compressed-account CPIs whose proofs the client fetches from Photon.
