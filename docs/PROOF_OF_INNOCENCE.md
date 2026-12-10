# Proof of innocence at deposit

Pool instructions (`programs/vineland-pool`): `set_screening` and
`deposit_screened`. Client: `client/src/arch/poi.rs`. Devnet run:
[`POI_DEVNET_RUN.md`](POI_DEVNET_RUN.md), list file
[`sanctions/devnet-demo-list.txt`](sanctions/devnet-demo-list.txt).

- The pool authority publishes a sanctions set as the root of an *indexed*
  Merkle tree (SHA-256, domain-separated): each leaf is the open interval
  between two consecutive members of the sorted set, with 0x00..00 and
  0xff..ff sentinels. The account also stores the depth, the size and the
  SHA-256 of the canonical list file, so anyone can rebuild the root from
  the published list.
- `deposit_screened` lets an address deposit **without an allowlist entry**
  if it proves it is not in the set: one interval `(low, high)` with
  `low < depositor < high` and the interval's path to the current root
  (path length must equal the published depth). A listed address is never
  strictly inside an interval, so it cannot deposit this way. On devnet:
  the clean depositor's deposit lands (~33k CU at depth 9 in LiteSVM); the
  listed depositor is refused with `Sanctioned` (reusing someone else's
  interval), `BadScreeningProof` (an invented interval), and the plain
  `deposit` path refuses it for lack of an allowlist entry.
- Updating the set replaces the root; proofs against an old root are
  refused (tested in `client/tests/poi.rs`).

**Honest scope.**
- This is a proof checked by the pool, not a zero-knowledge proof. In this
  pool the depositor's address is public at deposit (the deposit record
  names it), so zero knowledge would hide nothing; it would matter to screen
  a *source of funds* kept private, which this does not do.
- It screens the depositor's address only, against one list; it does not
  trace where the depositor's tokens came from.
- The devnet list is a demo list (random addresses plus the run's listed
  key), not a real sanctions list. Who publishes the list, and whether it
  is the right list, is the pool authority's responsibility.
- Allowlisted members can still use the plain `deposit`; a pool that wants
  screening for everyone simply allowlists no one.
