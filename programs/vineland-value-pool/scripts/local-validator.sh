#!/usr/bin/env bash
# Plan 2, Task 3: a local validator running the SBPF v3 builds.
#  - The verifier is loaded at genesis at 8vPH... (the pool only accepts proof
#    buffers that program owns, and we hold no keypair for that id).
#  - The value pool goes through `solana program deploy`, the path SIMD-0500
#    closes to SBPF v0-v2 on devnet, so the run also proves the v3 build deploys.
#
# Build first, here and in mirror-pool programs/riverrun-m31-verifier:
#   cargo build-sbf --arch v3 --sbf-out-dir target/deploy-v3
# Run:   POOL_KEYPAIR=<Cwfd15... program keypair> WORK=<empty dir> scripts/local-validator.sh
# Then:  VINELAND_RPC=http://127.0.0.1:8899 cargo test --release -- --ignored on_a_validator --nocapture
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=${WORK:?an empty directory for the ledger and a throwaway payer}
pool_keypair=${POOL_KEYPAIR:?the Cwfd15... program keypair}
pool_so=$here/target/deploy-v3/vineland_value_pool.so
verifier_so=$here/../../vendor/riverrun/programs/riverrun-m31-verifier/target/deploy-v3/riverrun_m31_verifier.so
url=http://127.0.0.1:8899

solana-test-validator --reset --quiet --ledger "$work/ledger" \
  --upgradeable-program 8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo "$verifier_so" none &
validator=$!
trap 'kill $validator 2>/dev/null' EXIT
until solana -u "$url" cluster-version >/dev/null 2>&1; do sleep 1; done
echo "validator up: $(solana -u "$url" cluster-version)"

echo "SIMD-0500 (no new SBPF v0-v2 deploys):"
solana -u "$url" feature status B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g

payer=$work/payer.json
[ -f "$payer" ] || solana-keygen new --no-bip39-passphrase --silent -o "$payer" >/dev/null
solana -u "$url" airdrop 100 "$(solana address -k "$payer")" >/dev/null
solana -u "$url" program deploy --keypair "$payer" --program-id "$pool_keypair" "$pool_so"
echo "READY: value pool deployed from the v3 build, verifier v3 at genesis; ledger in $work"
wait $validator
