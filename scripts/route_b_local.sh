#!/usr/bin/env bash
# Route B end to end on a local solana-test-validator: the pool built from this
# repository and the verifier binary dumped from devnet, at their devnet
# addresses. Needs the agave CLI on PATH and ~/.config/solana/id.json.
#   (cd programs/vineland-pool && cargo-build-sbf --arch v0)
#   solana program dump -u devnet 8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo /tmp/riverrun_m31_verifier.so
#   RIVERRUN_VERIFIER_SO=/tmp/riverrun_m31_verifier.so scripts/route_b_local.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RIVERRUN_VERIFIER_SO:?set RIVERRUN_VERIFIER_SO to the dumped verifier .so}"
LEDGER="$(mktemp -d)"
solana-test-validator --reset --quiet --ledger "$LEDGER" --rpc-port 8899 \
  --bpf-program 3W1FD5Q1ELFzVAoJUasSj3aZGmgs4zrRdgfZZV1K5VXi programs/vineland-pool/target/deploy/vineland_pool.so \
  --bpf-program 8vPHUTH27WXYNvNoaBTJGWWceNSVrNXHZSTYkaywkcYo "$RIVERRUN_VERIFIER_SO" &
VALIDATOR=$!
trap 'kill $VALIDATOR; wait $VALIDATOR 2>/dev/null || true; rm -rf "$LEDGER"' EXIT
curl -s --retry 60 --retry-connrefused --retry-delay 1 http://127.0.0.1:8899 \
  -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' >/dev/null
solana airdrop 10 "$(solana address)" --url http://127.0.0.1:8899 >/dev/null
(cd client && VINELAND_RPC=http://127.0.0.1:8899 ROUTE_B_DROP_EVERY="${ROUTE_B_DROP_EVERY:-40}" cargo run --release --bin route_b_run)
