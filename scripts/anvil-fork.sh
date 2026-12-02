#!/usr/bin/env bash
# A persistent Base mainnet fork for integration work (contract development and the flow scripts): OP-stack mode so the RIP-7212
# P-256 precompile is present, pinned block, state saved to contracts/.anvil/state.json between runs.
#   BASE_RPC_URL=<Base RPC> contracts/scripts/anvil-fork.sh
# Reset: delete contracts/.anvil/state.json.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${BASE_RPC_URL:?set BASE_RPC_URL to a Base mainnet JSON-RPC endpoint}"
BLOCK="${FORK_BLOCK:-52269000}"
PORT="${ANVIL_PORT:-8547}"
mkdir -p .anvil
exec anvil --optimism --fork-url "$BASE_RPC_URL" --fork-block-number "$BLOCK" --port "$PORT" \
  --state .anvil/state.json --state-interval 30 --chain-id 8453
