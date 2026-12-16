#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

cd "$ROOT_DIR"

echo "=== [1/4] Verifying OrbitGuard Rust Contracts & Test Suite ==="
cargo test -p orbit-policy -p orbit-account -p x402-merchant-demo

echo ""
echo "=== [2/4] Syncing Testnet Scenario Report into Web Public Assets ==="
mkdir -p "$ROOT_DIR/web/public"
if [ -f "$ROOT_DIR/deployments/testnet_scenarios.json" ]; then
  cp "$ROOT_DIR/deployments/testnet_scenarios.json" "$ROOT_DIR/web/public/testnet_scenarios.json"
  echo "  Synced deployments/testnet_scenarios.json -> web/public/testnet_scenarios.json"
fi

echo ""
echo "=== [3/4] Installing Web Console Dependencies (if needed) ==="
cd "$ROOT_DIR/web"
if [ ! -d "node_modules" ]; then
  npm install --no-audit --no-fund
fi

echo ""
echo "=== [4/4] Starting OrbitGuard Interactive Console at http://127.0.0.1:5173 ==="
exec npm run dev
