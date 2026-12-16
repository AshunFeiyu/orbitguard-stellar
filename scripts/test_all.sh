#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

cd "$ROOT_DIR"

echo "=== [1/4] Running OrbitGuard Pure Policy Unit Tests (P-01..P-08) ==="
cargo test -p orbit-policy -- --nocapture

echo ""
echo "=== [2/4] Running OrbitAccount + Real SAC + x402 Multi-Hop Integration Suite (S-01..S-12) ==="
cargo test -p orbit-account -p x402-merchant-demo

echo ""
echo "=== [3/4] Building Soroban Release Wasm Contracts (wasm32v1-none) ==="
stellar contract build

echo ""
echo "=== [4/4] Building Web Console TypeScript & Production Bundle ==="
if [ -d "$ROOT_DIR/web/node_modules" ]; then
  (cd "$ROOT_DIR/web" && npm run build)
fi

echo ""
echo "✅ All OrbitGuard tests, Wasm artifacts, and Web builds succeeded."
ls -lh target/wasm32v1-none/release/*.wasm
