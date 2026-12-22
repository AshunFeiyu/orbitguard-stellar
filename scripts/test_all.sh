#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

cd "$ROOT_DIR"

echo "=== [1/6] Running OrbitGuard Pure Policy Unit Tests (P-01..P-08) ==="
cargo test -p orbit-policy -- --nocapture

echo ""
echo "=== [2/6] Running OrbitAccount + Real SAC + x402 Multi-Hop Integration Suite (S-01..S-14) ==="
cargo test -p orbit-account -p x402-merchant-demo

echo ""
echo "=== [3/6] Building Soroban Release Wasm Contracts (wasm32v1-none) ==="
stellar contract build

echo ""
echo "=== [4/6] Building Web Console TypeScript & Production Bundle ==="
if [ -d "$ROOT_DIR/web/node_modules" ]; then
  (cd "$ROOT_DIR/web" && npm run build)
fi

echo ""
echo "=== [5/6] Running @orbitguard/mcp SDK & MCP Stdio Server Tests ==="
if [ -f "$ROOT_DIR/packages/orbitguard-mcp/package.json" ]; then
  if [ ! -d "$ROOT_DIR/packages/orbitguard-mcp/node_modules" ]; then
    (cd "$ROOT_DIR/packages/orbitguard-mcp" && npm install --no-audit --no-fund --registry=https://registry.npmjs.org/)
  fi
  (cd "$ROOT_DIR/packages/orbitguard-mcp" && npm test)
else
  echo "  Skipping packages/orbitguard-mcp (package.json not present)"
fi

echo ""
echo "=== [6/6] Running Real HTTP 402 (x402) Payment Firewall E2E Demo ==="
if [ -f "$ROOT_DIR/agent-demo/src/x402_client_demo.mjs" ]; then
  if [ ! -d "$ROOT_DIR/agent-demo/node_modules" ]; then
    (cd "$ROOT_DIR/agent-demo" && npm install --no-audit --no-fund --registry=https://registry.npmjs.org/)
  fi
  (cd "$ROOT_DIR/agent-demo" && npm run x402:demo)
else
  echo "  Skipping agent-demo x402:demo (agent-demo/src/x402_client_demo.mjs not present)"
fi

echo ""
echo "✅ All OrbitGuard Rust tests, Wasm artifacts, Web build, MCP server tests, and HTTP 402 E2E checks succeeded."
ls -lh target/wasm32v1-none/release/*.wasm
