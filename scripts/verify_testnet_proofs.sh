#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="/opt/homebrew/bin:$HOME/.local/bin:$PATH"

cd "$ROOT_DIR"

if [ ! -d "$ROOT_DIR/agent-demo/node_modules" ]; then
  echo "Installing agent-demo dependencies (zero secrets required)..."
  npm --prefix "$ROOT_DIR/agent-demo" install --no-audit --no-fund
fi

exec npm --prefix "$ROOT_DIR/agent-demo" run testnet:audit -- "$@"
