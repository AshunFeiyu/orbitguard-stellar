#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

echo "=== OrbitGuard Toolchain Preflight ==="
echo -n "rustc:   " && rustc --version
echo -n "cargo:   " && cargo --version
echo -n "stellar: " && stellar --version
echo -n "node:    " && node --version
echo -n "npm:     " && npm --version

echo "Installed Rust targets:"
rustup target list --installed | sed 's/^/  - /'
