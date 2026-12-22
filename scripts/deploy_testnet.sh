#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
STELLAR_CFG="$ROOT_DIR/.stellar-cli"
NETWORK="${STELLAR_NETWORK:-testnet}"
FRESH=0

for arg in "$@"; do
  case "$arg" in
    --fresh)
      FRESH=1
      ;;
    -h|--help)
      echo "Usage: $0 [--fresh]"
      echo "  --fresh  Deploy brand-new OrbitAccount and X402MerchantDemo instances (ignoring cached aliases)"
      echo "           while reusing funded identities in ./.stellar-cli."
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--fresh]" >&2
      exit 1
      ;;
  esac
done

cd "$ROOT_DIR"
mkdir -p "$STELLAR_CFG" "$ROOT_DIR/deployments"

retry_rpc() {
  local attempt=1
  local max_attempts=5
  while true; do
    if "$@"; then
      return 0
    fi
    if [ "$attempt" -ge "$max_attempts" ]; then
      echo "❌ Command failed after $max_attempts attempts: $*" >&2
      return 1
    fi
    echo "⚠️  Transient RPC error (attempt $attempt/$max_attempts), retrying in ${attempt}s..." >&2
    sleep "$attempt"
    attempt=$((attempt + 1))
  done
}

echo "=== [1/5] Building OrbitGuard Soroban Wasm Artifacts ==="
stellar contract build

ORBIT_WASM="$ROOT_DIR/target/wasm32v1-none/release/orbit_account.wasm"
MERCHANT_WASM="$ROOT_DIR/target/wasm32v1-none/release/x402_merchant_demo.wasm"

echo ""
echo "=== [2/5] Provisioning & Funding Ephemeral Testnet Identities (Keyless Repo) ==="
for ID_NAME in orbit_deployer orbit_guardian x402_treasury usdc_issuer; do
  if ! stellar keys address "$ID_NAME" --config-dir "$STELLAR_CFG" >/dev/null 2>&1; then
    retry_rpc stellar keys generate "$ID_NAME" --network "$NETWORK" --fund --config-dir "$STELLAR_CFG"
  fi
done

DEPLOYER_G="$(stellar keys address orbit_deployer --config-dir "$STELLAR_CFG")"
GUARDIAN_G="$(stellar keys address orbit_guardian --config-dir "$STELLAR_CFG")"
TREASURY_G="$(stellar keys address x402_treasury --config-dir "$STELLAR_CFG")"
USDC_ISSUER_G="$(stellar keys address usdc_issuer --config-dir "$STELLAR_CFG")"

OWNER_HEX="$(node -e '
const g = process.argv[1];
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
let bits = 0, value = 0;
const out = [];
for (const ch of g) {
  const idx = alphabet.indexOf(ch);
  if (idx === -1) throw new Error("Invalid StrKey char");
  value = (value << 5) | idx;
  bits += 5;
  if (bits >= 8) {
    out.push((value >>> (bits - 8)) & 0xff);
    bits -= 8;
  }
}
const raw = Buffer.from(out);
process.stdout.write(raw.subarray(1, 33).toString("hex"));
' "$DEPLOYER_G")"

echo "  Deployer / Owner G-Addr : $DEPLOYER_G"
echo "  Owner Ed25519 Pubkey Hex: $OWNER_HEX"
echo "  Guardian G-Addr         : $GUARDIAN_G"
echo "  x402 Merchant G-Addr    : $TREASURY_G"
echo "  USDC Issuer G-Addr      : $USDC_ISSUER_G"

echo ""
echo "=== [3/5] Resolving Native XLM SAC & Deploying Classic-Wrapped USDC SAC ==="
XLM_SAC_ID="$(stellar contract id asset --asset native --network "$NETWORK" --config-dir "$STELLAR_CFG")"
echo "  Native XLM SAC Contract : $XLM_SAC_ID"

USDC_ASSET="USDC:$USDC_ISSUER_G"
USDC_SAC_ID="$(stellar contract id asset --asset "$USDC_ASSET" --network "$NETWORK" --config-dir "$STELLAR_CFG")"
if stellar contract invoke --id "$USDC_SAC_ID" --source-account usdc_issuer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- decimals >/dev/null 2>&1; then
  echo "  Reusing USDC SAC        : $USDC_SAC_ID ($USDC_ASSET)"
else
  retry_rpc stellar contract asset deploy \
    --asset "$USDC_ASSET" \
    --source-account usdc_issuer \
    --network "$NETWORK" \
    --alias usdc_sac \
    --config-dir "$STELLAR_CFG" >/dev/null || \
  stellar contract invoke --id "$USDC_SAC_ID" --source-account usdc_issuer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- decimals >/dev/null 2>&1
  echo "  Deployed USDC SAC       : $USDC_SAC_ID ($USDC_ASSET)"
fi

# Classic G-accounts require a trustline before receiving a non-native Classic-wrapped SAC asset.
TREASURY_USDC_AUTH="$(stellar contract invoke --id "$USDC_SAC_ID" --source-account orbit_deployer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- authorized --id "$TREASURY_G" 2>/dev/null | tr -d '"\r\n ' || true)"
if [ "$TREASURY_USDC_AUTH" != "true" ]; then
  echo "  Establishing USDC trustline for x402_treasury ($TREASURY_G)..."
  retry_rpc stellar tx new change-trust \
    --source-account x402_treasury \
    --line "$USDC_ASSET" \
    --network "$NETWORK" \
    --config-dir "$STELLAR_CFG" >/dev/null
else
  echo "  x402_treasury USDC trustline already active."
fi

echo ""
echo "=== [4/5] Deploying OrbitAccount & X402MerchantDemo to Testnet ==="
if [ "$FRESH" -eq 0 ] && ORBIT_ACCOUNT_ID="$(stellar contract alias show orbit_account --network "$NETWORK" --config-dir "$STELLAR_CFG" 2>/dev/null)" && [ -n "$ORBIT_ACCOUNT_ID" ]; then
  echo "  Reusing OrbitAccount    : $ORBIT_ACCOUNT_ID"
else
  if [ "$FRESH" -eq 1 ]; then
    echo "  --fresh enabled: deploying brand-new OrbitAccount..."
  fi
  ORBIT_ACCOUNT_ID="$(retry_rpc stellar contract deploy \
    --wasm "$ORBIT_WASM" \
    --source-account orbit_deployer \
    --network "$NETWORK" \
    --alias orbit_account \
    --config-dir "$STELLAR_CFG")"
  echo "  OrbitAccount Contract ID: $ORBIT_ACCOUNT_ID"
fi

if [ "$FRESH" -eq 0 ] && X402_MERCHANT_ID="$(stellar contract alias show x402_merchant --network "$NETWORK" --config-dir "$STELLAR_CFG" 2>/dev/null)" && [ -n "$X402_MERCHANT_ID" ]; then
  echo "  Reusing X402Merchant    : $X402_MERCHANT_ID"
else
  if [ "$FRESH" -eq 1 ]; then
    echo "  --fresh enabled: deploying brand-new X402MerchantDemo..."
  fi
  X402_MERCHANT_ID="$(retry_rpc stellar contract deploy \
    --wasm "$MERCHANT_WASM" \
    --source-account orbit_deployer \
    --network "$NETWORK" \
    --alias x402_merchant \
    --config-dir "$STELLAR_CFG")"
  echo "  X402Merchant Contract ID: $X402_MERCHANT_ID"
fi

echo ""
echo "=== [5/5] Initializing Contracts & Funding OrbitAccount Multi-Asset Treasury ==="
if ! stellar contract invoke --id "$ORBIT_ACCOUNT_ID" --source-account orbit_deployer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- get_config >/dev/null 2>&1; then
  retry_rpc stellar contract invoke \
    --id "$ORBIT_ACCOUNT_ID" \
    --source-account orbit_deployer \
    --network "$NETWORK" \
    --config-dir "$STELLAR_CFG" \
    -- init \
    --owner_ed25519 "$OWNER_HEX" \
    --guardian "$GUARDIAN_G" \
    --min_timelock_delay_ledgers 5 \
    --max_session_ttl_ledgers 604800
else
  echo "  OrbitAccount already initialized."
fi

MERCHANT_CFG="$(retry_rpc stellar contract invoke --id "$X402_MERCHANT_ID" --source-account orbit_deployer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- get_config)"
if [ "$MERCHANT_CFG" = "null" ] || [ -z "$MERCHANT_CFG" ]; then
  retry_rpc stellar contract invoke \
    --id "$X402_MERCHANT_ID" \
    --source-account orbit_deployer \
    --network "$NETWORK" \
    --config-dir "$STELLAR_CFG" \
    -- init \
    --treasury "$TREASURY_G" \
    --accepted_token "$XLM_SAC_ID" \
    --min_price 10000000
else
  echo "  X402MerchantDemo already initialized."
fi

ORBIT_XLM_BAL="$(retry_rpc stellar contract invoke --id "$XLM_SAC_ID" --source-account orbit_deployer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- balance --id "$ORBIT_ACCOUNT_ID" | tr -d '"\r\n ')"
if [ "${ORBIT_XLM_BAL:-0}" -lt 500000000 ]; then
  retry_rpc stellar contract invoke \
    --id "$XLM_SAC_ID" \
    --source-account orbit_deployer \
    --network "$NETWORK" \
    --config-dir "$STELLAR_CFG" \
    -- transfer \
    --from "$DEPLOYER_G" \
    --to "$ORBIT_ACCOUNT_ID" \
    --amount 1000000000
  echo "  Funded OrbitAccount with 100.0 XLM (1000000000 stroops)."
else
  echo "  OrbitAccount XLM already funded ($ORBIT_XLM_BAL stroops)."
fi

ORBIT_USDC_BAL="$(retry_rpc stellar contract invoke --id "$USDC_SAC_ID" --source-account usdc_issuer --network "$NETWORK" --config-dir "$STELLAR_CFG" --send=no -- balance --id "$ORBIT_ACCOUNT_ID" | tr -d '"\r\n ')"
if [ "${ORBIT_USDC_BAL:-0}" -lt 5000000000 ]; then
  retry_rpc stellar contract invoke \
    --id "$USDC_SAC_ID" \
    --source-account usdc_issuer \
    --network "$NETWORK" \
    --config-dir "$STELLAR_CFG" \
    -- mint \
    --to "$ORBIT_ACCOUNT_ID" \
    --amount 10000000000
  echo "  Minted 1,000.00 USDC (10000000000 stroops) to OrbitAccount."
else
  echo "  OrbitAccount USDC already funded ($ORBIT_USDC_BAL stroops)."
fi

cat > "$ROOT_DIR/.env" <<EOF
STELLAR_NETWORK=$NETWORK
STELLAR_RPC_URL=https://soroban-testnet.stellar.org
STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
VITE_STELLAR_RPC_URL=https://soroban-testnet.stellar.org
VITE_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
VITE_ORBIT_ACCOUNT_ID=$ORBIT_ACCOUNT_ID
VITE_X402_MERCHANT_ID=$X402_MERCHANT_ID
VITE_DEMO_SAC_TOKEN_ID=$XLM_SAC_ID
VITE_USDC_SAC_TOKEN_ID=$USDC_SAC_ID
EOF

cat > "$ROOT_DIR/deployments/testnet.json" <<EOF
{
  "network": "$NETWORK",
  "rpcUrl": "https://soroban-testnet.stellar.org",
  "orbitAccountId": "$ORBIT_ACCOUNT_ID",
  "x402MerchantId": "$X402_MERCHANT_ID",
  "nativeXlmSacId": "$XLM_SAC_ID",
  "usdcSacId": "$USDC_SAC_ID",
  "usdcIssuerAddress": "$USDC_ISSUER_G",
  "ownerPublicKeyHex": "$OWNER_HEX",
  "deployerAddress": "$DEPLOYER_G",
  "guardianAddress": "$GUARDIAN_G",
  "merchantTreasuryAddress": "$TREASURY_G"
}
EOF

echo ""
echo "✅ Testnet deployment complete! Saved metadata to deployments/testnet.json and .env"
