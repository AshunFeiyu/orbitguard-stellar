# AGENTS.md - OrbitGuard Automated Verification & Build Guide

`OrbitGuard` is a Stellar Soroban smart-contract and AI Agent payment firewall workspace built for **Stellar Hacks: Full Orbit**. It implements a native Soroban Custom Account (`CustomAccountInterface::__check_auth`) enforcing scoped AI Agent Session Keys, multi-asset SAC (`transfer`-only) authorization-tree inspection, rolling ledger-window spend and call-velocity caps, live WebAuthn/Passkey (`secp256r1`) Owner co-signing, high-value Timelock queues, tighten-only Guardian circuit breakers, and automatic Soroban storage TTL extensions (`extend_ttl` + permissionless `bump_ttl`).

---

## 1. Environment Setup (No Private Keys Required)

Copy the keyless template if `.env` is absent (pre-populated defaults point to the live Stellar Testnet v2 deployment below):

```bash
cp -n .env.example .env
```

Example variables (`.env.example`):

```dotenv
STELLAR_NETWORK=testnet
STELLAR_RPC_URL=https://soroban-testnet.stellar.org
STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
VITE_STELLAR_RPC_URL=https://soroban-testnet.stellar.org
VITE_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
VITE_ORBIT_ACCOUNT_ID=CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS
VITE_X402_MERCHANT_ID=CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD
VITE_DEMO_SAC_TOKEN_ID=CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
VITE_USDC_SAC_TOKEN_ID=CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR
```

---

## 2. Single-Command Run & Verification

Run all 21 Rust unit/integration tests (`P-01..P-08` and `S-01..S-14`), sync Testnet verification proofs, and launch the interactive Web Console (`http://127.0.0.1:5173`):

```bash
./scripts/run_demo.sh
```

For zero-secret on-chain audit verification against live Stellar Testnet RPC (verifies all 16 confirmed TX hashes + 9 live contract state parity assertions without any private key):

```bash
./scripts/verify_testnet_proofs.sh
```

For headless CI verification (21 Rust tests + `wasm32v1-none` Wasm build + TypeScript/Vite production build):

```bash
./scripts/test_all.sh
```

---

## 3. Live Stellar Testnet Deployment (v2 — Active Through Late Jan 2027)

| Contract | Testnet Contract ID |
| :--- | :--- |
| `OrbitAccount` (`__check_auth`, `35,548 B`) | `CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS` |
| `X402MerchantDemo` (`4,990 B`) | `CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD` |
| `Native XLM SAC` | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| `Classic-Wrapped USDC SAC` | `CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR` |

Query live contract state directly via Stellar CLI:

```bash
stellar contract invoke \
  --id CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS \
  --network testnet \
  --send=no \
  -- get_snapshot
```

To deploy a brand-new isolated Testnet instance (`--fresh`) with Friendbot-funded ephemeral keys stored only inside gitignored `./.stellar-cli` and execute the full 16-TX + 8-block live Testnet suite:

```bash
./scripts/deploy_testnet.sh --fresh
cd agent-demo && npm install && npm run testnet:verify && npm run testnet:audit
```

---

## 4. Workspace Layout

- `Cargo.toml` - Rust workspace (`soroban-sdk = "29"`, `overflow-checks = true` in release profile).
- `contracts/orbit-policy/` - `#![no_std]`, `#![forbid(unsafe_code)]`, zero-host-dependency policy engine (`SessionMeta`, `TokenBucket`, rolling window rollover, multi-transfer aggregation).
- `contracts/orbit-account/` - Soroban Custom Account contract (`__check_auth`, Ed25519 + live WebAuthn/Passkey `secp256r1` Owner verification, multi-asset Session Key auth-tree firewall, 3-state Timelock queue, tighten-only Guardian circuit breaker, automatic `extend_ttl` + permissionless `bump_ttl`, Owner `set_max_session_ttl`, bounded 32-slot `AuditRingBuffer`, typed `#[contractevent]`, `simulate_session_check`, `get_snapshot`).
- `contracts/x402-merchant-demo/` - Demo `x402` / Machine Payments Protocol settlement contract (`pay_for_call` and adversarial `pay_with_hidden_drain`).
- `agent-demo/` - Live Stellar Testnet `@stellar/stellar-sdk` stress runner (`run_agent_scenarios.mjs`) and zero-secret judge chain-audit verifier (`verify_onchain.mjs`).
- `web/` - React + Vite + TypeScript live multi-asset Soroban RPC console, interactive Attack Lab, and Security Threat Model.
