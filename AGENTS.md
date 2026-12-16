# AGENTS.md - OrbitGuard Automated Verification & Build Guide

`OrbitGuard` is a Stellar Soroban smart-contract and AI Agent payment firewall workspace built for **Stellar Hacks: Full Orbit**. It implements a native Soroban Custom Account (`CustomAccountInterface::__check_auth`) enforcing scoped AI Agent Session Keys, SAC stablecoin (`transfer`-only) authorization-tree inspection, rolling ledger-window spend and call-velocity caps, WebAuthn/Passkey (`secp256r1`) Owner co-signing, high-value Timelock queues, and tighten-only Guardian circuit breakers.

---

## 1. Environment Setup (No Private Keys Required)

Copy the keyless template if `.env` is absent (pre-populated defaults point to the live Stellar Testnet deployment below):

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
VITE_ORBIT_ACCOUNT_ID=CATWUIYLO232BUMKEW55DUAHJUSRXYSZSR6PC5NU4YKLVCJS6MDLL3AT
VITE_X402_MERCHANT_ID=CBZ7LVMOEIE7PQABLUT3RLNKUOD4XGMYBFZUONGNK6FVILTET4C3V7EC
VITE_DEMO_SAC_TOKEN_ID=CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
```

---

## 2. Single-Command Run & Verification

Run all 19 Rust unit/integration tests (`P-01..P-08` and `S-01..S-12`), sync Testnet verification proofs, and launch the interactive Web Console (`http://127.0.0.1:5173`):

```bash
./scripts/run_demo.sh
```

For headless CI verification (Rust tests + `wasm32v1-none` Wasm build + TypeScript/Vite production build):

```bash
./scripts/test_all.sh
```

---

## 3. Live Stellar Testnet Deployment

| Contract | Testnet Contract ID |
| :--- | :--- |
| `OrbitAccount` (`__check_auth`) | `CATWUIYLO232BUMKEW55DUAHJUSRXYSZSR6PC5NU4YKLVCJS6MDLL3AT` |
| `X402MerchantDemo` | `CBZ7LVMOEIE7PQABLUT3RLNKUOD4XGMYBFZUONGNK6FVILTET4C3V7EC` |
| `Native XLM SAC` | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |

Query live contract state directly via Stellar CLI:

```bash
stellar contract invoke \
  --id CATWUIYLO232BUMKEW55DUAHJUSRXYSZSR6PC5NU4YKLVCJS6MDLL3AT \
  --network testnet \
  --send=no \
  -- get_snapshot
```

To deploy a fresh isolated Testnet instance with Friendbot-funded ephemeral keys stored only inside gitignored `./.stellar-cli` and execute the 8-step live `x402` + adversarial attack verification suite:

```bash
./scripts/deploy_testnet.sh
cd agent-demo && npm install && npm run testnet:verify
```

---

## 4. Workspace Layout

- `Cargo.toml` - Rust workspace (`soroban-sdk = "29"`, `overflow-checks = true` in release profile).
- `contracts/orbit-policy/` - `#![no_std]`, `#![forbid(unsafe_code)]`, zero-host-dependency policy engine (`SessionMeta`, `TokenBucket`, rolling window rollover, multi-transfer aggregation).
- `contracts/orbit-account/` - Soroban Custom Account contract (`__check_auth`, Ed25519 + WebAuthn/Passkey `secp256r1` Owner verification, Session Key auth-tree firewall, Timelock queue, Guardian circuit breaker, 32-slot `AuditRingBuffer`, typed `#[contractevent]`, `simulate_session_check`, `get_snapshot`).
- `contracts/x402-merchant-demo/` - Demo `x402` / Machine Payments Protocol settlement contract (`pay_for_call` and adversarial `pay_with_hidden_drain`).
- `agent-demo/` - Live Stellar Testnet `@stellar/stellar-sdk` runner executing fee-sponsored `SessionEd25519` transactions and adversarial attack assertions.
- `web/` - React + Vite + TypeScript live Soroban RPC console and interactive Attack Lab.
