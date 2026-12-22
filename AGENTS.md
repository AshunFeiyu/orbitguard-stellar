# AGENTS.md - OrbitGuard Automated Verification & Build Guide

`OrbitGuard` is a Stellar Soroban smart-contract and AI Agent payment firewall workspace built for **Stellar Hacks: Full Orbit**. It implements a native Soroban Custom Account (`CustomAccountInterface::__check_auth`) enforcing scoped AI Agent Session Keys, multi-asset SAC (`transfer`-only) authorization-tree inspection, rolling ledger-window spend and call-velocity caps, live WebAuthn/Passkey (`secp256r1`) Owner co-signing, high-value Timelock queues, tighten-only Guardian circuit breakers, automatic Soroban storage TTL extensions (`extend_ttl` + permissionless `bump_ttl`), an `@orbitguard/mcp` Model Context Protocol server & SDK, and a real HTTP `402 Payment Required` (`x402`) end-to-end handshake demo.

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

## 2. Judge-Agent & Developer Verification Commands (Zero Secrets)

Run these commands directly from the repository root to verify live Testnet proofs, MCP tools, HTTP `402` enforcement, and the full Rust/Wasm/Web CI pipeline without configuring any private key:

### A. Zero-Secret Live Stellar Testnet Audit (~5 seconds)

Verifies all 16 confirmed Testnet TX hashes and 9 live contract state parity assertions (`90.00 XLM`, `990.00 USDC`, `frozen=false`, `passkey_configured=true`, 3-state timelocks, 16 audit entries) directly against Stellar Testnet RPC:

```bash
./scripts/verify_testnet_proofs.sh
```

### B. `@orbitguard/mcp` MCP Stdio Server & TypeScript SDK Tests

Spawns `packages/orbitguard-mcp/bin/orbitguard-mcp.mjs` over stdio JSON-RPC 2.0 and verifies all 4 tools (`orbitguard_get_vault_status`, `orbitguard_simulate_guard`, `orbitguard_verify_tx`, `orbitguard_generate_policy_snippet`) against live Stellar Testnet RPC:

```bash
cd packages/orbitguard-mcp && npm install && npm test
```

### C. Real HTTP `402 Payment Required` (`x402`) E2E Handshake

Boots the local HTTP `402` merchant server on an ephemeral port, verifies `0 XLM` hot-key custody vs `90.00 XLM + 990.00 USDC` vault custody, runs a compliant `HTTP 402 -> live simulate_session_check ALLOWED (#0) -> X-Payment-Tx Testnet RPC check -> HTTP 200` flow, and proves a malicious `HTTP 402 SAC::approve(900 XLM)` payload is halted with `BLOCKED (#19 TokenFunctionForbidden)` and `0 stroops` lost:

```bash
cd agent-demo && npm run x402:demo
```

### D. Full Headless CI Suite (All 6 Checks)

Runs all 21 Rust unit/integration tests (`P-01..P-08` and `S-01..S-14`), builds `wasm32v1-none` Soroban contracts, builds the Obsidian Web Console TypeScript/Vite bundle, runs `@orbitguard/mcp` `npm test`, and executes `agent-demo` `npm run x402:demo`:

```bash
./scripts/test_all.sh
```

### E. Interactive Local Web Console (`http://127.0.0.1:5173`)

Runs Rust contract tests, syncs `deployments/testnet_scenarios.json`, and launches the local Obsidian Telemetry Console:

```bash
./scripts/run_demo.sh
```

Live hosted console quick-check URLs (zero wallet required):
- Console overview: `https://ashunfeiyu.github.io/orbitguard-stellar/`
- 1-click `SAC::approve` attack preload: `https://ashunfeiyu.github.io/orbitguard-stellar/?demo=approve`
- Deep-link Passkey proof receipt: `https://ashunfeiyu.github.io/orbitguard-stellar/?tab=proofs&tx=1ada27ee7fdd1e9b2fb720d3a3cd33d2d269326080526c2318f8f59c0d09f12c`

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
- `packages/orbitguard-mcp/` - Reusable `@orbitguard/mcp` TypeScript/ESM SDK (`src/sdk.mjs`) and MCP JSON-RPC 2.0 stdio server (`src/mcp-server.mjs`, `bin/orbitguard-mcp.mjs`) exposing 4 live Testnet tools (`orbitguard_get_vault_status`, `orbitguard_simulate_guard`, `orbitguard_verify_tx`, `orbitguard_generate_policy_snippet`), `orbitguard://testnet/status` resource, and automated stdio tests (`test/mcp.test.mjs`).
- `agent-demo/` - Live Stellar Testnet `@stellar/stellar-sdk` stress runner (`run_agent_scenarios.mjs`), zero-secret judge chain-audit verifier (`verify_onchain.mjs`), and real HTTP `402 Payment Required` E2E server and client (`x402_server.mjs`, `x402_client_demo.mjs`).
- `web/` - React + Vite + TypeScript Obsidian Telemetry console featuring live multi-asset Soroban RPC queries, Head-to-Head Security Benchmark (`HeadToHeadBench.tsx`), interactive Attack Lab + Policy & MCP Integration Composer (`IntegrationComposer.tsx`), `?tab=proofs&tx=<hash>` deep-link proof receipts, and Security Threat Model.
