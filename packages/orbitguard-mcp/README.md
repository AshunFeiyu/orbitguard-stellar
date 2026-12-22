# `@orbitguard/mcp`

TypeScript/ESM SDK and zero-bloat Model Context Protocol (MCP) stdio server for the live Stellar Testnet **OrbitGuard** Soroban Custom Account (`__check_auth`) AI agent firewall.

Connect Claude Desktop, Cursor, Codex, or any MCP-compatible AI agent to live Stellar Testnet vault telemetry, zero-mutation policy preflight checks, transaction receipt verification, and multi-asset policy generation in under 2 minutes — with **zero private keys required**.

## Live Stellar Testnet v2 Deployment (Default)

| Resource | Stellar Testnet Identifier |
| --- | --- |
| Soroban RPC | `https://soroban-testnet.stellar.org` |
| Network Passphrase | `Test SDF Network ; September 2015` |
| `OrbitAccount` (`__check_auth`) | `CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS` |
| `X402MerchantDemo` | `CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD` |
| Native XLM SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| Classic-Wrapped USDC SAC | `CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR` |

## Exposed MCP Surface (`2024-11-05`)

Supports both **newline-delimited JSON** and **`Content-Length` framed JSON-RPC 2.0** over stdio.

### Tools
1. `orbitguard_get_vault_status` — Reads live `OrbitAccount::get_snapshot()`, XLM SAC `balance()`, USDC SAC `balance()`, current ledger, freeze state, WebAuthn P-256 Passkey state, `x402_bot` multi-asset caps & remaining TTL ledgers, timelock lifecycle counts, and audit ring count.
2. `orbitguard_simulate_guard` — Calls live Testnet `OrbitAccount::simulate_session_check(...)` and returns exact `ALLOWED (#0)` or `BLOCKED (#10/#17/#18/#19/#24/#25/#26/#27/#28)` verdicts with decoded `OrbitError` name and explanation.
3. `orbitguard_verify_tx` — Queries Stellar Testnet JSON-RPC `getTransaction` directly (with Horizon archival fallback) and returns confirmation status, ledger height, and Stellar Expert explorer URL.
4. `orbitguard_generate_policy_snippet` — Generates `claude_desktop_config.json`, TypeScript ESM SDK code, and `stellar contract invoke ... upsert_session` CLI commands for custom XLM/USDC session caps.

### Resources
- `orbitguard://testnet/status` (`application/json`) — Live Stellar Testnet vault status snapshot.

## Quickstart: Claude Desktop / Cursor / Codex MCP Config

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "orbitguard": {
      "command": "node",
      "args": ["./packages/orbitguard-mcp/bin/orbitguard-mcp.mjs"],
      "env": {
        "ORBITGUARD_RPC_URL": "https://soroban-testnet.stellar.org",
        "ORBITGUARD_ACCOUNT_ID": "CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "orbitguard": {
      "command": "npx",
      "args": ["-y", "@orbitguard/mcp"]
    }
  }
}
```

### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.orbitguard]
command = "node"
args = ["./packages/orbitguard-mcp/bin/orbitguard-mcp.mjs"]
```

## TypeScript / ESM SDK Example

```ts
import { OrbitGuardClient } from '@orbitguard/mcp';

const client = new OrbitGuardClient();

// 1. Live Testnet vault custody & policy state
const status = await client.getVaultStatus();
console.log(status.custody.xlm.balanceFormatted, status.custody.usdc.balanceFormatted);
// -> "90 XLM" "990 USDC"

// 2. Compliant transfer preflight (ALLOWED #0)
const ok = await client.simulateGuard({
  asset: 'XLM',
  fnName: 'transfer',
  recipient: 'GCF7RL4XHP5JPXFMRK3KQ5RMH4DLVGKWQN36G3EDUQVZLDDT25IFI7VM',
  amountStroops: '10000000', // 1.0 XLM
});
console.log(ok.verdict, ok.errorName); // -> "ALLOWED #0" "OK_ALLOWED"

// 3. Adversarial SAC::approve hijack preflight (BLOCKED #19)
const hijack = await client.simulateGuard({
  asset: 'XLM',
  fnName: 'approve',
  recipient: 'GCSH6O5I7BZHUN5ZAAEJTDTKBKZNNNZ6Y4K6KEYWXBFYWOMOCSPAIMOI',
  amountStroops: '9000000000',
});
console.log(hijack.verdict, hijack.errorName); // -> "BLOCKED #19" "TokenFunctionForbidden"

// 4. Verify live WebAuthn P-256 Passkey session issuance receipt
const receipt = await client.verifyTxReceipt(
  '1ada27ee7fdd1e9b2fb720d3a3cd33d2d269326080526c2318f8f59c0d09f12c'
);
console.log(receipt.status, receipt.ledger, receipt.explorerUrl);
```

## Install & Run Live Testnet Suite

```bash
npm install --registry=https://registry.npmjs.org/
npm test
```

The test suite spawns `bin/orbitguard-mcp.mjs` over real stdio and validates MCP handshake, dual stdio framing (`Content-Length` + newline JSON), live Testnet custody (`90 XLM`, `990 USDC`, `frozen: false`, `passkeyRegistered: true`), compliant & adversarial `simulate_session_check` verdicts (`#0`, `#19`, `#24`, `#25`), live Passkey TX verification, resource reads, and policy snippet generation.
