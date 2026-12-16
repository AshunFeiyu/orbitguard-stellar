# OrbitGuard

**Soroban Custom Account (`__check_auth`) Session-Key & Treasury Policy Firewall for AI Agents**

- **Live Interactive Testnet Console**: https://ashunfeiyu.github.io/orbitguard-stellar/
- **90-Second HD Technical Walkthrough Video**: https://ashunfeiyu.github.io/orbitguard-stellar/demo.html (direct MP4: [Release `v1.0.0` `orbitguard-demo.mp4`](https://github.com/AshunFeiyu/orbitguard-stellar/releases/download/v1.0.0/orbitguard-demo.mp4))

[![OrbitGuard 90-Second Technical Walkthrough](./web/public/orbitguard-poster.png)](https://ashunfeiyu.github.io/orbitguard-stellar/demo.html)

OrbitGuard is a protocol-native smart account and spending firewall on Stellar Soroban. Instead of handing an autonomous AI agent a raw `G...` Ed25519 private key with unrestricted access to stablecoin or XLM balances, OrbitGuard holds funds inside a Soroban Custom Account (`C...`) and inspects the full `Vec<Context>` authorization tree inside `__check_auth` before any Stellar Asset Contract (SAC) token movement or `x402` / Machine Payments Protocol (MPP) sub-invocation executes.

---

## What OrbitGuard Solves & Who Uses It

AI agents settling per-request API paywalls (`x402` / MPP), automated treasury payouts, or rebalance jobs require programmatic signing keys without human clicks on every transaction. If an agent holds the owner key, a prompt injection, malicious router contract, or infinite retry loop can drain the entire balance in seconds.

OrbitGuard serves three users:
- **AI Agent & `x402` Builders**: Issue gasless, fee-sponsored `SessionEd25519` keys scoped to specific SAC assets, approved merchant contracts, per-transaction limits, and mandatory ledger TTLs.
- **DAO & Stablecoin Treasuries**: Keep cold Owner keys (`Ed25519` plus optional WebAuthn/Passkey `secp256r1` via CAP-0051) offline while routing transfers above `timelock_threshold` into an on-chain delayed Timelock queue.
- **Security Operations / Guardians**: Run automated monitoring bots holding a tighten-only Guardian key capable of freezing sessions or cancelling suspicious timelocks without ever holding spending or unfreezing authority.

---

## Native Stellar Soroban Architecture

OrbitGuard is built directly on Soroban protocol primitives (`soroban-sdk v29`, `wasm32v1-none`):

```text
+-------------------------------------------------------------------------+
|  AI Agent / x402 Client (holds scoped SessionEd25519 key, 0 XLM needed) |
|  - Signs SorobanAuthorizationEntry preimage (fee-sponsored by relayer)  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|  Soroban Host Authorization Framework                                   |
|  - Routes require_auth() to OrbitAccount.__check_auth(payload, sig, ctx)|
|  - Reverts entire transaction with 0 stroop loss if __check_auth errs   |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|  contracts/orbit-account (CustomAccountInterface Smart Treasury)        |
|  1. Cryptographic Routing:                                              |
|     - OwnerEd25519   (env.crypto().ed25519_verify)                      |
|     - OwnerPasskey   (env.crypto().secp256r1_verify + W3C WebAuthn)     |
|     - SessionEd25519 (scoped AI agent session key)                      |
|  2. Full Auth-Tree Inspection (Vec<Context>):                           |
|     - Blocks CreateContractHostFn* (#16) & self-admin escalation (#17)  |
|     - Restricts SAC calls strictly to transfer(self, to, amount) (#19)  |
|     - Sums outflows across multi-hop / batched sub-invocations (#25/#26)|
|  3. State & Telemetry:                                                  |
|     - Per-token rolling ledger window & call velocity caps (#27/#28)    |
|     - Delayed Timelock queue + tighten-only Guardian circuit breaker    |
|     - Bounded 32-slot AuditRingBuffer + typed #[contractevent]          |
+-------------------+---------------------------------+-------------------+
                    | pure no_std evaluation          | authorized sub-calls
                    v                                 v
+-----------------------------------+   +---------------------------------+
|  contracts/orbit-policy           |   |  SAC Token (XLM / USDC) &       |
|  - #![no_std], #![forbid(unsafe)] |   |  contracts/x402-merchant-demo   |
|  - Checked i128 math & rollovers  |   |  - 2-hop pay_for_call settlement|
+-----------------------------------+   +---------------------------------+
```

### Seven Enforced Soroban Security Invariants

| Invariant | Attack Vector Blocked | Error Code |
| :--- | :--- | :--- |
| Self-call isolation | Compromised agent calls `upsert_session` or `unfreeze` on `OrbitAccount` | `#17 SelfAdminForbiddenForSession` |
| Host deployment block | Session key attempts `CreateContractHostFn` deployment | `#16 HostFnForbiddenForSession` |
| SAC method firewall | Agent signs `SAC::approve`, `burn`, or `transfer_from` allowance backdoor | `#19 TokenFunctionForbidden` |
| Source & recipient binding | Transfer `from != self`, unlisted `to`, or globally denylisted address | `#21` / `#23` / `#24` |
| Multi-context batch summation | Splitting `2.8 XLM` into two `1.4 XLM` transfers or piggybacking a hidden drain in one `Vec<Context>` | `#24` / `#25` / `#26` |
| Rolling ledger window & velocity | Runaway retry loop exhausting window budget or call count; auto-recovers after `window_ledgers` | `#27` / `#28` |
| Tighten-only Guardian & anti-deadlock | Guardian can `freeze`, `revoke_session`, and `cancel_timelock`, never spend or `unfreeze`; Owner retains self-recovery auth while frozen | `#10 AccountFrozen` |

---

## Live Stellar Testnet Deployment & Verified Transactions

All contracts are deployed, initialized, funded, and verified on **Stellar Testnet** (`Test SDF Network ; September 2015`):

| Component | Testnet Identifier | Explorer Link |
| :--- | :--- | :--- |
| `OrbitAccount` (`34,386 B` Wasm) | `CATWUIYLO232BUMKEW55DUAHJUSRXYSZSR6PC5NU4YKLVCJS6MDLL3AT` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CATWUIYLO232BUMKEW55DUAHJUSRXYSZSR6PC5NU4YKLVCJS6MDLL3AT) |
| `X402MerchantDemo` (`4,990 B` Wasm) | `CBZ7LVMOEIE7PQABLUT3RLNKUOD4XGMYBFZUONGNK6FVILTET4C3V7EC` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CBZ7LVMOEIE7PQABLUT3RLNKUOD4XGMYBFZUONGNK6FVILTET4C3V7EC) |
| `Native XLM SAC` | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |

### Confirmed On-Chain Transaction Hashes

| Scenario | Signer / Auth Mode | Ledger | Transaction Hash |
| :--- | :--- | :--- | :--- |
| Deploy `OrbitAccount` contract | Deployer (`G...`) | `6278930` | [`67ed24ab1ba350d3c8c6f013c10ae02303ac29ef06415863e16ed31a74a2c161`](https://stellar.expert/explorer/testnet/tx/67ed24ab1ba350d3c8c6f013c10ae02303ac29ef06415863e16ed31a74a2c161) |
| Deploy `X402MerchantDemo` contract | Deployer (`G...`) | `6278934` | [`d719e9b6e369261db4f2d9146f0e3fbb476af566a8e1efa24bffacfda3981559`](https://stellar.expert/explorer/testnet/tx/d719e9b6e369261db4f2d9146f0e3fbb476af566a8e1efa24bffacfda3981559) |
| Initialize `OrbitAccount` + emit `OrbitAuditEvent` | Deployer (`G...`) | `6278996` | [`b9975c3b41859e783acc25b49464ff2ceacd82815e36bf3a1107e3e80aa3b549`](https://stellar.expert/explorer/testnet/tx/b9975c3b41859e783acc25b49464ff2ceacd82815e36bf3a1107e3e80aa3b549) |
| Fund `OrbitAccount` with `100.00 XLM` via SAC | Deployer (`G...`) | `6279000` | [`3c35479bc5cf47cf101e90a474911792a9ee9fceaf289e5ae94a5025b63aa3b7`](https://stellar.expert/explorer/testnet/tx/3c35479bc5cf47cf101e90a474911792a9ee9fceaf289e5ae94a5025b63aa3b7) |
| Issue scoped `x402_bot` Session Key (`upsert_session`) | `OwnerEd25519` (`__check_auth`) | `6279111` | [`74d31c24a2621f0e83869f6c56352748424f695e18fd7e80a6e9dba20bbba27b`](https://stellar.expert/explorer/testnet/tx/74d31c24a2621f0e83869f6c56352748424f695e18fd7e80a6e9dba20bbba27b) |
| AI Agent 2-hop `x402` settlement (`1.50 XLM`, gas-sponsored) | `SessionEd25519` (`__check_auth`) | `6279113` | [`ec95976292bcd8fe10e5c17908ae2750e049380b6758790ace83b653983c6a13`](https://stellar.expert/explorer/testnet/tx/ec95976292bcd8fe10e5c17908ae2750e049380b6758790ace83b653983c6a13) |
| AI Agent direct SAC transfer (`1.00 XLM`, gas-sponsored) | `SessionEd25519` (`__check_auth`) | `6279116` | [`09330b03bdb3137c12f97006b9d3c0cedffb0248072a70a77ca30a8be90e8d8e`](https://stellar.expert/explorer/testnet/tx/09330b03bdb3137c12f97006b9d3c0cedffb0248072a70a77ca30a8be90e8d8e) |
| Queue `25.00 XLM` delayed Timelock proposal (`propose_timelock`) | `OwnerEd25519` (`__check_auth`) | `6279120` | [`3dfdb42d506ffd5114cfca07a9ce00e778524bf3afd264d266160df6a71e6c04`](https://stellar.expert/explorer/testnet/tx/3dfdb42d506ffd5114cfca07a9ce00e778524bf3afd264d266160df6a71e6c04) |
| Guardian emergency circuit-breaker freeze (`guardian_freeze`) | Guardian (`G...`) | `6279122` | [`e2bc103f34cefedda4f1f30d8f5cdb6efa1bac48242067b9d0868ac70f0a3e53`](https://stellar.expert/explorer/testnet/tx/e2bc103f34cefedda4f1f30d8f5cdb6efa1bac48242067b9d0868ac70f0a3e53) |
| Owner self-recovery unfreeze (`unfreeze`) | `OwnerEd25519` (`__check_auth`) | `6279125` | [`d090a3999c0f29e92ed95d1848d97d24249c9e1fa776f929f911ed0c46c6f8e4`](https://stellar.expert/explorer/testnet/tx/d090a3999c0f29e92ed95d1848d97d24249c9e1fa776f929f911ed0c46c6f8e4) |

In the same live Testnet verification run (`deployments/testnet_scenarios.json`), all five adversarial agent payloads (`#17` self-admin escalation, `#19` `SAC::approve` hijack, `#24` unapproved recipient drain, `#25` timelock threshold breach, and `#10` transfer while frozen) were rejected by `OrbitAccount::__check_auth` with **0 stroops of unauthorized loss**.

---

## How to Run

### Prerequisites

- Rust `1.84+` with target `wasm32v1-none` (`rustup target add wasm32v1-none`)
- Stellar CLI `30.x` (`brew install stellar-cli`)
- Node.js `20+` and `npm`

### 1. Environment Variables (No Secret Keys)

```bash
cp -n .env.example .env
```

`.env.example` points directly to Stellar Testnet RPC (`https://soroban-testnet.stellar.org`) and the deployed Contract IDs above, requiring zero private keys to run tests or inspect live Testnet telemetry.

### 2. Single-Command Full Verification & Web Console

```bash
./scripts/run_demo.sh
```

This single command runs the 19 Rust unit and Soroban SAC integration tests, syncs the Testnet verification report, installs frontend dependencies if needed, and starts the Web Console at `http://127.0.0.1:5173`.

### 3. Headless Test Suite & Wasm Build Only

```bash
./scripts/test_all.sh
```

Coverage summary (`19/19 PASS`):
- `contracts/orbit-policy` (`8/8 PASS`): immortal/excessive TTL rejection, `CreateContractHostFn` block, self-call block, `SAC::approve` block, allowlist/denylist precedence, split-transfer summation, rolling window + call velocity rollover, `i128::MAX` overflow checks.
- `contracts/orbit-account` + `contracts/x402-merchant-demo` (`11/11 PASS` covering scenarios `S-01..S-12`): full XDR `SorobanAuthorizationEntry` Ed25519 signing against real `StellarAssetClient` SAC and 2-hop `X402MerchantDemo`, atomic rollback of piggybacked rogue transfers (`pay_with_hidden_drain`), 7-tx runaway AI burst halted at 5th transfer, Guardian freeze + Owner recovery, Timelock queue maturity & cancellation, 32-slot `AuditRingBuffer` wrap-around, and W3C WebAuthn / Passkey `secp256r1` P-256 verification.

### 4. Re-Deploy Fresh Contracts & Re-Run Live Agent Scenarios on Testnet

```bash
./scripts/deploy_testnet.sh
cd agent-demo && npm install && npm run testnet:verify
```

---

## Scope & Honest Disclosure

- **Real On-Chain & Live RPC**: `OrbitAccount` (`__check_auth`), `X402MerchantDemo`, and Native XLM SAC run live on Stellar Testnet. The Web Console fetches `get_snapshot()`, SAC custody balance, `x402` stats, and `simulate_session_check()` preflight results directly from `https://soroban-testnet.stellar.org`.
- **Simulated / Local Harness Components**:
  1. In `agent-demo/src/run_agent_scenarios.mjs`, AI agent prompt-injection and runaway burst requests are deterministically scripted in Node.js (rather than calling a live paid LLM API key) so judges can reproduce every Testnet transaction without external API credentials.
  2. In `web/`, the interactive Attack Lab provides both an instant client-side TypeScript mirror (`web/src/lib/attackLab.ts`) for slider exploration and a live `"Verify preflight against deployed Testnet contract"` button that executes `OrbitAccount::simulate_session_check` on Stellar Testnet RPC.

---

## License

MIT - see [LICENSE](./LICENSE).
