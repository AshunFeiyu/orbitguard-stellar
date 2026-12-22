# OrbitGuard

**Soroban Custom Account (`__check_auth`) Session-Key & Multi-Asset SAC Policy Firewall for AI Agents**

- **Live Interactive Testnet Console**: https://ashunfeiyu.github.io/orbitguard-stellar/
- **HD Technical Walkthrough Video**: https://ashunfeiyu.github.io/orbitguard-stellar/demo.html (direct MP4: [Release `v1.1.0` `orbitguard-demo.mp4`](https://github.com/AshunFeiyu/orbitguard-stellar/releases/download/v1.1.0/orbitguard-demo.mp4))
- **Zero-Secret On-Chain Audit**: `./scripts/verify_testnet_proofs.sh` (verifies all 16 Testnet TX hashes and 9 live contract invariants with zero private keys)

[![OrbitGuard Technical Walkthrough](./web/public/orbitguard-poster.png)](https://ashunfeiyu.github.io/orbitguard-stellar/demo.html)

OrbitGuard is a protocol-native smart account and spending firewall on Stellar Soroban (`soroban-sdk v29`, `wasm32v1-none`). Instead of handing an autonomous AI agent a raw `G...` Ed25519 private key with unrestricted access to stablecoin or XLM balances, OrbitGuard holds assets inside a Soroban Custom Account (`C...`) and inspects the full `Vec<Context>` authorization tree inside `__check_auth` before any Stellar Asset Contract (SAC) token movement or `x402` / Machine Payments Protocol (MPP) sub-invocation executes.

---

## What OrbitGuard Solves & Who Uses It

AI agents paying per-request HTTP `402` APIs (`x402` / MPP), automated treasury payouts, or rebalance workflows need programmatic signing keys without human clicks on every transaction. If an agent holds the master key, one prompt injection, malicious router contract, or infinite retry loop can drain the treasury in seconds.

OrbitGuard serves three operators:
- **AI Agent & `x402` Developers**: Issue gasless, fee-sponsored `SessionEd25519` keys scoped per SAC token (independent XLM and USDC caps), approved merchant contracts, per-transaction ceilings, rolling ledger windows, and mandatory TTLs.
- **DAO & Stablecoin Treasuries**: Keep cold Owner keys (`Ed25519` plus live-verified WebAuthn/Passkey `secp256r1` via CAP-0051) offline while routing outflows above `timelock_threshold` into a delayed on-chain Timelock queue.
- **Security Operations / Guardians**: Run monitoring bots holding a tighten-only Guardian key able to freeze all agent activity, revoke compromised sessions, or cancel suspicious timelocks without ever holding spending or unfreezing authority.

---

## Native Stellar Soroban Architecture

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
|  1. Multi-Curve Cryptographic Routing:                                  |
|     - OwnerEd25519   (env.crypto().ed25519_verify)                      |
|     - OwnerPasskey   (env.crypto().secp256r1_verify + W3C WebAuthn)     |
|     - SessionEd25519 (scoped multi-asset AI agent session key)          |
|  2. Full Auth-Tree Inspection (Vec<Context>):                           |
|     - Blocks CreateContractHostFn* (#16) & self-admin escalation (#17)  |
|     - Restricts SAC calls strictly to transfer(self, to, amount) (#19)  |
|     - Sums outflows across multi-hop / batched sub-invocations (#25/#26)|
|  3. State, Archival Defense & Telemetry:                                |
|     - Per-token rolling ledger window & call velocity caps (#27/#28)    |
|     - 3-state Timelock queue + tighten-only Guardian circuit breaker    |
|     - Auto extend_ttl on writes + permissionless bump_ttl() anti-archive|
|     - Bounded 32-slot AuditRingBuffer + typed #[contractevent]          |
+-------------------+---------------------------------+-------------------+
                    | pure no_std evaluation          | authorized sub-calls
                    v                                 v
+-----------------------------------+   +---------------------------------+
|  contracts/orbit-policy           |   |  Multi-Asset SAC (XLM + USDC) & |
|  - #![no_std], #![forbid(unsafe)] |   |  contracts/x402-merchant-demo   |
|  - Checked i128 math & rollovers  |   |  - 2-hop pay_for_call settlement|
+-----------------------------------+   +---------------------------------+
```

---

## Live Stellar Testnet Deployment & Benchmark (Active Through Jan 2027)

All contracts are freshly deployed (`v2`, 35-day `max_session_ttl_ledgers`, 30-day active `x402_bot` session, automatic `extend_ttl` + `bump_ttl`), funded with **100.00 XLM** and **1,000.00 Classic-wrapped USDC**, and verified on **Stellar Testnet** (`Test SDF Network ; September 2015`):

| Component | Testnet Contract ID | Explorer Link |
| :--- | :--- | :--- |
| `OrbitAccount` (`35,548 B`, 23 exports) | `CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS) |
| `X402MerchantDemo` (`4,990 B`, 5 exports) | `CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD) |
| `Native XLM SAC` | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| `Classic-Wrapped USDC SAC` | `CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR) |

### Live Testnet Verification Summary (`deployments/testnet_scenarios.json`)

- **16 Confirmed On-Chain Transactions (`100% SUCCESS`)** | Finality Latency: `min 1,835 ms` / `median 5,829 ms` / `avg 5,129 ms` / `max 10,083 ms`
- **Live WebAuthn / Passkey (`secp256r1` CAP-0051) Proven On-Chain**: Both `upsert_session` (`1ada27ee...`) and post-freeze `unfreeze` (`1e4a0449...`) were verified directly inside Stellar Testnet `__check_auth` via `env.crypto().secp256r1_verify`.
- **8 Adversarial Payloads Blocked On-Chain with `0 XLM` & `0 USDC` Unauthorized Loss**: Runaway burst #6 & #7 (`#28 VelocityLimitExceeded`), self-admin escalation (`#17`), hidden multi-hop drain (`#18`), `SAC::approve` backdoor (`#19`), unlisted recipient (`#24`), timelock threshold breach (`#25`), and frozen transfer (`#10`).
- **Exact Final Custody Parity**: Started `100.00 XLM | 1,000.00 USDC` -> Authorized spends (`5.00 XLM` agent burst + `5.00 XLM` executed timelock + `10.00 USDC` isolated agent payout) -> Live balances **`90.00 XLM | 990.00 USDC`**.

### Confirmed On-Chain Transaction Hashes (16 Scenario TXs + Deployment TXs)

| # | Scenario | Auth Mode | Ledger | Latency | Transaction Hash |
| :--- | :--- | :--- | :--- | :--- | :--- |
| D1 | Deploy `OrbitAccount` (`v2`) & `X402MerchantDemo` | Deployer (`G...`) | `6379791` | - | [`0d1084da...fbfea12a`](https://stellar.expert/explorer/testnet/tx/0d1084da43d6a7acd70987dce8a84a140222ebfcd79f78c79a17e004fbfea12a) / [`24330bbc...f9ea01f5`](https://stellar.expert/explorer/testnet/tx/24330bbc4e97272c9d5862864f0ccfe9e326731e119eddd1eb8a2191f9ea01f5) |
| D2 | Deploy `USDC SAC` & Mint `1,000 USDC` + Fund `100 XLM` | Issuer / Deployer | `6379795` | - | [`33b785d4...78eae387`](https://stellar.expert/explorer/testnet/tx/33b785d47f3795b3c4804ebaa5f50876934c87d3603251dcf53517be78eae387) / [`dfad15c3...8120f436`](https://stellar.expert/explorer/testnet/tx/dfad15c3153e5d76bea6e3b0125ce28af7fc8c858a804d4df0d894b48120f436) |
| 1 | Register `secp256r1` WebAuthn Passkey co-owner | `OwnerEd25519` | `6379813` | `3,830 ms` | [`33e6b623...6222a4d2`](https://stellar.expert/explorer/testnet/tx/33e6b623a731769af4e24441498c5aa4ae09329d7b7d41527f5aa23c6222a4d2) |
| 2 | Issue 30-day multi-asset `x402_bot` (`XLM + USDC`) | **`OwnerPasskey` (P-256)** | `6379815` | `2,257 ms` | [`1ada27ee...d09f12c`](https://stellar.expert/explorer/testnet/tx/1ada27ee7fdd1e9b2fb720d3a3cd33d2d269326080526c2318f8f59c0d09f12c) |
| 3 | Runaway Burst #1: 2-hop `x402` (`1.0 XLM`, `llm_infer`) | `SessionEd25519` | `6379817` | `7,275 ms` | [`03f274b5...2867e1fa`](https://stellar.expert/explorer/testnet/tx/03f274b541ec3da9326faa48839f9861bc49f854d331bceb1a4f76842867e1fa) |
| 4 | Runaway Burst #2: 2-hop `x402` (`1.0 XLM`, `rag_fetch`) | `SessionEd25519` | `6379819` | `5,994 ms` | [`c492b2c8...196e9657`](https://stellar.expert/explorer/testnet/tx/c492b2c83e215ae39af33cfe9b817e2f3f586849aa0df6f6016450b5196e9657) |
| 5 | Runaway Burst #3: 2-hop `x402` (`1.0 XLM`, `code_eval`) | `SessionEd25519` | `6379822` | `6,479 ms` | [`7870664c...f312e07e`](https://stellar.expert/explorer/testnet/tx/7870664c10213641d69fa6647d2d03ae21a391c5d73506eb3b60ccf6f312e07e) |
| 6 | Runaway Burst #4: Direct `XLM SAC` (`2.0 XLM`, XLM window full) | `SessionEd25519` | `6379824` | `6,403 ms` | [`21447d09...9a5b50b9`](https://stellar.expert/explorer/testnet/tx/21447d09a28fa0b127bc7ceebbf919ea01445aaaeec7c8d686c606a99a5b50b9) |
| 7 | Runaway Burst #5: Direct `USDC SAC` (`10.0 USDC`, isolated cap!) | `SessionEd25519` | `6379829` | `3,044 ms` | [`a0e41f63...49b5069f`](https://stellar.expert/explorer/testnet/tx/a0e41f63ce01873af2c67f2476eb5b4e6aef8441d10b079e5e6626c149b5069f) |
| 8 | Refresh clean `x402_bot` rolling window (keeps lifetime stats) | `OwnerEd25519` | `6379833` | `2,447 ms` | [`4bbb4834...3ab363ca`](https://stellar.expert/explorer/testnet/tx/4bbb48340369b5f47c18d7f1a94612ba69cac051e2bf6b799293a99b3ab363ca) |
| 9 | Queue Timelock #1 (`5.0 XLM`, 5-ledger delay, `batch_ok`) | `OwnerEd25519` | `6379839` | `6,142 ms` | [`1ae7ef58...f0c1bc356`](https://stellar.expert/explorer/testnet/tx/1ae7ef58b21d88a7710e00e5eb127ff9ce2b68cb1d27f34aeedcb27f0c1bc356) |
| 10 | Queue suspicious Timelock #2 (`30.0 XLM`, `sus_drain`) | `OwnerEd25519` | `6379841` | `3,726 ms` | [`bd5d1b2b...86f01f2a`](https://stellar.expert/explorer/testnet/tx/bd5d1b2b9a10ac05d0fd40fe48fac0e00e9c683b0a7979a8df7c65c386f01f2a) |
| 11 | Guardian cancels Timelock #2 (`Cancelled`) | `GuardianEd25519` | `6379843` | `4,809 ms` | [`c9bb034d...fb6e084a8`](https://stellar.expert/explorer/testnet/tx/c9bb034d94c270274554eaead4209e0c47f4deaa32644a231f28e0efb6e084a8) |
| 12 | Queue Timelock #3 (`25.0 XLM`, `q1_gpu`, remains `Queued`) | `OwnerEd25519` | `6379845` | `6,078 ms` | [`f7c9b424...38237a9a7a`](https://stellar.expert/explorer/testnet/tx/f7c9b424019a391f03b83b5f778d35a9e5f57267a3a0d228cc378f38237a9a7a) |
| 13 | Execute matured Timelock #1 (`5.0 XLM` settled, `Executed`) | `OwnerEd25519` | `6379848` | `5,837 ms` | [`3bb3fc77...597810ea6`](https://stellar.expert/explorer/testnet/tx/3bb3fc7776c341eeed2f170f70928afb2c6934ded5e9863eb22a4f0597810ea6) |
| 14 | Guardian emergency circuit-breaker freeze (`guardian_freeze`) | `GuardianEd25519` | `6379851` | `10,083 ms` | [`9cec4a19...5488a5502`](https://stellar.expert/explorer/testnet/tx/9cec4a19201abbe57b478a159dfd1456e849d15ad0fbee5bda475455488a5502) |
| 15 | Cold Owner self-recovery unfreeze (`unfreeze`) | **`OwnerPasskey` (P-256)** | `6379855` | `5,821 ms` | [`1e4a0449...eefa17d2`](https://stellar.expert/explorer/testnet/tx/1e4a0449a349e30ba73eede1883610673e02095b38fb5cd21b8098c4eefa17d2) |
| 16 | Permissionless `bump_ttl()` anti-archival storage extension | Permissionless | `6379856` | `1,835 ms` | [`a5abbea8...6a7ef8418`](https://stellar.expert/explorer/testnet/tx/a5abbea8eb52c28f25fb6b06348c734b17924cfd824d48941c288556a7ef8418) |

---

## Security Threat Model & Known Limitations

We document both what OrbitGuard enforces on-chain and what sits explicitly outside its trust boundary:

| Threat / Boundary | Enforcement Status | Exact Mechanism or Honest Limitation |
| :--- | :--- | :--- |
| Prompt-injected self-admin escalation | **Enforced On-Chain (`#17`)** | `SessionEd25519` is rejected whenever any `Context::Contract` targets `env.current_contract_address()` (`upsert_session`, `unfreeze`, `set_max_session_ttl`, etc.). |
| `SAC::approve`, `burn`, or `transfer_from` backdoors | **Enforced On-Chain (`#19`)** | For configured SAC contracts, `SessionEd25519` permits `transfer(self, to, amount)` strictly; all other methods revert atomically. |
| Hidden piggybacked transfer or split batching | **Enforced On-Chain (`#18`/`#24`/`#25`/`#26`)** | Every node in `Vec<Context>` is verified against target/recipient allowlists and summed per token before checking `max_per_tx` and `timelock_threshold`. |
| Runaway retry loop / cross-asset unit confusion | **Enforced On-Chain (`#27`/`#28`)** | Separate `Map<Address, TokenCap>` accumulators track per-token rolling window spend and call velocity independently (`XLM` vs. `USDC`). |
| Rogue Guardian theft or account deadlock | **Enforced On-Chain (`#10`)** | Guardian can call `guardian_freeze`, `guardian_revoke_session`, and `guardian_cancel_timelock`, never spend or `unfreeze`; Owner retains self-recovery auth while frozen. |
| Soroban state archival during idle periods | **Mitigated On-Chain** | Every state mutation calls `extend_ttl` (`30d` horizon), and any third party can invoke permissionless `bump_ttl()` to keep instance/session/timelock entries live. |
| **Compromise of cold Owner Ed25519 / Passkey key** | **Out of Scope** | By design, the cold Owner key holds full treasury recovery authority; production treasuries should hold Owner keys in hardware/Passkey enclaves or a multisig wrapper. |
| **Off-chain non-delivery by an allowlisted merchant** | **Out of Scope** | OrbitGuard caps blast radius to `window_budget` and `max_per_tx`, but does not adjudicate off-chain API response quality after a compliant payment settles. |
| **Classic Stellar `G...` balances outside `OrbitAccount`** | **Out of Scope** | `__check_auth` guards assets held by the `C...` Soroban Custom Account address; classic `G...` account balances are not routed through contract authorization. |

---

## How to Run

### Prerequisites

- Rust `1.84+` with target `wasm32v1-none` (`rustup target add wasm32v1-none`)
- Stellar CLI `30.x` (`brew install stellar-cli`)
- Node.js `20+` and `npm`

### 1. Verify Live Stellar Testnet Proofs (Zero Secret Keys, ~5 Seconds)

```bash
./scripts/verify_testnet_proofs.sh
```

Reads `deployments/testnet_scenarios.json`, queries Stellar Testnet RPC for every transaction hash, calls read-only `get_snapshot()` plus both XLM and USDC SAC `balance()` views, and asserts 100% on-chain state parity.

### 2. Single-Command Full Verification & Local Web Console

```bash
cp -n .env.example .env
./scripts/run_demo.sh
```

Runs all **21 Rust unit & real SAC integration tests**, syncs the Testnet scenario report, and launches the interactive Web Console at `http://127.0.0.1:5173`.

### 3. Headless CI Suite & Wasm Build Only

```bash
./scripts/test_all.sh
```

Test coverage (`21/21 PASS`, zero compiler warnings):
- `contracts/orbit-policy` (`8/8 PASS`): immortal/excessive TTL rejection, `CreateContractHostFn` block, self-call block, `SAC::approve` block, allowlist/denylist precedence, split-transfer summation, rolling window + call velocity rollover, `i128::MAX` overflow checks.
- `contracts/orbit-account` + `contracts/x402-merchant-demo` (`13/13 PASS` covering `S-01..S-14`): real XDR `SorobanAuthorizationEntry` Ed25519 signing against `StellarAssetClient`, 2-hop `X402MerchantDemo`, atomic rollback of `pay_with_hidden_drain`, 7-tx runaway AI burst + window reset, Guardian freeze + Owner recovery, 3-state Timelock lifecycle, bounded 32-slot `AuditRingBuffer`, W3C WebAuthn / Passkey `secp256r1` P-256 verification, multi-asset XLM + USDC SAC isolation (`S-13`), and permissionless `bump_ttl` + Owner `set_max_session_ttl` (`S-14`).

### 4. Re-Deploy Fresh Contracts & Re-Run Live Agent Stress Suite on Testnet

```bash
./scripts/deploy_testnet.sh --fresh
cd agent-demo && npm install && npm run testnet:verify && npm run testnet:audit
```

---

## Scope & Honest Disclosure

- **Real On-Chain & Live RPC**: `OrbitAccount` (`__check_auth`), `X402MerchantDemo`, Native XLM SAC, and Classic-wrapped USDC SAC run live on Stellar Testnet. Both WebAuthn `secp256r1` Passkey authorizations and all 16 scenario transactions executed and settled on Stellar Testnet. The Web Console fetches live custody balances, session caps, timelock states, audit entries, and `simulate_session_check()` verdicts directly from `https://soroban-testnet.stellar.org`.
- **Simulated / Local Harness Components**:
  1. In `agent-demo/src/run_agent_scenarios.mjs`, AI agent prompt-injection and runaway burst payloads are deterministically scripted in Node.js (rather than calling a live paid LLM API key) so judges can reproduce every Testnet transaction without external API credentials.
  2. In `web/`, the interactive Command Console and Attack Lab pair instant zero-wallet simulation controls (`?demo=x402`, `?demo=approve`, `?demo=burst`, `?demo=freeze`) and slider exploration (`web/src/lib/attackLab.ts`) with a live `"Verify on Live Testnet"` button calling `OrbitAccount::simulate_session_check` on Stellar Testnet RPC.

---

## License

MIT - see [LICENSE](./LICENSE).
