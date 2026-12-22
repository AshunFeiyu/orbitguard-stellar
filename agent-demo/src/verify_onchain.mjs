import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  TransactionBuilder,
  rpc,
  scValToNative,
} from '@stellar/stellar-sdk';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../..');
const DEFAULT_REPORT_PATH = path.join(ROOT_DIR, 'deployments', 'testnet_scenarios.json');

const NETWORK_PASSPHRASE =
  process.env.STELLAR_NETWORK_PASSPHRASE || 'Test SDF Network ; September 2015';
const HORIZON_TESTNET_URL =
  process.env.STELLAR_HORIZON_URL || 'https://horizon-testnet.stellar.org';

const PROPOSAL_STATUS_NAMES = {
  0: 'Queued',
  1: 'Executed',
  2: 'Cancelled',
};

function parseArgs(argv) {
  let reportPath = process.env.ORBIT_REPORT_PATH || DEFAULT_REPORT_PATH;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--report' && argv[i + 1]) {
      reportPath = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node src/verify_onchain.mjs [--report <path/to/testnet_scenarios.json>]');
      process.exit(0);
    }
  }
  return { reportPath };
}

async function withRetry(label, fn, maxAttempts = 4) {
  let lastErr;
  for (let i = 1; i <= maxAttempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (i < maxAttempts) {
        await new Promise((r) => setTimeout(r, 900 * i));
      }
    }
  }
  throw new Error(`${label} failed after ${maxAttempts} attempts: ${lastErr?.message || lastErr}`);
}

async function rpcGetTransaction(rpcUrl, hash) {
  return withRetry(`getTransaction(${hash.slice(0, 10)})`, async () => {
    const resp = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getTransaction',
        params: { hash },
      }),
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const json = await resp.json();
    if (json.error) {
      throw new Error(`RPC error: ${JSON.stringify(json.error)}`);
    }
    return json.result;
  });
}

async function horizonCheckTransaction(hash) {
  return withRetry(`horizonTx(${hash.slice(0, 10)})`, async () => {
    const resp = await fetch(`${HORIZON_TESTNET_URL}/transactions/${hash}`);
    if (resp.status === 404) {
      return null;
    }
    if (!resp.ok) {
      throw new Error(`Horizon HTTP ${resp.status}`);
    }
    return resp.json();
  });
}

/**
 * Zero-secret read-only Soroban simulation using an ephemeral dummy Account (sequence "0").
 * Requires no private keys, no funded account, and no `.stellar-cli` config directory.
 */
async function readOnlyView(server, contractId, method, args = []) {
  const dummyAccount = new Account(Keypair.random().publicKey(), '0');
  const tx = new TransactionBuilder(dummyAccount, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await withRetry(`view(${method})`, () => server.simulateTransaction(tx));
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read-only view ${contractId}::${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

function bytesToHex(val) {
  if (!val) return '';
  if (Buffer.isBuffer(val)) return val.toString('hex');
  if (val instanceof Uint8Array) return Buffer.from(val).toString('hex');
  if (Array.isArray(val)) return Buffer.from(val).toString('hex');
  if (typeof val === 'object' && val.type === 'Buffer' && Array.isArray(val.data)) {
    return Buffer.from(val.data).toString('hex');
  }
  return String(val);
}

function normalizeStatusCode(status) {
  if (typeof status === 'number') return status;
  if (typeof status === 'bigint') return Number(status);
  if (Array.isArray(status) && status.length > 0) return normalizeStatusCode(status[0]);
  if (status === 'Queued') return 0;
  if (status === 'Executed') return 1;
  if (status === 'Cancelled') return 2;
  return -1;
}

function pad(str, width) {
  const s = String(str);
  return s.length >= width ? s.slice(0, width) : s + ' '.repeat(width - s.length);
}

function printTable(title, headers, rows) {
  console.log(`\n=== ${title} ===`);
  const widths = headers.map((h, idx) =>
    Math.max(h.length, ...rows.map((r) => String(r[idx] ?? '').length))
  );
  const sep = widths.map((w) => '-'.repeat(w)).join('-+-');
  console.log(headers.map((h, i) => pad(h, widths[i])).join(' | '));
  console.log(sep);
  for (const row of rows) {
    console.log(row.map((cell, i) => pad(cell ?? '', widths[i])).join(' | '));
  }
}

function extractTokenCapKeys(tokenCaps) {
  if (!tokenCaps) return [];
  if (tokenCaps instanceof Map) {
    return Array.from(tokenCaps.keys()).map(String);
  }
  if (typeof tokenCaps === 'object') {
    return Object.keys(tokenCaps);
  }
  return [];
}

async function main() {
  const { reportPath } = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(reportPath)) {
    console.error(`❌ Report not found: ${reportPath}`);
    console.error('   Run `./scripts/deploy_testnet.sh --fresh` and `npm --prefix agent-demo run testnet:verify` first.');
    process.exit(1);
  }

  const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const rpcUrl = process.env.STELLAR_RPC_URL || report.rpcUrl || 'https://soroban-testnet.stellar.org';
  const server = new rpc.Server(rpcUrl);

  const { orbitAccountId, x402MerchantId, nativeXlmSacId, usdcSacId } = report.contracts || {};
  if (!orbitAccountId || !nativeXlmSacId || !usdcSacId) {
    console.error('❌ Report is missing required contract IDs (orbitAccountId, nativeXlmSacId, usdcSacId).');
    process.exit(1);
  }

  console.log('╔══════════════════════════════════════════════════════════════════════════╗');
  console.log('║       OrbitGuard Zero-Secret Stellar Testnet On-Chain Proof Audit        ║');
  console.log('╚══════════════════════════════════════════════════════════════════════════╝');
  console.log(`Report File   : ${reportPath}`);
  console.log(`RPC Endpoint  : ${rpcUrl}`);
  console.log(`OrbitAccount  : ${orbitAccountId}`);
  console.log(`X402Merchant  : ${x402MerchantId || 'n/a'}`);
  console.log(`Native XLM SAC: ${nativeXlmSacId}`);
  console.log(`USDC SAC      : ${usdcSacId}`);

  let failures = 0;

  // ---------------------------------------------------------------------------
  // 1. Verify EVERY recorded transaction hash on Stellar Testnet
  // ---------------------------------------------------------------------------
  const txEntries = [];
  const seenHashes = new Set();

  for (const [name, entry] of Object.entries(report.allowedTransactions || {})) {
    if (entry?.txHash && !seenHashes.has(entry.txHash)) {
      seenHashes.add(entry.txHash);
      txEntries.push({
        name,
        txHash: entry.txHash,
        expectedLedger: entry.ledger ?? null,
        authType: entry.authType || 'unknown',
        latencyMs: entry.latencyMs ?? null,
      });
    }
  }
  for (const item of report.runawayBurst || []) {
    if (item?.txHash && !seenHashes.has(item.txHash)) {
      seenHashes.add(item.txHash);
      txEntries.push({
        name: `burst_${item.step}`,
        txHash: item.txHash,
        expectedLedger: item.ledger ?? null,
        authType: 'SessionEd25519',
        latencyMs: item.latencyMs ?? null,
      });
    }
  }

  if (txEntries.length === 0) {
    console.error('❌ No confirmed transaction hashes found in report.');
    process.exit(1);
  }

  const txRows = [];
  for (let i = 0; i < txEntries.length; i++) {
    const item = txEntries[i];
    const res = await rpcGetTransaction(rpcUrl, item.txHash);
    let statusLabel = res?.status || 'UNKNOWN';
    let confirmedLedger = res?.ledger ?? '-';
    let ok = false;

    if (res?.status === 'SUCCESS') {
      ok =
        item.expectedLedger === null ||
        Number(res.ledger) === Number(item.expectedLedger);
      if (!ok) {
        statusLabel = `LEDGER_MISMATCH(${res.ledger}!=${item.expectedLedger})`;
      }
    } else if (
      res?.status === 'NOT_FOUND' &&
      item.expectedLedger !== null &&
      res?.oldestLedger &&
      Number(item.expectedLedger) < Number(res.oldestLedger)
    ) {
      // Soroban RPC retains rolling ~24h-7d history; fall back to Testnet Horizon archival only if pruned.
      const hTx = await horizonCheckTransaction(item.txHash);
      if (hTx && hTx.successful === true) {
        confirmedLedger = hTx.ledger;
        ok = Number(hTx.ledger) === Number(item.expectedLedger);
        statusLabel = ok ? 'SUCCESS(Horizon)' : `LEDGER_MISMATCH(${hTx.ledger})`;
      } else {
        statusLabel = 'NOT_FOUND(Horizon)';
      }
    }

    if (!ok) {
      failures += 1;
    }

    txRows.push([
      String(i + 1),
      item.name,
      item.authType,
      String(confirmedLedger),
      item.latencyMs !== null ? `${item.latencyMs}ms` : '-',
      statusLabel,
      `${item.txHash.slice(0, 12)}...${item.txHash.slice(-6)}`,
      ok ? 'PASS' : 'FAIL',
    ]);
  }

  printTable(
    `1. Live Testnet Transaction Verification (${txEntries.length} TXs)`,
    ['#', 'Scenario', 'Auth', 'Ledger', 'Latency', 'On-Chain Status', 'TxHash', 'Check'],
    txRows
  );

  if (report.latencyStats && report.latencyStats.count > 0) {
    const s = report.latencyStats;
    console.log(
      `Latency Benchmark (${s.count} TXs): min=${s.minMs}ms | median=${s.medianMs}ms | avg=${s.avgMs}ms | max=${s.maxMs}ms`
    );
  }

  // ---------------------------------------------------------------------------
  // 2. Verify Recorded Adversarial Firewall Blocks
  // ---------------------------------------------------------------------------
  const attackEntries = Object.entries(report.blockedAttacks || {});
  const attackRows = attackEntries.map(([name, item], idx) => {
    const ok = item?.blocked === true && typeof item?.expectedErrorCode === 'number';
    if (!ok) failures += 1;
    return [
      String(idx + 1),
      name,
      `#${item?.expectedErrorCode ?? '?'} ${item?.errorName || ''}`.trim(),
      String(item?.ledger ?? '-'),
      ok ? 'BLOCKED' : 'INVALID',
    ];
  });
  printTable(
    `2. Recorded Adversarial Firewall Rejections (${attackEntries.length} Vectors)`,
    ['#', 'Attack Vector', 'OrbitError', 'Ledger', 'Status'],
    attackRows
  );

  // ---------------------------------------------------------------------------
  // 3. Query Live On-Chain Contract Snapshot & Multi-Asset SAC Balances
  // ---------------------------------------------------------------------------
  const [snapshot, liveXlmRaw, liveUsdcRaw] = await Promise.all([
    readOnlyView(server, orbitAccountId, 'get_snapshot'),
    readOnlyView(server, nativeXlmSacId, 'balance', [Address.fromString(orbitAccountId).toScVal()]),
    readOnlyView(server, usdcSacId, 'balance', [Address.fromString(orbitAccountId).toScVal()]),
  ]);

  const liveXlmBalance = BigInt(liveXlmRaw);
  const liveUsdcBalance = BigInt(liveUsdcRaw);
  const currentLedger = Number(snapshot.current_ledger);
  const cfg = snapshot.config;
  const liveOwnerHex = bytesToHex(cfg.owner_ed25519);
  const livePasskeyHex = bytesToHex(cfg.owner_passkey);
  const livePasskeyConfigured = livePasskeyHex.length === 130 && livePasskeyHex.startsWith('04');

  const x402Session = (snapshot.sessions || []).find((s) => s.label === 'x402_bot');
  const x402Unexpired =
    Boolean(x402Session) &&
    x402Session.revoked === false &&
    Number(x402Session.expires_ledger) > currentLedger;
  const x402TokenCaps = extractTokenCapKeys(x402Session?.token_caps);
  const x402MultiAsset =
    x402TokenCaps.includes(nativeXlmSacId) && x402TokenCaps.includes(usdcSacId);

  const timelockStatuses = new Set(
    (snapshot.timelocks || []).map((tl) => normalizeStatusCode(tl.status))
  );
  const hasQueued = timelockStatuses.has(0);
  const hasExecuted = timelockStatuses.has(1);
  const hasCancelled = timelockStatuses.has(2);
  const hasAll3TimelockStates = hasQueued && hasExecuted && hasCancelled;

  const fv = report.finalVerification || {};
  const expectedXlmEnd = fv.endXlmBalanceStroops ?? fv.endBalanceStroops;
  const expectedUsdcEnd = fv.endUsdcBalanceStroops;

  const xlmParityOk =
    expectedXlmEnd !== undefined && liveXlmBalance === BigInt(expectedXlmEnd);
  const usdcParityOk =
    expectedUsdcEnd !== undefined && liveUsdcBalance === BigInt(expectedUsdcEnd);
  const zeroLossXlmOk =
    BigInt(fv.unauthorizedLossXlmStroops ?? fv.unauthorizedLossStroops ?? -1) === 0n;
  const zeroLossUsdcOk = BigInt(fv.unauthorizedLossUsdcStroops ?? -1) === 0n;

  const passkeyMatchesReport =
    !report.actors?.ownerPasskeyPubkeyHex ||
    livePasskeyHex === report.actors.ownerPasskeyPubkeyHex;
  const ownerMatchesReport =
    !report.actors?.ownerPublicKeyHex ||
    liveOwnerHex === report.actors.ownerPublicKeyHex;

  const parityChecks = [
    [
      'Account Unfrozen',
      `frozen=${cfg.frozen}`,
      cfg.frozen === false,
    ],
    [
      'Owner Ed25519 Parity',
      `${liveOwnerHex.slice(0, 16)}...`,
      ownerMatchesReport && liveOwnerHex.length === 64,
    ],
    [
      'Owner Passkey (P-256) Active',
      livePasskeyConfigured ? `0x${livePasskeyHex.slice(0, 16)}... (65B SEC1)` : 'NOT SET',
      livePasskeyConfigured && passkeyMatchesReport,
    ],
    [
      'x402_bot Session Unexpired',
      x402Session
        ? `expires=${x402Session.expires_ledger} (now=${currentLedger}, +${Number(x402Session.expires_ledger) - currentLedger} ledgers)`
        : 'MISSING',
      x402Unexpired,
    ],
    [
      'x402_bot Multi-Asset Caps',
      `${x402TokenCaps.length} tokens (XLM=${x402TokenCaps.includes(nativeXlmSacId)}, USDC=${x402TokenCaps.includes(usdcSacId)})`,
      x402MultiAsset,
    ],
    [
      'Timelock 3-State Lifecycle',
      Array.from(timelockStatuses)
        .sort()
        .map((c) => PROPOSAL_STATUS_NAMES[c] || String(c))
        .join(', ') || 'NONE',
      hasAll3TimelockStates,
    ],
    [
      'Live XLM SAC Balance Parity',
      `${Number(liveXlmBalance) / 1e7} XLM (${liveXlmBalance} stroops)`,
      xlmParityOk && zeroLossXlmOk,
    ],
    [
      'Live USDC SAC Balance Parity',
      `${Number(liveUsdcBalance) / 1e7} USDC (${liveUsdcBalance} stroops)`,
      usdcParityOk && zeroLossUsdcOk,
    ],
    [
      'On-Chain Audit Ring Populated',
      `${(snapshot.recent_audit || []).length} entries (total_allowed_txs=${cfg.total_allowed_txs})`,
      (snapshot.recent_audit || []).length > 0,
    ],
  ];

  const parityRows = parityChecks.map(([label, value, ok]) => {
    if (!ok) failures += 1;
    return [label, value, ok ? 'PASS' : 'FAIL'];
  });

  printTable(
    '3. Live On-Chain State Parity Assertions (Zero-Secret View Calls)',
    ['Invariant Check', 'Live Testnet Value', 'Result'],
    parityRows
  );

  if (failures > 0) {
    console.error(`\n❌ AUDIT FAILED: ${failures} check(s) did not match live Stellar Testnet state.`);
    process.exit(1);
  }

  console.log(
    `\n✅ AUDIT PASSED (100% MATCH): All ${txEntries.length} TXs confirmed SUCCESS, ${attackEntries.length} attacks blocked, and all ${parityChecks.length} live state invariants verified with 0 secrets.`
  );
}

main().catch((err) => {
  console.error('❌ Zero-secret on-chain audit failed:', err);
  process.exit(1);
});
