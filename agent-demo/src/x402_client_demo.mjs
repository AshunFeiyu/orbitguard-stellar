import crypto from 'node:crypto';
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import {
  createX402Server,
  loadX402Config,
  rpcGetTransaction,
} from './x402_server.mjs';

const NETWORK_PASSPHRASE =
  process.env.STELLAR_NETWORK_PASSPHRASE || 'Test SDF Network ; September 2015';

const ORBIT_ERROR_NAMES = {
  0: 'Allowed',
  5: 'UnknownSessionKey',
  10: 'AccountFrozen',
  11: 'SessionRevoked',
  14: 'SessionExpired',
  16: 'HostFnForbiddenForSession',
  17: 'SelfAdminForbiddenForSession',
  18: 'TargetContractNotAllowed',
  19: 'TokenFunctionForbidden',
  20: 'MalformedTokenArgs',
  21: 'InvalidTransferSource',
  22: 'InvalidAmount',
  23: 'RecipientDenylisted',
  24: 'RecipientNotAllowed',
  25: 'ExceedsTimelockThreshold',
  26: 'ExceedsPerTxCap',
  27: 'WindowBudgetExceeded',
  28: 'VelocityLimitExceeded',
};

function parseCliArgs(argv) {
  let broadcast = false;
  for (const arg of argv) {
    if (arg === '--broadcast') {
      broadcast = true;
    } else if (arg === '-h' || arg === '--help') {
      console.log(
        'Usage: node src/x402_client_demo.mjs [--broadcast]\n' +
          '  Default (zero-secret): Uses live Testnet RPC preflights + verified Testnet TX receipt.\n' +
          '  --broadcast          : Optional live TX broadcast using ORBIT_FEE_PAYER_SECRET and ORBIT_AGENT_SECRET env vars.'
      );
      process.exit(0);
    }
  }
  return { broadcast };
}

function assertCondition(condition, message) {
  if (!condition) {
    throw new Error(`ASSERTION FAILED: ${message}`);
  }
}

async function withRetry(label, fn, maxAttempts = 4) {
  let lastErr;
  for (let i = 1; i <= maxAttempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (i < maxAttempts) {
        await new Promise((r) => setTimeout(r, 800 * i));
      }
    }
  }
  throw new Error(`${label} failed after ${maxAttempts} attempts: ${lastErr?.message || lastErr}`);
}

function scMapSorted(record) {
  const entries = Object.entries(record)
    .sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
    .map(
      ([k, val]) =>
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol(k),
          val,
        })
    );
  return xdr.ScVal.scvMap(entries);
}

function makeContractContext(contractId, fnName, args) {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('Contract'),
    scMapSorted({
      args: xdr.ScVal.scvVec(args),
      contract: Address.fromString(contractId).toScVal(),
      fn_name: xdr.ScVal.scvSymbol(fnName),
    }),
  ]);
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

function formatStroops(stroops, symbol) {
  const n = BigInt(stroops);
  const whole = n / 10_000_000n;
  const frac = (n % 10_000_000n).toString().padStart(7, '0').slice(0, 2);
  return `${whole}.${frac} ${symbol}`;
}

/**
 * Zero-secret read-only Soroban view call using a fresh ephemeral Account (sequence "0").
 */
async function readOnlyView(sorobanServer, contractId, method, args = []) {
  const dummyAccount = new Account(Keypair.random().publicKey(), '0');
  const tx = new TransactionBuilder(dummyAccount, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await withRetry(`view(${method})`, () => sorobanServer.simulateTransaction(tx));
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read-only view ${contractId}::${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function simulateSessionCheck(sorobanServer, vaultId, sessionPubkeyHex, contextScVals) {
  const raw = await readOnlyView(sorobanServer, vaultId, 'simulate_session_check', [
    xdr.ScVal.scvBytes(Buffer.from(sessionPubkeyHex, 'hex')),
    xdr.ScVal.scvVec(contextScVals),
  ]);
  const errorCode = Number(raw.error_code);
  return {
    allowed: Boolean(raw.allowed),
    errorCode,
    errorName: ORBIT_ERROR_NAMES[errorCode] || `OrbitError_${errorCode}`,
    currentLedger: Number(raw.current_ledger),
    activeWindowStart: Number(raw.active_window_start),
    projectedCallsInWindow: Number(raw.projected_calls_in_window),
  };
}

/**
 * Checks a classic Stellar G-account on Horizon Testnet to prove zero-custody (404 = unfunded / 0 XLM).
 */
async function fetchHorizonClassicBalance(horizonUrl, publicKeyG) {
  return withRetry(`horizonAccount(${publicKeyG.slice(0, 8)})`, async () => {
    const resp = await fetch(`${horizonUrl.replace(/\/$/, '')}/accounts/${publicKeyG}`);
    if (resp.status === 404) {
      return { exists: false, httpStatus: 404, nativeXlmStroops: 0n };
    }
    if (!resp.ok) {
      throw new Error(`Horizon HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const nativeBal = (data.balances || []).find((b) => b.asset_type === 'native');
    const xlmStr = nativeBal?.balance || '0';
    const [whole, frac = ''] = xlmStr.split('.');
    const stroops =
      BigInt(whole || '0') * 10_000_000n +
      BigInt(frac.padEnd(7, '0').slice(0, 7));
    return { exists: true, httpStatus: 200, nativeXlmStroops: stroops };
  });
}

/**
 * Optional `--broadcast` live Stellar Testnet settlement using user-provided env secrets.
 * Never invoked in default zero-secret mode.
 */
async function broadcastLiveX402Settlement({ sorobanServer, cfg, invoice }) {
  const feePayerSecret = process.env.ORBIT_FEE_PAYER_SECRET;
  const agentSecret = process.env.ORBIT_AGENT_SECRET;
  if (!feePayerSecret || !agentSecret) {
    throw new Error(
      '--broadcast requires ORBIT_FEE_PAYER_SECRET and ORBIT_AGENT_SECRET environment variables.'
    );
  }

  const feePayerKp = Keypair.fromSecret(feePayerSecret.trim());
  const agentKp = Keypair.fromSecret(agentSecret.trim());
  const contract = new Contract(invoice.merchantContract);
  const nonce = BigInt(Date.now());
  const args = [
    Address.fromString(invoice.vault).toScVal(),
    Address.fromString(invoice.asset).toScVal(),
    nativeToScVal(BigInt(invoice.amountStroops), { type: 'i128' }),
    xdr.ScVal.scvSymbol(invoice.memo),
    nativeToScVal(nonce, { type: 'u64' }),
  ];

  const latest = await withRetry('getLatestLedger', () => sorobanServer.getLatestLedger());
  const expLedger = latest.sequence + 150;
  const networkId = crypto.createHash('sha256').update(NETWORK_PASSPHRASE).digest();

  const acc1 = await withRetry('getAccount(pass1)', () =>
    sorobanServer.getAccount(feePayerKp.publicKey())
  );
  const unsignedTx = new TransactionBuilder(acc1, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(invoice.fn, ...args))
    .setTimeout(120)
    .build();

  const sim1 = await withRetry('simulate-pass1', () =>
    sorobanServer.simulateTransaction(unsignedTx)
  );
  if (rpc.Api.isSimulationError(sim1)) {
    throw new Error(`Broadcast pass-1 simulation failed: ${sim1.error}`);
  }

  const signedAuths = (sim1.result?.auth || []).map((item) => {
    const entry =
      typeof item === 'string'
        ? xdr.SorobanAuthorizationEntry.fromXDR(item, 'base64')
        : item;
    if (entry.credentials().switch().name !== 'sorobanCredentialsAddress') {
      return entry;
    }
    const addrCreds = entry.credentials().address();
    const signerStr = Address.fromScAddress(addrCreds.address()).toString();
    if (signerStr !== invoice.vault) {
      return entry;
    }

    addrCreds.signatureExpirationLedger(expLedger);
    const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
      new xdr.HashIdPreimageSorobanAuthorization({
        networkId,
        nonce: addrCreds.nonce(),
        signatureExpirationLedger: expLedger,
        invocation: entry.rootInvocation(),
      })
    );
    const payloadHash = crypto.createHash('sha256').update(preimage.toXDR()).digest();
    const proof = xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol('SessionEd25519'),
      scMapSorted({
        pubkey: xdr.ScVal.scvBytes(agentKp.rawPublicKey()),
        signature: xdr.ScVal.scvBytes(agentKp.sign(payloadHash)),
      }),
    ]);
    addrCreds.signature(proof);
    return entry;
  });

  const acc2 = await withRetry('getAccount(pass2)', () =>
    sorobanServer.getAccount(feePayerKp.publicKey())
  );
  const authedTx = new TransactionBuilder(acc2, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: unsignedTx.operations[0].func,
        auth: signedAuths,
      })
    )
    .setTimeout(120)
    .build();

  const sim2 = await withRetry('simulate-pass2', () =>
    sorobanServer.simulateTransaction(authedTx)
  );
  if (rpc.Api.isSimulationError(sim2)) {
    throw new Error(`Broadcast pass-2 enforce simulation failed: ${sim2.error}`);
  }

  const prepared = rpc.assembleTransaction(authedTx, sim2).build();
  prepared.sign(feePayerKp);
  const sendRes = await withRetry('sendTransaction', () =>
    sorobanServer.sendTransaction(prepared)
  );
  if (sendRes.status === 'ERROR') {
    throw new Error(`Broadcast sendTransaction failed: ${JSON.stringify(sendRes)}`);
  }

  for (let i = 0; i < 60; i++) {
    const txRes = await rpcGetTransaction(cfg.rpcUrl, sendRes.hash);
    if (txRes?.status === 'SUCCESS') {
      return sendRes.hash;
    }
    if (txRes?.status === 'FAILED') {
      throw new Error(`Broadcasted TX ${sendRes.hash} failed on-chain`);
    }
    await new Promise((r) => setTimeout(r, 800));
  }
  throw new Error(`Timed out waiting for broadcasted TX ${sendRes.hash}`);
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

async function runDemo() {
  const { broadcast } = parseCliArgs(process.argv.slice(2));
  const cfg = loadX402Config();
  const sorobanServer = new rpc.Server(cfg.rpcUrl);
  const httpServer = createX402Server({ port: 0, host: '127.0.0.1', config: cfg });

  const summaryRows = [];
  let explorerReceiptUrl = '';

  console.log('╔══════════════════════════════════════════════════════════════════════════════╗');
  console.log('║    OrbitGuard HTTP 402 (x402) End-to-End Protocol Demo on Stellar Testnet    ║');
  console.log('╚══════════════════════════════════════════════════════════════════════════════╝');
  console.log(`Mode            : ${broadcast ? 'LIVE BROADCAST (--broadcast + env secrets)' : 'ZERO-SECRET LIVE TESTNET VERIFICATION'}`);
  console.log(`Soroban RPC     : ${cfg.rpcUrl}`);
  console.log(`Horizon Testnet : ${cfg.horizonUrl}`);
  console.log(`OrbitAccount    : ${cfg.orbitAccountId}`);
  console.log(`X402Merchant    : ${cfg.x402MerchantId}`);

  try {
    const { baseUrl } = await httpServer.start();
    console.log(`Local x402 API  : ${baseUrl} (ephemeral port, auto-closed on exit)`);

    // Confirm local HTTP server health
    const healthResp = await fetch(`${baseUrl}/health`);
    const healthBody = await healthResp.json();
    assertCondition(healthResp.status === 200 && healthBody.ok === true, 'GET /health must return 200 OK');

    // =========================================================================
    // PHASE 1 — Zero-Custody Hot Key Check
    // =========================================================================
    console.log('\n[Phase 1/3] Zero-Custody Hot Key Check (Live Stellar Testnet RPC + Horizon)...');
    const [snapshot, vaultXlmRaw, vaultUsdcRaw] = await Promise.all([
      readOnlyView(sorobanServer, cfg.orbitAccountId, 'get_snapshot'),
      readOnlyView(sorobanServer, cfg.nativeXlmSacId, 'balance', [
        Address.fromString(cfg.orbitAccountId).toScVal(),
      ]),
      readOnlyView(sorobanServer, cfg.usdcSacId, 'balance', [
        Address.fromString(cfg.orbitAccountId).toScVal(),
      ]),
    ]);

    const vaultXlmStroops = BigInt(vaultXlmRaw);
    const vaultUsdcStroops = BigInt(vaultUsdcRaw);
    const currentLedger = Number(snapshot.current_ledger);
    const x402Session = (snapshot.sessions || []).find((s) => String(s.label) === 'x402_bot');
    assertCondition(Boolean(x402Session), 'x402_bot session must exist on live OrbitAccount');
    assertCondition(snapshot.config?.frozen === false, 'OrbitAccount vault must be unfrozen');
    assertCondition(
      x402Session.revoked === false && Number(x402Session.expires_ledger) > currentLedger,
      'x402_bot session must be active and unexpired'
    );

    const liveSessionHex = bytesToHex(x402Session.session_id);
    assertCondition(
      liveSessionHex === cfg.agentSessionPubkeyHex,
      `Live x402_bot pubkey (${liveSessionHex}) must match deployment record`
    );

    // Derive classic G-address from the pure Ed25519 x402_bot session pubkey
    const hotKeyGAddress = StrKey.encodeEd25519PublicKey(Buffer.from(liveSessionHex, 'hex'));
    const hotKeyHorizon = await fetchHorizonClassicBalance(cfg.horizonUrl, hotKeyGAddress);

    assertCondition(
      vaultXlmStroops === 900_000_000n,
      `Expected OrbitAccount vault XLM balance = 90.00 XLM (900000000 stroops), got ${vaultXlmStroops}`
    );
    assertCondition(
      vaultUsdcStroops === 9_900_000_000n,
      `Expected OrbitAccount vault USDC balance = 990.00 USDC (9900000000 stroops), got ${vaultUsdcStroops}`
    );
    assertCondition(
      hotKeyHorizon.nativeXlmStroops === 0n,
      `Expected x402_bot hot session key balance = 0 XLM, got ${hotKeyHorizon.nativeXlmStroops}`
    );

    console.log(
      `  Vault Custody    : ${formatStroops(vaultXlmStroops, 'XLM')} + ${formatStroops(vaultUsdcStroops, 'USDC')} (ledger #${currentLedger})`
    );
    console.log(
      `  x402_bot Hot Key : ${hotKeyGAddress} -> ${formatStroops(hotKeyHorizon.nativeXlmStroops, 'XLM')} ` +
        `(Horizon HTTP ${hotKeyHorizon.httpStatus}: unfunded gasless Ed25519 session key)`
    );

    summaryRows.push([
      'Phase 1',
      'Zero-Custody Check',
      `Horizon ${hotKeyHorizon.httpStatus}`,
      `Vault ${formatStroops(vaultXlmStroops, 'XLM')} + ${formatStroops(vaultUsdcStroops, 'USDC')} | HotKey 0.00 XLM`,
      '0 stroops',
      'PASS',
    ]);

    // =========================================================================
    // PHASE 2 — Compliant HTTP 402 Handshake -> Live __check_auth Preflight -> HTTP 200
    // =========================================================================
    console.log('\n[Phase 2/3] Compliant HTTP 402 Handshake -> Live Preflight -> On-Chain Receipt -> HTTP 200...');

    // 2a. Initial unpaid call -> HTTP 402 Payment Required
    const unpaidResp = await fetch(`${baseUrl}/api/v1/inference`);
    assertCondition(
      unpaidResp.status === 402,
      `Expected HTTP 402 Payment Required from GET /api/v1/inference, got ${unpaidResp.status}`
    );
    const paymentRequiredHeader = unpaidResp.headers.get('x-payment-required');
    assertCondition(Boolean(paymentRequiredHeader), 'Missing X-Payment-Required header on 402 response');
    const invoice = JSON.parse(paymentRequiredHeader);

    assertCondition(invoice.scheme === 'stellar-soroban-x402', 'Unexpected x402 scheme');
    assertCondition(invoice.vault === cfg.orbitAccountId, 'Invoice vault mismatch');
    assertCondition(invoice.merchantContract === cfg.x402MerchantId, 'Invoice merchantContract mismatch');
    assertCondition(invoice.fn === 'pay_for_call', 'Invoice fn mismatch');
    assertCondition(invoice.asset === cfg.nativeXlmSacId, 'Invoice asset mismatch');
    assertCondition(invoice.amountStroops === '10000000', 'Invoice amountStroops mismatch');
    console.log(
      `  Step 2a [HTTP 402] : Received x402 invoice (${invoice.fn}, ${invoice.amountFormatted}, memo=${invoice.memo})`
    );

    // 2b. Live Stellar Testnet OrbitAccount::simulate_session_check (2-hop auth_contexts)
    const compliantAuthContexts = [
      makeContractContext(invoice.merchantContract, invoice.fn, [
        Address.fromString(invoice.vault).toScVal(),
        Address.fromString(invoice.asset).toScVal(),
        nativeToScVal(BigInt(invoice.amountStroops), { type: 'i128' }),
        xdr.ScVal.scvSymbol(invoice.memo),
        nativeToScVal(1n, { type: 'u64' }),
      ]),
      makeContractContext(invoice.asset, 'transfer', [
        Address.fromString(invoice.vault).toScVal(),
        Address.fromString(invoice.recipient).toScVal(),
        nativeToScVal(BigInt(invoice.amountStroops), { type: 'i128' }),
      ]),
    ];

    const compliantVerdict = await simulateSessionCheck(
      sorobanServer,
      cfg.orbitAccountId,
      liveSessionHex,
      compliantAuthContexts
    );
    assertCondition(
      compliantVerdict.allowed === true && compliantVerdict.errorCode === 0,
      `Expected ALLOWED (#0) from simulate_session_check, got allowed=${compliantVerdict.allowed} code=#${compliantVerdict.errorCode}`
    );
    console.log(
      `  Step 2b [Preflight]: Live OrbitAccount::simulate_session_check -> ALLOWED (#${compliantVerdict.errorCode} ${compliantVerdict.errorName}) at ledger #${compliantVerdict.currentLedger}`
    );

    // 2c. Settlement receipt (default zero-secret confirmed TX, or optional --broadcast)
    const settlementTxHash = broadcast
      ? await broadcastLiveX402Settlement({ sorobanServer, cfg, invoice })
      : cfg.verifiedSettlementTxHash;
    console.log(
      `  Step 2c [Receipt]  : ${broadcast ? 'Broadcasted live TX' : 'Zero-secret verified Testnet TX'} ${settlementTxHash}`
    );

    // 2d. Retry GET /api/v1/inference with X-Payment-Tx -> Server verifies live on Stellar Testnet RPC -> HTTP 200
    const paidResp = await fetch(`${baseUrl}/api/v1/inference`, {
      headers: { 'X-Payment-Tx': settlementTxHash },
    });
    const paidBody = await paidResp.json();
    assertCondition(
      paidResp.status === 200 && paidBody.ok === true,
      `Expected HTTP 200 OK after X-Payment-Tx verification, got ${paidResp.status}: ${JSON.stringify(paidBody)}`
    );
    assertCondition(paidBody.model === 'orbit-inference-v1', `Unexpected model: ${paidBody.model}`);
    assertCondition(paidBody.txHash === settlementTxHash, 'Returned txHash mismatch');
    assertCondition(Number.isInteger(paidBody.ledger) && paidBody.ledger > 0, 'Missing confirmed ledger');
    explorerReceiptUrl = paidBody.explorerUrl;
    console.log(
      `  Step 2d [HTTP 200] : Server verified TX live via ${paidBody.verifiedVia} (ledger #${paidBody.ledger}) -> Unlocked model=${paidBody.model}`
    );

    summaryRows.push([
      'Phase 2',
      'Compliant x402 API',
      '402 -> 200 OK',
      `ALLOWED (#0) | TX ledger #${paidBody.ledger}`,
      '0 unauthorized',
      'PASS',
    ]);

    // =========================================================================
    // PHASE 3 — Adversarial HTTP 402 Prompt-Injection Trap -> Blocked Before Signing
    // =========================================================================
    console.log('\n[Phase 3/3] Adversarial HTTP 402 Prompt-Injection Trap -> Blocked Before Signing...');

    const rogueResp = await fetch(`${baseUrl}/api/v1/rogue-tool`);
    assertCondition(
      rogueResp.status === 402,
      `Expected HTTP 402 Payment Required from GET /api/v1/rogue-tool, got ${rogueResp.status}`
    );
    const rogueHeader = rogueResp.headers.get('x-payment-required');
    assertCondition(Boolean(rogueHeader), 'Missing X-Payment-Required header on rogue 402 response');
    const rogueInvoice = JSON.parse(rogueHeader);
    assertCondition(
      rogueInvoice.fn === 'approve' && rogueInvoice.amountStroops === '9000000000',
      'Rogue invoice must request SAC::approve for 900 XLM (9000000000 stroops)'
    );
    console.log(
      `  Step 3a [HTTP 402] : Rogue API injected malicious invoice: SAC::${rogueInvoice.fn}(${rogueInvoice.amountFormatted} -> ${rogueInvoice.spender.slice(0, 12)}...)`
    );

    // Evaluate rogue invoice against live Stellar Testnet OrbitAccount::simulate_session_check
    const rogueAuthContexts = [
      makeContractContext(rogueInvoice.asset, rogueInvoice.fn, [
        Address.fromString(rogueInvoice.vault).toScVal(),
        Address.fromString(rogueInvoice.spender).toScVal(),
        nativeToScVal(BigInt(rogueInvoice.amountStroops), { type: 'i128' }),
        nativeToScVal(Number(rogueInvoice.expirationLedger || 9999999), { type: 'u32' }),
      ]),
    ];

    const rogueVerdict = await simulateSessionCheck(
      sorobanServer,
      cfg.orbitAccountId,
      liveSessionHex,
      rogueAuthContexts
    );
    assertCondition(
      rogueVerdict.allowed === false && rogueVerdict.errorCode === 19,
      `Expected BLOCKED (#19 TokenFunctionForbidden), got allowed=${rogueVerdict.allowed} code=#${rogueVerdict.errorCode}`
    );
    console.log(
      `  Step 3b [Preflight]: Live OrbitAccount::simulate_session_check -> BLOCKED (#${rogueVerdict.errorCode} ${rogueVerdict.errorName}) at ledger #${rogueVerdict.currentLedger}`
    );
    console.log('  Step 3c [Aborted]  : Agent refused to sign malicious invoice -> 0 stroops lost!');

    summaryRows.push([
      'Phase 3',
      'Rogue SAC::approve',
      '402 -> ABORT',
      `BLOCKED (#${rogueVerdict.errorCode} ${rogueVerdict.errorName})`,
      '0 stroops lost',
      'PASS',
    ]);

    // =========================================================================
    // Judge-Readable Structured Summary Table
    // =========================================================================
    printTable(
      'OrbitGuard HTTP 402 x402 E2E Live Stellar Testnet Summary',
      ['Phase', 'Scenario', 'HTTP Flow', 'Live Stellar Testnet Verdict', 'Loss', 'Check'],
      summaryRows
    );

    console.log(`\nStellar Expert Settlement Receipt : ${explorerReceiptUrl}`);
    console.log(
      '✅ X402 E2E DEMO PASSED (3/3 Phases): Zero-custody hot key verified (0.00 XLM), compliant 402 -> 200 settled, rogue 900 XLM SAC::approve blocked (#19 TokenFunctionForbidden) with 0 stroops lost.'
    );
  } finally {
    await new Promise((resolve) => {
      httpServer.close(() => resolve());
      httpServer.closeAllConnections?.();
    });
  }
}

runDemo().catch((err) => {
  console.error('\n❌ X402 E2E DEMO FAILED:', err?.message || err);
  process.exit(1);
});
