import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../..');
const STELLAR_CFG = path.join(ROOT_DIR, '.stellar-cli');
const DEPLOYMENT_PATH = path.join(ROOT_DIR, 'deployments', 'testnet.json');
const REPORT_PATH = path.join(ROOT_DIR, 'deployments', 'testnet_scenarios.json');

const NETWORK_PASSPHRASE =
  process.env.STELLAR_NETWORK_PASSPHRASE || 'Test SDF Network ; September 2015';
const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';

function loadIdentitySecret(alias) {
  return execFileSync(
    'stellar',
    ['keys', 'secret', alias, '--config-dir', STELLAR_CFG],
    { encoding: 'utf8' }
  ).trim();
}

function extractDiagnosticContractErrorCode(sim) {
  const errStr = String(sim?.error || '');
  const directMatch = errStr.match(/Error\(Contract,\s*#(\d+)\)/);
  if (directMatch) {
    return Number(directMatch[1]);
  }
  const events = sim?.events || [];
  for (const raw of events) {
    try {
      const diag =
        typeof raw === 'string' ? xdr.DiagnosticEvent.fromXDR(raw, 'base64') : raw;
      const bodyV0 = diag.event().body().v0();
      for (const topic of bodyV0.topics()) {
        if (
          topic.switch().name === 'scvError' &&
          topic.error().switch().name === 'sceContract'
        ) {
          return Number(topic.error().contractCode());
        }
      }
      const data = bodyV0.data();
      if (
        data.switch().name === 'scvError' &&
        data.error().switch().name === 'sceContract'
      ) {
        return Number(data.error().contractCode());
      }
    } catch {
      // ignore non-v0 diagnostic events
    }
  }
  return null;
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

function buildOrbitAuthProof(variantName, keypair, payloadHash) {
  const sig = keypair.sign(payloadHash);
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol(variantName),
    scMapSorted({
      pubkey: xdr.ScVal.scvBytes(keypair.rawPublicKey()),
      signature: xdr.ScVal.scvBytes(sig),
    }),
  ]);
}

function buildSessionPolicyScVal({
  agentPubkeyBuf,
  expiresLedger,
  merchantTreasury,
  x402MerchantId,
  xlmSacId,
}) {
  const tokenCap = scMapSorted({
    max_per_tx: nativeToScVal(30_000_000n, { type: 'i128' }), // 3.0 XLM
    spent_in_window: nativeToScVal(0n, { type: 'i128' }),
    timelock_threshold: nativeToScVal(25_000_000n, { type: 'i128' }), // 2.5 XLM
    token_window_start: nativeToScVal(0, { type: 'u32' }),
    total_spent: nativeToScVal(0n, { type: 'i128' }),
    window_budget: nativeToScVal(50_000_000n, { type: 'i128' }), // 5.0 XLM / window
  });

  const allowedTarget = scMapSorted({
    contract: Address.fromString(x402MerchantId).toScVal(),
    fn_name: xdr.ScVal.scvSymbol('pay_for_call'),
  });

  const tokenCapsMap = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: Address.fromString(xlmSacId).toScVal(),
      val: tokenCap,
    }),
  ]);

  return scMapSorted({
    allowed_recipients: xdr.ScVal.scvVec([Address.fromString(merchantTreasury).toScVal()]),
    allowed_targets: xdr.ScVal.scvVec([allowedTarget]),
    calls_in_window: nativeToScVal(0, { type: 'u32' }),
    enforce_recipient_allowlist: xdr.ScVal.scvBool(true),
    expires_ledger: nativeToScVal(expiresLedger, { type: 'u32' }),
    label: xdr.ScVal.scvSymbol('x402_bot'),
    max_calls_per_window: nativeToScVal(5, { type: 'u32' }),
    revoked: xdr.ScVal.scvBool(false),
    session_id: xdr.ScVal.scvBytes(agentPubkeyBuf),
    token_caps: tokenCapsMap,
    window_ledgers: nativeToScVal(120, { type: 'u32' }),
    window_start_ledger: nativeToScVal(0, { type: 'u32' }),
  });
}

async function withRetry(label, fn, maxAttempts = 5) {
  let lastErr;
  for (let i = 1; i <= maxAttempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const msg = String(err?.message || err);
      // Do not retry deterministic contract rejection assertions
      if (msg.includes('Error(Contract,')) {
        throw err;
      }
      if (i < maxAttempts) {
        console.warn(`  [retry ${i}/${maxAttempts}] ${label}: ${msg}`);
        await new Promise((r) => setTimeout(r, 1200 * i));
      }
    }
  }
  throw lastErr;
}

async function waitTx(_server, hash) {
  for (let i = 0; i < 30; i++) {
    const rpcJson = await withRetry(`getTransaction(${hash})`, async () => {
      const resp = await fetch(RPC_URL, {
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
      return resp.json();
    });
    const res = rpcJson?.result;
    if (res?.status === 'SUCCESS') {
      return res;
    }
    if (res?.status === 'FAILED') {
      throw new Error(`Transaction ${hash} failed on-chain`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`Timed out waiting for transaction ${hash}`);
}

/**
 * Executes a Soroban invocation authorized by `OrbitAccount::__check_auth` (or standard G-account).
 * 1. Simulates unsigned call to record exact `SorobanAuthorizationEntry` tree & host nonces.
 * 2. Signs `OrbitAccount` auth entries with `OwnerEd25519` or `SessionEd25519` (fee-sponsored by `feePayerKp`).
 * 3. Re-simulates in enforce mode so Testnet Soroban Host runs `__check_auth`.
 * 4. If `expectErrorCode` is set, asserts the exact `Error(Contract, #<code >)` rejection!
 * 5. Otherwise submits on-chain and waits for ledger finality.
 */
async function executeCustomAccountCall({
  server,
  feePayerKp,
  orbitAccountId,
  contractId,
  method,
  args,
  orbitAuthVariant,
  orbitSignerKp,
  classicAuthKps = [],
  expectErrorCode = null,
}) {
  const contract = new Contract(contractId);
  const latest = await withRetry('getLatestLedger', () => server.getLatestLedger());
  const expLedger = latest.sequence + 150;
  const networkId = crypto.createHash('sha256').update(NETWORK_PASSPHRASE).digest();

  // Pass 1: Record auth entries via unsigned simulation
  const acc1 = await withRetry('getAccount(pass1)', () =>
    server.getAccount(feePayerKp.publicKey())
  );
  const unsignedTx = new TransactionBuilder(acc1, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(120)
    .build();

  const sim1 = await withRetry(`simulate-pass1(${method})`, () =>
    server.simulateTransaction(unsignedTx)
  );
  if (rpc.Api.isSimulationError(sim1)) {
    if (expectErrorCode !== null && String(sim1.error).includes(`#${expectErrorCode}`)) {
      return { blocked: true, error: sim1.error, ledger: latest.sequence };
    }
    throw new Error(`Pass-1 simulation failed for ${method}: ${sim1.error}`);
  }

  const rawAuths = sim1.result?.auth || [];
  const signedAuths = rawAuths.map((item) => {
    const entry =
      typeof item === 'string' ? xdr.SorobanAuthorizationEntry.fromXDR(item, 'base64') : item;
    if (entry.credentials().switch().name !== 'sorobanCredentialsAddress') {
      return entry;
    }
    const addrCreds = entry.credentials().address();
    const signerStr = Address.fromScAddress(addrCreds.address()).toString();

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

    if (signerStr === orbitAccountId && orbitAuthVariant && orbitSignerKp) {
      addrCreds.signature(buildOrbitAuthProof(orbitAuthVariant, orbitSignerKp, payloadHash));
    } else {
      const classicKp = classicAuthKps.find((kp) => kp.publicKey() === signerStr);
      if (classicKp) {
        const sigEntry = scMapSorted({
          public_key: xdr.ScVal.scvBytes(classicKp.rawPublicKey()),
          signature: xdr.ScVal.scvBytes(classicKp.sign(payloadHash)),
        });
        addrCreds.signature(xdr.ScVal.scvVec([sigEntry]));
      }
    }
    return entry;
  });

  // Pass 2: Enforce-mode simulation (executes `OrbitAccount::__check_auth` on Stellar Testnet!)
  const hostFn = unsignedTx.operations[0].func;
  const opWithAuth = Operation.invokeHostFunction({
    func: hostFn,
    auth: signedAuths,
  });

  const acc2 = await withRetry('getAccount(pass2)', () =>
    server.getAccount(feePayerKp.publicKey())
  );
  const authedTx = new TransactionBuilder(acc2, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(opWithAuth)
    .setTimeout(120)
    .build();

  const sim2 = await withRetry(`simulate-pass2(${method})`, () =>
    server.simulateTransaction(authedTx)
  );
  if (rpc.Api.isSimulationError(sim2)) {
    const errStr = String(sim2.error);
    const contractCode = extractDiagnosticContractErrorCode(sim2);
    if (expectErrorCode !== null) {
      if (contractCode !== expectErrorCode) {
        throw new Error(
          `Expected OrbitError #${expectErrorCode} for ${method}, got code=${contractCode} (${errStr})`
        );
      }
      return {
        blocked: true,
        expectedErrorCode: expectErrorCode,
        rpcError: `${errStr} [OrbitError #${contractCode}]`,
        ledger: sim2.latestLedger || latest.sequence,
      };
    }
    throw new Error(
      `Pass-2 enforce simulation failed for ${method} (code=${contractCode}): ${errStr}`
    );
  }

  if (expectErrorCode !== null) {
    throw new Error(
      `SECURITY FAILURE: Expected ${method} to be blocked with #${expectErrorCode}, but simulation succeeded!`
    );
  }

  const prepared = rpc.assembleTransaction(authedTx, sim2).build();
  prepared.sign(feePayerKp);

  const sendRes = await withRetry(`sendTransaction(${method})`, () =>
    server.sendTransaction(prepared)
  );
  if (sendRes.status === 'ERROR') {
    throw new Error(`sendTransaction(${method}) rejected: ${JSON.stringify(sendRes)}`);
  }

  const finalRes = await waitTx(server, sendRes.hash);
  return {
    blocked: false,
    txHash: sendRes.hash,
    ledger: finalRes.ledger,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendRes.hash}`,
  };
}

async function readContractView(server, feePayerPub, contractId, method, args = []) {
  const acc = await withRetry('getAccount(view)', () => server.getAccount(feePayerPub));
  const tx = new TransactionBuilder(acc, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await withRetry(`view(${method})`, () => server.simulateTransaction(tx));
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read view ${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function main() {
  if (!fs.existsSync(DEPLOYMENT_PATH)) {
    throw new Error(`Missing ${DEPLOYMENT_PATH}. Run ./scripts/deploy_testnet.sh first.`);
  }
  const deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, 'utf8'));
  const server = new rpc.Server(RPC_URL);

  const ownerKp = Keypair.fromSecret(loadIdentitySecret('orbit_deployer'));
  const guardianKp = Keypair.fromSecret(loadIdentitySecret('orbit_guardian'));

  // Deterministic scoped AI Agent Session Key (no classic G-account or XLM gas required!)
  const agentSeed = crypto.createHash('sha256').update('orbitguard-x402-agent-session-v1').digest();
  const agentKp = Keypair.fromRawEd25519Seed(agentSeed);
  const agentPubHex = agentKp.rawPublicKey().toString('hex');

  // Unapproved attacker destination for live Testnet exfiltration checks
  const attackerKp = Keypair.random();

  console.log('=== OrbitGuard Live Stellar Testnet x402 & Attack Verification ===');
  console.log('OrbitAccount  :', deployment.orbitAccountId);
  console.log('X402Merchant  :', deployment.x402MerchantId);
  console.log('Native XLM SAC:', deployment.nativeXlmSacId);
  console.log('Agent Session :', agentPubHex);

  const startLedger = (await withRetry('getLatestLedger', () => server.getLatestLedger())).sequence;
  const expiresLedger = startLedger + 8_000;

  const startBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.nativeXlmSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );
  console.log(`Initial OrbitAccount Balance: ${Number(startBalance) / 1e7} XLM (${startBalance} stroops)`);

  const results = {
    timestamp: new Date().toISOString(),
    network: deployment.network,
    rpcUrl: RPC_URL,
    contracts: {
      orbitAccountId: deployment.orbitAccountId,
      x402MerchantId: deployment.x402MerchantId,
      nativeXlmSacId: deployment.nativeXlmSacId,
    },
    actors: {
      ownerPublicKeyHex: deployment.ownerPublicKeyHex,
      guardianAddress: deployment.guardianAddress,
      merchantTreasuryAddress: deployment.merchantTreasuryAddress,
      agentSessionPubkeyHex: agentPubHex,
      attackerAddress: attackerKp.publicKey(),
    },
    allowedTransactions: {},
    blockedAttacks: {},
  };

  // 1. Owner registers scoped AI Agent Session Key via Custom Account `__check_auth` (OwnerEd25519)
  console.log('\n[1/8] Issuing scoped AI Agent Session Key via OwnerEd25519 __check_auth...');
  const policyScVal = buildSessionPolicyScVal({
    agentPubkeyBuf: agentKp.rawPublicKey(),
    expiresLedger,
    merchantTreasury: deployment.merchantTreasuryAddress,
    x402MerchantId: deployment.x402MerchantId,
    xlmSacId: deployment.nativeXlmSacId,
  });
  results.allowedTransactions.upsertSession = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'upsert_session',
    args: [policyScVal],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSignerKp: ownerKp,
  });
  console.log('  ✅ Confirmed:', results.allowedTransactions.upsertSession.txHash);

  // 2. AI Agent executes 2-hop x402 API payment (1.5 XLM) via SessionEd25519 (fee-sponsored!)
  console.log('\n[2/8] AI Agent executing 2-hop x402 API settlement (1.5 XLM)...');
  results.allowedTransactions.x402MultiHopPay = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.x402MerchantId,
    method: 'pay_for_call',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      nativeToScVal(15_000_000n, { type: 'i128' }),
      xdr.ScVal.scvSymbol('llm_infer'),
      nativeToScVal(101n, { type: 'u64' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
  });
  console.log('  ✅ Confirmed:', results.allowedTransactions.x402MultiHopPay.txHash);

  // 3. AI Agent executes direct SAC micropayment (1.0 XLM) via SessionEd25519
  console.log('\n[3/8] AI Agent executing direct SAC settlement (1.0 XLM)...');
  results.allowedTransactions.directSacTransfer = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
  });
  console.log('  ✅ Confirmed:', results.allowedTransactions.directSacTransfer.txHash);

  // 4. Adversarial Attack Suite against Live Deployed OrbitAccount
  console.log('\n[4/8] Testing Attack Vector A: Prompt-injected self-admin escalation (#17)...');
  results.blockedAttacks.selfEscalation = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'unfreeze',
    args: [],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
    expectErrorCode: 17, // SelfAdminForbiddenForSession
  });
  console.log('  🛡️  Blocked as expected (Error #17 SelfAdminForbiddenForSession)');

  console.log('\n[5/8] Testing Attack Vector B: SAC::approve unlimited allowance hijack (#19)...');
  results.blockedAttacks.sacApproveHijack = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'approve',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(attackerKp.publicKey()).toScVal(),
      nativeToScVal(900_000_000n, { type: 'i128' }),
      nativeToScVal(expiresLedger, { type: 'u32' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
    expectErrorCode: 19, // TokenFunctionForbidden
  });
  console.log('  🛡️  Blocked as expected (Error #19 TokenFunctionForbidden)');

  console.log('\n[6/8] Testing Attack Vector C: Exfiltration to unlisted attacker & >Timelock threshold (#24 & #25)...');
  results.blockedAttacks.unlistedRecipient = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(attackerKp.publicKey()).toScVal(),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
    expectErrorCode: 24, // RecipientNotAllowed
  });
  results.blockedAttacks.exceedsTimelockThreshold = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(28_000_000n, { type: 'i128' }), // 2.8 XLM > 2.5 XLM timelock_threshold
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
    expectErrorCode: 25, // ExceedsTimelockThreshold
  });
  console.log('  🛡️  Blocked both (#24 RecipientNotAllowed & #25 ExceedsTimelockThreshold)');

  // 7. Queue a real 25 XLM high-value Timelock proposal on Testnet
  console.log('\n[7/8] Queuing 25.0 XLM high-value Timelock proposal on Testnet...');
  results.allowedTransactions.proposeTimelock = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'propose_timelock',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(250_000_000n, { type: 'i128' }), // 25 XLM
      nativeToScVal(30, { type: 'u32' }),
      xdr.ScVal.scvSymbol('gpu_batch'),
    ],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSignerKp: ownerKp,
  });
  console.log('  ✅ Confirmed Timelock Proposal:', results.allowedTransactions.proposeTimelock.txHash);

  // 8. Guardian emergency circuit breaker freeze -> Agent blocked (#10) -> Owner recovery unfreeze
  console.log('\n[8/8] Verifying Guardian emergency freeze -> Agent halt (#10) -> Owner unfreeze recovery...');
  results.allowedTransactions.guardianFreeze = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'guardian_freeze',
    args: [],
    classicAuthKps: [guardianKp],
  });
  console.log('  ✅ Guardian Freeze TX:', results.allowedTransactions.guardianFreeze.txHash);

  results.blockedAttacks.frozenAccountHalt = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(5_000_000n, { type: 'i128' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSignerKp: agentKp,
    expectErrorCode: 10, // AccountFrozen
  });
  console.log('  🛡️  Blocked while frozen (Error #10 AccountFrozen)');

  results.allowedTransactions.ownerUnfreeze = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'unfreeze',
    args: [],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSignerKp: ownerKp,
  });
  console.log('  ✅ Owner Recovery Unfreeze TX:', results.allowedTransactions.ownerUnfreeze.txHash);

  const endBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.nativeXlmSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );
  const expectedEndBalance = startBalance - 25_000_000n; // Exactly 1.5 + 1.0 = 2.5 XLM spent; 0 stroops lost to all 5 attacks!
  if (endBalance !== expectedEndBalance) {
    throw new Error(
      `Balance invariant mismatch: expected ${expectedEndBalance}, got ${endBalance}`
    );
  }

  const snapshot = await readContractView(
    server,
    ownerKp.publicKey(),
    deployment.orbitAccountId,
    'get_snapshot'
  );
  results.finalVerification = {
    startBalanceStroops: startBalance.toString(),
    endBalanceStroops: endBalance.toString(),
    exactAuthorizedSpendStroops: '25000000',
    unauthorizedLossStroops: '0',
    activeSessionsCount: snapshot.sessions.length,
    queuedTimelocksCount: snapshot.timelocks.length,
    auditTrailEntries: snapshot.recent_audit.length,
  };

  fs.writeFileSync(
    REPORT_PATH,
    JSON.stringify(
      results,
      (_, v) => (typeof v === 'bigint' ? v.toString() : v),
      2
    )
  );
  console.log('\n🎉 All 6 live Testnet transactions & 5 live adversarial firewall blocks verified with 0 loss!');
  console.log(`Saved full verification report to ${REPORT_PATH}`);
}

main().catch((err) => {
  console.error('❌ Testnet scenario verification failed:', err);
  process.exit(1);
});
