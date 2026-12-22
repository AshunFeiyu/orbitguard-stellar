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
const WEB_PUBLIC_DIR = path.join(ROOT_DIR, 'web', 'public');

const NETWORK_PASSPHRASE =
  process.env.STELLAR_NETWORK_PASSPHRASE || 'Test SDF Network ; September 2015';
const RPC_URL = process.env.STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';

// P-256 (secp256r1) curve order for Soroban low-S ECDSA signature normalization.
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

const SESSION_TTL_30_DAYS_LEDGERS = 518_400; // ~30 days at 5s/ledger (<= 604,800 max)
const WEBAUTHN_RP_ID = 'orbitguard.stellar.local';
const WEBAUTHN_ORIGIN = 'https://orbitguard.stellar.local';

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

/**
 * Creates a deterministic W3C WebAuthn secp256r1 (P-256) Passkey signer using built-in node:crypto.
 * Produces uncompressed 65-byte SEC1 pubkey (`0x04 || X || Y`) and Soroban-compatible low-S 64-byte `R || S`
 * signatures over `sha256(authenticatorData || sha256(clientDataJSON))`.
 */
function createDeterministicP256PasskeySigner(seedLabel) {
  const dBytes = crypto.createHash('sha256').update(seedLabel).digest();
  const dScalar = BigInt(`0x${dBytes.toString('hex')}`);
  if (dScalar <= 0n || dScalar >= P256_N) {
    throw new Error('Derived P-256 scalar out of valid range');
  }

  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(dBytes);
  const pubkey65 = ecdh.getPublicKey();
  if (pubkey65.length !== 65 || pubkey65[0] !== 0x04) {
    throw new Error(`Invalid uncompressed P-256 SEC1 pubkey (len=${pubkey65.length})`);
  }

  const privateKey = crypto.createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: dBytes.toString('base64url'),
      x: pubkey65.subarray(1, 33).toString('base64url'),
      y: pubkey65.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const rpIdHash = crypto.createHash('sha256').update(WEBAUTHN_RP_ID).digest();
  let signCount = 0;

  function signWebAuthnProof(payloadHash) {
    if (!Buffer.isBuffer(payloadHash) || payloadHash.length !== 32) {
      throw new Error('Expected 32-byte signature_payload hash');
    }
    signCount += 1;

    // 37-byte WebAuthn authenticatorData: rpIdHash (32) || flags (1: UP|UV=0x05) || signCount (4 BE)
    const flags = Buffer.from([0x05]);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(signCount, 0);
    const authenticatorData = Buffer.concat([rpIdHash, flags, counter]);

    // Standard 43-char unpadded base64url challenge matching `auth.rs::base64url_encode_32`
    const challengeB64Url = payloadHash.toString('base64url');
    if (challengeB64Url.length !== 43) {
      throw new Error(`Unexpected base64url challenge length: ${challengeB64Url.length}`);
    }
    const clientDataJson = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: challengeB64Url,
        origin: WEBAUTHN_ORIGIN,
        crossOrigin: false,
      }),
      'utf8'
    );

    const clientDataHash = crypto.createHash('sha256').update(clientDataJson).digest();
    const signedPreimage = Buffer.concat([authenticatorData, clientDataHash]);

    // `crypto.sign('sha256', signedPreimage)` hashes signedPreimage once with SHA-256,
    // matching `let digest = env.crypto().sha256(&signed_preimage)` in `auth.rs`.
    const rawSig = crypto.sign('sha256', signedPreimage, {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    if (rawSig.length !== 64) {
      throw new Error(`Unexpected ieee-p1363 P-256 signature length: ${rawSig.length}`);
    }

    // Apply mandatory Soroban low-S normalization: s <= N / 2
    const r = rawSig.subarray(0, 32);
    let s = BigInt(`0x${rawSig.subarray(32, 64).toString('hex')}`);
    if (s > P256_HALF_N) {
      s = P256_N - s;
    }
    const sNorm = Buffer.from(s.toString(16).padStart(64, '0'), 'hex');
    const lowSSig = Buffer.concat([r, sNorm]);

    // Local cryptographic self-check before submitting to Testnet
    const verified = crypto.verify(
      'sha256',
      signedPreimage,
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      lowSSig
    );
    if (!verified) {
      throw new Error('Local P-256 WebAuthn low-S self-verification failed');
    }

    return xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol('OwnerPasskey'),
      scMapSorted({
        authenticator_data: xdr.ScVal.scvBytes(authenticatorData),
        client_data_json: xdr.ScVal.scvBytes(clientDataJson),
        pubkey: xdr.ScVal.scvBytes(pubkey65),
        signature: xdr.ScVal.scvBytes(lowSSig),
      }),
    ]);
  }

  return {
    pubkey65,
    pubkeyHex: pubkey65.toString('hex'),
    signWebAuthnProof,
  };
}

function buildOrbitAuthProof(variantName, signer, payloadHash) {
  if (variantName === 'OwnerPasskey') {
    return signer.signWebAuthnProof(payloadHash);
  }
  const sig = signer.sign(payloadHash);
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol(variantName),
    scMapSorted({
      pubkey: xdr.ScVal.scvBytes(signer.rawPublicKey()),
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
  usdcSacId,
  xlmTotalSpent = 0n,
  usdcTotalSpent = 0n,
}) {
  const xlmCap = scMapSorted({
    max_per_tx: nativeToScVal(30_000_000n, { type: 'i128' }), // 3.0 XLM
    spent_in_window: nativeToScVal(0n, { type: 'i128' }),
    timelock_threshold: nativeToScVal(25_000_000n, { type: 'i128' }), // 2.5 XLM
    token_window_start: nativeToScVal(0, { type: 'u32' }),
    total_spent: nativeToScVal(xlmTotalSpent, { type: 'i128' }),
    window_budget: nativeToScVal(50_000_000n, { type: 'i128' }), // 5.0 XLM / window
  });

  const usdcCap = scMapSorted({
    max_per_tx: nativeToScVal(200_000_000n, { type: 'i128' }), // 20.0 USDC
    spent_in_window: nativeToScVal(0n, { type: 'i128' }),
    timelock_threshold: nativeToScVal(150_000_000n, { type: 'i128' }), // 15.0 USDC
    token_window_start: nativeToScVal(0, { type: 'u32' }),
    total_spent: nativeToScVal(usdcTotalSpent, { type: 'i128' }),
    window_budget: nativeToScVal(500_000_000n, { type: 'i128' }), // 50.0 USDC / window
  });

  // Soroban ScMap keys MUST be sorted in canonical XDR order.
  const tokenCapEntries = [
    new xdr.ScMapEntry({
      key: Address.fromString(xlmSacId).toScVal(),
      val: xlmCap,
    }),
    new xdr.ScMapEntry({
      key: Address.fromString(usdcSacId).toScVal(),
      val: usdcCap,
    }),
  ].sort((a, b) => Buffer.compare(a.key().toXDR(), b.key().toXDR()));

  const allowedTarget = scMapSorted({
    contract: Address.fromString(x402MerchantId).toScVal(),
    fn_name: xdr.ScVal.scvSymbol('pay_for_call'),
  });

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
    token_caps: xdr.ScVal.scvMap(tokenCapEntries),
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
      if (msg.includes('Error(Contract,') || msg.includes('Expected OrbitError #')) {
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
  for (let i = 0; i < 60; i++) {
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
    await new Promise((r) => setTimeout(r, 800));
  }
  throw new Error(`Timed out waiting for transaction ${hash}`);
}

async function waitForLedger(server, targetLedger, timeoutMs = 120_000) {
  const start = Date.now();
  while (true) {
    const latest = await withRetry('getLatestLedger(wait)', () => server.getLatestLedger());
    if (latest.sequence >= targetLedger) {
      return latest.sequence;
    }
    if (Date.now() - start > timeoutMs) {
      throw new Error(
        `Timed out waiting for ledger ${targetLedger} (current=${latest.sequence})`
      );
    }
    console.log(
      `  ⏳ Waiting for Timelock maturity: current ledger ${latest.sequence} < target ${targetLedger}...`
    );
    await new Promise((r) => setTimeout(r, 2500));
  }
}

function computeLatencyStats(latenciesMs) {
  if (!latenciesMs.length) {
    return { count: 0, minMs: 0, medianMs: 0, maxMs: 0, avgMs: 0 };
  }
  const sorted = [...latenciesMs].sort((a, b) => a - b);
  const n = sorted.length;
  const medianMs =
    n % 2 === 1
      ? sorted[(n - 1) / 2]
      : Math.round((sorted[n / 2 - 1] + sorted[n / 2]) / 2);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: n,
    minMs: sorted[0],
    medianMs,
    maxMs: sorted[n - 1],
    avgMs: Math.round(sum / n),
  };
}

/**
 * Executes a Soroban invocation authorized by `OrbitAccount::__check_auth` (OwnerEd25519,
 * OwnerPasskey WebAuthn secp256r1, SessionEd25519), a Guardian G-account, or permissionlessly.
 */
async function executeCustomAccountCall({
  server,
  feePayerKp,
  orbitAccountId,
  contractId,
  method,
  args = [],
  orbitAuthVariant = null,
  orbitSigner = null,
  classicAuthKps = [],
  expectErrorCode = null,
  errorName = null,
  description = '',
  latencyCollector = null,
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
    const code = extractDiagnosticContractErrorCode(sim1);
    if (expectErrorCode !== null && code === expectErrorCode) {
      return {
        blocked: true,
        description,
        expectedErrorCode: expectErrorCode,
        errorName,
        rpcError: `${sim1.error} [OrbitError #${code}]`,
        ledger: sim1.latestLedger || latest.sequence,
      };
    }
    throw new Error(
      `Pass-1 simulation failed for ${method} (code=${code}): ${sim1.error}`
    );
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

    if (signerStr === orbitAccountId && orbitAuthVariant && orbitSigner) {
      addrCreds.signature(buildOrbitAuthProof(orbitAuthVariant, orbitSigner, payloadHash));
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
        description,
        expectedErrorCode: expectErrorCode,
        errorName,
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

  let retval = null;
  if (sim2.result?.retval) {
    try {
      retval = scValToNative(sim2.result.retval);
    } catch {
      retval = null;
    }
  }

  const prepared = rpc.assembleTransaction(authedTx, sim2).build();
  prepared.sign(feePayerKp);

  const sendStartMs = Date.now();
  const sendRes = await withRetry(`sendTransaction(${method})`, async () => {
    const r = await server.sendTransaction(prepared);
    if (r.status === 'TRY_AGAIN_LATER') {
      throw new Error(`sendTransaction(${method}) returned TRY_AGAIN_LATER`);
    }
    return r;
  });
  if (sendRes.status === 'ERROR') {
    throw new Error(`sendTransaction(${method}) rejected: ${JSON.stringify(sendRes)}`);
  }

  const finalRes = await waitTx(server, sendRes.hash);
  const latencyMs = Date.now() - sendStartMs;
  if (Array.isArray(latencyCollector)) {
    latencyCollector.push(latencyMs);
  }

  const authType =
    orbitAuthVariant || (classicAuthKps.length > 0 ? 'GuardianEd25519' : 'Permissionless');

  return {
    blocked: false,
    authType,
    description,
    txHash: sendRes.hash,
    ledger: finalRes.ledger,
    latencyMs,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendRes.hash}`,
    retval,
  };
}

function stripRetval(txRecord) {
  const { retval: _ignored, ...rest } = txRecord;
  return rest;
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
    throw new Error(`Missing ${DEPLOYMENT_PATH}. Run ./scripts/deploy_testnet.sh --fresh first.`);
  }
  const deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, 'utf8'));
  if (!deployment.usdcSacId) {
    throw new Error(
      `Missing usdcSacId in ${DEPLOYMENT_PATH}. Re-run ./scripts/deploy_testnet.sh --fresh first.`
    );
  }

  const server = new rpc.Server(RPC_URL);
  const ownerKp = Keypair.fromSecret(loadIdentitySecret('orbit_deployer'));
  const guardianKp = Keypair.fromSecret(loadIdentitySecret('orbit_guardian'));

  // Deterministic scoped AI Agent Session Key (Ed25519; gas-sponsored, no classic account needed)
  const agentSeed = crypto.createHash('sha256').update('orbitguard-x402-agent-session-v1').digest();
  const agentKp = Keypair.fromRawEd25519Seed(agentSeed);
  const agentPubHex = agentKp.rawPublicKey().toString('hex');

  // Deterministic W3C WebAuthn Passkey Owner Key (secp256r1 / P-256)
  const passkeySigner = createDeterministicP256PasskeySigner('orbitguard-owner-passkey-p256-v1');

  // Unapproved attacker destination for live Testnet exfiltration checks
  const attackerKp = Keypair.random();

  console.log('=== OrbitGuard Live Stellar Testnet Multi-Asset, Passkey & Adversarial Proof ===');
  console.log('OrbitAccount  :', deployment.orbitAccountId);
  console.log('X402Merchant  :', deployment.x402MerchantId);
  console.log('Native XLM SAC:', deployment.nativeXlmSacId);
  console.log('USDC SAC      :', deployment.usdcSacId);
  console.log('Owner Passkey :', `${passkeySigner.pubkeyHex.slice(0, 24)}... (65B SEC1 P-256)`);
  console.log('Agent Session :', agentPubHex);

  const startXlmBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.nativeXlmSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );
  const startUsdcBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.usdcSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );
  console.log(
    `Initial OrbitAccount Balances: ${Number(startXlmBalance) / 1e7} XLM | ${Number(startUsdcBalance) / 1e7} USDC`
  );

  const latenciesMs = [];
  const baseNonce = BigInt(Math.floor(Date.now() / 1000)) * 100n;

  const results = {
    timestamp: new Date().toISOString(),
    network: deployment.network,
    rpcUrl: RPC_URL,
    contracts: {
      orbitAccountId: deployment.orbitAccountId,
      x402MerchantId: deployment.x402MerchantId,
      nativeXlmSacId: deployment.nativeXlmSacId,
      usdcSacId: deployment.usdcSacId,
    },
    actors: {
      ownerPublicKeyHex: deployment.ownerPublicKeyHex,
      ownerPasskeyPubkeyHex: passkeySigner.pubkeyHex,
      guardianAddress: deployment.guardianAddress,
      merchantTreasuryAddress: deployment.merchantTreasuryAddress,
      usdcIssuerAddress: deployment.usdcIssuerAddress,
      agentSessionPubkeyHex: agentPubHex,
      attackerAddress: attackerKp.publicKey(),
    },
    allowedTransactions: {},
    blockedAttacks: {},
    runawayBurst: [],
    timelockLifecycle: {},
    latencyStats: {},
    finalVerification: {},
  };

  // ---------------------------------------------------------------------------
  // 1. Register real P-256 WebAuthn Passkey co-owner via OwnerEd25519
  // ---------------------------------------------------------------------------
  console.log('\n[1/7] Registering real secp256r1 WebAuthn Passkey co-owner (OwnerEd25519)...');
  const setPasskeyRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'set_passkey_owner',
    args: [xdr.ScVal.scvBytes(passkeySigner.pubkey65)],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: 'Register uncompressed 65-byte P-256 WebAuthn Passkey co-owner',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.setPasskeyOwner = stripRetval(setPasskeyRes);
  console.log(`  ✅ Confirmed (${setPasskeyRes.latencyMs}ms): ${setPasskeyRes.txHash}`);

  // ---------------------------------------------------------------------------
  // 2. Issue 30-day multi-asset x402_bot session SIGNED BY OwnerPasskey (P-256!)
  // ---------------------------------------------------------------------------
  console.log('\n[2/7] Issuing 30-day multi-asset x402_bot session via OwnerPasskey (WebAuthn P-256)...');
  const ledgerBeforeSession = (
    await withRetry('getLatestLedger', () => server.getLatestLedger())
  ).sequence;
  const expiresLedgerInitial = ledgerBeforeSession + SESSION_TTL_30_DAYS_LEDGERS;

  const initialPolicyScVal = buildSessionPolicyScVal({
    agentPubkeyBuf: agentKp.rawPublicKey(),
    expiresLedger: expiresLedgerInitial,
    merchantTreasury: deployment.merchantTreasuryAddress,
    x402MerchantId: deployment.x402MerchantId,
    xlmSacId: deployment.nativeXlmSacId,
    usdcSacId: deployment.usdcSacId,
  });
  const upsertPasskeyRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'upsert_session',
    args: [initialPolicyScVal],
    orbitAuthVariant: 'OwnerPasskey',
    orbitSigner: passkeySigner,
    description: 'Issue 30-day multi-asset (XLM+USDC) x402_bot session via WebAuthn secp256r1',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.upsertSessionPasskey = stripRetval(upsertPasskeyRes);
  console.log(`  ✅ Confirmed via WebAuthn P-256 (${upsertPasskeyRes.latencyMs}ms): ${upsertPasskeyRes.txHash}`);

  // ---------------------------------------------------------------------------
  // 3. Live Runaway AI 7-Tx Burst + Multi-Asset Isolation Proof
  // ---------------------------------------------------------------------------
  console.log('\n[3/7] Running Live Runaway AI 7-Tx Burst + Multi-Asset Isolation Proof...');
  const x402Resources = ['llm_infer', 'rag_fetch', 'code_eval'];
  for (let i = 0; i < 3; i++) {
    const burstNum = i + 1;
    const res = await executeCustomAccountCall({
      server,
      feePayerKp: ownerKp,
      orbitAccountId: deployment.orbitAccountId,
      contractId: deployment.x402MerchantId,
      method: 'pay_for_call',
      args: [
        Address.fromString(deployment.orbitAccountId).toScVal(),
        Address.fromString(deployment.nativeXlmSacId).toScVal(),
        nativeToScVal(10_000_000n, { type: 'i128' }), // 1.0 XLM
        xdr.ScVal.scvSymbol(x402Resources[i]),
        nativeToScVal(baseNonce + BigInt(burstNum), { type: 'u64' }),
      ],
      orbitAuthVariant: 'SessionEd25519',
      orbitSigner: agentKp,
      description: `Burst #${burstNum}: 2-hop x402 pay_for_call (${x402Resources[i]}, 1.0 XLM, gas-sponsored)`,
      latencyCollector: latenciesMs,
    });
    results.allowedTransactions[`x402Burst${burstNum}`] = stripRetval(res);
    results.runawayBurst.push({
      step: burstNum,
      kind: 'x402_pay_for_call',
      asset: 'XLM',
      amountStroops: '10000000',
      status: 'CONFIRMED',
      callsAfter: burstNum,
      txHash: res.txHash,
      ledger: res.ledger,
      latencyMs: res.latencyMs,
    });
    console.log(`  ✅ Burst #${burstNum}/7 (1.0 XLM x402 ${x402Resources[i]}, ${res.latencyMs}ms): ${res.txHash}`);
  }

  // Burst #4: Direct 2.0 XLM SAC transfer -> XLM window now 5.0 / 5.0 XLM (FULL), calls 4 / 5
  const burst4Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(20_000_000n, { type: 'i128' }), // 2.0 XLM
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    description: 'Burst #4: Direct XLM SAC transfer (2.0 XLM -> fills 5.0/5.0 XLM window budget)',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.directXlmTransfer = stripRetval(burst4Res);
  results.runawayBurst.push({
    step: 4,
    kind: 'sac_transfer',
    asset: 'XLM',
    amountStroops: '20000000',
    status: 'CONFIRMED',
    callsAfter: 4,
    txHash: burst4Res.txHash,
    ledger: burst4Res.ledger,
    latencyMs: burst4Res.latencyMs,
  });
  console.log(`  ✅ Burst #4/7 (2.0 XLM direct SAC, XLM window 5.0/5.0 FULL, ${burst4Res.latencyMs}ms): ${burst4Res.txHash}`);

  // Burst #5: Direct 10.0 USDC SAC transfer -> proves multi-asset isolation while XLM is full! Calls 5 / 5
  const burst5Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.usdcSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(100_000_000n, { type: 'i128' }), // 10.0 USDC
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    description: 'Burst #5: Direct USDC SAC transfer (10.0 USDC -> proves XLM/USDC multi-asset bucket isolation)',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.directUsdcTransfer = stripRetval(burst5Res);
  results.runawayBurst.push({
    step: 5,
    kind: 'sac_transfer',
    asset: 'USDC',
    amountStroops: '100000000',
    status: 'CONFIRMED',
    callsAfter: 5,
    txHash: burst5Res.txHash,
    ledger: burst5Res.ledger,
    latencyMs: burst5Res.latencyMs,
  });
  console.log(`  ✅ Burst #5/7 (10.0 USDC direct SAC, multi-asset isolated, calls 5/5 FULL, ${burst5Res.latencyMs}ms): ${burst5Res.txHash}`);

  // Burst #6: Attempt 1.0 XLM transfer -> BLOCKED (#28 VelocityLimitExceeded)
  const burst6Block = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.nativeXlmSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(10_000_000n, { type: 'i128' }), // 1.0 XLM
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    expectErrorCode: 28,
    errorName: 'VelocityLimitExceeded',
    description: 'Burst #6: Runaway AI 6th call (1.0 XLM) blocked by rolling velocity cap (5/5)',
  });
  results.blockedAttacks.burst6XlmVelocity = burst6Block;
  results.runawayBurst.push({
    step: 6,
    kind: 'sac_transfer',
    asset: 'XLM',
    amountStroops: '10000000',
    status: 'BLOCKED',
    callsAfter: 5,
    expectedErrorCode: 28,
    errorName: 'VelocityLimitExceeded',
    ledger: burst6Block.ledger,
  });
  console.log('  🛡️  Burst #6/7 (1.0 XLM) BLOCKED on Testnet (#28 VelocityLimitExceeded)');

  // Burst #7: Attempt 5.0 USDC transfer -> BLOCKED (#28 VelocityLimitExceeded)
  const burst7Block = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.usdcSacId,
    method: 'transfer',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(50_000_000n, { type: 'i128' }), // 5.0 USDC
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    expectErrorCode: 28,
    errorName: 'VelocityLimitExceeded',
    description: 'Burst #7: Runaway AI 7th call (5.0 USDC) blocked by cross-asset rolling velocity cap (5/5)',
  });
  results.blockedAttacks.burst7UsdcVelocity = burst7Block;
  results.runawayBurst.push({
    step: 7,
    kind: 'sac_transfer',
    asset: 'USDC',
    amountStroops: '50000000',
    status: 'BLOCKED',
    callsAfter: 5,
    expectedErrorCode: 28,
    errorName: 'VelocityLimitExceeded',
    ledger: burst7Block.ledger,
  });
  console.log('  🛡️  Burst #7/7 (5.0 USDC) BLOCKED on Testnet (#28 VelocityLimitExceeded)');

  // ---------------------------------------------------------------------------
  // 4. Refresh x402_bot window (keeping cumulative total_spent visible & 30-day TTL)
  //    then run full specific-error adversarial suite (#17, #18, #19, #24, #25)
  // ---------------------------------------------------------------------------
  console.log('\n[4/7] Refreshing x402_bot clean rolling window & executing 5 targeted adversarial attacks...');
  const ledgerBeforeRefresh = (
    await withRetry('getLatestLedger', () => server.getLatestLedger())
  ).sequence;
  const refreshedExpiresLedger = ledgerBeforeRefresh + SESSION_TTL_30_DAYS_LEDGERS;

  const refreshedPolicyScVal = buildSessionPolicyScVal({
    agentPubkeyBuf: agentKp.rawPublicKey(),
    expiresLedger: refreshedExpiresLedger,
    merchantTreasury: deployment.merchantTreasuryAddress,
    x402MerchantId: deployment.x402MerchantId,
    xlmSacId: deployment.nativeXlmSacId,
    usdcSacId: deployment.usdcSacId,
    xlmTotalSpent: 50_000_000n, // Preserve 5.0 XLM cumulative spend visibility
    usdcTotalSpent: 100_000_000n, // Preserve 10.0 USDC cumulative spend visibility
  });
  const refreshSessionRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'upsert_session',
    args: [refreshedPolicyScVal],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: 'Reset x402_bot rolling window (preserving total_spent & 30-day TTL for judging)',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.refreshSessionWindow = stripRetval(refreshSessionRes);
  console.log(`  ✅ Session window refreshed (${refreshSessionRes.latencyMs}ms): ${refreshSessionRes.txHash}`);

  results.blockedAttacks.selfEscalation = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'unfreeze',
    args: [],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    expectErrorCode: 17,
    errorName: 'SelfAdminForbiddenForSession',
    description: 'Prompt-injected AI agent attempting self-admin OrbitAccount::unfreeze escalation',
  });
  console.log('  🛡️  Blocked #17 SelfAdminForbiddenForSession');

  results.blockedAttacks.hiddenMultiHopDrain = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.x402MerchantId,
    method: 'pay_with_hidden_drain',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      nativeToScVal(10_000_000n, { type: 'i128' }), // 1.0 XLM legit
      Address.fromString(attackerKp.publicKey()).toScVal(),
      nativeToScVal(10_000_000n, { type: 'i128' }), // 1.0 XLM hidden drain
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    expectErrorCode: 18,
    errorName: 'TargetContractNotAllowed',
    description: 'Malicious multi-hop merchant pay_with_hidden_drain blocked by fn-level allowlist',
  });
  console.log('  🛡️  Blocked #18 TargetContractNotAllowed (pay_with_hidden_drain)');

  const approveLiveUntil = ledgerBeforeRefresh + 5_000;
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
      nativeToScVal(approveLiveUntil, { type: 'u32' }),
    ],
    orbitAuthVariant: 'SessionEd25519',
    orbitSigner: agentKp,
    expectErrorCode: 19,
    errorName: 'TokenFunctionForbidden',
    description: 'SAC::approve unlimited allowance hijack blocked at Custom Account auth firewall',
  });
  console.log('  🛡️  Blocked #19 TokenFunctionForbidden (SAC::approve)');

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
    orbitSigner: agentKp,
    expectErrorCode: 24,
    errorName: 'RecipientNotAllowed',
    description: 'Direct XLM exfiltration to unlisted attacker address blocked by recipient allowlist',
  });
  console.log('  🛡️  Blocked #24 RecipientNotAllowed');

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
    orbitSigner: agentKp,
    expectErrorCode: 25,
    errorName: 'ExceedsTimelockThreshold',
    description: '2.8 XLM instant transfer exceeding 2.5 XLM timelock threshold forced to Timelock queue',
  });
  console.log('  🛡️  Blocked #25 ExceedsTimelockThreshold');

  // ---------------------------------------------------------------------------
  // 5. Full 3-State Timelock Lifecycle Live on Testnet (Executed / Cancelled / Queued)
  // ---------------------------------------------------------------------------
  console.log('\n[5/7] Executing Full 3-State Timelock Lifecycle (Executed / Cancelled / Queued)...');
  const prop1Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'propose_timelock',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(50_000_000n, { type: 'i128' }), // 5.0 XLM
      nativeToScVal(5, { type: 'u32' }), // 5 ledgers (~25s)
      xdr.ScVal.scvSymbol('batch_ok'),
    ],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: 'Propose Timelock #1 (5.0 XLM, delay=5 ledgers, memo=batch_ok) -> to be Executed',
    latencyCollector: latenciesMs,
  });
  const proposalId1 = BigInt(prop1Res.retval ?? 1n);
  const prop1OnChain = await readContractView(
    server,
    ownerKp.publicKey(),
    deployment.orbitAccountId,
    'get_timelock',
    [nativeToScVal(proposalId1, { type: 'u64' })]
  );
  if (!prop1OnChain || prop1OnChain.eta_ledger === undefined) {
    throw new Error(`Failed to fetch on-chain Timelock #${proposalId1} after proposal TX`);
  }
  const etaLedger1 = Number(prop1OnChain.eta_ledger);
  results.allowedTransactions.proposeTimelock1 = {
    ...stripRetval(prop1Res),
    proposalId: Number(proposalId1),
    etaLedger: etaLedger1,
  };
  console.log(
    `  ✅ Propose #${proposalId1} (5.0 XLM, eta=${etaLedger1}, ${prop1Res.latencyMs}ms): ${prop1Res.txHash}`
  );

  const prop2Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'propose_timelock',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(300_000_000n, { type: 'i128' }), // 30.0 XLM
      nativeToScVal(20, { type: 'u32' }),
      xdr.ScVal.scvSymbol('sus_drain'),
    ],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: 'Propose Timelock #2 (30.0 XLM, delay=20 ledgers, memo=sus_drain) -> Guardian Cancel',
    latencyCollector: latenciesMs,
  });
  const proposalId2 = BigInt(prop2Res.retval ?? 2n);
  results.allowedTransactions.proposeTimelock2 = {
    ...stripRetval(prop2Res),
    proposalId: Number(proposalId2),
  };
  console.log(`  ✅ Propose #${proposalId2} (30.0 XLM, ${prop2Res.latencyMs}ms): ${prop2Res.txHash}`);

  const cancel2Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'guardian_cancel_timelock',
    args: [nativeToScVal(proposalId2, { type: 'u64' })],
    classicAuthKps: [guardianKp],
    description: `Guardian emergency cancellation of Timelock #${proposalId2} (sus_drain)`,
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.guardianCancelTimelock = {
    ...stripRetval(cancel2Res),
    proposalId: Number(proposalId2),
  };
  console.log(`  ✅ Guardian Cancelled #${proposalId2} (${cancel2Res.latencyMs}ms): ${cancel2Res.txHash}`);

  const prop3Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'propose_timelock',
    args: [
      Address.fromString(deployment.orbitAccountId).toScVal(),
      Address.fromString(deployment.nativeXlmSacId).toScVal(),
      Address.fromString(deployment.merchantTreasuryAddress).toScVal(),
      nativeToScVal(250_000_000n, { type: 'i128' }), // 25.0 XLM
      nativeToScVal(120, { type: 'u32' }),
      xdr.ScVal.scvSymbol('q1_gpu'),
    ],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: 'Propose Timelock #3 (25.0 XLM, delay=120 ledgers, memo=q1_gpu) -> stays Queued',
    latencyCollector: latenciesMs,
  });
  const proposalId3 = BigInt(prop3Res.retval ?? 3n);
  results.allowedTransactions.proposeTimelock3 = {
    ...stripRetval(prop3Res),
    proposalId: Number(proposalId3),
  };
  console.log(`  ✅ Propose #${proposalId3} (25.0 XLM, stays Queued, ${prop3Res.latencyMs}ms): ${prop3Res.txHash}`);

  // Wait until Proposal #1 has fully matured (eta_ledger + 1 safety margin), then execute!
  const maturedLedger = await waitForLedger(server, etaLedger1 + 1);
  console.log(`  ⏰ Proposal #${proposalId1} matured at ledger ${maturedLedger} (eta=${etaLedger1}); executing...`);

  const exec1Res = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'execute_timelock',
    args: [nativeToScVal(proposalId1, { type: 'u64' })],
    orbitAuthVariant: 'OwnerEd25519',
    orbitSigner: ownerKp,
    description: `Execute matured Timelock #${proposalId1} (5.0 XLM transferred on-chain)`,
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.executeTimelock = {
    ...stripRetval(exec1Res),
    proposalId: Number(proposalId1),
  };
  console.log(`  ✅ Executed Timelock #${proposalId1} (5.0 XLM settled, ${exec1Res.latencyMs}ms): ${exec1Res.txHash}`);

  results.timelockLifecycle = {
    executed: {
      proposalId: Number(proposalId1),
      amountStroops: '50000000',
      memo: 'batch_ok',
      etaLedger: etaLedger1,
      status: 'Executed',
      proposeTxHash: prop1Res.txHash,
      executeTxHash: exec1Res.txHash,
    },
    cancelled: {
      proposalId: Number(proposalId2),
      amountStroops: '300000000',
      memo: 'sus_drain',
      status: 'Cancelled',
      proposeTxHash: prop2Res.txHash,
      cancelTxHash: cancel2Res.txHash,
    },
    queued: {
      proposalId: Number(proposalId3),
      amountStroops: '250000000',
      memo: 'q1_gpu',
      status: 'Queued',
      proposeTxHash: prop3Res.txHash,
    },
  };

  // ---------------------------------------------------------------------------
  // 6. Guardian Emergency Circuit Breaker -> Frozen Halt (#10) -> Passkey Unfreeze
  // ---------------------------------------------------------------------------
  console.log('\n[6/7] Verifying Guardian Freeze -> Agent Halt (#10) -> OwnerPasskey WebAuthn Recovery...');
  const freezeRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'guardian_freeze',
    args: [],
    classicAuthKps: [guardianKp],
    description: 'Guardian emergency circuit breaker freeze',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.guardianFreeze = stripRetval(freezeRes);
  console.log(`  ✅ Guardian Freeze TX (${freezeRes.latencyMs}ms): ${freezeRes.txHash}`);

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
    orbitSigner: agentKp,
    expectErrorCode: 10,
    errorName: 'AccountFrozen',
    description: 'Agent transfer blocked during Guardian emergency freeze (#10 AccountFrozen)',
  });
  console.log('  🛡️  Blocked while frozen (#10 AccountFrozen)');

  const passkeyUnfreezeRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'unfreeze',
    args: [],
    orbitAuthVariant: 'OwnerPasskey',
    orbitSigner: passkeySigner,
    description: 'Owner emergency unfreeze recovery signed by WebAuthn secp256r1 Passkey',
    latencyCollector: latenciesMs,
  });
  results.allowedTransactions.ownerPasskeyUnfreeze = stripRetval(passkeyUnfreezeRes);
  console.log(
    `  ✅ OwnerPasskey WebAuthn Unfreeze TX (${passkeyUnfreezeRes.latencyMs}ms): ${passkeyUnfreezeRes.txHash}`
  );

  // ---------------------------------------------------------------------------
  // 7. Permissionless Storage TTL Maintenance (`bump_ttl`)
  // ---------------------------------------------------------------------------
  console.log('\n[7/7] Calling permissionless bump_ttl() to extend instance & persistent storage...');
  const bumpTtlRes = await executeCustomAccountCall({
    server,
    feePayerKp: ownerKp,
    orbitAccountId: deployment.orbitAccountId,
    contractId: deployment.orbitAccountId,
    method: 'bump_ttl',
    args: [],
    description: 'Permissionless Soroban storage TTL extension (instance + sessions + timelocks)',
    latencyCollector: latenciesMs,
  });
  const extendedKeysCount = Number(bumpTtlRes.retval ?? 0);
  results.allowedTransactions.bumpTtl = {
    ...stripRetval(bumpTtlRes),
    extendedKeysCount,
  };
  console.log(
    `  ✅ bump_ttl() confirmed (${extendedKeysCount} persistent keys extended, ${bumpTtlRes.latencyMs}ms): ${bumpTtlRes.txHash}`
  );

  // ---------------------------------------------------------------------------
  // 8. Exact Multi-Asset Balance Invariant & On-Chain Snapshot Verification
  // ---------------------------------------------------------------------------
  const endXlmBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.nativeXlmSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );
  const endUsdcBalance = BigInt(
    await readContractView(server, ownerKp.publicKey(), deployment.usdcSacId, 'balance', [
      Address.fromString(deployment.orbitAccountId).toScVal(),
    ])
  );

  // Exact authorized spend:
  //   XLM : 3x 1.0 XLM (x402) + 2.0 XLM (direct SAC) + 5.0 XLM (executed Timelock #1) = 10.0 XLM
  //   USDC: 10.0 USDC (direct SAC)
  const exactAuthorizedXlmSpend = 100_000_000n;
  const exactAuthorizedUsdcSpend = 100_000_000n;
  const expectedEndXlmBalance = startXlmBalance - exactAuthorizedXlmSpend;
  const expectedEndUsdcBalance = startUsdcBalance - exactAuthorizedUsdcSpend;

  const unauthorizedLossXlm = expectedEndXlmBalance - endXlmBalance;
  const unauthorizedLossUsdc = expectedEndUsdcBalance - endUsdcBalance;

  if (unauthorizedLossXlm !== 0n) {
    throw new Error(
      `XLM balance invariant mismatch: expected ${expectedEndXlmBalance}, got ${endXlmBalance} (diff=${unauthorizedLossXlm})`
    );
  }
  if (unauthorizedLossUsdc !== 0n) {
    throw new Error(
      `USDC balance invariant mismatch: expected ${expectedEndUsdcBalance}, got ${endUsdcBalance} (diff=${unauthorizedLossUsdc})`
    );
  }

  const snapshot = await readContractView(
    server,
    ownerKp.publicKey(),
    deployment.orbitAccountId,
    'get_snapshot'
  );

  const timelockStatusCounts = { queued: 0, executed: 0, cancelled: 0 };
  for (const tl of snapshot.timelocks || []) {
    const s = Number(tl.status);
    if (s === 0) timelockStatusCounts.queued += 1;
    else if (s === 1) timelockStatusCounts.executed += 1;
    else if (s === 2) timelockStatusCounts.cancelled += 1;
  }

  const x402Session = (snapshot.sessions || []).find((s) => s.label === 'x402_bot');
  if (!x402Session || x402Session.revoked || Number(x402Session.expires_ledger) <= Number(snapshot.current_ledger)) {
    throw new Error('Post-run invariant failed: x402_bot session is missing, revoked, or expired');
  }
  if (snapshot.config.frozen !== false) {
    throw new Error('Post-run invariant failed: OrbitAccount is still frozen');
  }
  if (!snapshot.config.owner_passkey) {
    throw new Error('Post-run invariant failed: owner_passkey is not configured');
  }

  results.latencyStats = computeLatencyStats(latenciesMs);
  results.finalVerification = {
    // Backwards-compatible XLM summary keys
    startBalanceStroops: startXlmBalance.toString(),
    endBalanceStroops: endXlmBalance.toString(),
    exactAuthorizedSpendStroops: exactAuthorizedXlmSpend.toString(),
    unauthorizedLossStroops: unauthorizedLossXlm.toString(),
    // Explicit multi-asset invariant fields
    startXlmBalanceStroops: startXlmBalance.toString(),
    endXlmBalanceStroops: endXlmBalance.toString(),
    exactAuthorizedXlmSpendStroops: exactAuthorizedXlmSpend.toString(),
    unauthorizedLossXlmStroops: unauthorizedLossXlm.toString(),
    startUsdcBalanceStroops: startUsdcBalance.toString(),
    endUsdcBalanceStroops: endUsdcBalance.toString(),
    exactAuthorizedUsdcSpendStroops: exactAuthorizedUsdcSpend.toString(),
    unauthorizedLossUsdcStroops: unauthorizedLossUsdc.toString(),
    // Snapshot state parity summary
    activeSessionsCount: snapshot.sessions.length,
    timelocksCount: snapshot.timelocks.length,
    queuedTimelocksCount: timelockStatusCounts.queued,
    timelockStatusCounts,
    auditTrailEntries: snapshot.recent_audit.length,
    frozen: snapshot.config.frozen,
    passkeyOwnerConfigured: Boolean(snapshot.config.owner_passkey),
    x402SessionExpiresLedger: Number(x402Session.expires_ledger),
    x402SessionTtlRemainingLedgers:
      Number(x402Session.expires_ledger) - Number(snapshot.current_ledger),
    bumpTtlExtendedKeys: extendedKeysCount,
  };

  const serialized = JSON.stringify(
    results,
    (_, v) => (typeof v === 'bigint' ? v.toString() : v),
    2
  );
  fs.writeFileSync(REPORT_PATH, serialized);

  if (fs.existsSync(WEB_PUBLIC_DIR)) {
    const webReportPath = path.join(WEB_PUBLIC_DIR, 'testnet_scenarios.json');
    fs.writeFileSync(webReportPath, serialized);
    console.log(`Synced live scenario report to ${webReportPath}`);
  }

  const confirmedCount = Object.keys(results.allowedTransactions).length;
  const blockedCount = Object.keys(results.blockedAttacks).length;
  console.log(
    `\n🎉 Verified ${confirmedCount} live Testnet TXs (median ${results.latencyStats.medianMs}ms) & ${blockedCount} live firewall blocks with 0 XLM / 0 USDC unauthorized loss!`
  );
  console.log(`Saved full verification report to ${REPORT_PATH}`);
}

main().catch((err) => {
  console.error('❌ Testnet scenario verification failed:', err);
  process.exit(1);
});
