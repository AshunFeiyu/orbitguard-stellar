import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';

export const LEDGERS_PER_DAY = 17_280; // ~5 seconds per Stellar ledger
export const STROOPS_PER_UNIT = 10_000_000n;

export const TESTNET_DEFAULTS = Object.freeze({
  network: 'testnet',
  rpcUrl: 'https://soroban-testnet.stellar.org',
  horizonUrl: 'https://horizon-testnet.stellar.org',
  networkPassphrase: 'Test SDF Network ; September 2015',
  orbitAccountId: 'CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS',
  x402MerchantId: 'CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD',
  xlmSacId: 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC',
  usdcSacId: 'CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR',
  defaultMerchantTreasury: 'GCF7RL4XHP5JPXFMRK3KQ5RMH4DLVGKWQN36G3EDUQVZLDDT25IFI7VM',
  defaultSessionPublicKeyHex: 'a25ee6b2540a85f71ac58225860de59a93f4b164561057f8f7462e22898b443c',
  explorerBaseUrl: 'https://stellar.expert/explorer/testnet',
});

export const ORBIT_ERROR_CATALOG = Object.freeze({
  0: {
    code: 0,
    name: 'OK_ALLOWED',
    category: 'allowed',
    explanation:
      'All authorization tree contexts satisfy session key caps, target allowlists, recipient allowlists, and rolling window limits.',
  },
  1: {
    code: 1,
    name: 'AlreadyInitialized',
    category: 'account',
    explanation: 'OrbitAccount instance has already been initialized.',
  },
  2: {
    code: 2,
    name: 'NotInitialized',
    category: 'account',
    explanation: 'OrbitAccount instance has not been initialized yet.',
  },
  3: {
    code: 3,
    name: 'UnauthorizedOwner',
    category: 'auth',
    explanation: 'Action requires OwnerEd25519 or OwnerPasskey authorization.',
  },
  4: {
    code: 4,
    name: 'UnauthorizedProposer',
    category: 'timelock',
    explanation: 'Caller is not authorized to propose delayed Timelock payouts.',
  },
  5: {
    code: 5,
    name: 'UnknownSessionKey',
    category: 'auth',
    explanation: 'Session Ed25519 public key is not registered on this OrbitAccount.',
  },
  6: {
    code: 6,
    name: 'PasskeyNotConfigured',
    category: 'auth',
    explanation: 'No secp256r1 WebAuthn Passkey co-owner is registered on this OrbitAccount.',
  },
  7: {
    code: 7,
    name: 'PasskeyChallengeMismatch',
    category: 'auth',
    explanation: 'WebAuthn clientDataJSON challenge does not match the Soroban signature payload.',
  },
  8: {
    code: 8,
    name: 'TooManyDistinctTokensInTx',
    category: 'limit',
    explanation: 'Transaction exceeds the maximum supported distinct SAC tokens per session or batch.',
  },
  9: {
    code: 9,
    name: 'TooManyAuthContexts',
    category: 'limit',
    explanation: 'Transaction exceeds the maximum supported Soroban auth_contexts nodes per batch.',
  },
  10: {
    code: 10,
    name: 'AccountFrozen',
    category: 'policy',
    explanation:
      'Guardian emergency circuit breaker is active. Outbound session calls are halted until Owner executes unfreeze.',
  },
  11: {
    code: 11,
    name: 'SessionRevoked',
    category: 'policy',
    explanation: 'Session key has been permanently revoked by Owner or Guardian.',
  },
  12: {
    code: 12,
    name: 'ImmortalSessionForbidden',
    category: 'policy',
    explanation: 'Session keys without a bounded expires_ledger TTL are forbidden by protocol policy.',
  },
  13: {
    code: 13,
    name: 'SessionTtlTooLong',
    category: 'policy',
    explanation: 'Requested session TTL exceeds OrbitAccount max_session_ttl_ledgers.',
  },
  14: {
    code: 14,
    name: 'SessionExpired',
    category: 'policy',
    explanation: 'Current Stellar ledger sequence exceeds the session key expiration height.',
  },
  15: {
    code: 15,
    name: 'EmptyAuthContexts',
    category: 'policy',
    explanation: 'Authorization context vector cannot be empty.',
  },
  16: {
    code: 16,
    name: 'HostFnForbiddenForSession',
    category: 'policy',
    explanation: 'Session keys cannot invoke CreateContractHostFn or deploy sub-contracts.',
  },
  17: {
    code: 17,
    name: 'SelfAdminForbiddenForSession',
    category: 'policy',
    explanation:
      'Session keys cannot target OrbitAccount self-admin methods such as unfreeze, rotate_owner, or upsert_session.',
  },
  18: {
    code: 18,
    name: 'TargetContractNotAllowed',
    category: 'policy',
    explanation: 'Target contract and function pair is absent from the session allowed_targets allowlist.',
  },
  19: {
    code: 19,
    name: 'TokenFunctionForbidden',
    category: 'policy',
    explanation:
      'Only SAC transfer(self, to, amount) is permitted. Calls to approve, burn, or transfer_from are blocked at __check_auth.',
  },
  20: {
    code: 20,
    name: 'MalformedTokenArgs',
    category: 'policy',
    explanation: 'SAC token transfer arguments did not match (Address, Address, i128).',
  },
  21: {
    code: 21,
    name: 'InvalidTransferSource',
    category: 'policy',
    explanation: 'SAC transfer source address must equal the OrbitAccount contract address.',
  },
  22: {
    code: 22,
    name: 'InvalidAmount',
    category: 'policy',
    explanation: 'Transfer amount must be strictly positive.',
  },
  23: {
    code: 23,
    name: 'RecipientDenylisted',
    category: 'policy',
    explanation: 'Destination address is on the global OrbitAccount recipient denylist.',
  },
  24: {
    code: 24,
    name: 'RecipientNotAllowed',
    category: 'policy',
    explanation: 'Destination address is outside the session key allowed_recipients allowlist.',
  },
  25: {
    code: 25,
    name: 'ExceedsTimelockThreshold',
    category: 'policy',
    explanation:
      'Cumulative outflow exceeds the instant timelock_threshold and must route through the delayed Timelock queue.',
  },
  26: {
    code: 26,
    name: 'ExceedsPerTxCap',
    category: 'policy',
    explanation: 'Cumulative outflow across bundled auth_contexts exceeds the hard max_per_tx ceiling.',
  },
  27: {
    code: 27,
    name: 'WindowBudgetExceeded',
    category: 'policy',
    explanation: 'Cumulative spend within the active rolling ledger window exceeds window_budget.',
  },
  28: {
    code: 28,
    name: 'VelocityLimitExceeded',
    category: 'policy',
    explanation: 'Call frequency within the active rolling ledger window exceeds max_calls_per_window.',
  },
  29: {
    code: 29,
    name: 'ArithmeticOverflow',
    category: 'policy',
    explanation: 'Checked arithmetic overflow occurred while aggregating outflows or counters.',
  },
  30: {
    code: 30,
    name: 'InvalidPolicyConfig',
    category: 'policy',
    explanation: 'Session policy parameters violate invariants (e.g., non-positive caps or window_budget < max_per_tx).',
  },
  40: {
    code: 40,
    name: 'TimelockNotFound',
    category: 'timelock',
    explanation: 'Requested Timelock proposal ID does not exist.',
  },
  41: {
    code: 41,
    name: 'TimelockNotReady',
    category: 'timelock',
    explanation: 'Current ledger has not yet reached the Timelock proposal eta_ledger.',
  },
  42: {
    code: 42,
    name: 'TimelockAlreadySettled',
    category: 'timelock',
    explanation: 'Timelock proposal was already Executed or Cancelled.',
  },
  43: {
    code: 43,
    name: 'TimelockDelayTooShort',
    category: 'timelock',
    explanation: 'Requested delay_ledgers is shorter than OrbitAccount min_timelock_delay_ledgers.',
  },
});

const PROPOSAL_STATUS_NAMES = Object.freeze({
  0: 'Queued',
  1: 'Executed',
  2: 'Cancelled',
});

export function decodeOrbitError(code) {
  const numeric = Number(code);
  return (
    ORBIT_ERROR_CATALOG[numeric] || {
      code: numeric,
      name: `UnknownOrbitError_${numeric}`,
      category: 'unknown',
      explanation: `Unrecognized OrbitError code #${numeric}.`,
    }
  );
}

/**
 * Exact BigInt stroops -> decimal unit string (7 decimals, trimmed trailing zeros).
 * Examples: 900000000n -> "90", 25000000n -> "2.5", 1n -> "0.0000001".
 */
export function formatStroops(stroops) {
  const val = BigInt(stroops ?? 0);
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / STROOPS_PER_UNIT;
  const frac = abs % STROOPS_PER_UNIT;
  const prefix = neg ? '-' : '';
  if (frac === 0n) {
    return `${prefix}${whole.toString()}`;
  }
  const fracStr = frac.toString().padStart(7, '0').replace(/0+$/, '');
  return `${prefix}${whole.toString()}.${fracStr}`;
}

export function unitsToStroops(units) {
  if (typeof units === 'bigint') {
    return units * STROOPS_PER_UNIT;
  }
  const raw = String(units).trim();
  if (!/^-?\d+(\.\d+)?$/.test(raw)) {
    throw new Error(`Invalid numeric token amount: ${units}`);
  }
  const neg = raw.startsWith('-');
  const unsigned = neg ? raw.slice(1) : raw;
  const [wholePart, fracPart = ''] = unsigned.split('.');
  if (fracPart.length > 7) {
    throw new Error(`Token amount ${units} exceeds Stellar 7-decimal stroop precision.`);
  }
  const paddedFrac = fracPart.padEnd(7, '0');
  const combined = BigInt(wholePart) * STROOPS_PER_UNIT + BigInt(paddedFrac || '0');
  return neg ? -combined : combined;
}

function toBigIntStroops(val) {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || !Number.isInteger(val)) {
      throw new Error(`amountStroops must be an integer, received ${val}`);
    }
    return BigInt(val);
  }
  if (typeof val === 'string') {
    const clean = val.trim();
    if (!/^-?\d+$/.test(clean)) {
      throw new Error(`amountStroops must be a base-10 integer string, received "${val}"`);
    }
    return BigInt(clean);
  }
  throw new Error(`Unsupported amountStroops value: ${String(val)}`);
}

function bytesToHex(val) {
  if (val === null || val === undefined) return '';
  if (Buffer.isBuffer(val)) return val.toString('hex');
  if (val instanceof Uint8Array) return Buffer.from(val).toString('hex');
  if (Array.isArray(val)) {
    if (val.length === 1 && (val[0] instanceof Uint8Array || Buffer.isBuffer(val[0]))) {
      return bytesToHex(val[0]);
    }
    if (val.every((x) => typeof x === 'number')) {
      return Buffer.from(val).toString('hex');
    }
  }
  if (typeof val === 'object' && val.type === 'Buffer' && Array.isArray(val.data)) {
    return Buffer.from(val.data).toString('hex');
  }
  return String(val);
}

function hexToBuffer(hex, expectedBytes, label) {
  const clean = String(hex || '')
    .trim()
    .replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length !== expectedBytes * 2) {
    throw new Error(
      `${label} must be a ${expectedBytes * 2}-character hex string (${expectedBytes} bytes).`
    );
  }
  return Buffer.from(clean, 'hex');
}

function scMapSorted(record) {
  const entries = Object.entries(record)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val }));
  return xdr.ScVal.scvMap(entries);
}

function normalizeStatusName(status) {
  if (typeof status === 'number') return PROPOSAL_STATUS_NAMES[status] || String(status);
  if (typeof status === 'bigint') return PROPOSAL_STATUS_NAMES[Number(status)] || String(status);
  if (Array.isArray(status) && status.length > 0) return normalizeStatusName(status[0]);
  const s = String(status);
  if (s === '0') return 'Queued';
  if (s === '1') return 'Executed';
  if (s === '2') return 'Cancelled';
  return s;
}

function extractMapEntries(mapLike) {
  if (!mapLike) return [];
  if (mapLike instanceof Map) {
    return Array.from(mapLike.entries()).map(([k, v]) => [String(k), v]);
  }
  if (typeof mapLike === 'object') {
    return Object.entries(mapLike);
  }
  return [];
}

export class OrbitGuardClient {
  constructor(options = {}) {
    this.network = options.network || TESTNET_DEFAULTS.network;
    this.rpcUrl = options.rpcUrl || process.env.ORBITGUARD_RPC_URL || TESTNET_DEFAULTS.rpcUrl;
    this.horizonUrl =
      options.horizonUrl || process.env.ORBITGUARD_HORIZON_URL || TESTNET_DEFAULTS.horizonUrl;
    this.networkPassphrase =
      options.networkPassphrase ||
      process.env.STELLAR_NETWORK_PASSPHRASE ||
      TESTNET_DEFAULTS.networkPassphrase;
    this.orbitAccountId =
      options.orbitAccountId ||
      process.env.ORBITGUARD_ACCOUNT_ID ||
      TESTNET_DEFAULTS.orbitAccountId;
    this.x402MerchantId =
      options.x402MerchantId ||
      process.env.ORBITGUARD_X402_MERCHANT_ID ||
      TESTNET_DEFAULTS.x402MerchantId;
    this.xlmSacId =
      options.xlmSacId || process.env.ORBITGUARD_XLM_SAC_ID || TESTNET_DEFAULTS.xlmSacId;
    this.usdcSacId =
      options.usdcSacId || process.env.ORBITGUARD_USDC_SAC_ID || TESTNET_DEFAULTS.usdcSacId;
    this.defaultMerchantTreasury =
      options.defaultMerchantTreasury ||
      process.env.ORBITGUARD_MERCHANT_TREASURY ||
      TESTNET_DEFAULTS.defaultMerchantTreasury;
    this.defaultSessionPublicKeyHex =
      options.defaultSessionPublicKeyHex ||
      process.env.ORBITGUARD_SESSION_PUBKEY_HEX ||
      TESTNET_DEFAULTS.defaultSessionPublicKeyHex;
    this.explorerBaseUrl = options.explorerBaseUrl || TESTNET_DEFAULTS.explorerBaseUrl;
    this.maxRetries = options.maxRetries ?? 4;
    this.timeoutMs = options.timeoutMs ?? 20_000;

    this.server = new rpc.Server(this.rpcUrl, {
      allowHttp: this.rpcUrl.startsWith('http://'),
    });
  }

  async _withRetry(label, fn) {
    let lastErr;
    for (let attempt = 1; attempt <= this.maxRetries; attempt++) {
      try {
        return await fn();
      } catch (err) {
        lastErr = err;
        if (attempt < this.maxRetries) {
          await new Promise((resolve) => setTimeout(resolve, 600 * attempt));
        }
      }
    }
    throw new Error(
      `${label} failed after ${this.maxRetries} attempts: ${lastErr?.message || String(lastErr)}`
    );
  }

  async _rpcCall(method, params) {
    return this._withRetry(`rpc.${method}`, async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const payload = { jsonrpc: '2.0', id: 1, method };
        if (params !== undefined) {
          payload.params = params;
        }
        const resp = await fetch(this.rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
        if (!resp.ok) {
          throw new Error(`Soroban RPC HTTP ${resp.status} for ${method}`);
        }
        const json = await resp.json();
        if (json.error) {
          throw new Error(`Soroban RPC error (${method}): ${JSON.stringify(json.error)}`);
        }
        return json.result;
      } finally {
        clearTimeout(timer);
      }
    });
  }

  async _horizonGetTransaction(txHash) {
    return this._withRetry(`horizon.tx(${txHash.slice(0, 10)})`, async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const resp = await fetch(`${this.horizonUrl}/transactions/${txHash}`, {
          signal: controller.signal,
        });
        if (resp.status === 404) {
          return null;
        }
        if (!resp.ok) {
          throw new Error(`Horizon HTTP ${resp.status}`);
        }
        return resp.json();
      } finally {
        clearTimeout(timer);
      }
    });
  }

  /**
   * Zero-secret read-only Soroban contract view using an ephemeral Account (sequence "0").
   */
  async readOnlyView(contractId, method, args = []) {
    const dummyAccount = new Account(Keypair.random().publicKey(), '0');
    const tx = new TransactionBuilder(dummyAccount, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(new Contract(contractId).call(method, ...args))
      .setTimeout(60)
      .build();

    const sim = await this._withRetry(`view(${method})`, () =>
      this.server.simulateTransaction(tx)
    );
    if (rpc.Api.isSimulationError(sim)) {
      throw new Error(`Read-only view ${contractId}::${method} failed: ${sim.error}`);
    }
    if (!sim.result?.retval) {
      return null;
    }
    return scValToNative(sim.result.retval);
  }

  _symbolForToken(tokenContractId) {
    if (tokenContractId === this.xlmSacId) return 'XLM';
    if (tokenContractId === this.usdcSacId) return 'USDC';
    return tokenContractId;
  }

  _resolveTargetContract({ asset, targetContract }) {
    if (targetContract) {
      const upper = String(targetContract).trim().toUpperCase();
      if (upper === 'XLM') return this.xlmSacId;
      if (upper === 'USDC') return this.usdcSacId;
      if (upper === 'ORBIT_ACCOUNT' || upper === 'ORBITACCOUNT') return this.orbitAccountId;
      if (upper === 'X402_MERCHANT' || upper === 'MERCHANT') return this.x402MerchantId;
      return String(targetContract).trim();
    }
    const assetUpper = String(asset || 'XLM')
      .trim()
      .toUpperCase();
    if (assetUpper === 'XLM') return this.xlmSacId;
    if (assetUpper === 'USDC') return this.usdcSacId;
    if (assetUpper.startsWith('C')) return assetUpper;
    throw new Error(`Unsupported asset "${asset}". Use "XLM", "USDC", or pass targetContract.`);
  }

  _isSacContract(contractId) {
    return contractId === this.xlmSacId || contractId === this.usdcSacId;
  }

  /**
   * Queries live Stellar Testnet RPC for OrbitAccount snapshot, XLM SAC & USDC SAC balances,
   * latest ledger height, x402_bot session policy caps & TTL, timelock counts, and audit ring size.
   */
  async getVaultStatus() {
    const accountScVal = Address.fromString(this.orbitAccountId).toScVal();
    const [snapshot, xlmBalRaw, usdcBalRaw, latestLedgerRes] = await Promise.all([
      this.readOnlyView(this.orbitAccountId, 'get_snapshot'),
      this.readOnlyView(this.xlmSacId, 'balance', [accountScVal]),
      this.readOnlyView(this.usdcSacId, 'balance', [accountScVal]),
      this._rpcCall('getLatestLedger').catch(() => null),
    ]);

    const currentLedger = Number(latestLedgerRes?.sequence ?? snapshot.current_ledger);
    const snapshotLedger = Number(snapshot.current_ledger);
    const xlmStroops = BigInt(xlmBalRaw ?? 0);
    const usdcStroops = BigInt(usdcBalRaw ?? 0);
    const xlmFormatted = `${formatStroops(xlmStroops)} XLM`;
    const usdcFormatted = `${formatStroops(usdcStroops)} USDC`;

    const cfg = snapshot.config;
    const ownerEd25519Hex = bytesToHex(cfg.owner_ed25519);
    const ownerPasskeyHex = bytesToHex(cfg.owner_passkey) || null;
    const passkeyRegistered = Boolean(
      ownerPasskeyHex && ownerPasskeyHex.length === 130 && ownerPasskeyHex.startsWith('04')
    );
    const frozen = Boolean(cfg.frozen);

    const sessions = (snapshot.sessions || []).map((s) => {
      const expiresLedger = Number(s.expires_ledger);
      const remainingTtlLedgers = Math.max(0, expiresLedger - currentLedger);
      const tokenCaps = {};
      const tokenCapsList = [];

      for (const [tokenAddr, cap] of extractMapEntries(s.token_caps)) {
        const symbol = this._symbolForToken(tokenAddr);
        const maxPerTxStroops = BigInt(cap?.max_per_tx ?? 0);
        const timelockThresholdStroops = BigInt(cap?.timelock_threshold ?? 0);
        const windowBudgetStroops = BigInt(cap?.window_budget ?? 0);
        const spentInWindowStroops = BigInt(cap?.spent_in_window ?? 0);
        const totalSpentStroops = BigInt(cap?.total_spent ?? 0);

        const formattedCap = {
          symbol,
          contractId: tokenAddr,
          maxPerTxStroops: maxPerTxStroops.toString(),
          maxPerTx: `${formatStroops(maxPerTxStroops)} ${symbol}`,
          timelockThresholdStroops: timelockThresholdStroops.toString(),
          timelockThreshold: `${formatStroops(timelockThresholdStroops)} ${symbol}`,
          windowBudgetStroops: windowBudgetStroops.toString(),
          windowBudget: `${formatStroops(windowBudgetStroops)} ${symbol}`,
          spentInWindowStroops: spentInWindowStroops.toString(),
          spentInWindow: `${formatStroops(spentInWindowStroops)} ${symbol}`,
          totalSpentStroops: totalSpentStroops.toString(),
          totalSpent: `${formatStroops(totalSpentStroops)} ${symbol}`,
          tokenWindowStart: Number(cap?.token_window_start ?? 0),
        };
        tokenCaps[symbol] = formattedCap;
        tokenCapsList.push(formattedCap);
      }

      return {
        label: String(s.label),
        sessionPublicKeyHex: bytesToHex(s.session_id),
        revoked: Boolean(s.revoked),
        active: !Boolean(s.revoked) && expiresLedger > currentLedger,
        expiresLedger,
        remainingTtlLedgers,
        remainingTtlDaysApprox: Number((remainingTtlLedgers / LEDGERS_PER_DAY).toFixed(2)),
        windowLedgers: Number(s.window_ledgers),
        windowStartLedger: Number(s.window_start_ledger),
        callsInWindow: Number(s.calls_in_window),
        maxCallsPerWindow: Number(s.max_calls_per_window),
        enforceRecipientAllowlist: Boolean(s.enforce_recipient_allowlist),
        allowedRecipients: (s.allowed_recipients || []).map(String),
        allowedTargets: (s.allowed_targets || []).map((t) => ({
          contract: String(t.contract),
          fnName: String(t.fn_name),
        })),
        tokenCaps,
        tokenCapsList,
      };
    });

    const x402BotSession = sessions.find((s) => s.label === 'x402_bot') || sessions[0] || null;

    const timelockItems = (snapshot.timelocks || []).map((tl) => {
      const tokenAddr = String(tl.token);
      const symbol = this._symbolForToken(tokenAddr);
      const amt = BigInt(tl.amount ?? 0);
      return {
        id: Number(tl.id),
        token: tokenAddr,
        asset: symbol,
        to: String(tl.to),
        amountStroops: amt.toString(),
        amountFormatted: `${formatStroops(amt)} ${symbol}`,
        createdLedger: Number(tl.created_ledger),
        etaLedger: Number(tl.eta_ledger),
        memo: String(tl.memo),
        status: normalizeStatusName(tl.status),
      };
    });

    const timelockCounts = {
      total: timelockItems.length,
      queued: timelockItems.filter((t) => t.status === 'Queued').length,
      executed: timelockItems.filter((t) => t.status === 'Executed').length,
      cancelled: timelockItems.filter((t) => t.status === 'Cancelled').length,
    };

    const auditEntries = (snapshot.recent_audit || []).map((a) => ({
      seq: Number(a.seq),
      ledger: Number(a.ledger),
      timestamp: Number(a.timestamp),
      action: String(a.action),
      actorHex: bytesToHex(a.actor_key),
      target: a.target ? String(a.target) : null,
      amountStroops: BigInt(a.amount ?? 0).toString(),
      detailCode: Number(a.detail_code),
    }));

    return {
      network: this.network,
      rpcUrl: this.rpcUrl,
      currentLedger,
      snapshotLedger,
      contracts: {
        orbitAccountId: this.orbitAccountId,
        x402MerchantId: this.x402MerchantId,
        xlmSacId: this.xlmSacId,
        usdcSacId: this.usdcSacId,
      },
      custody: {
        xlm: {
          symbol: 'XLM',
          contractId: this.xlmSacId,
          balanceStroops: xlmStroops.toString(),
          balanceFormatted: xlmFormatted,
          balance: Number(formatStroops(xlmStroops)),
        },
        usdc: {
          symbol: 'USDC',
          contractId: this.usdcSacId,
          balanceStroops: usdcStroops.toString(),
          balanceFormatted: usdcFormatted,
          balance: Number(formatStroops(usdcStroops)),
        },
      },
      frozen,
      passkeyRegistered,
      security: {
        frozen,
        passkeyRegistered,
        ownerEd25519Hex,
        ownerPasskeyHex,
        guardian: String(cfg.guardian),
        minTimelockDelayLedgers: Number(cfg.min_timelock_delay_ledgers),
        maxSessionTtlLedgers: Number(cfg.max_session_ttl_ledgers),
        totalAllowedTxs: Number(cfg.total_allowed_txs),
        totalQueuedTimelocks: Number(cfg.total_queued_timelocks),
      },
      sessions,
      x402BotSession,
      timelocks: {
        ...timelockCounts,
        items: timelockItems,
      },
      auditRing: {
        count: auditEntries.length,
        totalAllowedTxs: Number(cfg.total_allowed_txs),
        recent: auditEntries.slice(-8).reverse(),
      },
      explorerUrl: `${this.explorerBaseUrl}/contract/${this.orbitAccountId}`,
    };
  }

  _buildContextScVal(node) {
    const contractId = this._resolveTargetContract({
      asset: node.asset,
      targetContract: node.contract || node.targetContract,
    });
    const fnName = String(node.fnName || 'transfer').trim();
    let argsVec = [];
    const summary = {
      contract: contractId,
      fnName,
    };

    if (this._isSacContract(contractId)) {
      const fromAddr = node.from || this.orbitAccountId;
      const toAddr = node.recipient || node.to || this.defaultMerchantTreasury;
      const amtStroops =
        node.amountStroops !== undefined && node.amountStroops !== null
          ? toBigIntStroops(node.amountStroops)
          : 10_000_000n;

      summary.from = fromAddr;
      summary.recipient = toAddr;
      summary.amountStroops = amtStroops.toString();

      if (fnName === 'approve') {
        const expirationLedger = Number(node.expirationLedger ?? 9_999_999);
        argsVec = [
          Address.fromString(fromAddr).toScVal(),
          Address.fromString(toAddr).toScVal(),
          nativeToScVal(amtStroops, { type: 'i128' }),
          nativeToScVal(expirationLedger, { type: 'u32' }),
        ];
      } else if (fnName === 'transfer') {
        argsVec = [
          Address.fromString(fromAddr).toScVal(),
          Address.fromString(toAddr).toScVal(),
          nativeToScVal(amtStroops, { type: 'i128' }),
        ];
      } else {
        argsVec = [
          Address.fromString(fromAddr).toScVal(),
          Address.fromString(toAddr).toScVal(),
          nativeToScVal(amtStroops, { type: 'i128' }),
        ];
      }
    }

    const contractCtx = scMapSorted({
      args: xdr.ScVal.scvVec(argsVec),
      contract: Address.fromString(contractId).toScVal(),
      fn_name: xdr.ScVal.scvSymbol(fnName),
    });

    return {
      scVal: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Contract'), contractCtx]),
      summary,
    };
  }

  /**
   * Calls live Stellar Testnet `OrbitAccount::simulate_session_check(session_id, auth_contexts)`
   * and decodes exact verdict (`ALLOWED #0` vs `BLOCKED #10/#17/#18/#19/#24/#25/#26/#27/#28`).
   */
  async simulateGuard({
    asset = 'XLM',
    targetContract,
    fnName = 'transfer',
    recipient,
    amountStroops,
    sessionPublicKeyHex = this.defaultSessionPublicKeyHex,
    contexts,
  } = {}) {
    const sessionBuf = hexToBuffer(sessionPublicKeyHex, 32, 'sessionPublicKeyHex');
    const normalizedSessionHex = sessionBuf.toString('hex');

    let nodes;
    if (Array.isArray(contexts) && contexts.length > 0) {
      nodes = contexts;
    } else {
      const resolvedTarget = this._resolveTargetContract({ asset, targetContract });
      const primaryNode = {
        contract: resolvedTarget,
        fnName,
        recipient,
        amountStroops,
      };
      // If caller targets X402MerchantDemo::pay_for_call with an amount, mirror the real 2-hop auth tree.
      if (
        resolvedTarget === this.x402MerchantId &&
        fnName === 'pay_for_call' &&
        amountStroops !== undefined &&
        amountStroops !== null
      ) {
        const sacTarget = this._resolveTargetContract({ asset });
        nodes = [
          { contract: this.x402MerchantId, fnName: 'pay_for_call' },
          {
            contract: sacTarget,
            fnName: 'transfer',
            recipient: recipient || this.defaultMerchantTreasury,
            amountStroops,
          },
        ];
      } else {
        nodes = [primaryNode];
      }
    }

    const encoded = nodes.map((n) => this._buildContextScVal(n));
    const contextScVals = encoded.map((e) => e.scVal);
    const evaluatedContexts = encoded.map((e) => e.summary);

    const res = await this.readOnlyView(this.orbitAccountId, 'simulate_session_check', [
      xdr.ScVal.scvBytes(sessionBuf),
      xdr.ScVal.scvVec(contextScVals),
    ]);

    const allowed = Boolean(res.allowed);
    const code = Number(res.error_code);
    const decoded = decodeOrbitError(code);

    return {
      allowed,
      verdict: allowed ? `ALLOWED #${code}` : `BLOCKED #${code}`,
      code,
      errorCode: code,
      errorName: decoded.name,
      category: decoded.category,
      explanation: decoded.explanation,
      currentLedger: Number(res.current_ledger),
      activeWindowStart: Number(res.active_window_start),
      projectedCallsInWindow: Number(res.projected_calls_in_window),
      orbitAccountId: this.orbitAccountId,
      sessionPublicKeyHex: normalizedSessionHex,
      evaluatedContexts,
    };
  }

  /**
   * Verifies a Stellar Testnet transaction receipt directly via JSON-RPC `getTransaction`
   * (bypassing Stellar SDK XDR TransactionMeta union issues on Protocol 29/30), with Horizon
   * archival fallback if pruned from Soroban RPC rolling retention.
   */
  async verifyTxReceipt(txHash) {
    const cleanHash = String(txHash || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
      throw new Error('txHash must be a 64-character lowercase hexadecimal Stellar transaction hash.');
    }

    const res = await this._rpcCall('getTransaction', { hash: cleanHash });
    const explorerUrl = `${this.explorerBaseUrl}/tx/${cleanHash}`;

    if (res?.status === 'SUCCESS' || res?.status === 'FAILED') {
      return {
        txHash: cleanHash,
        status: res.status,
        confirmed: res.status === 'SUCCESS',
        ledger: res.ledger !== undefined ? Number(res.ledger) : null,
        createdAt: res.createdAt !== undefined ? Number(res.createdAt) : null,
        latestLedger: res.latestLedger !== undefined ? Number(res.latestLedger) : null,
        oldestLedger: res.oldestLedger !== undefined ? Number(res.oldestLedger) : null,
        applicationOrder:
          res.applicationOrder !== undefined ? Number(res.applicationOrder) : null,
        feeBump: Boolean(res.feeBump),
        source: 'soroban-rpc',
        rpcUrl: this.rpcUrl,
        explorerUrl,
      };
    }

    // Fallback to Stellar Testnet Horizon archival endpoint when outside Soroban RPC rolling window
    const hTx = await this._horizonGetTransaction(cleanHash).catch(() => null);
    if (hTx) {
      const status = hTx.successful === true ? 'SUCCESS' : 'FAILED';
      return {
        txHash: cleanHash,
        status,
        confirmed: status === 'SUCCESS',
        ledger: hTx.ledger !== undefined ? Number(hTx.ledger) : null,
        createdAt: hTx.created_at || null,
        latestLedger: res?.latestLedger !== undefined ? Number(res.latestLedger) : null,
        oldestLedger: res?.oldestLedger !== undefined ? Number(res.oldestLedger) : null,
        applicationOrder: null,
        feeBump: Boolean(hTx.fee_bump_transaction),
        source: 'horizon-testnet',
        rpcUrl: this.rpcUrl,
        explorerUrl,
      };
    }

    return {
      txHash: cleanHash,
      status: res?.status || 'NOT_FOUND',
      confirmed: false,
      ledger: null,
      createdAt: null,
      latestLedger: res?.latestLedger !== undefined ? Number(res.latestLedger) : null,
      oldestLedger: res?.oldestLedger !== undefined ? Number(res.oldestLedger) : null,
      applicationOrder: null,
      feeBump: false,
      source: 'soroban-rpc',
      rpcUrl: this.rpcUrl,
      explorerUrl,
    };
  }

  /**
   * Generates ready-to-run `claude_desktop_config.json`, TypeScript ESM SDK code,
   * and `stellar contract invoke ... upsert_session` CLI command.
   */
  generatePolicySnippet({
    xlmPerTx = 3,
    xlmWindow = 5,
    usdcPerTx = 25,
    usdcWindow = 50,
    xlmTimelock = 2.5,
    usdcTimelock = 20,
    ttlDays = 30,
    maxCalls = 5,
    windowLedgers = 120,
    sessionLabel = 'x402_bot',
    sessionPublicKeyHex = this.defaultSessionPublicKeyHex,
    merchantTreasury = this.defaultMerchantTreasury,
    currentLedger = 6_380_000,
  } = {}) {
    const xlmPerTxStroops = unitsToStroops(xlmPerTx);
    const xlmWindowStroops = unitsToStroops(xlmWindow);
    const xlmTimelockStroops = unitsToStroops(xlmTimelock);
    const usdcPerTxStroops = unitsToStroops(usdcPerTx);
    const usdcWindowStroops = unitsToStroops(usdcWindow);
    const usdcTimelockStroops = unitsToStroops(usdcTimelock);

    if (xlmPerTxStroops <= 0n || xlmTimelockStroops <= 0n || xlmWindowStroops < xlmPerTxStroops) {
      throw new Error(
        'Invalid XLM policy: xlmPerTx and xlmTimelock must be > 0, and xlmWindow must be >= xlmPerTx.'
      );
    }
    if (
      usdcPerTxStroops <= 0n ||
      usdcTimelockStroops <= 0n ||
      usdcWindowStroops < usdcPerTxStroops
    ) {
      throw new Error(
        'Invalid USDC policy: usdcPerTx and usdcTimelock must be > 0, and usdcWindow must be >= usdcPerTx.'
      );
    }
    if (!Number.isFinite(Number(ttlDays)) || Number(ttlDays) <= 0) {
      throw new Error('ttlDays must be a positive number (immortal sessions are forbidden).');
    }
    if (!Number.isInteger(Number(maxCalls)) || Number(maxCalls) <= 0) {
      throw new Error('maxCalls must be a positive integer.');
    }
    if (!Number.isInteger(Number(windowLedgers)) || Number(windowLedgers) <= 0) {
      throw new Error('windowLedgers must be a positive integer.');
    }

    const normalizedSessionHex = hexToBuffer(
      sessionPublicKeyHex,
      32,
      'sessionPublicKeyHex'
    ).toString('hex');
    const ttlLedgers = Math.round(Number(ttlDays) * LEDGERS_PER_DAY);
    const expiresLedger = Number(currentLedger) + ttlLedgers;

    const warnings = [];
    if (xlmTimelockStroops > xlmPerTxStroops) {
      warnings.push(
        'xlmTimelock exceeds xlmPerTx: ExceedsPerTxCap (#26) will trigger before ExceedsTimelockThreshold (#25).'
      );
    }
    if (usdcTimelockStroops > usdcPerTxStroops) {
      warnings.push(
        'usdcTimelock exceeds usdcPerTx: ExceedsPerTxCap (#26) will trigger before ExceedsTimelockThreshold (#25).'
      );
    }

    const claudeDesktopConfig = {
      mcpServers: {
        orbitguard: {
          command: 'npx',
          args: ['-y', '@orbitguard/mcp'],
          env: {
            ORBITGUARD_RPC_URL: this.rpcUrl,
            ORBITGUARD_ACCOUNT_ID: this.orbitAccountId,
            ORBITGUARD_SESSION_PUBKEY_HEX: normalizedSessionHex,
          },
        },
      },
    };

    const sessionPolicyJson = {
      session_id: normalizedSessionHex,
      label: sessionLabel,
      expires_ledger: expiresLedger,
      revoked: false,
      window_ledgers: Number(windowLedgers),
      max_calls_per_window: Number(maxCalls),
      window_start_ledger: 0,
      calls_in_window: 0,
      enforce_recipient_allowlist: true,
      allowed_recipients: [merchantTreasury],
      allowed_targets: [
        {
          contract: this.x402MerchantId,
          fn_name: 'pay_for_call',
        },
      ],
      token_caps: {
        [this.xlmSacId]: {
          max_per_tx: xlmPerTxStroops.toString(),
          timelock_threshold: xlmTimelockStroops.toString(),
          window_budget: xlmWindowStroops.toString(),
          spent_in_window: '0',
          total_spent: '0',
          token_window_start: 0,
        },
        [this.usdcSacId]: {
          max_per_tx: usdcPerTxStroops.toString(),
          timelock_threshold: usdcTimelockStroops.toString(),
          window_budget: usdcWindowStroops.toString(),
          spent_in_window: '0',
          total_spent: '0',
          token_window_start: 0,
        },
      },
    };

    const stellarCliCommand = [
      'stellar contract invoke \\',
      `  --id ${this.orbitAccountId} \\`,
      `  --network ${this.network} \\`,
      '  --source <OWNER_IDENTITY> \\',
      '  -- upsert_session \\',
      `  --policy '${JSON.stringify(sessionPolicyJson)}'`,
    ].join('\n');

    const typescriptSnippet = [
      "import { OrbitGuardClient } from '@orbitguard/mcp';",
      '',
      'const guard = new OrbitGuardClient({',
      `  rpcUrl: '${this.rpcUrl}',`,
      `  orbitAccountId: '${this.orbitAccountId}',`,
      `  defaultSessionPublicKeyHex: '${normalizedSessionHex}',`,
      '});',
      '',
      '// 1. Read live Testnet custody, Passkey owner, and session caps',
      'const status = await guard.getVaultStatus();',
      'console.log(status.custody.xlm.balanceFormatted, status.custody.usdc.balanceFormatted);',
      '',
      '// 2. Preflight-simulate an agent XLM transfer against __check_auth',
      'const verdict = await guard.simulateGuard({',
      "  asset: 'XLM',",
      "  fnName: 'transfer',",
      `  recipient: '${merchantTreasury}',`,
      `  amountStroops: '${xlmTimelockStroops <= 10_000_000n ? xlmTimelockStroops.toString() : '10000000'}',`,
      '});',
      'console.log(verdict.verdict, verdict.errorName);',
    ].join('\n');

    return {
      network: this.network,
      orbitAccountId: this.orbitAccountId,
      policySummary: {
        sessionLabel,
        sessionPublicKeyHex: normalizedSessionHex,
        ttlDays: Number(ttlDays),
        ttlLedgers,
        expiresLedger,
        windowLedgers: Number(windowLedgers),
        maxCallsPerWindow: Number(maxCalls),
        xlm: {
          contractId: this.xlmSacId,
          maxPerTx: `${formatStroops(xlmPerTxStroops)} XLM`,
          maxPerTxStroops: xlmPerTxStroops.toString(),
          timelockThreshold: `${formatStroops(xlmTimelockStroops)} XLM`,
          timelockThresholdStroops: xlmTimelockStroops.toString(),
          windowBudget: `${formatStroops(xlmWindowStroops)} XLM`,
          windowBudgetStroops: xlmWindowStroops.toString(),
        },
        usdc: {
          contractId: this.usdcSacId,
          maxPerTx: `${formatStroops(usdcPerTxStroops)} USDC`,
          maxPerTxStroops: usdcPerTxStroops.toString(),
          timelockThreshold: `${formatStroops(usdcTimelockStroops)} USDC`,
          timelockThresholdStroops: usdcTimelockStroops.toString(),
          windowBudget: `${formatStroops(usdcWindowStroops)} USDC`,
          windowBudgetStroops: usdcWindowStroops.toString(),
        },
      },
      warnings,
      claudeDesktopConfig,
      claudeDesktopConfigJson: JSON.stringify(claudeDesktopConfig, null, 2),
      typescriptSnippet,
      stellarCliCommand,
      sessionPolicyJson,
    };
  }
}
