import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import type { SimulatedContextNode } from './attackLab';

export const DEFAULT_RPC_URL =
  import.meta.env.VITE_STELLAR_RPC_URL || 'https://soroban-testnet.stellar.org';
export const DEFAULT_PASSPHRASE =
  import.meta.env.VITE_NETWORK_PASSPHRASE || 'Test SDF Network ; September 2015';
export const DEFAULT_ORBIT_ACCOUNT_ID =
  import.meta.env.VITE_ORBIT_ACCOUNT_ID ||
  'CAW4QMT26HFH7NX5MV5ZN26FLBTEKRQWAP6DBAKRWXDUP3QTSJWN54TS';
export const DEFAULT_X402_MERCHANT_ID =
  import.meta.env.VITE_X402_MERCHANT_ID ||
  'CAH7S424D6Q4GGMVZK7GQGE6ULDSGM5XS6FSAXDJPQ7WK677FLXHRVYD';
export const DEFAULT_SAC_TOKEN_ID =
  import.meta.env.VITE_DEMO_SAC_TOKEN_ID ||
  'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
export const DEFAULT_USDC_SAC_TOKEN_ID = (
  import.meta.env.VITE_USDC_SAC_TOKEN_ID ||
  'CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR'
).trim();

// Read-only zero-balance simulation source account (valid StrKey G-address for Soroban view calls)
const READONLY_SOURCE = 'GBYSANW6OXJ6IDNPZW22UGO27W7V5RDIR6B2B7KJSEIH5XAZTWOYUUT4';

export interface LiveTokenCap {
  token: string;
  max_per_tx: bigint;
  timelock_threshold: bigint;
  window_budget: bigint;
  spent_in_window: bigint;
  total_spent: bigint;
  token_window_start: number;
}

export interface LiveSessionPolicy {
  sessionIdHex: string;
  label: string;
  expiresLedger: number;
  revoked: boolean;
  windowLedgers: number;
  maxCallsPerWindow: number;
  windowStartLedger: number;
  callsInWindow: number;
  enforceRecipientAllowlist: boolean;
  allowedRecipients: string[];
  allowedTargets: Array<{ contract: string; fn_name: string }>;
  tokenCaps: LiveTokenCap[];
  primaryCap: LiveTokenCap | null;
}

export interface LiveTimelock {
  id: number;
  token: string;
  to: string;
  amountStroops: bigint;
  createdLedger: number;
  etaLedger: number;
  memo: string;
  status: string;
}

export interface LiveAuditItem {
  seq: number;
  ledger: number;
  timestamp: number;
  action: string;
  actorHex: string;
  target: string | null;
  amountStroops: bigint;
  detailCode: number;
}

export interface LiveDashboardData {
  rpcHealthy: boolean;
  latestLedger: number;
  treasuryBalanceStroops: bigint;
  usdcSacId: string | null;
  usdcBalanceStroops: bigint | null;
  merchantCalls: number;
  merchantRevenueStroops: bigint;
  ownerHex: string;
  hasPasskeyOwner: boolean;
  ownerPasskeyHex: string | null;
  guardian: string;
  frozen: boolean;
  minTimelockDelay: number;
  maxSessionTtl: number;
  totalAllowedTxs: number;
  sessions: LiveSessionPolicy[];
  timelocks: LiveTimelock[];
  auditFeed: LiveAuditItem[];
}

function bytesToHex(val: unknown): string {
  if (val === null || val === undefined) {
    return '';
  }
  if (val instanceof Uint8Array) {
    return Array.from(val)
      .map((b: number) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  if (Array.isArray(val)) {
    if (val.length === 1 && val[0] instanceof Uint8Array) {
      return bytesToHex(val[0]);
    }
    if (val.every((x) => typeof x === 'number')) {
      return val
        .map((b: number) => (b & 0xff).toString(16).padStart(2, '0'))
        .join('');
    }
  }
  return String(val);
}

async function simulateReadOnly(
  server: rpc.Server,
  contractId: string,
  method: string,
  args: xdr.ScVal[] = []
): Promise<any> {
  const dummyAccount = new Account(READONLY_SOURCE, '0');
  const tx = new TransactionBuilder(dummyAccount, {
    fee: BASE_FEE,
    networkPassphrase: DEFAULT_PASSPHRASE,
  })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  if (!sim.result?.retval) {
    return null;
  }
  return scValToNative(sim.result.retval);
}

export async function fetchLiveOrbitState(
  orbitAccountId = DEFAULT_ORBIT_ACCOUNT_ID,
  x402MerchantId = DEFAULT_X402_MERCHANT_ID,
  sacTokenId = DEFAULT_SAC_TOKEN_ID,
  usdcSacTokenId = DEFAULT_USDC_SAC_TOKEN_ID
): Promise<LiveDashboardData> {
  const server = new rpc.Server(DEFAULT_RPC_URL);
  const normalizedUsdcId = (usdcSacTokenId || '').trim();
  const ownerAddrScVal = Address.fromString(orbitAccountId).toScVal();

  const usdcBalancePromise = normalizedUsdcId
    ? simulateReadOnly(server, normalizedUsdcId, 'balance', [ownerAddrScVal]).catch(
        (err) => {
          console.warn('Optional USDC SAC balance query failed:', err);
          return null;
        }
      )
    : Promise.resolve(null);

  const [health, latest, rawSnap, rawBal, rawUsdcBal, rawMerchant] =
    await Promise.all([
      server.getHealth(),
      server.getLatestLedger(),
      simulateReadOnly(server, orbitAccountId, 'get_snapshot'),
      simulateReadOnly(server, sacTokenId, 'balance', [ownerAddrScVal]),
      usdcBalancePromise,
      simulateReadOnly(server, x402MerchantId, 'get_stats'),
    ]);

  const tokenSortRank = (tokenAddr: string): number => {
    if (tokenAddr === sacTokenId) return 0;
    if (normalizedUsdcId && tokenAddr === normalizedUsdcId) return 1;
    return 2;
  };

  const sessions: LiveSessionPolicy[] = (rawSnap.sessions || []).map((s: any) => {
    const capsObj = s.token_caps || {};
    const rawCapEntries: Array<[string, any]> =
      capsObj instanceof Map
        ? Array.from(capsObj.entries()).map(([k, v]) => [String(k), v])
        : Object.entries(capsObj);

    const tokenCaps: LiveTokenCap[] = rawCapEntries
      .map(([tokenAddr, capRaw]) => ({
        token: String(tokenAddr),
        max_per_tx: BigInt(capRaw?.max_per_tx ?? 0),
        timelock_threshold: BigInt(capRaw?.timelock_threshold ?? 0),
        window_budget: BigInt(capRaw?.window_budget ?? 0),
        spent_in_window: BigInt(capRaw?.spent_in_window ?? 0),
        total_spent: BigInt(capRaw?.total_spent ?? 0),
        token_window_start: Number(capRaw?.token_window_start ?? 0),
      }))
      .sort((a, b) => {
        const diff = tokenSortRank(a.token) - tokenSortRank(b.token);
        return diff !== 0 ? diff : a.token.localeCompare(b.token);
      });

    const primaryCap: LiveTokenCap | null =
      tokenCaps.find((c) => c.token === sacTokenId) ?? tokenCaps[0] ?? null;

    return {
      sessionIdHex: bytesToHex(s.session_id),
      label: String(s.label),
      expiresLedger: Number(s.expires_ledger),
      revoked: Boolean(s.revoked),
      windowLedgers: Number(s.window_ledgers),
      maxCallsPerWindow: Number(s.max_calls_per_window),
      windowStartLedger: Number(s.window_start_ledger),
      callsInWindow: Number(s.calls_in_window),
      enforceRecipientAllowlist: Boolean(s.enforce_recipient_allowlist),
      allowedRecipients: (s.allowed_recipients || []).map(String),
      allowedTargets: (s.allowed_targets || []).map((t: any) => ({
        contract: String(t.contract),
        fn_name: String(t.fn_name),
      })),
      tokenCaps,
      primaryCap,
    };
  });

  const statusMap: Record<string, string> = {
    '0': 'Queued',
    '1': 'Executed',
    '2': 'Cancelled',
  };

  const timelocks: LiveTimelock[] = (rawSnap.timelocks || []).map((t: any) => {
    const rawStatus = Array.isArray(t.status) ? String(t.status[0]) : String(t.status);
    return {
      id: Number(t.id),
      token: String(t.token),
      to: String(t.to),
      amountStroops: BigInt(t.amount ?? 0),
      createdLedger: Number(t.created_ledger),
      etaLedger: Number(t.eta_ledger),
      memo: String(t.memo),
      status: statusMap[rawStatus] || rawStatus,
    };
  });

  const auditFeed: LiveAuditItem[] = (rawSnap.recent_audit || [])
    .map((a: any) => ({
      seq: Number(a.seq),
      ledger: Number(a.ledger),
      timestamp: Number(a.timestamp),
      action: String(a.action),
      actorHex: bytesToHex(a.actor_key),
      target: a.target ? String(a.target) : null,
      amountStroops: BigInt(a.amount ?? 0),
      detailCode: Number(a.detail_code),
    }))
    .reverse();

  const ownerPasskeyHex = bytesToHex(rawSnap.config.owner_passkey) || null;

  return {
    rpcHealthy: health.status === 'healthy',
    latestLedger: latest.sequence,
    treasuryBalanceStroops: BigInt(rawBal ?? 0),
    usdcSacId: normalizedUsdcId || null,
    usdcBalanceStroops:
      rawUsdcBal !== null && rawUsdcBal !== undefined ? BigInt(rawUsdcBal) : null,
    merchantCalls: Number(rawMerchant?.total_calls ?? 0),
    merchantRevenueStroops: BigInt(rawMerchant?.total_revenue ?? 0),
    ownerHex: bytesToHex(rawSnap.config.owner_ed25519),
    hasPasskeyOwner: Boolean(ownerPasskeyHex),
    ownerPasskeyHex,
    guardian: String(rawSnap.config.guardian),
    frozen: Boolean(rawSnap.config.frozen),
    minTimelockDelay: Number(rawSnap.config.min_timelock_delay_ledgers),
    maxSessionTtl: Number(rawSnap.config.max_session_ttl_ledgers),
    totalAllowedTxs: Number(rawSnap.config.total_allowed_txs),
    sessions,
    timelocks,
    auditFeed,
  };
}

function scMapSorted(record: Record<string, xdr.ScVal>): xdr.ScVal {
  const entries = Object.entries(record)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val }));
  return xdr.ScVal.scvMap(entries);
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Calls `OrbitAccount.simulate_session_check(session_id, auth_contexts)` directly on Stellar Testnet RPC!
 */
export async function runLiveTestnetPreflight(
  orbitAccountId: string,
  sessionIdHex: string,
  nodes: SimulatedContextNode[]
): Promise<{
  allowed: boolean;
  errorCode: number;
  currentLedger: number;
  projectedCallsInWindow: number;
}> {
  const server = new rpc.Server(DEFAULT_RPC_URL);
  const contextScVals = nodes.map((n) => {
    const argsVec: xdr.ScVal[] =
      n.from && n.to && n.amountStroops !== undefined
        ? n.fnName === 'approve'
          ? [
              Address.fromString(n.from).toScVal(),
              Address.fromString(n.to).toScVal(),
              nativeToScVal(n.amountStroops, { type: 'i128' }),
              nativeToScVal(9999999, { type: 'u32' }),
            ]
          : [
              Address.fromString(n.from).toScVal(),
              Address.fromString(n.to).toScVal(),
              nativeToScVal(n.amountStroops, { type: 'i128' }),
            ]
        : [];

    const contractCtx = scMapSorted({
      args: xdr.ScVal.scvVec(argsVec),
      contract: Address.fromString(n.contract).toScVal(),
      fn_name: xdr.ScVal.scvSymbol(n.fnName),
    });
    return xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Contract'), contractCtx]);
  });

  const res = await simulateReadOnly(server, orbitAccountId, 'simulate_session_check', [
    xdr.ScVal.scvBytes(hexToBytes(sessionIdHex) as any),
    xdr.ScVal.scvVec(contextScVals),
  ]);

  return {
    allowed: Boolean(res.allowed),
    errorCode: Number(res.error_code),
    currentLedger: Number(res.current_ledger),
    projectedCallsInWindow: Number(res.projected_calls_in_window),
  };
}
