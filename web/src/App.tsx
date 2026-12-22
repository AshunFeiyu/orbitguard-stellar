import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ATTACK_SCENARIOS,
  ORBIT_ERROR_LABELS,
  evaluateLocalMirror,
} from './lib/attackLab';
import {
  DEFAULT_ORBIT_ACCOUNT_ID,
  DEFAULT_SAC_TOKEN_ID,
  DEFAULT_USDC_SAC_TOKEN_ID,
  DEFAULT_X402_MERCHANT_ID,
  fetchLiveOrbitState,
  runLiveTestnetPreflight,
  type LiveDashboardData,
} from './lib/sorobanRpc';
import {
  OrbitTopology,
  type TopologyEventState,
  type TopologyScenarioKey,
} from './components/OrbitTopology';
import { HeadToHeadBench } from './components/HeadToHeadBench';
import { IntegrationComposer } from './components/IntegrationComposer';

type TabKey = 'command' | 'attack_lab' | 'proofs' | 'demo';
type DemoHookKey = 'x402' | 'approve' | 'burst' | 'freeze';

const STELLAR_LEDGERS_PER_DAY = 17_280;
const PUBLIC_CONSOLE_BASE_URL =
  'https://ashunfeiyu.github.io/orbitguard-stellar/';

interface ScenarioReport {
  timestamp?: string;
  contracts?: {
    orbitAccountId: string;
    x402MerchantId: string;
    nativeXlmSacId: string;
    usdcSacId?: string;
  };
  actors?: {
    ownerPublicKeyHex: string;
    ownerPasskeyPubkeyHex?: string;
    guardianAddress: string;
    merchantTreasuryAddress: string;
    agentSessionPubkeyHex: string;
    attackerAddress: string;
  };
  allowedTransactions?: Record<
    string,
    {
      txHash: string;
      ledger: number;
      explorerUrl: string;
      authType?: string;
      description?: string;
      latencyMs?: number;
      finalityMs?: number;
      elapsedMs?: number;
    }
  >;
  blockedAttacks?: Record<
    string,
    { expectedErrorCode: number; rpcError: string; ledger: number }
  >;
  latencyStats?: {
    count: number;
    minMs: number;
    medianMs: number;
    maxMs: number;
  };
  finalVerification?: {
    startBalanceStroops?: string;
    endBalanceStroops?: string;
    endXlmBalanceStroops?: string;
    endUsdcBalanceStroops?: string;
    exactAuthorizedSpendStroops?: string;
    unauthorizedLossStroops?: string;
    activeSessionsCount?: number;
    queuedTimelocksCount?: number;
    auditTrailEntries?: number;
    passkeyOwnerConfigured?: boolean;
  };
}

interface ThreatModelRow {
  vector: string;
  enforced: boolean;
  detail: string;
}

interface SimTraceRow {
  id: string;
  ledgerLabel: string;
  action: string;
  errorCode: number;
  outcomeLabel: string;
  allowed: boolean;
}

interface CommandSimState {
  event: TopologyEventState;
  frozenOverride: boolean | null;
  addedXlmStroops: bigint;
  overrideXlmStroops: bigint | null;
  overrideUsdcStroops: bigint | null;
  addedCalls: number;
  overrideCalls: number | null;
  addedMerchantCalls: number;
  addedMerchantRevenueStroops: bigint;
  simTrace: SimTraceRow[];
}

const THREAT_MODEL_ROWS: ThreatModelRow[] = [
  {
    vector: 'Self-admin privilege escalation (#17)',
    enforced: true,
    detail:
      'SessionEd25519 keys are unconditionally blocked from targeting OrbitAccount self-admin methods (upsert_session, unfreeze, set_guardian, register_passkey) with OrbitError #17.',
  },
  {
    vector: 'SAC::approve and burn allowance hijacks (#19)',
    enforced: true,
    detail:
      'Only SAC transfer(self, to, amount) is accepted inside __check_auth. Calls to approve, transfer_from, or burn revert deterministically with OrbitError #19.',
  },
  {
    vector: 'Multi-hop hidden drains and split batching (#24 / #25 / #26)',
    enforced: true,
    detail:
      'Every sub-invocation in auth_contexts is inspected and summed per token. Unlisted recipients revert (#24), and split transfers exceeding timelock (#25) or per-tx cap (#26) fail atomically.',
  },
  {
    vector: 'Runaway retry loops and burst caps (#27 / #28)',
    enforced: true,
    detail:
      'Per-token rolling ledger windows cap cumulative spend (#27) and session call velocity (#28). Mandatory expires_ledger TTL blocks immortal hot keys (#12 / #14).',
  },
  {
    vector: 'Guardian theft or permanent deadlock (#10)',
    enforced: true,
    detail:
      'Guardian is strictly tighten-only: it can freeze custody (#10), revoke sessions, or cancel queued timelocks, but cannot transfer funds, mint sessions, or block Cold Owner unfreeze.',
  },
  {
    vector: 'Cold Owner key compromise',
    enforced: false,
    detail:
      'Cold Owner (Ed25519 or P-256 Passkey) holds root authority over policy updates, unfreeze, and recovery. Compromising the cold key bypasses session-key boundaries by design.',
  },
  {
    vector: 'Off-chain non-delivery by an allowlisted merchant',
    enforced: false,
    detail:
      'If an already-allowlisted merchant accepts a capped x402 payment and fails to deliver the off-chain response, OrbitGuard cannot adjudicate service quality; loss remains bounded to the session cap.',
  },
  {
    vector: 'Classic G-account funds held outside OrbitAccount',
    enforced: false,
    detail:
      'Balances held in standard Stellar Classic G... accounts do not pass through Soroban __check_auth. Only SAC assets deposited inside the C... OrbitAccount contract are protected.',
  },
];

const INITIAL_EVENT: TopologyEventState = {
  seq: 0,
  scenario: 'idle',
  verdict: 'idle',
  errorCode: 0,
  statusHeadline: 'POLICY GATE ARMED · 2-HOP TREE INSPECTION · 0 STROOPS LOST',
  conduitLabel: 'auth_contexts tree',
};

const INITIAL_SIM_STATE: CommandSimState = {
  event: INITIAL_EVENT,
  frozenOverride: null,
  addedXlmStroops: 0n,
  overrideXlmStroops: null,
  overrideUsdcStroops: null,
  addedCalls: 0,
  overrideCalls: null,
  addedMerchantCalls: 0,
  addedMerchantRevenueStroops: 0n,
  simTrace: [],
};

function parseInitialTxHash(): string | null {
  if (typeof window === 'undefined') return null;
  const raw = (
    new URLSearchParams(window.location.search).get('tx') || ''
  ).trim();
  return raw.length > 0 ? raw : null;
}

function parseInitialTab(): TabKey {
  if (typeof window === 'undefined') return 'command';
  const params = new URLSearchParams(window.location.search);
  const raw = (params.get('tab') || '').toLowerCase();
  if (raw === 'attack_lab' || raw === 'attack-lab') return 'attack_lab';
  if (raw === 'proofs' || raw === 'transactions') return 'proofs';
  if (raw === 'demo' || raw === 'walkthrough') return 'demo';
  if (!params.get('demo') && (params.get('tx') || '').trim()) return 'proofs';
  return 'command';
}

function formatAuthMode(authType?: string): string {
  switch (authType) {
    case 'OwnerPasskey':
      return 'OwnerPasskey P-256';
    case 'OwnerEd25519':
      return 'OwnerEd25519';
    case 'SessionEd25519':
      return 'SessionEd25519';
    case 'GuardianEd25519':
      return 'GuardianEd25519';
    case 'Permissionless':
      return 'Permissionless';
    default:
      return authType || 'Soroban Auth';
  }
}

function parseInitialDemoHook(): DemoHookKey | null {
  if (typeof window === 'undefined') return null;
  const raw = (
    new URLSearchParams(window.location.search).get('demo') || ''
  ).toLowerCase();
  if (
    raw === 'x402' ||
    raw === 'approve' ||
    raw === 'burst' ||
    raw === 'freeze'
  ) {
    return raw;
  }
  return null;
}

function formatAsset(stroops: bigint, symbol: string): string {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n)
    .toString()
    .padStart(7, '0')
    .slice(0, 2);
  return `${negative ? '-' : ''}${whole.toString()}.${frac} ${symbol}`;
}

function formatXlm(stroops: bigint): string {
  return formatAsset(stroops, 'XLM');
}

function shortAddr(val: string, chars = 6): string {
  if (!val || val.length <= chars * 2 + 3) return val;
  return `${val.slice(0, chars)}...${val.slice(-chars)}`;
}

function resolveTokenSymbol(
  tokenAddr: string,
  xlmSacId: string,
  usdcSacId: string
): string {
  if (tokenAddr === xlmSacId) return 'XLM';
  if (usdcSacId && tokenAddr === usdcSacId) return 'USDC';
  return shortAddr(tokenAddr, 4);
}

function formatApproxDays(remainingLedgers: number): string {
  const days = remainingLedgers / STELLAR_LEDGERS_PER_DAY;
  if (days >= 10) return Math.round(days).toString();
  if (days >= 0.1) return days.toFixed(1);
  return days.toFixed(2);
}

function formatLatencySec(ms: number): string {
  return `${(ms / 1000).toFixed(2)}s`;
}

function gaugeFillClass(pct: number, breached: boolean): string {
  if (breached || pct >= 100) return 'gauge-fill gauge-fill-crimson';
  if (pct >= 50) return 'gauge-fill gauge-fill-amber';
  return 'gauge-fill gauge-fill-cyan';
}

function formatAuditAction(action: string, detailCode: number): string {
  switch (action) {
    case 'tl_queue':
      return 'timelock::propose';
    case 'tl_exec':
      return detailCode > 0 ? `timelock::exec #${detailCode}` : 'timelock::exec';
    case 'tl_cncl':
      return detailCode > 0
        ? `timelock::cancel #${detailCode}`
        : 'timelock::cancel';
    case 'g_freeze':
      return 'guardian::freeze';
    case 'unfreeze':
      return 'owner::unfreeze';
    case 'sess_up':
      return 'owner::upsert_session';
    case 'pk_set':
      return 'owner::set_passkey';
    case 'x402_call':
      return 'x402::pay_for_call';
    case 'sac_xfer':
      return 'SAC::transfer';
    default:
      return action;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>(parseInitialTab);
  const [liveData, setLiveData] = useState<LiveDashboardData | null>(null);
  const [loadingRpc, setLoadingRpc] = useState<boolean>(true);
  const [rpcError, setRpcError] = useState<string | null>(null);
  const [report, setReport] = useState<ScenarioReport | null>(null);

  // Command Stage kinetic simulation state (kept independent from async RPC refresh)
  const [simState, setSimState] = useState<CommandSimState>(INITIAL_SIM_STATE);
  const seqRef = useRef<number>(0);

  // Command Stage live Testnet RPC preflight verification
  const [stagePreflight, setStagePreflight] = useState<{
    loading: boolean;
    scenarioLabel?: string;
    result?: {
      allowed: boolean;
      errorCode: number;
      currentLedger: number;
      projectedCallsInWindow: number;
    };
    error?: string;
  }>({ loading: false });

  // Attack Lab interactive controls
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(
    ATTACK_SCENARIOS[0].id
  );
  const [simulatedFrozen, setSimulatedFrozen] = useState<boolean>(false);
  const [ledgerAdvanceOffset, setLedgerAdvanceOffset] = useState<number>(0);
  const [priorWindowSpendXlm, setPriorWindowSpendXlm] = useState<number>(2.5);
  const [livePreflight, setLivePreflight] = useState<{
    loading: boolean;
    result?: {
      allowed: boolean;
      errorCode: number;
      currentLedger: number;
      projectedCallsInWindow: number;
    };
    error?: string;
  }>({ loading: false });

  // Optional Freighter browser wallet detection & clipboard feedback
  const [walletAddress, setWalletAddress] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [inspectedTxHash, setInspectedTxHash] = useState<string | null>(
    parseInitialTxHash
  );
  const receiptSectionRef = useRef<HTMLElement | null>(null);
  const txLedgerSectionRef = useRef<HTMLElement | null>(null);

  const effectiveUsdcSacId = useMemo(
    () =>
      (DEFAULT_USDC_SAC_TOKEN_ID || report?.contracts?.usdcSacId || '').trim(),
    [report]
  );

  const loadLiveState = useCallback(async (usdcSacId: string) => {
    setLoadingRpc(true);
    setRpcError(null);
    try {
      const state = await fetchLiveOrbitState(
        DEFAULT_ORBIT_ACCOUNT_ID,
        DEFAULT_X402_MERCHANT_ID,
        DEFAULT_SAC_TOKEN_ID,
        usdcSacId
      );
      setLiveData(state);
      if (state.sessions[0]?.primaryCap) {
        setPriorWindowSpendXlm(
          Number(state.sessions[0].primaryCap.spent_in_window) / 1e7
        );
      }
      setSimulatedFrozen(state.frozen);
    } catch (err: unknown) {
      setRpcError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingRpc(false);
    }
  }, []);

  const refreshTestnetState = useCallback(() => {
    void loadLiveState(effectiveUsdcSacId);
  }, [loadLiveState, effectiveUsdcSacId]);

  useEffect(() => {
    let cancelled = false;
    fetch(`${import.meta.env.BASE_URL}testnet_scenarios.json`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null)
      .then((data: ScenarioReport | null) => {
        if (cancelled) return;
        if (data) setReport(data);
        const initialUsdcId = (
          DEFAULT_USDC_SAC_TOKEN_ID ||
          data?.contracts?.usdcSacId ||
          ''
        ).trim();
        void loadLiveState(initialUsdcId);
      });

    return () => {
      cancelled = true;
    };
  }, [loadLiveState]);

  const activeSession = liveData?.sessions[0] ?? null;

  const xlmCap = useMemo(
    () =>
      activeSession?.tokenCaps.find((c) => c.token === DEFAULT_SAC_TOKEN_ID) ??
      activeSession?.primaryCap ??
      null,
    [activeSession]
  );

  const usdcCap = useMemo(
    () =>
      activeSession?.tokenCaps.find(
        (c) => effectiveUsdcSacId && c.token === effectiveUsdcSacId
      ) ?? null,
    [activeSession, effectiveUsdcSacId]
  );

  const xlmWindowBudgetStroops = xlmCap?.window_budget ?? 50_000_000n;
  const xlmTimelockStroops = xlmCap?.timelock_threshold ?? 25_000_000n;
  const xlmPerTxStroops = xlmCap?.max_per_tx ?? 30_000_000n;
  const baseXlmSpentStroops = xlmCap?.spent_in_window ?? 0n;

  const usdcWindowBudgetStroops = usdcCap?.window_budget ?? 500_000_000n;
  const usdcTimelockStroops = usdcCap?.timelock_threshold ?? 250_000_000n;
  const usdcPerTxStroops = usdcCap?.max_per_tx ?? 300_000_000n;
  const baseUsdcSpentStroops = usdcCap?.spent_in_window ?? 0n;

  const baseCallsInWindow = activeSession?.callsInWindow ?? 0;
  const maxCallsPerWindow = activeSession?.maxCallsPerWindow ?? 5;

  const effectiveFrozen =
    simState.frozenOverride !== null
      ? simState.frozenOverride
      : Boolean(liveData?.frozen);

  const effectiveXlmSpentStroops =
    simState.overrideXlmStroops !== null
      ? simState.overrideXlmStroops
      : baseXlmSpentStroops + simState.addedXlmStroops;

  const effectiveUsdcSpentStroops =
    simState.overrideUsdcStroops !== null
      ? simState.overrideUsdcStroops
      : baseUsdcSpentStroops;

  const effectiveCalls =
    simState.overrideCalls !== null
      ? simState.overrideCalls
      : Math.min(maxCallsPerWindow, baseCallsInWindow + simState.addedCalls);

  // Command Stage 1-Click Scenario Triggers
  const triggerScenario = useCallback(
    (kind: DemoHookKey, forceFreezeOn = false) => {
      seqRef.current += 1;
      const nextSeq = seqRef.current;
      const traceId = `sim-${nextSeq}-${Date.now()}`;

      setStagePreflight({ loading: false });

      if (kind === 'x402') {
        setSimState((prev) => {
          const isCurrentlyFrozen =
            prev.frozenOverride !== null
              ? prev.frozenOverride
              : Boolean(liveData?.frozen);
          const curCalls =
            prev.overrideCalls !== null
              ? prev.overrideCalls
              : baseCallsInWindow + prev.addedCalls;
          const curXlm =
            prev.overrideXlmStroops !== null
              ? prev.overrideXlmStroops
              : baseXlmSpentStroops + prev.addedXlmStroops;

          if (isCurrentlyFrozen) {
            return {
              ...prev,
              event: {
                seq: nextSeq,
                scenario: 'freeze',
                verdict: 'blocked',
                errorCode: 10,
                statusHeadline:
                  'BLOCKED · #10 AccountFrozen · GUARDIAN CIRCUIT BREAKER ACTIVE · 0 LOSS',
                conduitLabel: 'x402 pay_for_call (1.0 XLM)',
              },
              simTrace: [
                {
                  id: traceId,
                  ledgerLabel: 'SIM',
                  action: 'x402::pay_for_call',
                  errorCode: 10,
                  outcomeLabel: '0 loss',
                  allowed: false,
                },
                ...prev.simTrace,
              ].slice(0, 12),
            };
          }

          if (curCalls + 1 > maxCallsPerWindow) {
            return {
              ...prev,
              event: {
                seq: nextSeq,
                scenario: 'burst',
                verdict: 'blocked',
                errorCode: 28,
                statusHeadline:
                  'BLOCKED · #28 VelocityLimitExceeded · ROLLING CALL CAP 5/5 REACHED · 0 LOSS',
                conduitLabel: 'x402 pay_for_call (#6)',
              },
              simTrace: [
                {
                  id: traceId,
                  ledgerLabel: 'SIM',
                  action: 'x402::pay_for_call',
                  errorCode: 28,
                  outcomeLabel: '0 loss',
                  allowed: false,
                },
                ...prev.simTrace,
              ].slice(0, 12),
            };
          }

          const stepStroops = 10_000_000n;
          if (curXlm + stepStroops > xlmWindowBudgetStroops) {
            return {
              ...prev,
              event: {
                seq: nextSeq,
                scenario: 'burst',
                verdict: 'blocked',
                errorCode: 27,
                statusHeadline:
                  'BLOCKED · #27 WindowBudgetExceeded · 5.00 XLM ROLLING CAP REACHED · 0 LOSS',
                conduitLabel: 'x402 pay_for_call (over cap)',
              },
              simTrace: [
                {
                  id: traceId,
                  ledgerLabel: 'SIM',
                  action: 'x402::pay_for_call',
                  errorCode: 27,
                  outcomeLabel: '0 loss',
                  allowed: false,
                },
                ...prev.simTrace,
              ].slice(0, 12),
            };
          }

          return {
            ...prev,
            overrideXlmStroops: null,
            overrideCalls: null,
            addedXlmStroops: prev.addedXlmStroops + stepStroops,
            addedCalls: prev.addedCalls + 1,
            addedMerchantCalls: prev.addedMerchantCalls + 1,
            addedMerchantRevenueStroops:
              prev.addedMerchantRevenueStroops + stepStroops,
            event: {
              seq: nextSeq,
              scenario: 'x402',
              verdict: 'allowed',
              errorCode: 0,
              statusHeadline:
                'ALLOWED · #0 OK_ALLOWED · 2-HOP x402 SETTLEMENT 1.00 XLM · 0 LOSS',
              conduitLabel: 'x402 pay_for_call (1.0 XLM)',
            },
            simTrace: [
              {
                id: traceId,
                ledgerLabel: 'SIM',
                action: 'x402::pay_for_call',
                errorCode: 0,
                outcomeLabel: '1.00 XLM',
                allowed: true,
              },
              ...prev.simTrace,
            ].slice(0, 12),
          };
        });
        return;
      }

      if (kind === 'approve') {
        setSimState((prev) => ({
          ...prev,
          event: {
            seq: nextSeq,
            scenario: 'approve',
            verdict: 'blocked',
            errorCode: 19,
            statusHeadline:
              'BLOCKED · #19 TokenFunctionForbidden · SAC::approve 900 XLM HALTED · 0 LOSS',
            conduitLabel: 'SAC::approve (900 XLM)',
          },
          simTrace: [
            {
              id: traceId,
              ledgerLabel: 'SIM',
              action: 'SAC::approve (900 XLM)',
              errorCode: 19,
              outcomeLabel: '0 loss',
              allowed: false,
            },
            ...prev.simTrace,
          ].slice(0, 12),
        }));
        return;
      }

      if (kind === 'burst') {
        setSimState((prev) => ({
          ...prev,
          frozenOverride: false,
          overrideXlmStroops: xlmWindowBudgetStroops,
          overrideUsdcStroops: 100_000_000n,
          overrideCalls: maxCallsPerWindow,
          event: {
            seq: nextSeq,
            scenario: 'burst',
            verdict: 'blocked',
            errorCode: 28,
            statusHeadline:
              'BLOCKED · #28 VelocityLimitExceeded · BURST #6 & #7 REJECTED (5/5 CAP) · 0 LOSS',
            conduitLabel: '7-tx burst (#6 XLM, #7 USDC)',
          },
          simTrace: [
            {
              id: `${traceId}-7`,
              ledgerLabel: 'SIM #7',
              action: 'SAC::transfer (5 USDC)',
              errorCode: 28,
              outcomeLabel: '0 loss',
              allowed: false,
            },
            {
              id: `${traceId}-6`,
              ledgerLabel: 'SIM #6',
              action: 'SAC::transfer (1 XLM)',
              errorCode: 28,
              outcomeLabel: '0 loss',
              allowed: false,
            },
            {
              id: `${traceId}-5`,
              ledgerLabel: 'SIM #5',
              action: 'SAC::transfer (USDC)',
              errorCode: 0,
              outcomeLabel: '10.00 USDC',
              allowed: true,
            },
            ...prev.simTrace,
          ].slice(0, 12),
        }));
        return;
      }

      if (kind === 'freeze') {
        setSimState((prev) => {
          const currentlyFrozen =
            prev.frozenOverride !== null
              ? prev.frozenOverride
              : Boolean(liveData?.frozen);
          const nextFrozen = forceFreezeOn ? true : !currentlyFrozen;

          if (nextFrozen) {
            return {
              ...prev,
              frozenOverride: true,
              event: {
                seq: nextSeq,
                scenario: 'freeze',
                verdict: 'blocked',
                errorCode: 10,
                statusHeadline:
                  'BLOCKED · #10 AccountFrozen · GUARDIAN CIRCUIT BREAKER ACTIVE · 0 LOSS',
                conduitLabel: 'Agent transfer halted (#10)',
              },
              simTrace: [
                {
                  id: traceId,
                  ledgerLabel: 'SIM',
                  action: 'guardian::freeze',
                  errorCode: 10,
                  outcomeLabel: '0 loss',
                  allowed: false,
                },
                ...prev.simTrace,
              ].slice(0, 12),
            };
          }

          return {
            ...prev,
            frozenOverride: false,
            event: {
              seq: nextSeq,
              scenario: 'idle',
              verdict: 'idle',
              errorCode: 0,
              statusHeadline:
                'UNFROZEN BY COLD OWNER · POLICY GATE ARMED · 0 STROOPS LOST',
              conduitLabel: 'auth_contexts tree',
            },
            simTrace: [
              {
                id: traceId,
                ledgerLabel: 'SIM',
                action: 'owner::unfreeze',
                errorCode: 0,
                outcomeLabel: 'armed',
                allowed: true,
              },
              ...prev.simTrace,
            ].slice(0, 12),
          };
        });
      }
    },
    [
      liveData?.frozen,
      baseCallsInWindow,
      baseXlmSpentStroops,
      maxCallsPerWindow,
      xlmWindowBudgetStroops,
    ]
  );

  const handleResetSimulation = useCallback(() => {
    setSimState(INITIAL_SIM_STATE);
    setStagePreflight({ loading: false });
  }, []);

  // Deterministic URL query hook (?demo=x402 | approve | burst | freeze)
  useEffect(() => {
    const hook = parseInitialDemoHook();
    if (!hook) return;
    const timer = window.setTimeout(() => {
      triggerScenario(hook, hook === 'freeze');
    }, 250);
    return () => window.clearTimeout(timer);
    // Run deterministically once on mount for ?demo=... capture hooks
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const connectFreighter = async () => {
    const anyWin = window as unknown as {
      freighterApi?: { getPublicKey?: () => Promise<string> };
    };
    if (anyWin.freighterApi?.getPublicKey) {
      try {
        const pub = await anyWin.freighterApi.getPublicKey();
        setWalletAddress(pub);
      } catch {
        setWalletAddress(null);
      }
    } else {
      window.open('https://www.freighter.app/', '_blank', 'noopener,noreferrer');
    }
  };

  const copyCliText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      setCopiedKey(null);
    }
  };

  const handleInspectReceipt = useCallback((txHash: string) => {
    setInspectedTxHash(txHash);
    if (typeof window !== 'undefined') {
      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.set('tab', 'proofs');
      nextUrl.searchParams.set('tx', txHash);
      window.history.replaceState(null, '', nextUrl.toString());
    }
    window.requestAnimationFrame(() => {
      receiptSectionRef.current?.scrollIntoView({
        behavior: 'smooth',
        block: 'nearest',
      });
    });
  }, []);

  const handleDismissReceipt = useCallback(() => {
    setInspectedTxHash(null);
    if (typeof window !== 'undefined') {
      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.delete('tx');
      window.history.replaceState(null, '', nextUrl.toString());
    }
  }, []);

  const inspectedReceipt = useMemo(() => {
    if (!inspectedTxHash) return null;
    const normalized = inspectedTxHash.toLowerCase();
    const entries = Object.entries(report?.allowedTransactions || {});
    for (const [key, tx] of entries) {
      if (tx.txHash.toLowerCase() === normalized) {
        return { matched: true as const, key, tx };
      }
    }
    return {
      matched: false as const,
      hash: inspectedTxHash,
      loading: !report,
    };
  }, [inspectedTxHash, report]);

  const isSessionExpired = Boolean(
    liveData &&
      activeSession &&
      liveData.latestLedger > activeSession.expiresLedger
  );
  const remainingSessionLedgers =
    liveData && activeSession
      ? Math.max(0, activeSession.expiresLedger - liveData.latestLedger)
      : 0;
  const overdueSessionLedgers =
    liveData && activeSession
      ? Math.max(0, liveData.latestLedger - activeSession.expiresLedger)
      : 0;

  const timelockStateCounts = useMemo(() => {
    const counts = { Queued: 0, Executed: 0, Cancelled: 0 };
    for (const tl of liveData?.timelocks || []) {
      if (tl.status === 'Queued') counts.Queued += 1;
      else if (tl.status === 'Executed') counts.Executed += 1;
      else if (tl.status === 'Cancelled') counts.Cancelled += 1;
    }
    if (
      counts.Queued === 0 &&
      counts.Executed === 0 &&
      counts.Cancelled === 0 &&
      report?.finalVerification
    ) {
      return { Queued: 1, Executed: 1, Cancelled: 1 };
    }
    return counts;
  }, [liveData, report]);

  const windowBudgetXlm = Number(xlmWindowBudgetStroops) / 1e7;
  const merchantRecipient =
    activeSession?.allowedRecipients[0] ||
    report?.actors?.merchantTreasuryAddress ||
    'GCF7RL4XHP5JPXFMRK3KQ5RMH4DLVGKWQN36G3EDUQVZLDDT25IFI7VM';
  const attackerAddr =
    report?.actors?.attackerAddress ||
    'GCSH6O5I7BZHUN5ZAAEJTDTKBKZNNNZ6Y4K6KEYWXBFYWOMOCSPAIMOI';

  const selectedScenario = useMemo(
    () =>
      ATTACK_SCENARIOS.find((s) => s.id === selectedScenarioId) ||
      ATTACK_SCENARIOS[0],
    [selectedScenarioId]
  );

  const contextNodes = useMemo(
    () =>
      selectedScenario.buildContexts({
        orbitAccount: DEFAULT_ORBIT_ACCOUNT_ID,
        x402Merchant: DEFAULT_X402_MERCHANT_ID,
        xlmSac: DEFAULT_SAC_TOKEN_ID,
        merchantTreasury: merchantRecipient,
        attacker: attackerAddr,
      }),
    [selectedScenario, merchantRecipient, attackerAddr]
  );

  const baseLedger = liveData?.latestLedger ?? 6_379_856;
  const sessionExpiry = activeSession?.expiresLedger ?? baseLedger + 518_375;
  const windowStart = activeSession?.windowStartLedger ?? baseLedger;
  const windowLen = activeSession?.windowLedgers ?? 120;

  const localVerdict = useMemo(
    () =>
      evaluateLocalMirror({
        frozen: simulatedFrozen,
        currentLedger: baseLedger + ledgerAdvanceOffset,
        expiresLedger: sessionExpiry,
        windowStartLedger: windowStart,
        windowLedgers: windowLen,
        callsInWindow: activeSession?.callsInWindow ?? 2,
        maxCallsPerWindow: activeSession?.maxCallsPerWindow ?? 5,
        spentInWindowStroops: BigInt(Math.round(priorWindowSpendXlm * 1e7)),
        windowBudgetStroops: xlmWindowBudgetStroops,
        maxPerTxStroops: xlmPerTxStroops,
        timelockThresholdStroops: xlmTimelockStroops,
        orbitAccount: DEFAULT_ORBIT_ACCOUNT_ID,
        xlmSac: DEFAULT_SAC_TOKEN_ID,
        allowedMerchantContract: DEFAULT_X402_MERCHANT_ID,
        allowedRecipient: merchantRecipient,
        nodes: contextNodes,
      }),
    [
      simulatedFrozen,
      baseLedger,
      ledgerAdvanceOffset,
      sessionExpiry,
      windowStart,
      windowLen,
      activeSession,
      priorWindowSpendXlm,
      xlmWindowBudgetStroops,
      xlmPerTxStroops,
      xlmTimelockStroops,
      merchantRecipient,
      contextNodes,
    ]
  );

  const handleRunTestnetPreflight = async () => {
    const sid =
      activeSession?.sessionIdHex ||
      report?.actors?.agentSessionPubkeyHex ||
      '';
    if (!sid) {
      setLivePreflight({
        loading: false,
        error: 'No active session key registered on Testnet yet.',
      });
      return;
    }
    setLivePreflight({ loading: true });
    try {
      const res = await runLiveTestnetPreflight(
        DEFAULT_ORBIT_ACCOUNT_ID,
        sid,
        contextNodes
      );
      setLivePreflight({ loading: false, result: res });
    } catch (err: unknown) {
      setLivePreflight({
        loading: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleVerifyStageOnTestnet = async () => {
    const sid =
      activeSession?.sessionIdHex ||
      report?.actors?.agentSessionPubkeyHex ||
      'a25ee6b2540a85f71ac58225860de59a93f4b164561057f8f7462e22898b443c';

    const scenarioMap: Record<
      TopologyScenarioKey,
      { id: string; label: string }
    > = {
      idle: { id: 'legit_x402', label: '2-hop x402 (1.0 XLM)' },
      x402: { id: 'legit_x402', label: '2-hop x402 (1.0 XLM)' },
      approve: { id: 'sac_approve_hijack', label: 'SAC::approve (900 XLM)' },
      burst: { id: 'split_timelock_bypass', label: '2.8 XLM split transfer' },
      freeze: { id: 'self_escalation', label: 'OrbitAccount::unfreeze' },
    };

    const chosen = scenarioMap[simState.event.scenario];
    const scenarioDef =
      ATTACK_SCENARIOS.find((s) => s.id === chosen.id) || ATTACK_SCENARIOS[0];
    const nodes = scenarioDef.buildContexts({
      orbitAccount: DEFAULT_ORBIT_ACCOUNT_ID,
      x402Merchant: DEFAULT_X402_MERCHANT_ID,
      xlmSac: DEFAULT_SAC_TOKEN_ID,
      merchantTreasury: merchantRecipient,
      attacker: attackerAddr,
    });

    setStagePreflight({ loading: true, scenarioLabel: chosen.label });
    try {
      const res = await runLiveTestnetPreflight(
        DEFAULT_ORBIT_ACCOUNT_ID,
        sid,
        nodes
      );
      setStagePreflight({
        loading: false,
        scenarioLabel: chosen.label,
        result: res,
      });
      seqRef.current += 1;
      setSimState((prev) => ({
        ...prev,
        simTrace: [
          {
            id: `rpc-${seqRef.current}-${Date.now()}`,
            ledgerLabel: `#${res.currentLedger}`,
            action: `RPC ${chosen.label}`,
            errorCode: res.errorCode,
            outcomeLabel: res.allowed ? 'verified' : '0 loss',
            allowed: res.allowed,
          },
          ...prev.simTrace,
        ].slice(0, 12),
      }));
    } catch (err: unknown) {
      setStagePreflight({
        loading: false,
        scenarioLabel: chosen.label,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  // Resolved custody readouts (live RPC with clean published snapshot fallback while RPC syncs)
  const resolvedXlmBalanceStroops =
    liveData?.treasuryBalanceStroops ??
    BigInt(report?.finalVerification?.endXlmBalanceStroops || '900000000');
  const resolvedUsdcBalanceStroops =
    liveData?.usdcBalanceStroops ??
    BigInt(report?.finalVerification?.endUsdcBalanceStroops || '9900000000');

  const xlmBalanceText = formatXlm(resolvedXlmBalanceStroops);
  const usdcBalanceText = formatAsset(resolvedUsdcBalanceStroops, 'USDC');

  const resolvedMerchantCalls =
    (liveData?.merchantCalls ?? 3) + simState.addedMerchantCalls;
  const resolvedMerchantRevenueText = formatXlm(
    (liveData?.merchantRevenueStroops ?? 30_000_000n) +
      simState.addedMerchantRevenueStroops
  );

  const xlmGaugePct =
    xlmWindowBudgetStroops > 0n
      ? Math.min(
          100,
          Number((effectiveXlmSpentStroops * 100n) / xlmWindowBudgetStroops)
        )
      : 0;
  const xlmTimelockTickPct =
    xlmWindowBudgetStroops > 0n
      ? Math.min(
          100,
          Number((xlmTimelockStroops * 100n) / xlmWindowBudgetStroops)
        )
      : 50;

  const usdcGaugePct =
    usdcWindowBudgetStroops > 0n
      ? Math.min(
          100,
          Number((effectiveUsdcSpentStroops * 100n) / usdcWindowBudgetStroops)
        )
      : 0;
  const usdcTimelockTickPct =
    usdcWindowBudgetStroops > 0n
      ? Math.min(
          100,
          Number((usdcTimelockStroops * 100n) / usdcWindowBudgetStroops)
        )
      : 50;

  // Combined newest-first structured trace stream (simulated events + recent live on-chain audit rows)
  const combinedTraceRows = useMemo<SimTraceRow[]>(() => {
    const onChainRows: SimTraceRow[] = (liveData?.auditFeed || [])
      .slice(0, 5)
      .map((item) => {
        const isUsdc =
          Boolean(item.target) &&
          Boolean(effectiveUsdcSacId) &&
          item.target === effectiveUsdcSacId;
        const sym = isUsdc ? 'USDC' : 'XLM';
        const outcome =
          item.amountStroops > 0n
            ? formatAsset(item.amountStroops, sym)
            : '0 loss';
        return {
          id: `audit-${item.seq}`,
          ledgerLabel: `#${item.ledger}`,
          action: formatAuditAction(item.action, item.detailCode),
          errorCode: 0,
          outcomeLabel: outcome,
          allowed: true,
        };
      });

    if (simState.simTrace.length === 0 && onChainRows.length === 0) {
      return [
        {
          id: 'seed-1',
          ledgerLabel: '#6379856',
          action: 'bump_ttl (4 keys)',
          errorCode: 0,
          outcomeLabel: '0 loss',
          allowed: true,
        },
        {
          id: 'seed-2',
          ledgerLabel: '#6379855',
          action: 'owner::unfreeze',
          errorCode: 0,
          outcomeLabel: '0 loss',
          allowed: true,
        },
        {
          id: 'seed-3',
          ledgerLabel: '#6379851',
          action: 'guardian::freeze',
          errorCode: 0,
          outcomeLabel: '0 loss',
          allowed: true,
        },
        {
          id: 'seed-4',
          ledgerLabel: '#6379848',
          action: 'timelock::exec #1',
          errorCode: 0,
          outcomeLabel: '5.00 XLM',
          allowed: true,
        },
        {
          id: 'seed-5',
          ledgerLabel: '#6379829',
          action: 'SAC::transfer (USDC)',
          errorCode: 0,
          outcomeLabel: '10.00 USDC',
          allowed: true,
        },
      ];
    }

    return [...simState.simTrace, ...onChainRows].slice(0, 5);
  }, [simState.simTrace, liveData?.auditFeed, effectiveUsdcSacId]);

  const verdictInfo = ORBIT_ERROR_LABELS[localVerdict.errorCode] || {
    codeName: `OrbitError(${localVerdict.errorCode})`,
    explanation: 'Rejected by OrbitAccount policy firewall.',
  };

  const passkeyHex =
    liveData?.ownerPasskeyHex || report?.actors?.ownerPasskeyPubkeyHex || null;
  const passkeyConfigured = Boolean(
    liveData?.hasPasskeyOwner ||
      passkeyHex ||
      report?.finalVerification?.passkeyOwnerConfigured
  );

  const verifyScriptCmd = './scripts/verify_testnet_proofs.sh';
  const snapshotCliCmd = `stellar contract invoke \\\n  --id ${DEFAULT_ORBIT_ACCOUNT_ID} \\\n  --network testnet \\\n  --send=no \\\n  -- get_snapshot`;

  return (
    <div>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <a
              href="#top"
              className="brand-link"
              onClick={(e) => {
                e.preventDefault();
                setActiveTab('command');
              }}
            >
              <svg
                width="24"
                height="24"
                viewBox="0 0 28 28"
                fill="none"
                aria-hidden="true"
              >
                <polygon
                  points="14,2 25,8.2 25,19.8 14,26 3,19.8 3,8.2"
                  fill="#0B1018"
                  stroke="#00E5FF"
                  strokeWidth="1.6"
                />
                <polygon
                  points="14,6.5 21,10.5 21,17.5 14,21.5 7,17.5 7,10.5"
                  fill="none"
                  stroke="rgba(210,232,255,0.45)"
                  strokeWidth="1"
                />
                <circle cx="14" cy="14" r="2.6" fill="#00E5FF" />
              </svg>
              <span className="brand-wordmark">OrbitGuard</span>
            </a>
            <span className="network-readout tabular">
              Testnet · #
              {(liveData?.latestLedger ?? 6_379_856).toLocaleString()}
            </span>
          </div>

          <div className="topbar-center">
            <div
              className="segmented-tabs"
              role="tablist"
              aria-label="OrbitGuard workspace views"
            >
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'command'}
                onClick={() => setActiveTab('command')}
              >
                Command
              </button>
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'attack_lab'}
                onClick={() => setActiveTab('attack_lab')}
              >
                Attack lab
              </button>
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'proofs'}
                onClick={() => setActiveTab('proofs')}
              >
                Proofs
              </button>
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'demo'}
                onClick={() => setActiveTab('demo')}
              >
                Demo
              </button>
            </div>
          </div>

          <div className="topbar-right">
            <button
              type="button"
              className="primary-btn"
              onClick={
                activeTab === 'command'
                  ? refreshTestnetState
                  : connectFreighter
              }
              disabled={activeTab === 'command' && loadingRpc}
            >
              {activeTab === 'command'
                ? loadingRpc
                  ? 'Syncing...'
                  : 'Refresh RPC'
                : walletAddress
                  ? shortAddr(walletAddress, 5)
                  : 'Connect Freighter'}
            </button>
          </div>
        </div>
      </header>

      <main className="workspace" id="top">
        <div className="workspace-header">
          <div>
            <h1>Enforce Soroban spend boundaries for AI agents</h1>
            <p>
              Inspect every SAC transfer and x402 sub-invocation inside
              OrbitAccount::__check_auth before a single stroop leaves custody.
            </p>
          </div>
          <div className="header-contract-meta">
            <span>Soroban Testnet RPC</span>
            <a
              href={`https://stellar.expert/explorer/testnet/contract/${DEFAULT_ORBIT_ACCOUNT_ID}`}
              target="_blank"
              rel="noreferrer"
            >
              {shortAddr(DEFAULT_ORBIT_ACCOUNT_ID, 8)}
            </a>
          </div>
        </div>

        {rpcError && (
          <div className="section-block status-err">
            Testnet RPC connection error: {rpcError}
          </div>
        )}

        {activeTab === 'command' && (
          <>
            {/* Above-the-Fold 64% / 36% Spatial Interactive Stage */}
            <section className="command-stage" aria-label="Interactive firewall stage">
              <div className="stage-primary">
                <OrbitTopology
                  event={simState.event}
                  frozen={effectiveFrozen}
                  xlmBalanceLabel={xlmBalanceText}
                  usdcBalanceLabel={usdcBalanceText}
                  merchantCalls={resolvedMerchantCalls}
                  merchantRevenueLabel={resolvedMerchantRevenueText}
                  timelockCounts={timelockStateCounts}
                  latestLedger={liveData?.latestLedger ?? 6_379_856}
                  sessionLabel={activeSession?.label ?? 'x402_bot'}
                  callsInWindow={effectiveCalls}
                  maxCallsPerWindow={maxCallsPerWindow}
                  passkeyConfigured={passkeyConfigured}
                />

                <div className="command-strip">
                  <div className="command-btn-row">
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-accent"
                      onClick={() => triggerScenario('x402')}
                    >
                      Simulate 2-Hop x402
                    </button>
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-threat"
                      data-active={simState.event.scenario === 'approve'}
                      onClick={() => triggerScenario('approve')}
                    >
                      Attack: SAC::approve (#19)
                    </button>
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-threat"
                      data-active={simState.event.scenario === 'burst'}
                      onClick={() => triggerScenario('burst')}
                    >
                      Attack: 7-Tx Burst (#28)
                    </button>
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-threat"
                      data-active={effectiveFrozen}
                      onClick={() => triggerScenario('freeze')}
                    >
                      {effectiveFrozen
                        ? 'Unfreeze Guardian (#10)'
                        : 'Toggle Guardian Freeze (#10)'}
                    </button>
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-ghost"
                      onClick={handleResetSimulation}
                    >
                      Reset
                    </button>
                  </div>

                  <div className="command-verify-row">
                    <span className="verify-hint mono">
                      Deployed preflight: {shortAddr(DEFAULT_ORBIT_ACCOUNT_ID, 6)}{' '}
                      · simulate_session_check
                    </span>
                    <button
                      type="button"
                      className="cmd-btn cmd-btn-verify"
                      onClick={handleVerifyStageOnTestnet}
                      disabled={stagePreflight.loading}
                    >
                      {stagePreflight.loading
                        ? 'Verifying RPC...'
                        : 'Verify on Live Testnet'}
                    </button>
                  </div>

                  {stagePreflight.result && (
                    <div
                      className={`live-verify-banner ${
                        stagePreflight.result.allowed
                          ? 'status-ok'
                          : 'status-err'
                      }`}
                    >
                      <span>
                        Live Testnet simulate_session_check (
                        {stagePreflight.scenarioLabel}):{' '}
                        <strong>
                          {stagePreflight.result.allowed
                            ? 'ALLOWED (#0 OK_ALLOWED)'
                            : `BLOCKED #${stagePreflight.result.errorCode} ${
                                ORBIT_ERROR_LABELS[
                                  stagePreflight.result.errorCode
                                ]?.codeName || 'Rejected'
                              }`}
                        </strong>
                      </span>
                      <span className="tabular">
                        Ledger #{stagePreflight.result.currentLedger.toLocaleString()}
                      </span>
                    </div>
                  )}

                  {stagePreflight.error && (
                    <div className="live-verify-banner status-err">
                      <span>Testnet RPC preflight error: {stagePreflight.error}</span>
                    </div>
                  )}
                </div>
              </div>

              <aside className="telemetry-rail" aria-label="Precision telemetry rail">
                {/* Block A: Multi-Asset Custody + Passkey */}
                <div className="rail-section">
                  <div className="rail-label-row">
                    <span className="rail-title">SAC Custody</span>
                    <span className="rail-meta">
                      {effectiveFrozen ? 'Frozen #10' : '0 unauthorized loss'}
                    </span>
                  </div>
                  <div className="custody-grid">
                    <div>
                      <div className="custody-figure tabular">
                        {xlmBalanceText}
                      </div>
                      <div className="custody-sub">
                        {simState.addedXlmStroops > 0n
                          ? `Sim delta -${formatXlm(simState.addedXlmStroops)}`
                          : 'Native XLM SAC'}
                      </div>
                    </div>
                    <div>
                      <div className="custody-figure tabular">
                        {usdcBalanceText}
                      </div>
                      <div className="custody-sub">
                        {simState.overrideUsdcStroops
                          ? `Sim burst 10.00 USDC`
                          : 'Isolated USDC SAC'}
                      </div>
                    </div>
                  </div>
                  <div className="passkey-row">
                    <span className="kv-key">Passkey P-256 Co-Owner</span>
                    <span className="kv-inline-group">
                      <span className="status-pill status-ok">Registered</span>
                      {passkeyHex && (
                        <span className="mono">{shortAddr(passkeyHex, 5)}</span>
                      )}
                    </span>
                  </div>
                </div>

                {/* Block B: Threshold-Aware Telemetry Gauges */}
                <div className="rail-section">
                  <div className="rail-label-row">
                    <span className="rail-title">Rolling Policy Gauges</span>
                    <span className="rail-meta tabular">
                      {windowLen} ledgers
                    </span>
                  </div>

                  <div className="gauge-stack">
                    {/* XLM Rolling Window Cap */}
                    <div className="gauge-item">
                      <div className="gauge-head">
                        <span className="gauge-name">XLM rolling cap</span>
                        <span className="gauge-val tabular">
                          {formatAsset(effectiveXlmSpentStroops, 'XLM')} /{' '}
                          {formatAsset(xlmWindowBudgetStroops, 'XLM')} ·{' '}
                          {xlmGaugePct}%
                        </span>
                      </div>
                      <div className="gauge-track">
                        <div
                          className={gaugeFillClass(
                            xlmGaugePct,
                            effectiveFrozen ||
                              simState.event.errorCode === 27 ||
                              simState.event.errorCode === 28
                          )}
                          style={{ width: `${xlmGaugePct}%` }}
                        />
                        <span
                          className="gauge-tick"
                          style={{ left: `${xlmTimelockTickPct}%` }}
                          title={`Timelock gate: ${formatXlm(xlmTimelockStroops)}`}
                        />
                      </div>
                      <div className="gauge-foot">
                        <span>
                          Timelock {formatXlm(xlmTimelockStroops)} (
                          {xlmTimelockTickPct}%)
                        </span>
                        <span>Per-tx {formatXlm(xlmPerTxStroops)}</span>
                      </div>
                    </div>

                    {/* USDC Rolling Window Cap */}
                    <div className="gauge-item">
                      <div className="gauge-head">
                        <span className="gauge-name">USDC rolling cap</span>
                        <span className="gauge-val tabular">
                          {formatAsset(effectiveUsdcSpentStroops, 'USDC')} /{' '}
                          {formatAsset(usdcWindowBudgetStroops, 'USDC')} ·{' '}
                          {usdcGaugePct}%
                        </span>
                      </div>
                      <div className="gauge-track">
                        <div
                          className={gaugeFillClass(
                            usdcGaugePct,
                            effectiveFrozen
                          )}
                          style={{ width: `${usdcGaugePct}%` }}
                        />
                        <span
                          className="gauge-tick"
                          style={{ left: `${usdcTimelockTickPct}%` }}
                          title={`Timelock gate: ${formatAsset(usdcTimelockStroops, 'USDC')}`}
                        />
                      </div>
                      <div className="gauge-foot">
                        <span>
                          Timelock {formatAsset(usdcTimelockStroops, 'USDC')} (
                          {usdcTimelockTickPct}%)
                        </span>
                        <span>
                          Per-tx {formatAsset(usdcPerTxStroops, 'USDC')}
                        </span>
                      </div>
                    </div>

                    {/* Call Velocity Segmented Meter */}
                    <div className="gauge-item">
                      <div className="gauge-head">
                        <span className="gauge-name">Session call velocity</span>
                        <span className="gauge-val tabular">
                          {effectiveCalls} / {maxCallsPerWindow} calls
                        </span>
                      </div>
                      <div
                        className="velocity-segments"
                        aria-label={`Session calls ${effectiveCalls} of ${maxCallsPerWindow}`}
                      >
                        {Array.from({ length: maxCallsPerWindow }).map(
                          (_, idx) => {
                            const filled = idx < effectiveCalls;
                            let state = 'empty';
                            if (filled) {
                              if (
                                effectiveFrozen ||
                                effectiveCalls >= maxCallsPerWindow
                              ) {
                                state = 'crimson';
                              } else if (effectiveCalls >= maxCallsPerWindow - 1) {
                                state = 'amber';
                              } else {
                                state = 'cyan';
                              }
                            }
                            return (
                              <span
                                key={idx}
                                className="velocity-seg"
                                data-state={state}
                              />
                            );
                          }
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Block C: Structured Monospace Execution Trace Stream */}
                <div className="rail-section">
                  <div className="rail-label-row">
                    <span className="rail-title">Execution Trace</span>
                    <span className="rail-meta">Newest first</span>
                  </div>
                  <div className="trace-list">
                    {combinedTraceRows.map((row) => (
                      <div className="trace-row" key={row.id}>
                        <span className="trace-ledger tabular">
                          {row.ledgerLabel}
                        </span>
                        <span className="trace-action" title={row.action}>
                          {row.action}
                        </span>
                        <span
                          className={`trace-code ${
                            row.allowed ? 'trace-code-ok' : 'trace-code-err'
                          }`}
                        >
                          #{row.errorCode}
                        </span>
                        <span className="trace-outcome tabular">
                          {row.outcomeLabel}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </aside>
            </section>

            {/* Below-the-Fold: Scoped Session Policy + 3-State Timelock Queue */}
            <section className="telemetry-sheet">
              <div className="two-col-sheet">
                <div className="sheet-pane">
                  <h2>Scoped x402_bot session policy</h2>
                  {activeSession ? (
                    <div>
                      {(activeSession.revoked || isSessionExpired) && (
                        <div className="session-alert status-err">
                          {activeSession.revoked
                            ? 'Session key has been permanently revoked on-chain (OrbitError #11).'
                            : `Session TTL expired at ledger #${activeSession.expiresLedger.toLocaleString()} (${overdueSessionLedgers.toLocaleString()} ledgers behind head). Calls revert with OrbitError #14 until Cold Owner rotates TTL.`}
                        </div>
                      )}

                      <div className="kv-list">
                        <div className="kv-row">
                          <span className="kv-key">Agent session label</span>
                          <span className="mono">
                            {activeSession.label} (
                            {shortAddr(activeSession.sessionIdHex, 8)})
                          </span>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">Session TTL status</span>
                          <span className="kv-inline-group tabular">
                            {activeSession.revoked ? (
                              <span className="status-pill status-err">
                                Revoked
                              </span>
                            ) : isSessionExpired ? (
                              <span className="status-pill status-err">
                                Expired
                              </span>
                            ) : (
                              <span className="status-pill status-ok">
                                Active
                              </span>
                            )}
                            <span>
                              {isSessionExpired
                                ? `Ledger #${activeSession.expiresLedger.toLocaleString()} (${overdueSessionLedgers.toLocaleString()} ledgers overdue)`
                                : `Ledger #${activeSession.expiresLedger.toLocaleString()} (${remainingSessionLedgers.toLocaleString()} ledgers, ~${formatApproxDays(remainingSessionLedgers)} days remaining)`}
                            </span>
                          </span>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">Call velocity window</span>
                          <span className="mono tabular">
                            {activeSession.callsInWindow} /{' '}
                            {activeSession.maxCallsPerWindow} calls (
                            {activeSession.windowLedgers} ledgers)
                          </span>
                        </div>
                      </div>

                      {activeSession.tokenCaps.length > 0 && (
                        <div className="token-caps-list">
                          {activeSession.tokenCaps.map((cap) => {
                            const sym = resolveTokenSymbol(
                              cap.token,
                              DEFAULT_SAC_TOKEN_ID,
                              effectiveUsdcSacId
                            );
                            const pct =
                              cap.window_budget > 0n
                                ? Math.min(
                                    100,
                                    Number(
                                      (cap.spent_in_window * 100n) /
                                        cap.window_budget
                                    )
                                  )
                                : 0;
                            const tickPct =
                              cap.window_budget > 0n
                                ? Math.min(
                                    100,
                                    Number(
                                      (cap.timelock_threshold * 100n) /
                                        cap.window_budget
                                    )
                                  )
                                : 50;
                            return (
                              <div className="token-cap-item" key={cap.token}>
                                <div className="token-cap-head">
                                  <span className="token-cap-title">
                                    <span>{sym} rolling cap</span>
                                    <span className="mono token-cap-addr">
                                      {shortAddr(cap.token, 5)}
                                    </span>
                                  </span>
                                  <span className="mono tabular">
                                    {formatAsset(cap.spent_in_window, sym)} /{' '}
                                    {formatAsset(cap.window_budget, sym)}
                                  </span>
                                </div>
                                <div className="gauge-track">
                                  <div
                                    className={gaugeFillClass(pct, false)}
                                    style={{ width: `${pct}%` }}
                                  />
                                  <span
                                    className="gauge-tick"
                                    style={{ left: `${tickPct}%` }}
                                  />
                                </div>
                                <div className="token-cap-meta tabular">
                                  Per-tx cap: {formatAsset(cap.max_per_tx, sym)}{' '}
                                  | Timelock gate:{' '}
                                  {formatAsset(cap.timelock_threshold, sym)} |
                                  Total spent:{' '}
                                  {formatAsset(cap.total_spent, sym)}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}

                      <div className="kv-list">
                        <div className="kv-row">
                          <span className="kv-key">Allowlisted x402 target</span>
                          <span className="mono">
                            {activeSession.allowedTargets
                              .map(
                                (t) =>
                                  `${shortAddr(t.contract, 6)}::${t.fn_name}`
                              )
                              .join(', ')}
                          </span>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">Allowlisted recipient</span>
                          <span className="mono">
                            {activeSession.allowedRecipients
                              .map((r) => shortAddr(r, 8))
                              .join(', ')}
                          </span>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <p className="section-lead">
                      Syncing active session policy from Testnet contract
                      storage...
                    </p>
                  )}
                </div>

                <div className="sheet-pane">
                  <h2>Separation of powers & 3-state timelock queue</h2>
                  <div className="kv-list">
                    <div className="kv-row">
                      <span className="kv-key">Cold Owner Ed25519</span>
                      <span className="mono">
                        {liveData ? shortAddr(liveData.ownerHex, 8) : '...'}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Passkey secp256r1 co-owner</span>
                      <span className="kv-inline-group">
                        {passkeyHex ? (
                          <>
                            <span className="status-pill status-ok">
                              Registered (P-256)
                            </span>
                            <span className="mono">
                              {shortAddr(passkeyHex, 6)}
                            </span>
                          </>
                        ) : (
                          'Supported via CAP-0051 secp256r1_verify'
                        )}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">
                        Tighten-only Guardian circuit
                      </span>
                      <span className="mono">
                        {liveData ? shortAddr(liveData.guardian, 8) : '...'}
                      </span>
                    </div>
                  </div>

                  <div style={{ marginTop: '1.1rem' }}>
                    {liveData && liveData.timelocks.length > 0 ? (
                      <>
                        <div className="state-summary-row tabular">
                          <span>Queued: {timelockStateCounts.Queued}</span>
                          <span>Executed: {timelockStateCounts.Executed}</span>
                          <span>Cancelled: {timelockStateCounts.Cancelled}</span>
                        </div>
                        <div className="data-table-wrap">
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>ID</th>
                                <th>Amount</th>
                                <th>Unlock ledger</th>
                                <th>State</th>
                              </tr>
                            </thead>
                            <tbody>
                              {liveData.timelocks.map((tl) => {
                                const sym = resolveTokenSymbol(
                                  tl.token,
                                  DEFAULT_SAC_TOKEN_ID,
                                  effectiveUsdcSacId
                                );
                                return (
                                  <tr key={tl.id}>
                                    <td className="mono tabular">#{tl.id}</td>
                                    <td className="mono tabular">
                                      {formatAsset(tl.amountStroops, sym)}
                                    </td>
                                    <td className="mono tabular">
                                      #{tl.etaLedger}
                                    </td>
                                    <td>
                                      <span
                                        className={`status-pill ${
                                          tl.status === 'Executed'
                                            ? 'status-ok'
                                            : tl.status === 'Cancelled'
                                              ? 'status-err'
                                              : 'status-warn'
                                        }`}
                                      >
                                        {tl.status}
                                      </span>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </>
                    ) : (
                      <p className="section-lead">
                        Syncing 3-state timelock proposals from Stellar Testnet...
                      </p>
                    )}
                  </div>
                </div>
              </div>
            </section>

            {/* Bounded 32-Slot On-Chain Audit Ring Buffer */}
            <section className="section-block">
              <h2>Bounded 32-slot on-chain audit ring buffer</h2>
              <div className="data-table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Ledger</th>
                      <th>Action</th>
                      <th>Signer key</th>
                      <th>Target</th>
                      <th>Outflow</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(liveData?.auditFeed || []).map((item) => (
                      <tr key={item.seq}>
                        <td className="mono tabular">#{item.seq}</td>
                        <td className="mono tabular">{item.ledger}</td>
                        <td className="mono">{item.action}</td>
                        <td className="mono">{shortAddr(item.actorHex, 6)}</td>
                        <td className="mono">
                          {item.target ? shortAddr(item.target, 6) : 'self'}
                        </td>
                        <td className="mono tabular">
                          {item.amountStroops > 0n
                            ? formatAsset(
                                item.amountStroops,
                                item.target &&
                                  effectiveUsdcSacId &&
                                  item.target === effectiveUsdcSacId
                                  ? 'USDC'
                                  : 'XLM'
                              )
                            : '0.00 XLM'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {activeTab === 'attack_lab' && (
          <>
            <section className="lab-grid">
              <div
                className="scenario-list"
                role="radiogroup"
                aria-label="Soroban authorization tree scenarios"
              >
                {ATTACK_SCENARIOS.map((sc) => {
                  const active = sc.id === selectedScenario.id;
                  return (
                    <label
                      key={sc.id}
                      className="scenario-radio"
                      data-active={active}
                    >
                      <div>
                        <input
                          type="radio"
                          name="attack_scenario"
                          checked={active}
                          onChange={() => {
                            setSelectedScenarioId(sc.id);
                            setLivePreflight({ loading: false });
                          }}
                        />
                        <span className="scenario-title">{sc.title}</span>
                      </div>
                      <p className="scenario-desc">{sc.summary}</p>
                    </label>
                  );
                })}
              </div>

              <div className="lab-inspector">
                <h2>Authorization tree evaluation</h2>

                <div className="slider-group">
                  <div className="slider-field">
                    <label htmlFor="spend-range">
                      <span>Prior window spend</span>
                      <span className="mono tabular">
                        {priorWindowSpendXlm.toFixed(1)} /{' '}
                        {windowBudgetXlm.toFixed(1)} XLM
                      </span>
                    </label>
                    <input
                      id="spend-range"
                      type="range"
                      min={0}
                      max={Math.max(5, Math.ceil(windowBudgetXlm))}
                      step={0.5}
                      value={priorWindowSpendXlm}
                      onChange={(e) =>
                        setPriorWindowSpendXlm(parseFloat(e.target.value))
                      }
                    />
                  </div>

                  <div className="slider-field">
                    <label htmlFor="ledger-range">
                      <span>Ledger offset</span>
                      <span className="mono tabular">
                        +{ledgerAdvanceOffset} ledgers
                      </span>
                    </label>
                    <input
                      id="ledger-range"
                      type="range"
                      min={0}
                      max={8500}
                      step={50}
                      value={ledgerAdvanceOffset}
                      onChange={(e) =>
                        setLedgerAdvanceOffset(parseInt(e.target.value, 10))
                      }
                    />
                  </div>
                </div>

                <label className="freeze-checkbox">
                  <input
                    type="checkbox"
                    checked={simulatedFrozen}
                    onChange={(e) => setSimulatedFrozen(e.target.checked)}
                  />
                  <span>Simulate active Guardian circuit-breaker freeze</span>
                </label>

                <div
                  className={`verdict-banner ${
                    localVerdict.allowed ? 'status-ok' : 'status-err'
                  }`}
                >
                  <strong>
                    {localVerdict.allowed
                      ? 'ALLOWED by __check_auth'
                      : `BLOCKED: Error(Contract, #${localVerdict.errorCode}) ${verdictInfo.codeName}`}
                  </strong>
                  <div style={{ marginTop: '0.3rem' }}>
                    {verdictInfo.explanation}
                  </div>
                  <div className="verdict-meta tabular">
                    Tx cumulative outflow:{' '}
                    {formatXlm(localVerdict.cumulativeOutflowStroops)} |
                    Projected window spend:{' '}
                    {formatXlm(localVerdict.projectedWindowSpentStroops)}
                  </div>
                </div>

                <pre className="ast-box">
                  {JSON.stringify(
                    contextNodes.map((n) => ({
                      contract: shortAddr(n.contract, 8),
                      fn_name: n.fnName,
                      ...(n.from
                        ? {
                            from: shortAddr(n.from, 6),
                            to: shortAddr(n.to || '', 6),
                            amount: `${Number(n.amountStroops || 0n) / 1e7} XLM`,
                          }
                        : {}),
                    })),
                    null,
                    2
                  )}
                </pre>

                <div>
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={handleRunTestnetPreflight}
                    disabled={livePreflight.loading}
                  >
                    {livePreflight.loading
                      ? 'Simulating on Stellar Testnet...'
                      : 'Verify preflight against deployed Testnet contract'}
                  </button>

                  {livePreflight.result && (
                    <div
                      className={`verdict-banner ${
                        livePreflight.result.allowed
                          ? 'status-ok'
                          : 'status-err'
                      }`}
                      style={{ marginTop: '0.75rem' }}
                    >
                      Live Testnet RPC simulate_session_check at ledger #
                      {livePreflight.result.currentLedger}:{' '}
                      <strong>
                        {livePreflight.result.allowed
                          ? 'ALLOWED (#0)'
                          : `BLOCKED Error(Contract, #${livePreflight.result.errorCode})`}
                      </strong>
                    </div>
                  )}
                  {livePreflight.error && (
                    <div
                      className="verdict-banner status-err"
                      style={{ marginTop: '0.75rem' }}
                    >
                      RPC error: {livePreflight.error}
                    </div>
                  )}
                </div>
              </div>
            </section>

            <IntegrationComposer
              orbitAccountId={DEFAULT_ORBIT_ACCOUNT_ID}
              x402MerchantId={DEFAULT_X402_MERCHANT_ID}
              xlmSacId={DEFAULT_SAC_TOKEN_ID}
              usdcSacId={effectiveUsdcSacId}
              merchantRecipient={merchantRecipient}
              sessionIdHex={
                activeSession?.sessionIdHex ||
                report?.actors?.agentSessionPubkeyHex ||
                'a25ee6b2540a85f71ac58225860de59a93f4b164561057f8f7462e22898b443c'
              }
              latestLedger={baseLedger}
            />
          </>
        )}

        {activeTab === 'proofs' && (
          <>
            {inspectedReceipt && (
              <section
                ref={receiptSectionRef}
                className="receipt-strip"
                aria-label="Verified on-chain proof receipt"
              >
                {inspectedReceipt.matched ? (
                  <>
                    <div className="receipt-top-row">
                      <div className="receipt-title-group">
                        <span className="status-pill status-ok">
                          Verified On-Chain Receipt
                        </span>
                        <span className="receipt-op mono">
                          {inspectedReceipt.key}
                        </span>
                        {inspectedReceipt.tx.description && (
                          <span className="receipt-desc">
                            {inspectedReceipt.tx.description}
                          </span>
                        )}
                      </div>
                      <div className="receipt-actions">
                        <a
                          className="cmd-btn cmd-btn-accent receipt-action-link"
                          href={inspectedReceipt.tx.explorerUrl}
                          target="_blank"
                          rel="noreferrer"
                        >
                          Stellar Expert
                        </a>
                        <button
                          type="button"
                          className="cmd-btn"
                          onClick={() =>
                            copyCliText(
                              'receipt-url',
                              `${PUBLIC_CONSOLE_BASE_URL}?tab=proofs&tx=${inspectedReceipt.tx.txHash}`
                            )
                          }
                        >
                          {copiedKey === 'receipt-url'
                            ? 'Copied Proof URL'
                            : 'Copy Proof URL'}
                        </button>
                        <button
                          type="button"
                          className="cmd-btn cmd-btn-ghost"
                          onClick={() =>
                            txLedgerSectionRef.current?.scrollIntoView({
                              behavior: 'smooth',
                              block: 'start',
                            })
                          }
                        >
                          TX Ledger
                        </button>
                        <button
                          type="button"
                          className="cmd-btn cmd-btn-ghost"
                          onClick={handleDismissReceipt}
                          aria-label="Close receipt inspector"
                        >
                          Close
                        </button>
                      </div>
                    </div>

                    <div className="receipt-meta-grid">
                      <div className="receipt-meta-item">
                        <span className="receipt-meta-label">Auth Mode</span>
                        <span className="status-pill receipt-auth-pill">
                          {formatAuthMode(inspectedReceipt.tx.authType)}
                        </span>
                      </div>
                      <div className="receipt-meta-item">
                        <span className="receipt-meta-label">Ledger</span>
                        <span className="mono tabular receipt-meta-val">
                          #{inspectedReceipt.tx.ledger.toLocaleString()}
                        </span>
                      </div>
                      <div className="receipt-meta-item">
                        <span className="receipt-meta-label">
                          Finality Latency
                        </span>
                        <span className="mono tabular receipt-meta-val">
                          {(() => {
                            const ms =
                              inspectedReceipt.tx.latencyMs ??
                              inspectedReceipt.tx.finalityMs ??
                              inspectedReceipt.tx.elapsedMs;
                            return ms !== undefined
                              ? `${formatLatencySec(ms)} (${Math.round(ms).toLocaleString()} ms)`
                              : 'Confirmed';
                          })()}
                        </span>
                      </div>
                      <div className="receipt-meta-item receipt-hash-cell">
                        <span className="receipt-meta-label">TX Hash</span>
                        <a
                          className="mono ext-link receipt-hash-val"
                          href={inspectedReceipt.tx.explorerUrl}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {inspectedReceipt.tx.txHash}
                        </a>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="receipt-top-row">
                    <div className="receipt-title-group">
                      <span className="status-pill status-warn">
                        {inspectedReceipt.loading
                          ? 'Loading Proof Ledger'
                          : 'External Testnet TX'}
                      </span>
                      <span className="mono receipt-hash-val">
                        {inspectedReceipt.hash}
                      </span>
                    </div>
                    <div className="receipt-actions">
                      <a
                        className="cmd-btn cmd-btn-accent receipt-action-link"
                        href={`https://stellar.expert/explorer/testnet/tx/${inspectedReceipt.hash}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open Stellar Expert
                      </a>
                      <button
                        type="button"
                        className="cmd-btn cmd-btn-ghost"
                        onClick={handleDismissReceipt}
                      >
                        Close
                      </button>
                    </div>
                  </div>
                )}
              </section>
            )}

            {report?.latencyStats && (
              <section
                className="telemetry-sheet"
                style={{ marginTop: inspectedReceipt ? '1rem' : 0 }}
              >
                <div className="metric-strip">
                  <div className="metric-cell">
                    <div className="metric-label">Confirmed TXs</div>
                    <div className="metric-value">
                      {report.latencyStats.count} TXs
                    </div>
                    <div className="metric-note">
                      Settled on Stellar Testnet
                    </div>
                  </div>

                  <div className="metric-cell">
                    <div className="metric-label">Median finality</div>
                    <div className="metric-value">
                      {formatLatencySec(report.latencyStats.medianMs)}
                    </div>
                    <div className="metric-note tabular">
                      Min {formatLatencySec(report.latencyStats.minMs)} / Max{' '}
                      {formatLatencySec(report.latencyStats.maxMs)} (
                      {Math.round(
                        report.latencyStats.medianMs
                      ).toLocaleString()}{' '}
                      ms)
                    </div>
                  </div>

                  <div className="metric-cell">
                    <div className="metric-label">Blocked exploits</div>
                    <div className="metric-value">
                      {Object.keys(report.blockedAttacks || {}).length} blocked
                    </div>
                    <div className="metric-note">
                      Rejected inside __check_auth
                    </div>
                  </div>

                  <div className="metric-cell">
                    <div className="metric-label">Unauthorized loss</div>
                    <div className="metric-value">
                      {report.finalVerification?.unauthorizedLossStroops ?? '0'}{' '}
                      stroops
                    </div>
                    <div className="metric-note">
                      Exact SAC balance delta verified
                    </div>
                  </div>
                </div>
              </section>
            )}

            <HeadToHeadBench />

            <section className="section-block">
              <h2>Deployed Stellar Testnet contract identifiers</h2>
              <div className="kv-list">
                <div className="kv-row">
                  <span className="kv-key">OrbitAccount (__check_auth)</span>
                  <a
                    className="mono ext-link"
                    href={`https://stellar.expert/explorer/testnet/contract/${DEFAULT_ORBIT_ACCOUNT_ID}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {DEFAULT_ORBIT_ACCOUNT_ID}
                  </a>
                </div>
                <div className="kv-row">
                  <span className="kv-key">X402MerchantDemo settlement</span>
                  <a
                    className="mono ext-link"
                    href={`https://stellar.expert/explorer/testnet/contract/${DEFAULT_X402_MERCHANT_ID}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {DEFAULT_X402_MERCHANT_ID}
                  </a>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Native XLM SAC token</span>
                  <a
                    className="mono ext-link"
                    href={`https://stellar.expert/explorer/testnet/contract/${DEFAULT_SAC_TOKEN_ID}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {DEFAULT_SAC_TOKEN_ID}
                  </a>
                </div>
                {effectiveUsdcSacId && (
                  <div className="kv-row">
                    <span className="kv-key">USDC SAC token</span>
                    <a
                      className="mono ext-link"
                      href={`https://stellar.expert/explorer/testnet/contract/${effectiveUsdcSacId}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {effectiveUsdcSacId}
                    </a>
                  </div>
                )}
              </div>
            </section>

            <section ref={txLedgerSectionRef} className="section-block">
              <div className="section-head-row">
                <h2>Confirmed Testnet transactions & blocked attack proofs</h2>
                {inspectedReceipt?.matched && (
                  <span className="mono receipt-inline-tag">
                    Active receipt: {inspectedReceipt.key} (#
                    {inspectedReceipt.tx.ledger})
                  </span>
                )}
              </div>
              {report?.allowedTransactions ? (
                <div className="data-table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Operation</th>
                        <th>Ledger</th>
                        <th>On-chain verdict</th>
                        <th>Transaction hash / RPC rejection</th>
                        <th>Receipt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(report.allowedTransactions).map(
                        ([key, tx]) => {
                          const latencyMs =
                            tx.latencyMs ?? tx.finalityMs ?? tx.elapsedMs;
                          const isInspected =
                            inspectedTxHash?.toLowerCase() ===
                            tx.txHash.toLowerCase();
                          return (
                            <tr
                              key={key}
                              data-inspected={isInspected || undefined}
                            >
                              <td className="mono">{key}</td>
                              <td className="mono tabular">
                                #{tx.ledger}
                                {latencyMs !== undefined
                                  ? ` (${formatLatencySec(latencyMs)})`
                                  : ''}
                              </td>
                              <td>
                                <span className="status-pill status-ok">
                                  Confirmed
                                </span>
                              </td>
                              <td>
                                <a
                                  className="mono ext-link"
                                  href={tx.explorerUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  {tx.txHash}
                                </a>
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className={`receipt-row-btn ${
                                    isInspected ? 'receipt-row-btn-active' : ''
                                  }`}
                                  onClick={() => handleInspectReceipt(tx.txHash)}
                                >
                                  {isInspected
                                    ? 'Inspecting'
                                    : 'Inspect receipt'}
                                </button>
                              </td>
                            </tr>
                          );
                        }
                      )}
                      {Object.entries(report.blockedAttacks || {}).map(
                        ([key, atk]) => (
                          <tr key={key}>
                            <td className="mono">{key}</td>
                            <td className="mono tabular">#{atk.ledger}</td>
                            <td>
                              <span className="status-pill status-err">
                                Blocked #{atk.expectedErrorCode}
                              </span>
                            </td>
                            <td className="mono">
                              {
                                ORBIT_ERROR_LABELS[atk.expectedErrorCode]
                                  ?.codeName
                              }{' '}
                              (0 stroops lost)
                            </td>
                            <td className="mono receipt-row-muted">
                              Pre-auth reject
                            </td>
                          </tr>
                        )
                      )}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="section-lead">
                  Run ./scripts/run_demo.sh or cd agent-demo && npm run
                  testnet:verify to populate live scenario hashes.
                </p>
              )}
            </section>

            {liveData && liveData.timelocks.length > 0 && (
              <section className="section-block">
                <h2>3-state timelock lifecycle (live Testnet state)</h2>
                <div className="state-summary-row tabular">
                  <span>Queued: {timelockStateCounts.Queued}</span>
                  <span>Executed: {timelockStateCounts.Executed}</span>
                  <span>Cancelled: {timelockStateCounts.Cancelled}</span>
                </div>
                <div className="data-table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Asset & amount</th>
                        <th>Recipient</th>
                        <th>Created / Unlock</th>
                        <th>Memo</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {liveData.timelocks.map((tl) => {
                        const sym = resolveTokenSymbol(
                          tl.token,
                          DEFAULT_SAC_TOKEN_ID,
                          effectiveUsdcSacId
                        );
                        return (
                          <tr key={tl.id}>
                            <td className="mono tabular">#{tl.id}</td>
                            <td className="mono tabular">
                              {formatAsset(tl.amountStroops, sym)}
                            </td>
                            <td className="mono">{shortAddr(tl.to, 6)}</td>
                            <td className="mono tabular">
                              #{tl.createdLedger} / #{tl.etaLedger}
                            </td>
                            <td className="mono">{tl.memo || 'none'}</td>
                            <td>
                              <span
                                className={`status-pill ${
                                  tl.status === 'Executed'
                                    ? 'status-ok'
                                    : tl.status === 'Cancelled'
                                      ? 'status-err'
                                      : 'status-warn'
                                }`}
                              >
                                {tl.status}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            <section className="section-block">
              <h2>Security threat model & known boundaries</h2>
              <p className="section-lead">
                OrbitGuard narrows the blast radius of a compromised AI agent
                hot key using deterministic Soroban __check_auth rules. Controls
                below separate what is cryptographically enforced on-chain from
                risks that remain explicitly outside contract scope.
              </p>
              <div className="data-table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Threat vector / boundary</th>
                      <th>Enforcement posture</th>
                      <th>On-chain guarantee or explicit boundary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {THREAT_MODEL_ROWS.map((row) => (
                      <tr key={row.vector}>
                        <td className="threat-name">{row.vector}</td>
                        <td>
                          <span
                            className={`status-pill ${
                              row.enforced ? 'status-ok' : 'status-warn'
                            }`}
                          >
                            {row.enforced
                              ? 'Enforced on-chain'
                              : 'Explicitly out of scope'}
                          </span>
                        </td>
                        <td className="threat-detail">{row.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="section-block">
              <h2>Independent judge verification (zero secrets)</h2>
              <p className="section-lead">
                Re-verify all published Testnet hashes, balance invariants, and
                live OrbitAccount state directly against public Soroban RPC with
                no private keys required.
              </p>
              <div className="cli-stack">
                <div>
                  <div className="cli-head">
                    <div className="cli-label">
                      Re-verify published Testnet transaction proofs and
                      invariants
                    </div>
                    <button
                      type="button"
                      className="copy-btn"
                      onClick={() => copyCliText('verify', verifyScriptCmd)}
                    >
                      {copiedKey === 'verify' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="cli-box">{verifyScriptCmd}</pre>
                </div>
                <div>
                  <div className="cli-head">
                    <div className="cli-label">
                      Inspect live contract snapshot via Stellar CLI
                    </div>
                    <button
                      type="button"
                      className="copy-btn"
                      onClick={() => copyCliText('snapshot', snapshotCliCmd)}
                    >
                      {copiedKey === 'snapshot' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="cli-box">{snapshotCliCmd}</pre>
                </div>
              </div>
            </section>
          </>
        )}

        {activeTab === 'demo' && (
          <section className="studio-theater">
            <h2>90-second technical walkthrough</h2>
            <p className="section-lead">
              End-to-end demonstration of Soroban __check_auth policy
              enforcement, live Stellar Testnet SAC custody, multi-hop x402
              settlements, and zero-loss attack rejection.
            </p>
            <video
              controls
              preload="metadata"
              playsInline
              poster={`${import.meta.env.BASE_URL}orbitguard-poster.png?v=5`}
              className="studio-video"
            >
              <source
                src={`${import.meta.env.BASE_URL}orbitguard-demo.mp4?v=5`}
                type="video/mp4"
              />
              <track
                kind="subtitles"
                srcLang="en"
                label="English"
                src={`${import.meta.env.BASE_URL}orbitguard-demo.vtt?v=5`}
              />
              Your browser does not support embedded MP4 playback.
            </video>

            <div className="studio-meta-bar">
              <span>
                Standalone theater:{' '}
                <a
                  className="ext-link"
                  href={`${import.meta.env.BASE_URL}demo.html`}
                  target="_blank"
                  rel="noreferrer"
                >
                  demo.html
                </a>
              </span>
              <span>
                OrbitAccount:{' '}
                <a
                  className="mono ext-link"
                  href={`https://stellar.expert/explorer/testnet/contract/${DEFAULT_ORBIT_ACCOUNT_ID}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {shortAddr(DEFAULT_ORBIT_ACCOUNT_ID, 8)}
                </a>
              </span>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
