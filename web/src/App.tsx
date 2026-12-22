import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ATTACK_SCENARIOS,
  ORBIT_ERROR_LABELS,
  evaluateLocalMirror,
} from './lib/attackLab';
import {
  DEFAULT_ORBIT_ACCOUNT_ID,
  DEFAULT_RPC_URL,
  DEFAULT_SAC_TOKEN_ID,
  DEFAULT_USDC_SAC_TOKEN_ID,
  DEFAULT_X402_MERCHANT_ID,
  fetchLiveOrbitState,
  runLiveTestnetPreflight,
  type LiveDashboardData,
} from './lib/sorobanRpc';

type TabKey = 'telemetry' | 'attack_lab' | 'transactions' | 'walkthrough';

const STELLAR_LEDGERS_PER_DAY = 17_280;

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
    exactAuthorizedSpendStroops?: string;
    unauthorizedLossStroops?: string;
    activeSessionsCount?: number;
    queuedTimelocksCount?: number;
    auditTrailEntries?: number;
  };
}

interface ThreatModelRow {
  vector: string;
  enforced: boolean;
  detail: string;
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

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('telemetry');
  const [liveData, setLiveData] = useState<LiveDashboardData | null>(null);
  const [loadingRpc, setLoadingRpc] = useState<boolean>(true);
  const [rpcError, setRpcError] = useState<string | null>(null);
  const [report, setReport] = useState<ScenarioReport | null>(null);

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

  // Optional Freighter browser wallet detection
  const [walletAddress, setWalletAddress] = useState<string | null>(null);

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

  const connectFreighter = async () => {
    const anyWin = window as any;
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

  const activeSession = liveData?.sessions[0] ?? null;
  const isSessionExpired = Boolean(
    liveData && activeSession && liveData.latestLedger > activeSession.expiresLedger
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
    return counts;
  }, [liveData]);
  const windowBudgetXlm =
    Number(activeSession?.primaryCap?.window_budget ?? 50_000_000n) / 1e7;
  const merchantRecipient =
    activeSession?.allowedRecipients[0] ||
    report?.actors?.merchantTreasuryAddress ||
    'GCF7RL4XHP5JPXFMRK3KQ5RMH4DLVGKWQN36G3EDUQVZLDDT25IFI7VM';
  const attackerAddr =
    report?.actors?.attackerAddress ||
    'GATTACKER77777777777777777777777777777777777777777772345';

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

  const baseLedger = liveData?.latestLedger ?? 6_279_000;
  const sessionExpiry = activeSession?.expiresLedger ?? baseLedger + 8_000;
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
        windowBudgetStroops:
          activeSession?.primaryCap?.window_budget ?? 50_000_000n,
        maxPerTxStroops: activeSession?.primaryCap?.max_per_tx ?? 30_000_000n,
        timelockThresholdStroops:
          activeSession?.primaryCap?.timelock_threshold ?? 25_000_000n,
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
    } catch (err: any) {
      setLivePreflight({
        loading: false,
        error: String(err?.message || err),
      });
    }
  };

  const verdictInfo = ORBIT_ERROR_LABELS[localVerdict.errorCode] || {
    codeName: `OrbitError(${localVerdict.errorCode})`,
    explanation: 'Rejected by OrbitAccount policy firewall.',
  };

  return (
    <div>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <a href="#top" className="brand-wordmark">
              OrbitGuard
            </a>
            <span className="brand-subtitle">
              Soroban __check_auth policy firewall for AI agents
            </span>
          </div>

          <div className="nav-controls">
            <div
              className="segmented-tabs"
              role="tablist"
              aria-label="OrbitGuard workspace views"
            >
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'telemetry'}
                onClick={() => setActiveTab('telemetry')}
              >
                Live telemetry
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
                aria-selected={activeTab === 'transactions'}
                onClick={() => setActiveTab('transactions')}
              >
                Testnet proofs
              </button>
              <button
                type="button"
                role="tab"
                className="tab-option"
                aria-selected={activeTab === 'walkthrough'}
                onClick={() => setActiveTab('walkthrough')}
              >
                Video demo
              </button>
            </div>

            <button
              type="button"
              className="primary-btn"
              onClick={
                activeTab === 'telemetry'
                  ? refreshTestnetState
                  : connectFreighter
              }
              disabled={activeTab === 'telemetry' && loadingRpc}
            >
              {activeTab === 'telemetry'
                ? loadingRpc
                  ? 'Syncing RPC...'
                  : 'Refresh Testnet RPC'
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
            <h1>
              Enforce deterministic spend boundaries on Stellar AI agent
              accounts
            </h1>
            <p>
              OrbitGuard implements Soroban CustomAccountInterface (__check_auth)
              to inspect every SAC transfer and x402 sub-invocation before a
              single stroop leaves custody.
            </p>
          </div>
          <div className="mono">
            RPC: {DEFAULT_RPC_URL}
            <br />
            Contract: {shortAddr(DEFAULT_ORBIT_ACCOUNT_ID, 8)}
          </div>
        </div>

        {rpcError && (
          <div className="section-block status-err">
            Testnet RPC connection error: {rpcError}
          </div>
        )}

        {activeTab === 'telemetry' && (
          <>
            <section className="telemetry-sheet">
              <div className="metric-strip">
                <div className="metric-cell">
                  <div className="metric-label">OrbitAccount SAC custody</div>
                  <div className="metric-value">
                    {liveData
                      ? formatXlm(liveData.treasuryBalanceStroops)
                      : 'Loading...'}
                  </div>
                  {liveData?.usdcSacId &&
                    liveData.usdcBalanceStroops !== null && (
                      <div className="metric-subvalue">
                        {formatAsset(liveData.usdcBalanceStroops, 'USDC')}
                      </div>
                    )}
                  <div className="metric-note">
                    {liveData?.usdcSacId && liveData.usdcBalanceStroops !== null
                      ? 'Live XLM + USDC SAC balances held in custody'
                      : 'Zero unauthorized outflow across adversarial runs'}
                  </div>
                </div>

                <div className="metric-cell">
                  <div className="metric-label">Firewall circuit state</div>
                  <div className="metric-value">
                    {liveData ? (
                      liveData.frozen ? (
                        <span className="status-pill status-err">
                          Frozen by Guardian
                        </span>
                      ) : (
                        <span className="status-pill status-ok">
                          Active enforcement
                        </span>
                      )
                    ) : (
                      'Syncing...'
                    )}
                  </div>
                  <div className="metric-note tabular">
                    {liveData
                      ? `${liveData.totalAllowedTxs} authorized invocations settled`
                      : 'Querying Soroban RPC'}
                  </div>
                </div>

                <div className="metric-cell">
                  <div className="metric-label">x402 merchant settlements</div>
                  <div className="metric-value">
                    {liveData
                      ? `${liveData.merchantCalls} calls (${formatXlm(liveData.merchantRevenueStroops)})`
                      : 'Loading...'}
                  </div>
                  <div className="metric-note">
                    2-hop AuthorizedInvocation verified
                  </div>
                </div>

                <div className="metric-cell">
                  <div className="metric-label">Stellar Testnet sequence</div>
                  <div className="metric-value">
                    {liveData
                      ? `#${liveData.latestLedger.toLocaleString()}`
                      : 'Loading...'}
                  </div>
                  <div className="metric-note">
                    Min timelock delay: {liveData?.minTimelockDelay ?? 20}{' '}
                    ledgers
                  </div>
                </div>
              </div>

              <div className="two-col-sheet">
                <div className="sheet-pane">
                  <h2>Scoped AI agent session key policy</h2>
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
                          <span className="tabular">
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
                            return (
                              <div className="token-cap-item" key={cap.token}>
                                <div className="token-cap-head">
                                  <span className="token-cap-title">
                                    <span>{sym} rolling cap</span>
                                    <span className="mono token-cap-addr">
                                      {shortAddr(cap.token, 5)}
                                    </span>
                                  </span>
                                  <span className="tabular">
                                    {formatAsset(cap.spent_in_window, sym)} /{' '}
                                    {formatAsset(cap.window_budget, sym)}
                                  </span>
                                </div>
                                <div className="progress-track">
                                  <div
                                    className="progress-fill"
                                    style={{ width: `${pct}%` }}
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
                    <p>
                      Syncing active session policy from Testnet contract
                      storage...
                    </p>
                  )}
                </div>

                <div className="sheet-pane">
                  <h2>Separation of powers & delayed timelocks</h2>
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
                        {liveData?.ownerPasskeyHex ? (
                          <>
                            <span className="status-pill status-ok">
                              Registered (P-256 WebAuthn)
                            </span>
                            <span className="mono">
                              {shortAddr(liveData.ownerPasskeyHex, 8)}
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
                                  <td className="tabular">#{tl.id}</td>
                                  <td className="tabular">
                                    {formatAsset(tl.amountStroops, sym)}
                                  </td>
                                  <td className="tabular">#{tl.etaLedger}</td>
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
                      </>
                    ) : (
                      <p style={{ fontSize: 'var(--text-sm)', color: 'var(--ink-muted)' }}>
                        No queued timelock proposals found on this account.
                      </p>
                    )}
                  </div>
                </div>
              </div>
            </section>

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
                        <td className="tabular">#{item.seq}</td>
                        <td className="tabular">{item.ledger}</td>
                        <td className="mono">{item.action}</td>
                        <td className="mono">{shortAddr(item.actorHex, 6)}</td>
                        <td className="mono">
                          {item.target ? shortAddr(item.target, 6) : 'self'}
                        </td>
                        <td className="tabular">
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
          <section className="lab-grid">
            <div className="scenario-list" role="radiogroup" aria-label="Soroban authorization tree scenarios">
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
                    <span className="tabular">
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
                    <span className="tabular">+{ledgerAdvanceOffset} ledgers</span>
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

              <label style={{ fontSize: 'var(--text-sm)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={simulatedFrozen}
                  onChange={(e) => setSimulatedFrozen(e.target.checked)}
                  style={{ marginRight: '0.5rem' }}
                />
                Simulate active Guardian circuit-breaker freeze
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
                <div style={{ marginTop: '0.3rem', fontSize: 'var(--text-sm)' }}>
                  {verdictInfo.explanation}
                </div>
                <div
                  className="tabular"
                  style={{ marginTop: '0.4rem', fontSize: 'var(--text-sm)' }}
                >
                  Tx cumulative outflow:{' '}
                  {formatXlm(localVerdict.cumulativeOutflowStroops)} | Projected
                  window spend:{' '}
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
                      livePreflight.result.allowed ? 'status-ok' : 'status-err'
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
        )}

        {activeTab === 'transactions' && (
          <>
            {report?.latencyStats && (
              <section className="telemetry-sheet">
                <div className="metric-strip">
                  <div className="metric-cell">
                    <div className="metric-label">Confirmed TX count</div>
                    <div className="metric-value">
                      {report.latencyStats.count}
                    </div>
                    <div className="metric-note">
                      Settled on Stellar Testnet
                    </div>
                  </div>

                  <div className="metric-cell">
                    <div className="metric-label">Median finality latency</div>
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
                      {Object.keys(report.blockedAttacks || {}).length}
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

            <section className="section-block">
              <h2>Confirmed Testnet transactions & blocked attack proofs</h2>
              {report?.allowedTransactions ? (
                <div className="data-table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Operation</th>
                        <th>Ledger</th>
                        <th>On-chain verdict</th>
                        <th>Transaction hash / RPC rejection</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(report.allowedTransactions).map(
                        ([key, tx]) => {
                          const latencyMs = tx.finalityMs ?? tx.elapsedMs;
                          return (
                            <tr key={key}>
                              <td>{key}</td>
                              <td className="tabular">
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
                            </tr>
                          );
                        }
                      )}
                      {Object.entries(report.blockedAttacks || {}).map(
                        ([key, atk]) => (
                          <tr key={key}>
                            <td>{key}</td>
                            <td className="tabular">#{atk.ledger}</td>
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
                          </tr>
                        )
                      )}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p>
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
                            <td className="tabular">#{tl.id}</td>
                            <td className="tabular">
                              {formatAsset(tl.amountStroops, sym)}
                            </td>
                            <td className="mono">{shortAddr(tl.to, 6)}</td>
                            <td className="tabular">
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
                  <div className="cli-label">
                    1. Re-verify published Testnet transaction proofs and
                    invariants
                  </div>
                  <pre className="cli-box">{`./scripts/verify_testnet_proofs.sh`}</pre>
                </div>
                <div>
                  <div className="cli-label">
                    2. Inspect live contract snapshot via Stellar CLI
                  </div>
                  <pre className="cli-box">{`stellar contract invoke \\
  --id ${DEFAULT_ORBIT_ACCOUNT_ID} \\
  --network testnet \\
  --send=no \\
  -- get_snapshot`}</pre>
                </div>
              </div>
            </section>
          </>
        )}

        {activeTab === 'walkthrough' && (
          <section className="section-block">
            <h2>90-second technical walkthrough</h2>
            <p
              style={{
                marginTop: 0,
                marginBottom: '1rem',
                fontSize: 'var(--text-body)',
                color: 'var(--ink-muted)',
                maxWidth: '65ch',
              }}
            >
              End-to-end demonstration of Soroban __check_auth policy
              enforcement, live Stellar Testnet SAC custody, multi-hop x402
              settlements, and zero-loss attack rejection.
            </p>
            <video
              controls
              preload="metadata"
              poster={`${import.meta.env.BASE_URL}orbitguard-poster.png?v=4`}
              style={{
                width: '100%',
                maxWidth: '960px',
                borderRadius: '8px',
                border: '1px solid var(--border-line)',
                backgroundColor: '#0b1220',
                display: 'block',
              }}
            >
              <source
                src={`${import.meta.env.BASE_URL}orbitguard-demo.mp4?v=4`}
                type="video/mp4"
              />
              Your browser does not support embedded MP4 playback.
            </video>
          </section>
        )}
      </main>
    </div>
  );
}
