export declare const LEDGERS_PER_DAY: number;
export declare const STROOPS_PER_UNIT: bigint;

export interface TestnetDefaults {
  readonly network: string;
  readonly rpcUrl: string;
  readonly horizonUrl: string;
  readonly networkPassphrase: string;
  readonly orbitAccountId: string;
  readonly x402MerchantId: string;
  readonly xlmSacId: string;
  readonly usdcSacId: string;
  readonly defaultMerchantTreasury: string;
  readonly defaultSessionPublicKeyHex: string;
  readonly explorerBaseUrl: string;
}

export declare const TESTNET_DEFAULTS: TestnetDefaults;

export interface OrbitErrorInfo {
  code: number;
  name: string;
  category: string;
  explanation: string;
}

export declare const ORBIT_ERROR_CATALOG: Readonly<Record<number, OrbitErrorInfo>>;

export declare function decodeOrbitError(code: number): OrbitErrorInfo;
export declare function formatStroops(stroops: bigint | number | string): string;
export declare function unitsToStroops(units: bigint | number | string): bigint;

export interface OrbitGuardClientOptions {
  network?: string;
  rpcUrl?: string;
  horizonUrl?: string;
  networkPassphrase?: string;
  orbitAccountId?: string;
  x402MerchantId?: string;
  xlmSacId?: string;
  usdcSacId?: string;
  defaultMerchantTreasury?: string;
  defaultSessionPublicKeyHex?: string;
  explorerBaseUrl?: string;
  maxRetries?: number;
  timeoutMs?: number;
}

export interface TokenCapStatus {
  symbol: string;
  contractId: string;
  maxPerTxStroops: string;
  maxPerTx: string;
  timelockThresholdStroops: string;
  timelockThreshold: string;
  windowBudgetStroops: string;
  windowBudget: string;
  spentInWindowStroops: string;
  spentInWindow: string;
  totalSpentStroops: string;
  totalSpent: string;
  tokenWindowStart: number;
}

export interface SessionStatus {
  label: string;
  sessionPublicKeyHex: string;
  revoked: boolean;
  active: boolean;
  expiresLedger: number;
  remainingTtlLedgers: number;
  remainingTtlDaysApprox: number;
  windowLedgers: number;
  windowStartLedger: number;
  callsInWindow: number;
  maxCallsPerWindow: number;
  enforceRecipientAllowlist: boolean;
  allowedRecipients: string[];
  allowedTargets: Array<{ contract: string; fnName: string }>;
  tokenCaps: Record<string, TokenCapStatus>;
  tokenCapsList: TokenCapStatus[];
}

export interface VaultStatus {
  network: string;
  rpcUrl: string;
  currentLedger: number;
  snapshotLedger: number;
  contracts: {
    orbitAccountId: string;
    x402MerchantId: string;
    xlmSacId: string;
    usdcSacId: string;
  };
  custody: {
    xlm: {
      symbol: 'XLM';
      contractId: string;
      balanceStroops: string;
      balanceFormatted: string;
      balance: number;
    };
    usdc: {
      symbol: 'USDC';
      contractId: string;
      balanceStroops: string;
      balanceFormatted: string;
      balance: number;
    };
  };
  frozen: boolean;
  passkeyRegistered: boolean;
  security: {
    frozen: boolean;
    passkeyRegistered: boolean;
    ownerEd25519Hex: string;
    ownerPasskeyHex: string | null;
    guardian: string;
    minTimelockDelayLedgers: number;
    maxSessionTtlLedgers: number;
    totalAllowedTxs: number;
    totalQueuedTimelocks: number;
  };
  sessions: SessionStatus[];
  x402BotSession: SessionStatus | null;
  timelocks: {
    total: number;
    queued: number;
    executed: number;
    cancelled: number;
    items: Array<{
      id: number;
      token: string;
      asset: string;
      to: string;
      amountStroops: string;
      amountFormatted: string;
      createdLedger: number;
      etaLedger: number;
      memo: string;
      status: string;
    }>;
  };
  auditRing: {
    count: number;
    totalAllowedTxs: number;
    recent: Array<{
      seq: number;
      ledger: number;
      timestamp: number;
      action: string;
      actorHex: string;
      target: string | null;
      amountStroops: string;
      detailCode: number;
    }>;
  };
  explorerUrl: string;
}

export interface SimulateGuardContextInput {
  asset?: 'XLM' | 'USDC' | string;
  contract?: string;
  targetContract?: string;
  fnName?: string;
  from?: string;
  recipient?: string;
  to?: string;
  amountStroops?: string | number | bigint;
  expirationLedger?: number;
}

export interface SimulateGuardParams {
  asset?: 'XLM' | 'USDC' | string;
  targetContract?: string;
  fnName?: string;
  recipient?: string;
  amountStroops?: string | number | bigint;
  sessionPublicKeyHex?: string;
  contexts?: SimulateGuardContextInput[];
}

export interface SimulateGuardResult {
  allowed: boolean;
  verdict: string;
  code: number;
  errorCode: number;
  errorName: string;
  category: string;
  explanation: string;
  currentLedger: number;
  activeWindowStart: number;
  projectedCallsInWindow: number;
  orbitAccountId: string;
  sessionPublicKeyHex: string;
  evaluatedContexts: Array<{
    contract: string;
    fnName: string;
    from?: string;
    recipient?: string;
    amountStroops?: string;
  }>;
}

export interface TxReceiptResult {
  txHash: string;
  status: string;
  confirmed: boolean;
  ledger: number | null;
  createdAt: number | string | null;
  latestLedger: number | null;
  oldestLedger: number | null;
  applicationOrder: number | null;
  feeBump: boolean;
  source: 'soroban-rpc' | 'horizon-testnet';
  rpcUrl: string;
  explorerUrl: string;
}

export interface GeneratePolicyParams {
  xlmPerTx?: number;
  xlmWindow?: number;
  usdcPerTx?: number;
  usdcWindow?: number;
  xlmTimelock?: number;
  usdcTimelock?: number;
  ttlDays?: number;
  maxCalls?: number;
  windowLedgers?: number;
  sessionLabel?: string;
  sessionPublicKeyHex?: string;
  merchantTreasury?: string;
  currentLedger?: number;
}

export interface GeneratedPolicySnippets {
  network: string;
  orbitAccountId: string;
  policySummary: Record<string, unknown>;
  warnings: string[];
  claudeDesktopConfig: Record<string, unknown>;
  claudeDesktopConfigJson: string;
  typescriptSnippet: string;
  stellarCliCommand: string;
  sessionPolicyJson: Record<string, unknown>;
}

export declare class OrbitGuardClient {
  constructor(options?: OrbitGuardClientOptions);
  getVaultStatus(): Promise<VaultStatus>;
  simulateGuard(params?: SimulateGuardParams): Promise<SimulateGuardResult>;
  verifyTxReceipt(txHash: string): Promise<TxReceiptResult>;
  generatePolicySnippet(params?: GeneratePolicyParams): GeneratedPolicySnippets;
}
