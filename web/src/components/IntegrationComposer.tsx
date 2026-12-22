import React, { useMemo, useState } from 'react';

type ComposerMode = 'mcp' | 'sdk' | 'cli';

const STELLAR_LEDGERS_PER_DAY = 17_280;
const DEFAULT_XLM_PER_TX = 3;
const DEFAULT_XLM_WINDOW = 5;
const DEFAULT_USDC_PER_TX = 20;
const DEFAULT_USDC_WINDOW = 50;
const DEFAULT_TTL_DAYS = 30;

export interface IntegrationComposerProps {
  orbitAccountId: string;
  x402MerchantId: string;
  xlmSacId: string;
  usdcSacId: string;
  merchantRecipient: string;
  sessionIdHex: string;
  latestLedger: number;
}

function toStroops(amount: number): string {
  return Math.round(amount * 10_000_000).toString();
}

export const IntegrationComposer: React.FC<IntegrationComposerProps> = ({
  orbitAccountId,
  x402MerchantId,
  xlmSacId,
  usdcSacId,
  merchantRecipient,
  sessionIdHex,
  latestLedger,
}) => {
  const [mode, setMode] = useState<ComposerMode>('mcp');
  const [xlmPerTx, setXlmPerTx] = useState<number>(DEFAULT_XLM_PER_TX);
  const [xlmWindow, setXlmWindow] = useState<number>(DEFAULT_XLM_WINDOW);
  const [usdcPerTx, setUsdcPerTx] = useState<number>(DEFAULT_USDC_PER_TX);
  const [usdcWindow, setUsdcWindow] = useState<number>(DEFAULT_USDC_WINDOW);
  const [ttlDays, setTtlDays] = useState<number>(DEFAULT_TTL_DAYS);
  const [copied, setCopied] = useState<boolean>(false);

  const handleXlmPerTxChange = (val: number) => {
    setXlmPerTx(val);
    if (val > xlmWindow) {
      setXlmWindow(Math.min(50, Math.ceil(val)));
    }
  };

  const handleXlmWindowChange = (val: number) => {
    setXlmWindow(val);
    if (xlmPerTx > val) {
      setXlmPerTx(Math.max(1, val));
    }
  };

  const handleUsdcPerTxChange = (val: number) => {
    setUsdcPerTx(val);
    if (val > usdcWindow) {
      setUsdcWindow(Math.min(250, Math.ceil(val / 5) * 5));
    }
  };

  const handleUsdcWindowChange = (val: number) => {
    setUsdcWindow(val);
    if (usdcPerTx > val) {
      setUsdcPerTx(Math.max(5, Math.floor(val / 5) * 5));
    }
  };

  const handleResetDefaults = () => {
    setXlmPerTx(DEFAULT_XLM_PER_TX);
    setXlmWindow(DEFAULT_XLM_WINDOW);
    setUsdcPerTx(DEFAULT_USDC_PER_TX);
    setUsdcWindow(DEFAULT_USDC_WINDOW);
    setTtlDays(DEFAULT_TTL_DAYS);
  };

  const xlmTimelock = Number(
    Math.min(xlmPerTx, Number((xlmWindow * 0.5).toFixed(1))).toFixed(1)
  );
  const usdcTimelock = Math.min(
    usdcPerTx,
    Math.max(5, Math.round(usdcWindow * 0.3))
  );
  const ttlLedgers = ttlDays * STELLAR_LEDGERS_PER_DAY;
  const expiresLedger = latestLedger + ttlLedgers;

  const isDefault =
    xlmPerTx === DEFAULT_XLM_PER_TX &&
    xlmWindow === DEFAULT_XLM_WINDOW &&
    usdcPerTx === DEFAULT_USDC_PER_TX &&
    usdcWindow === DEFAULT_USDC_WINDOW &&
    ttlDays === DEFAULT_TTL_DAYS;

  const snippet = useMemo(() => {
    const resolvedUsdcId =
      usdcSacId ||
      'CDFQO2JL3I6YWA4M4Q2O5GLPUNBTKEGPHL7O5CVDKNUHPKRYU7SZ5EPR';
    const xlmPerTxStroops = toStroops(xlmPerTx);
    const xlmWindowStroops = toStroops(xlmWindow);
    const xlmTimelockStroops = toStroops(xlmTimelock);
    const usdcPerTxStroops = toStroops(usdcPerTx);
    const usdcWindowStroops = toStroops(usdcWindow);
    const usdcTimelockStroops = toStroops(usdcTimelock);

    if (mode === 'mcp') {
      return {
        label: 'claude_desktop_config.json (@orbitguard/mcp stdio server)',
        code: JSON.stringify(
          {
            mcpServers: {
              orbitguard: {
                command: 'node',
                args: ['packages/orbitguard-mcp/bin/orbitguard-mcp.mjs'],
                env: {
                  ORBITGUARD_RPC_URL: 'https://soroban-testnet.stellar.org',
                  ORBITGUARD_ACCOUNT_ID: orbitAccountId,
                  ORBITGUARD_X402_MERCHANT_ID: x402MerchantId,
                  ORBITGUARD_SESSION_PUBKEY_HEX: sessionIdHex,
                  ORBITGUARD_XLM_PER_TX_STROOPS: xlmPerTxStroops,
                  ORBITGUARD_XLM_WINDOW_STROOPS: xlmWindowStroops,
                  ORBITGUARD_USDC_PER_TX_STROOPS: usdcPerTxStroops,
                  ORBITGUARD_USDC_WINDOW_STROOPS: usdcWindowStroops,
                  ORBITGUARD_SESSION_TTL_DAYS: String(ttlDays),
                },
              },
            },
          },
          null,
          2
        ),
      };
    }

    if (mode === 'sdk') {
      const sampleSpendXlm = Math.min(1, xlmTimelock);
      const sampleSpendStroops = toStroops(sampleSpendXlm);
      return {
        label: 'orbitguard-agent.ts (@orbitguard/mcp TypeScript SDK)',
        code: `import { OrbitGuardClient } from '@orbitguard/mcp';

const client = new OrbitGuardClient({
  rpcUrl: 'https://soroban-testnet.stellar.org',
  orbitAccountId: '${orbitAccountId}',
  x402MerchantId: '${x402MerchantId}',
});

// 1. Read live Testnet SAC custody, Passkey co-owner, and rolling windows
const vault = await client.getVaultStatus();
console.log(
  'Custody:',
  vault.custody.xlm.balanceFormatted,
  '+',
  vault.custody.usdc.balanceFormatted,
  '| Frozen:',
  vault.frozen
);

// 2. Simulate Soroban __check_auth policy gate before signing agent payment
const verdict = await client.simulateGuard({
  asset: 'XLM',
  targetContract: '${x402MerchantId}',
  fnName: 'pay_for_call',
  recipient: '${merchantRecipient}',
  amountStroops: ${sampleSpendStroops}n, // ${sampleSpendXlm} XLM (<= ${xlmPerTx} XLM per-tx, ${xlmWindow} XLM window)
  sessionPublicKeyHex: '${sessionIdHex}',
});
console.log('Verdict:', verdict.verdict, verdict.errorName);

// Tuned session bounds: XLM ${xlmPerTx}/${xlmWindow} | USDC ${usdcPerTx}/${usdcWindow} | TTL ${ttlDays}d (${ttlLedgers.toLocaleString()} ledgers)`,
      };
    }

    const policyJson = JSON.stringify({
      allowed_recipients: [merchantRecipient],
      allowed_targets: [
        { contract: x402MerchantId, fn_name: 'pay_for_call' },
      ],
      calls_in_window: 0,
      enforce_recipient_allowlist: true,
      expires_ledger: expiresLedger,
      label: 'x402_bot',
      max_calls_per_window: 5,
      revoked: false,
      session_id: sessionIdHex,
      token_caps: {
        [xlmSacId]: {
          max_per_tx: xlmPerTxStroops,
          spent_in_window: '0',
          timelock_threshold: xlmTimelockStroops,
          token_window_start: 0,
          total_spent: '0',
          window_budget: xlmWindowStroops,
        },
        [resolvedUsdcId]: {
          max_per_tx: usdcPerTxStroops,
          spent_in_window: '0',
          timelock_threshold: usdcTimelockStroops,
          token_window_start: 0,
          total_spent: '0',
          window_budget: usdcWindowStroops,
        },
      },
      window_ledgers: 120,
      window_start_ledger: 0,
    });

    return {
      label: 'Stellar CLI upsert_session + zero-secret audit & HTTP 402 E2E',
      code: `# 1. Upsert tuned multi-asset session policy on live Testnet OrbitAccount
stellar contract invoke \\
  --id ${orbitAccountId} \\
  --network testnet \\
  --source-account orbit_deployer \\
  -- upsert_session \\
  --policy '${policyJson}'

# 2. Verify all 16 Testnet TX proofs & 0-loss SAC balance invariants (zero secrets)
./scripts/verify_testnet_proofs.sh

# 3. Run real HTTP 402 Payment Required E2E closed-loop demo
cd agent-demo && npm run x402:demo`,
    };
  }, [
    mode,
    orbitAccountId,
    x402MerchantId,
    xlmSacId,
    usdcSacId,
    merchantRecipient,
    sessionIdHex,
    xlmPerTx,
    xlmWindow,
    xlmTimelock,
    usdcPerTx,
    usdcWindow,
    usdcTimelock,
    ttlDays,
    ttlLedgers,
    expiresLedger,
  ]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(snippet.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section
      className="section-block composer-section"
      aria-label="Policy and MCP integration composer"
    >
      <div className="section-head-row composer-head-row">
        <div>
          <h2>Policy & MCP integration composer</h2>
          <p className="section-lead composer-lead">
            Tune per-transaction ceilings, rolling ledger budgets, and mandatory
            session TTL to generate ready-to-run MCP, TypeScript SDK, or Stellar
            CLI policy payloads bound to Testnet OrbitAccount.
          </p>
        </div>

        <div className="composer-controls-right">
          <div
            className="segmented-tabs composer-mode-tabs"
            role="tablist"
            aria-label="Generated integration format"
          >
            <button
              type="button"
              role="tab"
              className="tab-option"
              aria-selected={mode === 'mcp'}
              onClick={() => setMode('mcp')}
            >
              MCP Config
            </button>
            <button
              type="button"
              role="tab"
              className="tab-option"
              aria-selected={mode === 'sdk'}
              onClick={() => setMode('sdk')}
            >
              TypeScript SDK
            </button>
            <button
              type="button"
              role="tab"
              className="tab-option"
              aria-selected={mode === 'cli'}
              onClick={() => setMode('cli')}
            >
              Stellar CLI
            </button>
          </div>
          {!isDefault && (
            <button
              type="button"
              className="copy-btn"
              onClick={handleResetDefaults}
            >
              Reset defaults
            </button>
          )}
        </div>
      </div>

      <div className="composer-knobs">
        <div className="slider-field composer-knob">
          <label htmlFor="knob-xlm-tx">
            <span>XLM Per-TX</span>
            <span className="mono tabular composer-knob-val">
              {xlmPerTx} XLM
            </span>
          </label>
          <input
            id="knob-xlm-tx"
            type="range"
            min={1}
            max={10}
            step={0.5}
            value={xlmPerTx}
            onChange={(e) => handleXlmPerTxChange(parseFloat(e.target.value))}
          />
          <div className="composer-knob-bounds tabular">
            <span>1 XLM</span>
            <span>10 XLM</span>
          </div>
        </div>

        <div className="slider-field composer-knob">
          <label htmlFor="knob-xlm-win">
            <span>XLM Window Cap</span>
            <span className="mono tabular composer-knob-val">
              {xlmWindow} XLM
            </span>
          </label>
          <input
            id="knob-xlm-win"
            type="range"
            min={2}
            max={50}
            step={1}
            value={xlmWindow}
            onChange={(e) => handleXlmWindowChange(parseInt(e.target.value, 10))}
          />
          <div className="composer-knob-bounds tabular">
            <span>2 XLM</span>
            <span>50 XLM</span>
          </div>
        </div>

        <div className="slider-field composer-knob">
          <label htmlFor="knob-usdc-tx">
            <span>USDC Per-TX</span>
            <span className="mono tabular composer-knob-val">
              {usdcPerTx} USDC
            </span>
          </label>
          <input
            id="knob-usdc-tx"
            type="range"
            min={5}
            max={100}
            step={5}
            value={usdcPerTx}
            onChange={(e) => handleUsdcPerTxChange(parseInt(e.target.value, 10))}
          />
          <div className="composer-knob-bounds tabular">
            <span>5 USDC</span>
            <span>100 USDC</span>
          </div>
        </div>

        <div className="slider-field composer-knob">
          <label htmlFor="knob-usdc-win">
            <span>USDC Window Cap</span>
            <span className="mono tabular composer-knob-val">
              {usdcWindow} USDC
            </span>
          </label>
          <input
            id="knob-usdc-win"
            type="range"
            min={10}
            max={250}
            step={5}
            value={usdcWindow}
            onChange={(e) =>
              handleUsdcWindowChange(parseInt(e.target.value, 10))
            }
          />
          <div className="composer-knob-bounds tabular">
            <span>10 USDC</span>
            <span>250 USDC</span>
          </div>
        </div>

        <div className="slider-field composer-knob">
          <label htmlFor="knob-ttl">
            <span>Session TTL</span>
            <span className="mono tabular composer-knob-val">
              {ttlDays} days
            </span>
          </label>
          <input
            id="knob-ttl"
            type="range"
            min={7}
            max={35}
            step={1}
            value={ttlDays}
            onChange={(e) => setTtlDays(parseInt(e.target.value, 10))}
          />
          <div className="composer-knob-bounds tabular">
            <span>7d</span>
            <span>35d</span>
          </div>
        </div>
      </div>

      <div className="composer-meta-strip mono tabular">
        <span>XLM timelock gate: {xlmTimelock} XLM</span>
        <span>USDC timelock gate: {usdcTimelock} USDC</span>
        <span>
          Expiry: #{expiresLedger.toLocaleString()} (+{ttlLedgers.toLocaleString()}{' '}
          ledgers)
        </span>
        <span>Velocity: 5 calls / 120 ledgers</span>
      </div>

      <div className="composer-output">
        <div className="cli-head">
          <div className="cli-label">{snippet.label}</div>
          <button
            type="button"
            className="copy-btn copy-btn-accent"
            onClick={handleCopy}
          >
            {copied ? 'Copied' : 'Copy snippet'}
          </button>
        </div>
        <pre className="cli-box composer-code">{snippet.code}</pre>
      </div>
    </section>
  );
};
