import React from 'react';

type VerdictTone = 'err' | 'warn' | 'ok';

interface BenchmarkCell {
  label: string;
  tone: VerdictTone;
}

interface BenchmarkRow {
  id: string;
  vector: string;
  detail: string;
  rawKey: BenchmarkCell;
  offChainGuard: BenchmarkCell;
  orbitGuard: BenchmarkCell;
  isSummary?: boolean;
}

const BENCHMARK_ROWS: BenchmarkRow[] = [
  {
    id: 'sac-approve',
    vector: 'SAC::approve 900 XLM',
    detail: 'Unlimited allowance hijack signed by compromised agent key',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #19 · 0 loss', tone: 'ok' },
  },
  {
    id: 'hidden-multihop',
    vector: 'Hidden x402 multi-hop drain',
    detail: 'Malicious pay_with_hidden_drain piggybacked inside auth_contexts',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #18 · 0 loss', tone: 'ok' },
  },
  {
    id: 'split-timelock',
    vector: 'Split single-TX timelock bypass',
    detail: '2.8 XLM outflow split across sub-calls to evade 2.5 XLM gate',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #25 · 0 loss', tone: 'ok' },
  },
  {
    id: 'runaway-burst',
    vector: '7-TX runaway burst across XLM+USDC',
    detail: 'Burst #6 (1 XLM) and #7 (5 USDC) after 5/5 rolling call cap',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #28 · 0 loss', tone: 'ok' },
  },
  {
    id: 'self-admin',
    vector: 'Self-admin escalation',
    detail: 'SessionEd25519 attempts OrbitAccount::unfreeze or policy edit',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #17 · 0 loss', tone: 'ok' },
  },
  {
    id: 'unlisted-recipient',
    vector: 'Unlisted recipient drain',
    detail: 'Direct SAC transfer to attacker address outside allowlist',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #24 · 0 loss', tone: 'ok' },
  },
  {
    id: 'frozen-vault',
    vector: 'Frozen vault bypass',
    detail: 'Outbound spend attempt while Guardian circuit breaker is active',
    rawKey: { label: 'No freeze', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: 'Blocked #10 · 0 loss', tone: 'ok' },
  },
  {
    id: 'idle-archival',
    vector: 'Idle state archival',
    detail: 'Soroban instance + persistent storage TTL expiry resilience',
    rawKey: { label: 'Unbounded key', tone: 'warn' },
    offChainGuard: { label: 'Manual cron', tone: 'warn' },
    orbitGuard: { label: 'Auto + bump_ttl (4 keys)', tone: 'ok' },
  },
  {
    id: 'custody-loss',
    vector: 'Live Custody Loss (Testnet Verified)',
    detail: 'Measured SAC delta across 16 confirmed TXs + 8 live attack probes',
    rawKey: { label: '100% loss', tone: 'err' },
    offChainGuard: { label: 'Bypassable', tone: 'warn' },
    orbitGuard: { label: '0 stroops', tone: 'ok' },
    isSummary: true,
  },
];

function pillToneClass(tone: VerdictTone): string {
  if (tone === 'err') return 'status-pill status-err';
  if (tone === 'warn') return 'status-pill status-warn';
  return 'status-pill status-ok';
}

export const HeadToHeadBench: React.FC = () => {
  return (
    <section
      className="section-block h2h-section"
      aria-label="Head-to-head security benchmark"
    >
      <div className="section-head-row">
        <div>
          <h2>Head-to-head security benchmark</h2>
          <p className="section-lead h2h-lead">
            Protocol-level Soroban __check_auth enforcement compared against raw
            agent Ed25519 keys and bypassable off-chain relayer checks across
            all 8 verified Testnet attack vectors.
          </p>
        </div>
        <span className="status-pill status-ok">8/8 Blocked · 0 stroops</span>
      </div>

      <div className="data-table-wrap">
        <table className="data-table h2h-table">
          <thead>
            <tr>
              <th>Attack vector / operational invariant</th>
              <th>Raw G... Ed25519 Key</th>
              <th>Off-Chain Relayer Guard</th>
              <th className="h2h-col-orbit">OrbitGuard (__check_auth)</th>
            </tr>
          </thead>
          <tbody>
            {BENCHMARK_ROWS.map((row) => (
              <tr
                key={row.id}
                className={row.isSummary ? 'h2h-summary-row' : undefined}
              >
                <td className="h2h-vector-cell">
                  <div className="h2h-vector-title">{row.vector}</div>
                  <div className="h2h-vector-detail">{row.detail}</div>
                </td>
                <td>
                  <span className={pillToneClass(row.rawKey.tone)}>
                    {row.rawKey.label}
                  </span>
                </td>
                <td>
                  <span className={pillToneClass(row.offChainGuard.tone)}>
                    {row.offChainGuard.label}
                  </span>
                </td>
                <td className="h2h-col-orbit">
                  <span className={pillToneClass(row.orbitGuard.tone)}>
                    {row.orbitGuard.label}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};
