import React from 'react';

export type TopologyScenarioKey = 'idle' | 'x402' | 'approve' | 'burst' | 'freeze';

export interface TopologyEventState {
  seq: number;
  scenario: TopologyScenarioKey;
  verdict: 'idle' | 'allowed' | 'blocked';
  errorCode: number;
  statusHeadline: string;
  conduitLabel: string;
}

export interface OrbitTopologyProps {
  event: TopologyEventState;
  frozen: boolean;
  xlmBalanceLabel: string;
  usdcBalanceLabel: string;
  merchantCalls: number;
  merchantRevenueLabel: string;
  timelockCounts: { Queued: number; Executed: number; Cancelled: number };
  latestLedger: number | null;
  sessionLabel: string;
  callsInWindow: number;
  maxCallsPerWindow: number;
  passkeyConfigured: boolean;
}

const INGRESS_PATH = 'M 232 173 C 296 173, 352 173, 416 173';
const OWNER_PATH = 'M 472 74 L 472 117';
const GUARDIAN_PATH = 'M 472 268 L 472 229';
const MERCHANT_PATH = 'M 528 173 C 618 173, 622 64, 708 64';
const HOP2_PATH = 'M 823 102 L 823 135';
const DIRECT_SAC_PATH = 'M 528 173 C 600 173, 636 173, 708 173';
const TIMELOCK_PATH = 'M 528 173 C 618 173, 622 282, 708 282';

export const OrbitTopology: React.FC<OrbitTopologyProps> = ({
  event,
  frozen,
  xlmBalanceLabel,
  usdcBalanceLabel,
  merchantCalls,
  merchantRevenueLabel,
  timelockCounts,
  latestLedger,
  sessionLabel,
  callsInWindow,
  maxCallsPerWindow,
  passkeyConfigured,
}) => {
  const isBlocked = event.verdict === 'blocked';
  const isAllowed = event.verdict === 'allowed';
  const isFreezeEvent = event.scenario === 'freeze' && frozen;
  const isBurstEvent = event.scenario === 'burst';
  const isApproveEvent = event.scenario === 'approve';

  const shieldAccent = isBlocked || frozen ? '#FF2E54' : '#00E5FF';
  const agentAccent = isBlocked ? '#FF2E54' : '#00E5FF';
  const guardianAccent = frozen ? '#FF2E54' : '#FFB020';
  const merchantActive = isAllowed && event.scenario === 'x402';
  const custodyActive = isAllowed;

  const footerBorder = isBlocked
    ? 'rgba(255, 46, 84, 0.45)'
    : isAllowed
      ? 'rgba(0, 229, 255, 0.42)'
      : 'rgba(148, 179, 214, 0.16)';

  const footerFill = isBlocked
    ? 'rgba(255, 46, 84, 0.09)'
    : isAllowed
      ? 'rgba(0, 229, 255, 0.08)'
      : 'rgba(11, 16, 24, 0.92)';

  const footerDotColor = isBlocked
    ? '#FF2E54'
    : isAllowed
      ? '#10E89F'
      : '#00E5FF';

  const footerTextColor = isBlocked
    ? '#FF8DA2'
    : isAllowed
      ? '#7CF5D0'
      : '#94A6BC';

  const totalTimelocks =
    timelockCounts.Queued + timelockCounts.Executed + timelockCounts.Cancelled;

  return (
    <div className="topology-frame">
      <svg
        viewBox="0 0 960 390"
        className="topology-svg"
        role="img"
        aria-label="OrbitGuard Soroban __check_auth optical protocol topology"
      >
        <defs>
          <filter id="obs-glow-cyan" x="-35%" y="-35%" width="170%" height="170%">
            <feGaussianBlur stdDeviation="2.6" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          <filter id="obs-glow-crimson" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="3.2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          <linearGradient id="obs-node-surface" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#101723" />
            <stop offset="100%" stopColor="#0B1018" />
          </linearGradient>

          <radialGradient id="obs-shield-core" cx="50%" cy="35%" r="65%">
            <stop
              offset="0%"
              stopColor={
                isBlocked || frozen
                  ? 'rgba(255, 46, 84, 0.16)'
                  : 'rgba(0, 229, 255, 0.14)'
              }
            />
            <stop offset="100%" stopColor="#0B1018" />
          </radialGradient>

          <clipPath id="clip-agent">
            <rect x="22" y="132" width="210" height="82" rx="10" />
          </clipPath>
          <clipPath id="clip-owner">
            <rect x="362" y="16" width="220" height="58" rx="10" />
          </clipPath>
          <clipPath id="clip-guardian">
            <rect x="362" y="268" width="220" height="58" rx="10" />
          </clipPath>
          <clipPath id="clip-merchant">
            <rect x="708" y="26" width="230" height="76" rx="10" />
          </clipPath>
          <clipPath id="clip-custody">
            <rect x="708" y="135" width="230" height="76" rx="10" />
          </clipPath>
          <clipPath id="clip-timelock">
            <rect x="708" y="244" width="230" height="76" rx="10" />
          </clipPath>
        </defs>

        {/* Subtle telemetry calibration frame ticks */}
        <g opacity="0.28" stroke="#5E7087" strokeWidth="1">
          <path d="M 16 24 L 16 14 L 26 14" fill="none" />
          <path d="M 944 24 L 944 14 L 934 14" fill="none" />
          <line x1="232" y1="173" x2="232" y2="173" />
        </g>

        {/* LAYER 1: Base Optical Conduits */}
        <g fill="none" strokeLinecap="round">
          <path
            d={INGRESS_PATH}
            stroke={
              isBlocked
                ? 'rgba(255, 46, 84, 0.42)'
                : isAllowed
                  ? 'rgba(0, 229, 255, 0.48)'
                  : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth={isBlocked || isAllowed ? 2 : 1.5}
          />
          <path
            d={OWNER_PATH}
            stroke="rgba(148, 179, 214, 0.22)"
            strokeWidth="1.5"
            strokeDasharray="3 4"
          />
          <path
            d={GUARDIAN_PATH}
            stroke={
              frozen
                ? 'rgba(255, 46, 84, 0.65)'
                : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth={frozen ? 2 : 1.5}
            strokeDasharray={frozen ? undefined : '3 4'}
          />
          <path
            d={MERCHANT_PATH}
            stroke={
              merchantActive
                ? 'rgba(0, 229, 255, 0.56)'
                : 'rgba(148, 179, 214, 0.18)'
            }
            strokeWidth={merchantActive ? 2 : 1.5}
          />
          <path
            d={HOP2_PATH}
            stroke={
              merchantActive
                ? 'rgba(0, 229, 255, 0.62)'
                : 'rgba(148, 179, 214, 0.20)'
            }
            strokeWidth={merchantActive ? 2 : 1.5}
            strokeDasharray={merchantActive ? undefined : '3 3'}
          />
          <path
            d={DIRECT_SAC_PATH}
            stroke="rgba(148, 179, 214, 0.15)"
            strokeWidth="1.5"
          />
          <path
            d={TIMELOCK_PATH}
            stroke="rgba(148, 179, 214, 0.15)"
            strokeWidth="1.5"
          />
        </g>

        {/* Conduit semantic labels (positioned in generous clear gaps) */}
        <g fontFamily="var(--font-mono)" fontSize="10">
          <text
            x="324"
            y="156"
            textAnchor="middle"
            fill={
              isBlocked
                ? '#FF6B85'
                : isAllowed
                  ? '#00E5FF'
                  : '#5E7087'
            }
            letterSpacing="0.02em"
          >
            {event.conduitLabel}
          </text>
          <text x="482" y="100" fill="#5E7087">
            root policy
          </text>
          <text
            x="482"
            y="253"
            fill={frozen ? '#FF6B85' : '#5E7087'}
          >
            {frozen ? 'freeze #10' : 'circuit'}
          </text>
          <text
            x="645"
            y="54"
            textAnchor="middle"
            fill={merchantActive ? '#00E5FF' : '#5E7087'}
          >
            hop 1 · x402
          </text>
          <text
            x="834"
            y="122"
            fill={merchantActive ? '#00E5FF' : '#5E7087'}
          >
            hop 2 · SAC
          </text>
          <text x="645" y="298" textAnchor="middle" fill="#5E7087">
            &gt; 2.5 XLM
          </text>
        </g>

        {/* LAYER 2: Kinetic Optical Light-Packets (re-triggered per event.seq) */}
        {event.seq > 0 && isAllowed && (
          <g key={`allow-flow-${event.seq}`} fill="none">
            <path
              d={INGRESS_PATH}
              stroke="#00E5FF"
              strokeWidth="3"
              strokeDasharray="28 180"
              strokeLinecap="round"
              filter="url(#obs-glow-cyan)"
              className="obs-beam-ingress"
            />
            <path
              d={MERCHANT_PATH}
              stroke="#00E5FF"
              strokeWidth="3"
              strokeDasharray="34 260"
              strokeLinecap="round"
              filter="url(#obs-glow-cyan)"
              className="obs-beam-merchant"
            />
            <path
              d={HOP2_PATH}
              stroke="#00E5FF"
              strokeWidth="3"
              strokeDasharray="16 60"
              strokeLinecap="round"
              filter="url(#obs-glow-cyan)"
              className="obs-beam-hop2"
            />
            <circle cx="0" cy="0" r="3.4" fill="#00E5FF" filter="url(#obs-glow-cyan)">
              <animateMotion dur="0.45s" repeatCount="1" fill="freeze" path={INGRESS_PATH} />
            </circle>
            <circle cx="0" cy="0" r="3.6" fill="#00E5FF" filter="url(#obs-glow-cyan)">
              <animateMotion
                begin="0.32s"
                dur="0.52s"
                repeatCount="1"
                fill="freeze"
                path={MERCHANT_PATH}
              />
            </circle>
            <circle cx="0" cy="0" r="3.6" fill="#10E89F" filter="url(#obs-glow-cyan)">
              <animateMotion
                begin="0.72s"
                dur="0.28s"
                repeatCount="1"
                fill="freeze"
                path={HOP2_PATH}
              />
            </circle>
          </g>
        )}

        {event.seq > 0 && isBlocked && (
          <g key={`block-flow-${event.seq}`} fill="none">
            <path
              d={INGRESS_PATH}
              stroke="#FF2E54"
              strokeWidth="3.2"
              strokeDasharray={isBurstEvent ? '14 14 14 140' : '30 180'}
              strokeLinecap="round"
              filter="url(#obs-glow-crimson)"
              className="obs-beam-block"
            />
            {isFreezeEvent && (
              <path
                d={GUARDIAN_PATH}
                stroke="#FF2E54"
                strokeWidth="3"
                strokeDasharray="16 60"
                strokeLinecap="round"
                filter="url(#obs-glow-crimson)"
                className="obs-beam-guardian"
              />
            )}
            <circle cx="0" cy="0" r="4" fill="#FF2E54" filter="url(#obs-glow-crimson)">
              <animateMotion dur="0.42s" repeatCount="1" fill="freeze" path={INGRESS_PATH} />
            </circle>
          </g>
        )}

        {/* LAYER 3: Machined Titanium Nodes & Central Firewall Shield Gate */}

        {/* Left Node: AI Agent (SessionEd25519) */}
        <g>
          <rect
            x="22"
            y="132"
            width="210"
            height="82"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke={
              isBlocked
                ? 'rgba(255, 46, 84, 0.45)'
                : isAllowed
                  ? 'rgba(0, 229, 255, 0.42)'
                  : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth="1"
          />
          <rect
            x="22"
            y="132"
            width="210"
            height="2.5"
            fill={agentAccent}
            clipPath="url(#clip-agent)"
          />
          <text
            x="38"
            y="157"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="14"
            fontWeight="700"
          >
            AI Agent
          </text>
          <text
            x="38"
            y="176"
            fill={agentAccent}
            fontFamily="var(--font-mono)"
            fontSize="11"
            fontWeight="500"
          >
            SessionEd25519 ({sessionLabel})
          </text>
          <text
            x="38"
            y="196"
            fill="#94A6BC"
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            0 XLM gasless · {callsInWindow}/{maxCallsPerWindow} calls
          </text>
          <circle cx="232" cy="173" r="3.5" fill={agentAccent} />
        </g>

        {/* Top Center Governance Node: Cold Owner */}
        <g>
          <rect
            x="362"
            y="16"
            width="220"
            height="58"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke="rgba(148, 179, 214, 0.22)"
            strokeWidth="1"
          />
          <rect
            x="362"
            y="16"
            width="220"
            height="2"
            fill="rgba(210, 232, 255, 0.45)"
            clipPath="url(#clip-owner)"
          />
          <text
            x="472"
            y="39"
            textAnchor="middle"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="13"
            fontWeight="600"
          >
            Cold Owner
          </text>
          <text
            x="472"
            y="58"
            textAnchor="middle"
            fill={passkeyConfigured ? '#00E5FF' : '#94A6BC'}
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            Ed25519 + P-256 Passkey
          </text>
          <circle cx="472" cy="74" r="3" fill="rgba(210, 232, 255, 0.5)" />
        </g>

        {/* Bottom Center Governance Node: Guardian Circuit */}
        <g>
          <rect
            x="362"
            y="268"
            width="220"
            height="58"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke={
              frozen
                ? 'rgba(255, 46, 84, 0.58)'
                : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth="1"
          />
          <rect
            x="362"
            y="268"
            width="220"
            height="2.5"
            fill={guardianAccent}
            clipPath="url(#clip-guardian)"
          />
          <text
            x="472"
            y="291"
            textAnchor="middle"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="13"
            fontWeight="600"
          >
            Guardian Circuit
          </text>
          <text
            x="472"
            y="310"
            textAnchor="middle"
            fill={frozen ? '#FF6B85' : '#94A6BC'}
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            {frozen ? 'FROZEN · #10 BREAKER ON' : 'Tighten-Only · Freeze / Cancel'}
          </text>
          <circle cx="472" cy="268" r="3" fill={guardianAccent} />
        </g>

        {/* Center Shield Gate: OrbitAccount::__check_auth */}
        <g>
          {/* Persistent subtle impact halo when blocked or frozen */}
          {(isBlocked || frozen) && (
            <circle
              cx="472"
              cy="173"
              r="65"
              fill="none"
              stroke="rgba(255, 46, 84, 0.28)"
              strokeWidth="1.2"
              strokeDasharray="6 4"
            />
          )}

          {/* Animated shockwave rings on block/freeze or verified cyan pulse on allow */}
          {event.seq > 0 && isBlocked && (
            <g key={`shock-${event.seq}`}>
              <circle
                cx="472"
                cy="173"
                r="48"
                fill="none"
                stroke="#FF2E54"
                strokeWidth="2.4"
                filter="url(#obs-glow-crimson)"
                className="shield-ring"
              />
              <circle
                cx="472"
                cy="173"
                r="48"
                fill="none"
                stroke="rgba(255, 46, 84, 0.65)"
                strokeWidth="1.5"
                className="shield-ring shield-ring-delay"
              />
            </g>
          )}

          {event.seq > 0 && isAllowed && (
            <circle
              key={`allow-ring-${event.seq}`}
              cx="472"
              cy="173"
              r="48"
              fill="none"
              stroke="#00E5FF"
              strokeWidth="2"
              filter="url(#obs-glow-cyan)"
              className="shield-ring"
            />
          )}

          {/* Outer precision telemetry ring */}
          <circle
            cx="472"
            cy="173"
            r="56"
            fill="none"
            stroke={
              isBlocked || frozen
                ? 'rgba(255, 46, 84, 0.48)'
                : isAllowed
                  ? 'rgba(0, 229, 255, 0.48)'
                  : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth="1.2"
            strokeDasharray="4 4"
          />

          {/* Machined hexagonal obsidian shield body */}
          <polygon
            points="472,122 517,147.5 517,198.5 472,224 427,198.5 427,147.5"
            fill="url(#obs-shield-core)"
            stroke={shieldAccent}
            strokeWidth="1.8"
          />
          <polygon
            points="472,130 510,151.5 510,194.5 472,216 434,194.5 434,151.5"
            fill="none"
            stroke="rgba(210, 232, 255, 0.16)"
            strokeWidth="1"
          />

          <text
            x="472"
            y="167"
            textAnchor="middle"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="12.5"
            fontWeight="700"
          >
            OrbitAccount
          </text>
          <text
            x="472"
            y="184"
            textAnchor="middle"
            fill={shieldAccent}
            fontFamily="var(--font-mono)"
            fontSize="10.5"
            fontWeight="600"
          >
            __check_auth
          </text>
          {(isBlocked || frozen) && (
            <text
              x="472"
              y="201"
              textAnchor="middle"
              fill="#FF6B85"
              fontFamily="var(--font-mono)"
              fontSize="9.5"
              fontWeight="600"
            >
              {isApproveEvent
                ? 'HALT #19'
                : isBurstEvent
                  ? 'CAP #28'
                  : 'FROZEN #10'}
            </text>
          )}
          {isAllowed && (
            <text
              x="472"
              y="201"
              textAnchor="middle"
              fill="#10E89F"
              fontFamily="var(--font-mono)"
              fontSize="9.5"
              fontWeight="600"
            >
              PASS #0
            </text>
          )}

          {/* Impact deflection node on left port when blocked */}
          {isBlocked && (
            <g>
              <circle
                cx="416"
                cy="173"
                r="7.5"
                fill="#05070B"
                stroke="#FF2E54"
                strokeWidth="1.8"
                filter="url(#obs-glow-crimson)"
              />
              <path
                d="M 413 170 L 419 176 M 419 170 L 413 176"
                stroke="#FF2E54"
                strokeWidth="1.6"
                strokeLinecap="round"
              />
            </g>
          )}
          {!isBlocked && <circle cx="416" cy="173" r="3.5" fill={shieldAccent} />}
          <circle
            cx="528"
            cy="173"
            r="3.5"
            fill={isAllowed ? '#00E5FF' : 'rgba(148, 179, 214, 0.35)'}
          />
        </g>

        {/* Top Right Node: X402MerchantDemo */}
        <g className={merchantActive ? 'obs-node-flash-cyan' : undefined}>
          <rect
            x="708"
            y="26"
            width="230"
            height="76"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke={
              merchantActive
                ? 'rgba(0, 229, 255, 0.62)'
                : 'rgba(148, 179, 214, 0.22)'
            }
            strokeWidth={merchantActive ? 1.4 : 1}
          />
          <rect
            x="708"
            y="26"
            width="230"
            height="2.5"
            fill={merchantActive ? '#00E5FF' : 'rgba(148, 179, 214, 0.35)'}
            clipPath="url(#clip-merchant)"
          />
          <text
            x="724"
            y="50"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="13.5"
            fontWeight="700"
          >
            X402MerchantDemo
          </text>
          <text
            x="724"
            y="68"
            fill={merchantActive ? '#00E5FF' : '#94A6BC'}
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            pay_for_call · allowlisted
          </text>
          <text
            x="724"
            y="87"
            fill="#94A6BC"
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            {merchantCalls} calls · {merchantRevenueLabel}
          </text>
          <circle
            cx="708"
            cy="64"
            r="3.5"
            fill={merchantActive ? '#00E5FF' : 'rgba(148, 179, 214, 0.4)'}
          />
        </g>

        {/* Middle Right Node: SAC Custody */}
        <g className={custodyActive ? 'obs-node-flash-cyan' : undefined}>
          <rect
            x="708"
            y="135"
            width="230"
            height="76"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke={
              custodyActive
                ? 'rgba(0, 229, 255, 0.62)'
                : isBlocked
                  ? 'rgba(16, 232, 159, 0.38)'
                  : 'rgba(148, 179, 214, 0.24)'
            }
            strokeWidth={custodyActive ? 1.4 : 1}
          />
          <rect
            x="708"
            y="135"
            width="230"
            height="2.5"
            fill={custodyActive ? '#00E5FF' : '#10E89F'}
            clipPath="url(#clip-custody)"
          />
          <text
            x="724"
            y="159"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="13.5"
            fontWeight="700"
          >
            SAC Custody
          </text>
          <text
            x="724"
            y="177"
            fill="#00E5FF"
            fontFamily="var(--font-mono)"
            fontSize="11"
            fontWeight="600"
          >
            {xlmBalanceLabel} · {usdcBalanceLabel}
          </text>
          <text
            x="724"
            y="196"
            fill={isBlocked ? '#10E89F' : '#94A6BC'}
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            {isBlocked ? 'Vault untouched · 0 stroops lost' : 'Protected multi-asset SAC'}
          </text>
          <circle
            cx="708"
            cy="173"
            r="3.5"
            fill={custodyActive ? '#00E5FF' : '#10E89F'}
          />
        </g>

        {/* Bottom Right Node: Timelock Queue */}
        <g>
          <rect
            x="708"
            y="244"
            width="230"
            height="76"
            rx="10"
            fill="url(#obs-node-surface)"
            stroke="rgba(148, 179, 214, 0.22)"
            strokeWidth="1"
          />
          <rect
            x="708"
            y="244"
            width="230"
            height="2.5"
            fill="#FFB020"
            clipPath="url(#clip-timelock)"
          />
          <text
            x="724"
            y="268"
            fill="#F4F8FC"
            fontFamily="var(--font-display)"
            fontSize="13.5"
            fontWeight="700"
          >
            Timelock Queue
          </text>
          <text
            x="724"
            y="286"
            fill="#FFB020"
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            {totalTimelocks} States · Delayed Outflow
          </text>
          <text
            x="724"
            y="305"
            fill="#94A6BC"
            fontFamily="var(--font-mono)"
            fontSize="10.5"
          >
            {timelockCounts.Queued} Q · {timelockCounts.Executed} Exec ·{' '}
            {timelockCounts.Cancelled} Canc
          </text>
          <circle cx="708" cy="282" r="3.5" fill="#FFB020" />
        </g>

        {/* Dedicated Non-Overlapping SVG Status Footer Bar */}
        <g>
          <rect
            x="16"
            y="344"
            width="928"
            height="38"
            rx="8"
            fill={footerFill}
            stroke={footerBorder}
            strokeWidth="1"
          />
          <rect
            x="30"
            y="358"
            width="8"
            height="10"
            rx="2"
            fill={footerDotColor}
          />
          <text
            x="48"
            y="367"
            fill={footerTextColor}
            fontFamily="var(--font-mono)"
            fontSize="11.5"
            fontWeight="600"
          >
            {event.statusHeadline}
          </text>
          <text
            x="930"
            y="367"
            textAnchor="end"
            fill="#94A6BC"
            fontFamily="var(--font-mono)"
            fontSize="11"
          >
            {latestLedger
              ? `TESTNET #${latestLedger.toLocaleString()}`
              : 'SOROBAN TESTNET'}
          </text>
        </g>
      </svg>
    </div>
  );
};
