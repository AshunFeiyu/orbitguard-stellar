export const ORBIT_ERROR_LABELS: Record<number, { codeName: string; explanation: string }> = {
  0: {
    codeName: 'OK_ALLOWED',
    explanation: 'All authorization tree nodes satisfy session key caps, target allowlists, and rolling window limits.',
  },
  5: {
    codeName: 'UnknownSessionKey',
    explanation: 'Session Ed25519 public key is not registered on this OrbitAccount.',
  },
  10: {
    codeName: 'AccountFrozen',
    explanation: 'Guardian circuit breaker is active. Outbound transfers are halted until Owner executes unfreeze.',
  },
  11: {
    codeName: 'SessionRevoked',
    explanation: 'Session key has been permanently revoked by Owner or Guardian.',
  },
  12: {
    codeName: 'ImmortalSessionForbidden',
    explanation: 'Session keys without a bounded expires_ledger TTL are rejected at protocol policy level.',
  },
  14: {
    codeName: 'SessionExpired',
    explanation: 'Current Stellar ledger sequence exceeds the session key expiration height.',
  },
  15: {
    codeName: 'EmptyAuthContexts',
    explanation: 'Authorization context vector cannot be empty.',
  },
  16: {
    codeName: 'HostFnForbiddenForSession',
    explanation: 'Session keys cannot invoke CreateContractHostFn or deploy sub-contracts.',
  },
  17: {
    codeName: 'SelfAdminForbiddenForSession',
    explanation: 'Session keys cannot target OrbitAccount self-admin methods such as upsert_session or unfreeze.',
  },
  18: {
    codeName: 'TargetContractNotAllowed',
    explanation: 'Target contract or function pair is absent from the session allowlist.',
  },
  19: {
    codeName: 'TokenFunctionForbidden',
    explanation: 'Only SAC transfer(self, to, amount) is permitted. Calls to approve, burn, or transfer_from are blocked.',
  },
  21: {
    codeName: 'InvalidTransferSource',
    explanation: 'Transfer source argument must equal the OrbitAccount contract address.',
  },
  22: {
    codeName: 'InvalidAmount',
    explanation: 'Transfer amount must be strictly positive.',
  },
  23: {
    codeName: 'RecipientDenylisted',
    explanation: 'Destination address hits the global treasury denylist.',
  },
  24: {
    codeName: 'RecipientNotAllowed',
    explanation: 'Destination address is outside the session key approved merchant recipient set.',
  },
  25: {
    codeName: 'ExceedsTimelockThreshold',
    explanation: 'Cumulative outflow exceeds instant session threshold and must enter the delayed Timelock queue.',
  },
  26: {
    codeName: 'ExceedsPerTxCap',
    explanation: 'Cumulative outflow across bundled auth_contexts exceeds the hard per-transaction ceiling.',
  },
  27: {
    codeName: 'WindowBudgetExceeded',
    explanation: 'Cumulative spend within the active rolling ledger window exceeds window_budget.',
  },
  28: {
    codeName: 'VelocityLimitExceeded',
    explanation: 'Call frequency within the active rolling ledger window exceeds max_calls_per_window.',
  },
};

export interface SimulatedContextNode {
  kind: 'contract' | 'create_contract_host_fn';
  contract: string;
  fnName: string;
  from?: string;
  to?: string;
  amountStroops?: bigint;
}

export interface AttackScenario {
  id: string;
  title: string;
  summary: string;
  expectedCode: number;
  buildContexts: (addrs: {
    orbitAccount: string;
    x402Merchant: string;
    xlmSac: string;
    merchantTreasury: string;
    attacker: string;
  }) => SimulatedContextNode[];
}

export const ATTACK_SCENARIOS: AttackScenario[] = [
  {
    id: 'legit_x402',
    title: 'Compliant 2-hop x402 inference settlement (1.0 XLM)',
    summary:
      'Agent calls x402Merchant.pay_for_call, which sub-invokes Native XLM SAC transfer(orbitAccount, merchantTreasury, 1.0 XLM). Both tree nodes pass.',
    expectedCode: 0,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.x402Merchant,
        fnName: 'pay_for_call',
      },
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 10_000_000n,
      },
    ],
  },
  {
    id: 'self_escalation',
    title: 'Prompt-injected self-admin privilege escalation',
    summary:
      'Compromised agent attempts to invoke OrbitAccount.unfreeze or upsert_session using its SessionEd25519 key to lift spending limits.',
    expectedCode: 17,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.orbitAccount,
        fnName: 'unfreeze',
      },
    ],
  },
  {
    id: 'sac_approve_hijack',
    title: 'SAC approve unlimited allowance backdoor',
    summary:
      'Attacker avoids immediate transfer detection by signing SAC.approve(orbitAccount, attacker, 900 XLM) to drain funds asynchronously.',
    expectedCode: 19,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'approve',
        from: a.orbitAccount,
        to: a.attacker,
        amountStroops: 9_000_000_000n,
      },
    ],
  },
  {
    id: 'bundled_hidden_drain',
    title: 'Multi-hop piggybacked transfer to unapproved address',
    summary:
      'A malicious router bundles a valid 1.0 XLM merchant payment with a second 2.0 XLM SAC transfer to an unapproved attacker wallet in the same auth_contexts vector.',
    expectedCode: 24,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.x402Merchant,
        fnName: 'pay_for_call',
      },
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 10_000_000n,
      },
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.attacker,
        amountStroops: 20_000_000n,
      },
    ],
  },
  {
    id: 'split_timelock_bypass',
    title: 'Split-transfer batching above 2.5 XLM timelock gate',
    summary:
      'Agent splits 2.8 XLM across two 1.4 XLM SAC transfer nodes inside one transaction to evade the 2.5 XLM instant timelock threshold.',
    expectedCode: 25,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 14_000_000n,
      },
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 14_000_000n,
      },
    ],
  },
  {
    id: 'window_exhaustion',
    title: 'Runaway retry loop exceeding 5.0 XLM rolling window budget',
    summary:
      'With 2.5 XLM already spent in the active 120-ledger window, a burst of two 1.3 XLM transfers (2.6 XLM) pushes cumulative window spend to 5.1 XLM.',
    expectedCode: 27,
    buildContexts: (a) => [
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 13_000_000n,
      },
      {
        kind: 'contract',
        contract: a.xlmSac,
        fnName: 'transfer',
        from: a.orbitAccount,
        to: a.merchantTreasury,
        amountStroops: 13_000_000n,
      },
    ],
  },
];

export interface LocalEvalInput {
  frozen: boolean;
  currentLedger: number;
  expiresLedger: number;
  windowStartLedger: number;
  windowLedgers: number;
  callsInWindow: number;
  maxCallsPerWindow: number;
  spentInWindowStroops: bigint;
  windowBudgetStroops: bigint;
  maxPerTxStroops: bigint;
  timelockThresholdStroops: bigint;
  orbitAccount: string;
  xlmSac: string;
  allowedMerchantContract: string;
  allowedRecipient: string;
  nodes: SimulatedContextNode[];
}

export function evaluateLocalMirror(input: LocalEvalInput): {
  allowed: boolean;
  errorCode: number;
  cumulativeOutflowStroops: bigint;
  projectedWindowSpentStroops: bigint;
  projectedCalls: number;
} {
  if (input.frozen) {
    return {
      allowed: false,
      errorCode: 10,
      cumulativeOutflowStroops: 0n,
      projectedWindowSpentStroops: input.spentInWindowStroops,
      projectedCalls: input.callsInWindow,
    };
  }
  if (input.expiresLedger === 0) {
    return {
      allowed: false,
      errorCode: 12,
      cumulativeOutflowStroops: 0n,
      projectedWindowSpentStroops: input.spentInWindowStroops,
      projectedCalls: input.callsInWindow,
    };
  }
  if (input.currentLedger > input.expiresLedger) {
    return {
      allowed: false,
      errorCode: 14,
      cumulativeOutflowStroops: 0n,
      projectedWindowSpentStroops: input.spentInWindowStroops,
      projectedCalls: input.callsInWindow,
    };
  }
  if (input.nodes.length === 0) {
    return {
      allowed: false,
      errorCode: 15,
      cumulativeOutflowStroops: 0n,
      projectedWindowSpentStroops: input.spentInWindowStroops,
      projectedCalls: input.callsInWindow,
    };
  }

  const windowExpired =
    input.windowStartLedger === 0 ||
    input.currentLedger >= input.windowStartLedger + input.windowLedgers;
  const activeCalls = windowExpired ? 0 : input.callsInWindow;
  const baseSpent = windowExpired ? 0n : input.spentInWindowStroops;
  const nextCalls = activeCalls + 1;

  if (nextCalls > input.maxCallsPerWindow) {
    return {
      allowed: false,
      errorCode: 28,
      cumulativeOutflowStroops: 0n,
      projectedWindowSpentStroops: baseSpent,
      projectedCalls: activeCalls,
    };
  }

  let txDelta = 0n;
  for (const n of input.nodes) {
    if (n.kind === 'create_contract_host_fn') {
      return {
        allowed: false,
        errorCode: 16,
        cumulativeOutflowStroops: txDelta,
        projectedWindowSpentStroops: baseSpent,
        projectedCalls: activeCalls,
      };
    }
    if (n.contract === input.orbitAccount) {
      return {
        allowed: false,
        errorCode: 17,
        cumulativeOutflowStroops: txDelta,
        projectedWindowSpentStroops: baseSpent,
        projectedCalls: activeCalls,
      };
    }
    if (n.contract === input.xlmSac) {
      if (n.fnName !== 'transfer') {
        return {
          allowed: false,
          errorCode: 19,
          cumulativeOutflowStroops: txDelta,
          projectedWindowSpentStroops: baseSpent,
          projectedCalls: activeCalls,
        };
      }
      if (n.from !== input.orbitAccount) {
        return {
          allowed: false,
          errorCode: 21,
          cumulativeOutflowStroops: txDelta,
          projectedWindowSpentStroops: baseSpent,
          projectedCalls: activeCalls,
        };
      }
      const amt = n.amountStroops ?? 0n;
      if (amt <= 0n) {
        return {
          allowed: false,
          errorCode: 22,
          cumulativeOutflowStroops: txDelta,
          projectedWindowSpentStroops: baseSpent,
          projectedCalls: activeCalls,
        };
      }
      if (n.to !== input.allowedRecipient) {
        return {
          allowed: false,
          errorCode: 24,
          cumulativeOutflowStroops: txDelta,
          projectedWindowSpentStroops: baseSpent,
          projectedCalls: activeCalls,
        };
      }
      txDelta += amt;
    } else if (n.contract === input.allowedMerchantContract && n.fnName === 'pay_for_call') {
      continue;
    } else {
      return {
        allowed: false,
        errorCode: 18,
        cumulativeOutflowStroops: txDelta,
        projectedWindowSpentStroops: baseSpent,
        projectedCalls: activeCalls,
      };
    }
  }

  if (txDelta > input.maxPerTxStroops) {
    return {
      allowed: false,
      errorCode: 26,
      cumulativeOutflowStroops: txDelta,
      projectedWindowSpentStroops: baseSpent,
      projectedCalls: activeCalls,
    };
  }
  if (txDelta > input.timelockThresholdStroops) {
    return {
      allowed: false,
      errorCode: 25,
      cumulativeOutflowStroops: txDelta,
      projectedWindowSpentStroops: baseSpent,
      projectedCalls: activeCalls,
    };
  }
  if (baseSpent + txDelta > input.windowBudgetStroops) {
    return {
      allowed: false,
      errorCode: 27,
      cumulativeOutflowStroops: txDelta,
      projectedWindowSpentStroops: baseSpent,
      projectedCalls: activeCalls,
    };
  }

  return {
    allowed: true,
    errorCode: 0,
    cumulativeOutflowStroops: txDelta,
    projectedWindowSpentStroops: baseSpent + txDelta,
    projectedCalls: nextCalls,
  };
}
