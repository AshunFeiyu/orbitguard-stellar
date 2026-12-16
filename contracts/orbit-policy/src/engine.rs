use crate::types::{
    ClassifiedIntent, PolicyViolation, SessionMeta, TokenBucket, WindowUpdate,
};

/// Validates a `SessionMeta` and its `TokenBucket` caps before persisting a new/updated session policy.
pub fn validate_session_config(
    current_ledger: u32,
    max_session_ttl_ledgers: u32,
    meta: &SessionMeta,
    buckets: &[TokenBucket],
) -> Result<(), PolicyViolation> {
    if meta.expires_ledger == 0 {
        return Err(PolicyViolation::ImmortalSessionForbidden);
    }
    if meta.expires_ledger <= current_ledger {
        return Err(PolicyViolation::SessionExpired);
    }
    if max_session_ttl_ledgers > 0 {
        let ttl = meta.expires_ledger.saturating_sub(current_ledger);
        if ttl > max_session_ttl_ledgers {
            return Err(PolicyViolation::SessionTtlTooLong);
        }
    }
    if meta.window_ledgers == 0 || meta.max_calls_per_window == 0 {
        return Err(PolicyViolation::InvalidPolicyConfig);
    }
    for b in buckets {
        if b.max_per_tx <= 0 || b.timelock_threshold <= 0 || b.window_budget < b.max_per_tx {
            return Err(PolicyViolation::InvalidPolicyConfig);
        }
    }
    Ok(())
}

/// Computes the active `(window_start_ledger, calls_in_window)` at `current_ledger`,
/// rolling the window forward if the prior window has elapsed.
#[inline]
pub fn resolve_active_window(current_ledger: u32, session: &SessionMeta) -> (u32, u32) {
    if session.window_start_ledger == 0 {
        return (current_ledger, 0);
    }
    let window_end = session.window_start_ledger.saturating_add(session.window_ledgers);
    if current_ledger >= window_end {
        (current_ledger, 0)
    } else {
        (session.window_start_ledger, session.calls_in_window)
    }
}

/// Evaluates an entire transaction's `auth_contexts` intents atomically.
///
/// On `Ok(WindowUpdate)`, `token_buckets` entries with `tx_delta > 0` have their
/// `spent_in_window`, `total_spent`, and `token_window_start` updated in-place.
/// On `Err(PolicyViolation)`, callers must abort/rollback without committing state.
pub fn evaluate_batch(
    account_frozen: bool,
    current_ledger: u32,
    session: &SessionMeta,
    intents: &[ClassifiedIntent],
    token_buckets: &mut [TokenBucket],
) -> Result<WindowUpdate, PolicyViolation> {
    if account_frozen {
        return Err(PolicyViolation::AccountFrozen);
    }
    if session.revoked {
        return Err(PolicyViolation::SessionRevoked);
    }
    if session.expires_ledger == 0 {
        return Err(PolicyViolation::ImmortalSessionForbidden);
    }
    if current_ledger > session.expires_ledger {
        return Err(PolicyViolation::SessionExpired);
    }
    if intents.is_empty() {
        return Err(PolicyViolation::EmptyAuthContexts);
    }
    if session.window_ledgers == 0 || session.max_calls_per_window == 0 {
        return Err(PolicyViolation::InvalidPolicyConfig);
    }

    for bucket in token_buckets.iter_mut() {
        bucket.tx_delta = 0;
    }

    let (active_window_start, active_calls) = resolve_active_window(current_ledger, session);
    let new_calls = active_calls
        .checked_add(1)
        .ok_or(PolicyViolation::ArithmeticOverflow)?;
    if new_calls > session.max_calls_per_window {
        return Err(PolicyViolation::VelocityLimitExceeded);
    }

    // Pass 1: Validate every individual Context in the authorization tree and accumulate outflows.
    for intent in intents {
        match *intent {
            ClassifiedIntent::HostCreateContract => {
                return Err(PolicyViolation::HostFnForbiddenForSession);
            }
            ClassifiedIntent::SelfContractCall => {
                return Err(PolicyViolation::SelfAdminForbiddenForSession);
            }
            ClassifiedIntent::UnlistedTargetCall => {
                return Err(PolicyViolation::TargetContractNotAllowed);
            }
            ClassifiedIntent::ForbiddenTokenFn => {
                return Err(PolicyViolation::TokenFunctionForbidden);
            }
            ClassifiedIntent::MalformedTokenTransfer => {
                return Err(PolicyViolation::MalformedTokenArgs);
            }
            ClassifiedIntent::WrongTransferSource => {
                return Err(PolicyViolation::InvalidTransferSource);
            }
            ClassifiedIntent::AllowedTargetCall => {}
            ClassifiedIntent::TokenTransfer {
                token_idx,
                amount,
                recipient_allowed,
                recipient_denylisted,
            } => {
                if amount <= 0 {
                    return Err(PolicyViolation::InvalidAmount);
                }
                if recipient_denylisted {
                    return Err(PolicyViolation::RecipientDenylisted);
                }
                if session.enforce_recipient_allowlist && !recipient_allowed {
                    return Err(PolicyViolation::RecipientNotAllowed);
                }
                let bucket = token_buckets
                    .get_mut(token_idx)
                    .ok_or(PolicyViolation::TargetContractNotAllowed)?;
                bucket.tx_delta = bucket
                    .tx_delta
                    .checked_add(amount)
                    .ok_or(PolicyViolation::ArithmeticOverflow)?;
            }
        }
    }

    // Pass 2: Enforce cumulative per-tx cap, timelock threshold, and rolling window budget per token.
    for bucket in token_buckets.iter_mut() {
        if bucket.tx_delta == 0 {
            continue;
        }
        if bucket.tx_delta > bucket.max_per_tx {
            return Err(PolicyViolation::ExceedsPerTxCap);
        }
        if bucket.tx_delta > bucket.timelock_threshold {
            return Err(PolicyViolation::ExceedsTimelockThreshold);
        }

        let prior_window_spent = if bucket.token_window_start == active_window_start {
            bucket.spent_in_window
        } else {
            0
        };

        let updated_window_spent = prior_window_spent
            .checked_add(bucket.tx_delta)
            .ok_or(PolicyViolation::ArithmeticOverflow)?;
        if updated_window_spent > bucket.window_budget {
            return Err(PolicyViolation::WindowBudgetExceeded);
        }

        let updated_total_spent = bucket
            .total_spent
            .checked_add(bucket.tx_delta)
            .ok_or(PolicyViolation::ArithmeticOverflow)?;

        bucket.spent_in_window = updated_window_spent;
        bucket.total_spent = updated_total_spent;
        bucket.token_window_start = active_window_start;
    }

    Ok(WindowUpdate {
        active_window_start,
        new_calls_in_window: new_calls,
    })
}
