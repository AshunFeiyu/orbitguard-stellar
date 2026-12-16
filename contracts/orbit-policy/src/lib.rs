#![no_std]
#![forbid(unsafe_code)]

pub mod engine;
pub mod types;

pub use engine::{evaluate_batch, resolve_active_window, validate_session_config};
pub use types::{
    ClassifiedIntent, PolicyViolation, SessionMeta, TokenBucket, WindowUpdate,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> SessionMeta {
        SessionMeta {
            expires_ledger: 2_000,
            revoked: false,
            window_ledgers: 100,
            max_calls_per_window: 3,
            window_start_ledger: 0,
            calls_in_window: 0,
            enforce_recipient_allowlist: true,
        }
    }

    fn sample_usdc_bucket() -> TokenBucket {
        // max_per_tx = 100 USDC, timelock_threshold = 50 USDC, window_budget = 120 USDC
        TokenBucket::new(1_000_000_000, 500_000_000, 1_200_000_000, 0, 0, 0)
    }

    // P-01: Rejects immortal (expires_ledger == 0), excessive TTL, or expired sessions
    #[test]
    fn p01_rejects_immortal_or_expired_session() {
        let mut s = sample_session();
        s.expires_ledger = 0;
        let mut buckets = [sample_usdc_bucket()];
        assert_eq!(
            validate_session_config(1_000, 5_000, &s, &buckets),
            Err(PolicyViolation::ImmortalSessionForbidden)
        );
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::AllowedTargetCall],
                &mut buckets
            ),
            Err(PolicyViolation::ImmortalSessionForbidden)
        );

        s.expires_ledger = 2_000;
        assert_eq!(
            validate_session_config(1_000, 500, &s, &buckets),
            Err(PolicyViolation::SessionTtlTooLong)
        );
        assert_eq!(
            evaluate_batch(
                false,
                2_001,
                &s,
                &[ClassifiedIntent::AllowedTargetCall],
                &mut buckets
            ),
            Err(PolicyViolation::SessionExpired)
        );
    }

    // P-02: Rejects empty auth_contexts and CreateContractHostFn
    #[test]
    fn p02_rejects_empty_contexts_and_host_fn() {
        let s = sample_session();
        let mut buckets = [sample_usdc_bucket()];
        assert_eq!(
            evaluate_batch(false, 1_000, &s, &[], &mut buckets),
            Err(PolicyViolation::EmptyAuthContexts)
        );
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::HostCreateContract],
                &mut buckets
            ),
            Err(PolicyViolation::HostFnForbiddenForSession)
        );
    }

    // P-03: Blocks self-contract admin invocation
    #[test]
    fn p03_blocks_self_contract_invocation() {
        let s = sample_session();
        let mut buckets = [sample_usdc_bucket()];
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[
                    ClassifiedIntent::AllowedTargetCall,
                    ClassifiedIntent::SelfContractCall
                ],
                &mut buckets
            ),
            Err(PolicyViolation::SelfAdminForbiddenForSession)
        );
    }

    // P-04: Blocks SAC approve / burn / transfer_from and wrong transfer source
    #[test]
    fn p04_blocks_sac_approve_and_burn() {
        let s = sample_session();
        let mut buckets = [sample_usdc_bucket()];
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::ForbiddenTokenFn],
                &mut buckets
            ),
            Err(PolicyViolation::TokenFunctionForbidden)
        );
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::WrongTransferSource],
                &mut buckets
            ),
            Err(PolicyViolation::InvalidTransferSource)
        );
    }

    // P-05: Blocks unlisted recipients and denylisted recipients (even if allowlist disabled)
    #[test]
    fn p05_blocks_unlisted_recipient_and_denylist() {
        let mut s = sample_session();
        let mut buckets = [sample_usdc_bucket()];
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::TokenTransfer {
                    token_idx: 0,
                    amount: 10_000_000,
                    recipient_allowed: false,
                    recipient_denylisted: false,
                }],
                &mut buckets
            ),
            Err(PolicyViolation::RecipientNotAllowed)
        );

        s.enforce_recipient_allowlist = false;
        assert_eq!(
            evaluate_batch(
                false,
                1_000,
                &s,
                &[ClassifiedIntent::TokenTransfer {
                    token_idx: 0,
                    amount: 10_000_000,
                    recipient_allowed: true,
                    recipient_denylisted: true,
                }],
                &mut buckets
            ),
            Err(PolicyViolation::RecipientDenylisted)
        );
    }

    // P-06: Aggregates multiple transfers in a single tx to defeat split-drain bypasses
    #[test]
    fn p06_aggregates_split_transfers_in_single_tx() {
        let s = sample_session();
        let mut buckets = [sample_usdc_bucket()]; // timelock=50 USDC, max_per_tx=100 USDC

        // 30 USDC + 30 USDC = 60 USDC > 50 USDC timelock threshold
        let split_timelock = [
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: 300_000_000,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: 300_000_000,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
        ];
        assert_eq!(
            evaluate_batch(false, 1_000, &s, &split_timelock, &mut buckets),
            Err(PolicyViolation::ExceedsTimelockThreshold)
        );

        // 60 USDC + 60 USDC = 120 USDC > 100 USDC hard per-tx cap
        let split_max = [
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: 600_000_000,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: 600_000_000,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
        ];
        assert_eq!(
            evaluate_batch(false, 1_000, &s, &split_max, &mut buckets),
            Err(PolicyViolation::ExceedsPerTxCap)
        );
    }

    // P-07: Rolling window budget, call velocity cap, and ledger-advance recovery
    #[test]
    fn p07_rolling_window_budget_velocity_and_reset() {
        let mut s = sample_session(); // window=100 ledgers, max_calls=3
        let mut buckets = [TokenBucket::new(
            500_000_000,
            500_000_000,
            900_000_000, // 90 USDC window budget
            0,
            0,
            0,
        )];

        // Call 1 at ledger 1000: 40 USDC -> allowed
        let intent_40 = [ClassifiedIntent::TokenTransfer {
            token_idx: 0,
            amount: 400_000_000,
            recipient_allowed: true,
            recipient_denylisted: false,
        }];
        let u1 = evaluate_batch(false, 1_000, &s, &intent_40, &mut buckets).unwrap();
        s.window_start_ledger = u1.active_window_start;
        s.calls_in_window = u1.new_calls_in_window;
        assert_eq!(buckets[0].spent_in_window, 400_000_000);

        // Call 2 at ledger 1020: 40 USDC -> allowed (80 / 90 USDC)
        let u2 = evaluate_batch(false, 1_020, &s, &intent_40, &mut buckets).unwrap();
        s.window_start_ledger = u2.active_window_start;
        s.calls_in_window = u2.new_calls_in_window;
        assert_eq!(buckets[0].spent_in_window, 800_000_000);

        // Call 3 at ledger 1030: 20 USDC -> exceeds 90 USDC window budget!
        let intent_20 = [ClassifiedIntent::TokenTransfer {
            token_idx: 0,
            amount: 200_000_000,
            recipient_allowed: true,
            recipient_denylisted: false,
        }];
        assert_eq!(
            evaluate_batch(false, 1_030, &s, &intent_20, &mut buckets),
            Err(PolicyViolation::WindowBudgetExceeded)
        );

        // Call 3 at ledger 1030: 10 USDC -> allowed (90 / 90 USDC, 3/3 calls)
        let intent_10 = [ClassifiedIntent::TokenTransfer {
            token_idx: 0,
            amount: 100_000_000,
            recipient_allowed: true,
            recipient_denylisted: false,
        }];
        let u3 = evaluate_batch(false, 1_030, &s, &intent_10, &mut buckets).unwrap();
        s.window_start_ledger = u3.active_window_start;
        s.calls_in_window = u3.new_calls_in_window;

        // Call 4 at ledger 1099: even a zero-spend target call hits VelocityLimitExceeded (4 > 3)
        assert_eq!(
            evaluate_batch(
                false,
                1_099,
                &s,
                &[ClassifiedIntent::AllowedTargetCall],
                &mut buckets
            ),
            Err(PolicyViolation::VelocityLimitExceeded)
        );

        // Advance to ledger 1100 (1000 + 100): rolling window resets! 40 USDC succeeds again
        let u4 = evaluate_batch(false, 1_100, &s, &intent_40, &mut buckets).unwrap();
        assert_eq!(u4.active_window_start, 1_100);
        assert_eq!(u4.new_calls_in_window, 1);
        assert_eq!(buckets[0].spent_in_window, 400_000_000);
        assert_eq!(buckets[0].total_spent, 1_300_000_000);
    }

    // P-08: Checked arithmetic protects against i128::MAX overflow attacks
    #[test]
    fn p08_overflow_checked_arithmetic() {
        let s = sample_session();
        let mut buckets = [TokenBucket::new(i128::MAX, i128::MAX, i128::MAX, 100, i128::MAX - 50, 1_000)];
        let huge = [
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: i128::MAX,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
            ClassifiedIntent::TokenTransfer {
                token_idx: 0,
                amount: 1,
                recipient_allowed: true,
                recipient_denylisted: false,
            },
        ];
        assert_eq!(
            evaluate_batch(false, 1_000, &s, &huge, &mut buckets),
            Err(PolicyViolation::ArithmeticOverflow)
        );
    }
}
