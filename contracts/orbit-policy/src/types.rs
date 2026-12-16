/// Deterministic policy violation codes (1:1 mapped to `OrbitError` in `orbit-account`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PolicyViolation {
    AccountFrozen = 10,
    SessionRevoked = 11,
    ImmortalSessionForbidden = 12,
    SessionTtlTooLong = 13,
    SessionExpired = 14,
    EmptyAuthContexts = 15,
    HostFnForbiddenForSession = 16,
    SelfAdminForbiddenForSession = 17,
    TargetContractNotAllowed = 18,
    TokenFunctionForbidden = 19,
    MalformedTokenArgs = 20,
    InvalidTransferSource = 21,
    InvalidAmount = 22,
    RecipientDenylisted = 23,
    RecipientNotAllowed = 24,
    ExceedsTimelockThreshold = 25,
    ExceedsPerTxCap = 26,
    WindowBudgetExceeded = 27,
    VelocityLimitExceeded = 28,
    ArithmeticOverflow = 29,
    InvalidPolicyConfig = 30,
}

/// Session-level lifecycle, rolling window, and call velocity parameters.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SessionMeta {
    pub expires_ledger: u32,
    pub revoked: bool,
    pub window_ledgers: u32,
    pub max_calls_per_window: u32,
    pub window_start_ledger: u32,
    pub calls_in_window: u32,
    pub enforce_recipient_allowlist: bool,
}

/// Per-token spending policy and mutable rolling-window accumulator.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TokenBucket {
    pub max_per_tx: i128,
    pub timelock_threshold: i128,
    pub window_budget: i128,
    pub spent_in_window: i128,
    pub total_spent: i128,
    pub token_window_start: u32,
    pub tx_delta: i128,
}

impl TokenBucket {
    pub const fn new(
        max_per_tx: i128,
        timelock_threshold: i128,
        window_budget: i128,
        spent_in_window: i128,
        total_spent: i128,
        token_window_start: u32,
    ) -> Self {
        Self {
            max_per_tx,
            timelock_threshold,
            window_budget,
            spent_in_window,
            total_spent,
            token_window_start,
            tx_delta: 0,
        }
    }
}

/// Pre-classified representation of a single Soroban `auth_contexts` entry.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClassifiedIntent {
    /// `Context::CreateContractHostFn` or `Context::CreateContractWithCtorHostFn`
    HostCreateContract,
    /// `context.contract == env.current_contract_address()`
    SelfContractCall,
    /// Invocation of an unapproved external contract or function
    UnlistedTargetCall,
    /// Invocation of an explicitly allowlisted `(contract, fn_name)` non-token target (e.g. x402 router)
    AllowedTargetCall,
    /// Invocation of a configured SAC token with any function other than `transfer` (e.g. `approve`, `burn`)
    ForbiddenTokenFn,
    /// `transfer` with invalid argument count or types
    MalformedTokenTransfer,
    /// `transfer` whose `from` argument is not the OrbitAccount address
    WrongTransferSource,
    /// Validated `transfer(self, to, amount)` against `token_buckets[token_idx]`
    TokenTransfer {
        token_idx: usize,
        amount: i128,
        recipient_allowed: bool,
        recipient_denylisted: bool,
    },
}

/// Updated session-level rolling window counters returned upon `ALLOWED`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WindowUpdate {
    pub active_window_start: u32,
    pub new_calls_in_window: u32,
}
