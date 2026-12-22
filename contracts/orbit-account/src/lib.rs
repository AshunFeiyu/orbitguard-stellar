#![no_std]
#![deny(unsafe_code)]

pub mod audit;
pub mod auth;
pub mod parser;
pub mod timelock;

use orbit_policy::{
    evaluate_batch, resolve_active_window, validate_session_config, PolicyViolation, SessionMeta,
    TokenBucket,
};
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    symbol_short, Address, Bytes, BytesN, Env, Map, Symbol, Vec,
};

use crate::{
    audit::{list_recent_audit, record_audit},
    auth::verify_and_enforce,
    parser::{classify_auth_contexts, MAX_TOKENS_PER_TX},
    timelock::{
        bump_recent_proposals_ttl, cancel_proposal, enqueue_proposal, execute_proposal,
        list_recent_proposals,
    },
};

/// Automatic Soroban storage TTL thresholds & extensions (~7 days threshold -> ~30 days target at 5s/ledger).
pub const INSTANCE_TTL_THRESHOLD: u32 = 120_960;
pub const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 120_960;
pub const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

pub(crate) fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

pub(crate) fn extend_persistent_ttl(env: &Env, key: &StorageKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum OrbitError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    UnauthorizedOwner = 3,
    UnauthorizedProposer = 4,
    UnknownSessionKey = 5,
    PasskeyNotConfigured = 6,
    PasskeyChallengeMismatch = 7,
    TooManyDistinctTokensInTx = 8,
    TooManyAuthContexts = 9,

    // PolicyViolation 1:1 error space (10..=30)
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

    // Timelock error space (40..=43)
    TimelockNotFound = 40,
    TimelockNotReady = 41,
    TimelockAlreadySettled = 42,
    TimelockDelayTooShort = 43,
}

pub const fn map_violation(v: PolicyViolation) -> OrbitError {
    match v {
        PolicyViolation::AccountFrozen => OrbitError::AccountFrozen,
        PolicyViolation::SessionRevoked => OrbitError::SessionRevoked,
        PolicyViolation::ImmortalSessionForbidden => OrbitError::ImmortalSessionForbidden,
        PolicyViolation::SessionTtlTooLong => OrbitError::SessionTtlTooLong,
        PolicyViolation::SessionExpired => OrbitError::SessionExpired,
        PolicyViolation::EmptyAuthContexts => OrbitError::EmptyAuthContexts,
        PolicyViolation::HostFnForbiddenForSession => OrbitError::HostFnForbiddenForSession,
        PolicyViolation::SelfAdminForbiddenForSession => OrbitError::SelfAdminForbiddenForSession,
        PolicyViolation::TargetContractNotAllowed => OrbitError::TargetContractNotAllowed,
        PolicyViolation::TokenFunctionForbidden => OrbitError::TokenFunctionForbidden,
        PolicyViolation::MalformedTokenArgs => OrbitError::MalformedTokenArgs,
        PolicyViolation::InvalidTransferSource => OrbitError::InvalidTransferSource,
        PolicyViolation::InvalidAmount => OrbitError::InvalidAmount,
        PolicyViolation::RecipientDenylisted => OrbitError::RecipientDenylisted,
        PolicyViolation::RecipientNotAllowed => OrbitError::RecipientNotAllowed,
        PolicyViolation::ExceedsTimelockThreshold => OrbitError::ExceedsTimelockThreshold,
        PolicyViolation::ExceedsPerTxCap => OrbitError::ExceedsPerTxCap,
        PolicyViolation::WindowBudgetExceeded => OrbitError::WindowBudgetExceeded,
        PolicyViolation::VelocityLimitExceeded => OrbitError::VelocityLimitExceeded,
        PolicyViolation::ArithmeticOverflow => OrbitError::ArithmeticOverflow,
        PolicyViolation::InvalidPolicyConfig => OrbitError::InvalidPolicyConfig,
    }
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageKey {
    Config,
    SessionIndex,
    Session(BytesN<32>),
    Denylist(Address),
    Proposer(Address),
    Timelock(u64),
    AuditSeq,
    AuditSlot(u32),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ed25519Proof {
    pub pubkey: BytesN<32>,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyProof {
    pub pubkey: BytesN<65>,
    pub signature: BytesN<64>,
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrbitAuthProof {
    OwnerEd25519(Ed25519Proof),
    OwnerPasskey(PasskeyProof),
    SessionEd25519(Ed25519Proof),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountConfig {
    pub owner_ed25519: BytesN<32>,
    pub owner_passkey: Option<BytesN<65>>,
    pub guardian: Address,
    pub frozen: bool,
    pub min_timelock_delay_ledgers: u32,
    pub max_session_ttl_ledgers: u32,
    pub total_allowed_txs: u64,
    pub total_queued_timelocks: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowedTarget {
    pub contract: Address,
    pub fn_name: Symbol,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenCap {
    pub max_per_tx: i128,
    pub timelock_threshold: i128,
    pub window_budget: i128,
    pub spent_in_window: i128,
    pub total_spent: i128,
    pub token_window_start: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPolicy {
    pub session_id: BytesN<32>,
    pub label: Symbol,
    pub expires_ledger: u32,
    pub revoked: bool,
    pub window_ledgers: u32,
    pub max_calls_per_window: u32,
    pub window_start_ledger: u32,
    pub calls_in_window: u32,
    pub enforce_recipient_allowlist: bool,
    pub allowed_recipients: Vec<Address>,
    pub allowed_targets: Vec<AllowedTarget>,
    pub token_caps: Map<Address, TokenCap>,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProposalStatus {
    Queued = 0,
    Executed = 1,
    Cancelled = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelockProposal {
    pub id: u64,
    pub token: Address,
    pub to: Address,
    pub amount: i128,
    pub created_ledger: u32,
    pub eta_ledger: u32,
    pub memo: Symbol,
    pub status: ProposalStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub ledger: u32,
    pub timestamp: u64,
    pub action: Symbol,
    pub actor_key: BytesN<32>,
    pub target: Option<Address>,
    pub amount: i128,
    pub detail_code: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimulationResult {
    pub allowed: bool,
    pub error_code: u32,
    pub current_ledger: u32,
    pub active_window_start: u32,
    pub projected_calls_in_window: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSnapshot {
    pub current_ledger: u32,
    pub config: AccountConfig,
    pub sessions: Vec<SessionPolicy>,
    pub timelocks: Vec<TimelockProposal>,
    pub recent_audit: Vec<AuditEntry>,
}

#[contract]
pub struct OrbitAccount;

#[contractimpl]
impl CustomAccountInterface for OrbitAccount {
    type Signature = OrbitAuthProof;
    type Error = OrbitError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: OrbitAuthProof,
        auth_contexts: Vec<Context>,
    ) -> Result<(), OrbitError> {
        verify_and_enforce(&env, signature_payload, signatures, auth_contexts)?;
        extend_instance_ttl(&env);
        Ok(())
    }
}

#[contractimpl]
impl OrbitAccount {
    /// One-time initialization of the OrbitGuard Custom Account smart treasury.
    pub fn init(
        env: Env,
        owner_ed25519: BytesN<32>,
        guardian: Address,
        min_timelock_delay_ledgers: u32,
        max_session_ttl_ledgers: u32,
    ) -> Result<(), OrbitError> {
        if env.storage().instance().has(&StorageKey::Config) {
            return Err(OrbitError::AlreadyInitialized);
        }
        if max_session_ttl_ledgers == 0 {
            return Err(OrbitError::InvalidPolicyConfig);
        }

        let cfg = AccountConfig {
            owner_ed25519: owner_ed25519.clone(),
            owner_passkey: None,
            guardian,
            frozen: false,
            min_timelock_delay_ledgers,
            max_session_ttl_ledgers,
            total_allowed_txs: 0,
            total_queued_timelocks: 0,
        };

        env.storage().instance().set(&StorageKey::Config, &cfg);
        let empty_idx: Vec<BytesN<32>> = Vec::new(&env);
        env.storage()
            .instance()
            .set(&StorageKey::SessionIndex, &empty_idx);
        extend_instance_ttl(&env);

        record_audit(
            &env,
            symbol_short!("init"),
            owner_ed25519,
            None,
            0,
            max_session_ttl_ledgers,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Owner Control Plane (requires `self.require_auth()` -> OwnerEd25519 / OwnerPasskey only)
    // -------------------------------------------------------------------------

    /// Registers or updates a scoped AI Agent Session Key policy.
    pub fn upsert_session(env: Env, mut policy: SessionPolicy) -> Result<(), OrbitError> {
        let self_addr = env.current_contract_address();
        self_addr.require_auth();

        let cfg = Self::load_config(&env)?;

        // Never allow `allowed_targets` to point to `self` or to a SAC token in `token_caps`.
        for t in policy.allowed_targets.iter() {
            if t.contract == self_addr || policy.token_caps.contains_key(t.contract.clone()) {
                return Err(OrbitError::InvalidPolicyConfig);
            }
        }

        if policy.token_caps.is_empty() && policy.allowed_targets.is_empty() {
            return Err(OrbitError::InvalidPolicyConfig);
        }
        if (policy.token_caps.len() as usize) > MAX_TOKENS_PER_TX {
            return Err(OrbitError::TooManyDistinctTokensInTx);
        }

        let zero_bucket = TokenBucket::new(0, 0, 0, 0, 0, 0);
        let mut buckets = [zero_bucket; MAX_TOKENS_PER_TX];
        let mut b_len = 0usize;
        for (_, cap) in policy.token_caps.iter() {
            buckets[b_len] = TokenBucket::new(
                cap.max_per_tx,
                cap.timelock_threshold,
                cap.window_budget,
                cap.spent_in_window,
                cap.total_spent,
                cap.token_window_start,
            );
            b_len += 1;
        }

        let meta = SessionMeta {
            expires_ledger: policy.expires_ledger,
            revoked: policy.revoked,
            window_ledgers: policy.window_ledgers,
            max_calls_per_window: policy.max_calls_per_window,
            window_start_ledger: policy.window_start_ledger,
            calls_in_window: policy.calls_in_window,
            enforce_recipient_allowlist: policy.enforce_recipient_allowlist,
        };

        let now = env.ledger().sequence();
        validate_session_config(now, cfg.max_session_ttl_ledgers, &meta, &buckets[..b_len])
            .map_err(map_violation)?;

        if policy.window_start_ledger == 0 {
            policy.window_start_ledger = now;
        }

        let sid = policy.session_id.clone();
        let session_key = StorageKey::Session(sid.clone());
        env.storage().persistent().set(&session_key, &policy);
        extend_persistent_ttl(&env, &session_key);

        let mut idx: Vec<BytesN<32>> = env
            .storage()
            .instance()
            .get(&StorageKey::SessionIndex)
            .unwrap_or_else(|| Vec::new(&env));
        let mut exists = false;
        for existing in idx.iter() {
            if existing == sid {
                exists = true;
                break;
            }
        }
        if !exists {
            idx.push_back(sid.clone());
            env.storage().instance().set(&StorageKey::SessionIndex, &idx);
        }
        extend_instance_ttl(&env);

        record_audit(
            &env,
            symbol_short!("sess_set"),
            sid,
            None,
            0,
            policy.expires_ledger,
        );
        Ok(())
    }

    /// Owner-initiated revocation of a specific AI Agent session key.
    pub fn revoke_session(env: Env, session_id: BytesN<32>) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let _ = Self::load_config(&env)?;

        let session_key = StorageKey::Session(session_id.clone());
        let mut policy: SessionPolicy = env
            .storage()
            .persistent()
            .get(&session_key)
            .ok_or(OrbitError::UnknownSessionKey)?;
        policy.revoked = true;
        env.storage().persistent().set(&session_key, &policy);
        extend_persistent_ttl(&env, &session_key);
        extend_instance_ttl(&env);

        record_audit(&env, symbol_short!("sess_rev"), session_id, None, 0, 1);
        Ok(())
    }

    /// Registers or removes an optional WebAuthn / Passkey (`secp256r1` uncompressed 65-byte SEC1) Owner key.
    pub fn set_passkey_owner(
        env: Env,
        passkey_pubkey: Option<BytesN<65>>,
    ) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let mut cfg = Self::load_config(&env)?;

        if let Some(ref pk) = passkey_pubkey {
            if pk.get_unchecked(0) != 0x04 {
                return Err(OrbitError::InvalidPolicyConfig);
            }
        }
        cfg.owner_passkey = passkey_pubkey;
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);

        record_audit(
            &env,
            symbol_short!("pk_set"),
            cfg.owner_ed25519,
            None,
            0,
            if cfg.owner_passkey.is_some() { 1 } else { 0 },
        );
        Ok(())
    }

    /// Updates the maximum permitted Session Key TTL (in ledgers); strictly Owner-only.
    pub fn set_max_session_ttl(env: Env, new_max_ttl_ledgers: u32) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let mut cfg = Self::load_config(&env)?;
        if new_max_ttl_ledgers == 0 {
            return Err(OrbitError::InvalidPolicyConfig);
        }
        cfg.max_session_ttl_ledgers = new_max_ttl_ledgers;
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);

        record_audit(
            &env,
            symbol_short!("ttl_cap"),
            cfg.owner_ed25519,
            None,
            0,
            new_max_ttl_ledgers,
        );
        Ok(())
    }

    /// Rotates the primary Owner Ed25519 cold key.
    pub fn rotate_owner(env: Env, new_owner_ed25519: BytesN<32>) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let mut cfg = Self::load_config(&env)?;
        cfg.owner_ed25519 = new_owner_ed25519.clone();
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);
        record_audit(&env, symbol_short!("own_rot"), new_owner_ed25519, None, 0, 0);
        Ok(())
    }

    /// Rotates the Guardian circuit-breaker address.
    pub fn set_guardian(env: Env, new_guardian: Address) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let mut cfg = Self::load_config(&env)?;
        cfg.guardian = new_guardian.clone();
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);
        record_audit(
            &env,
            symbol_short!("grd_set"),
            cfg.owner_ed25519,
            Some(new_guardian),
            0,
            0,
        );
        Ok(())
    }

    /// Adds or removes an address from the global recipient denylist (overrides session allowlists).
    pub fn set_denylist_recipient(
        env: Env,
        recipient: Address,
        denied: bool,
    ) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let cfg = Self::load_config(&env)?;
        let denylist_key = StorageKey::Denylist(recipient.clone());
        env.storage().persistent().set(&denylist_key, &denied);
        extend_persistent_ttl(&env, &denylist_key);
        extend_instance_ttl(&env);
        record_audit(
            &env,
            symbol_short!("denylist"),
            cfg.owner_ed25519,
            Some(recipient),
            0,
            if denied { 1 } else { 0 },
        );
        Ok(())
    }

    /// Authorizes or deauthorizes an external proposer address to submit Timelock payout requests.
    pub fn set_proposer(env: Env, proposer: Address, allowed: bool) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let cfg = Self::load_config(&env)?;
        let proposer_key = StorageKey::Proposer(proposer.clone());
        env.storage().persistent().set(&proposer_key, &allowed);
        extend_persistent_ttl(&env, &proposer_key);
        extend_instance_ttl(&env);
        record_audit(
            &env,
            symbol_short!("proposer"),
            cfg.owner_ed25519,
            Some(proposer),
            0,
            if allowed { 1 } else { 0 },
        );
        Ok(())
    }

    /// Lifts an emergency Guardian freeze (strictly Owner-only; Guardian can NEVER unfreeze).
    pub fn unfreeze(env: Env) -> Result<(), OrbitError> {
        env.current_contract_address().require_auth();
        let mut cfg = Self::load_config(&env)?;
        cfg.frozen = false;
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);
        record_audit(&env, symbol_short!("unfreeze"), cfg.owner_ed25519, None, 0, 0);
        Ok(())
    }

    /// Executes a matured Timelock proposal after `eta_ledger` has elapsed.
    pub fn execute_timelock(env: Env, proposal_id: u64) -> Result<TimelockProposal, OrbitError> {
        env.current_contract_address().require_auth();
        let cfg = Self::load_config(&env)?;
        execute_proposal(&env, &cfg, proposal_id)
    }

    /// Owner cancellation of a queued Timelock proposal.
    pub fn cancel_timelock(env: Env, proposal_id: u64) -> Result<TimelockProposal, OrbitError> {
        env.current_contract_address().require_auth();
        let cfg = Self::load_config(&env)?;
        cancel_proposal(&env, cfg.owner_ed25519, proposal_id)
    }

    // -------------------------------------------------------------------------
    // Guardian Emergency Circuit Breaker (tighten-only: freeze / revoke / cancel)
    // -------------------------------------------------------------------------

    /// Immediately freezes all Session Key activity and outbound payouts.
    pub fn guardian_freeze(env: Env) -> Result<(), OrbitError> {
        let mut cfg = Self::load_config(&env)?;
        cfg.guardian.require_auth();
        cfg.frozen = true;
        env.storage().instance().set(&StorageKey::Config, &cfg);
        extend_instance_ttl(&env);
        record_audit(
            &env,
            symbol_short!("g_freeze"),
            BytesN::from_array(&env, &[0xFF; 32]),
            Some(cfg.guardian),
            0,
            1,
        );
        Ok(())
    }

    /// Emergency single-agent revocation by Guardian without freezing unrelated healthy agents.
    pub fn guardian_revoke_session(env: Env, session_id: BytesN<32>) -> Result<(), OrbitError> {
        let cfg = Self::load_config(&env)?;
        cfg.guardian.require_auth();

        let session_key = StorageKey::Session(session_id.clone());
        let mut policy: SessionPolicy = env
            .storage()
            .persistent()
            .get(&session_key)
            .ok_or(OrbitError::UnknownSessionKey)?;
        policy.revoked = true;
        env.storage().persistent().set(&session_key, &policy);
        extend_persistent_ttl(&env, &session_key);
        extend_instance_ttl(&env);

        record_audit(
            &env,
            symbol_short!("g_revoke"),
            session_id,
            Some(cfg.guardian),
            0,
            1,
        );
        Ok(())
    }

    /// Emergency cancellation of a queued Timelock payout by Guardian prior to settlement.
    pub fn guardian_cancel_timelock(
        env: Env,
        proposal_id: u64,
    ) -> Result<TimelockProposal, OrbitError> {
        let cfg = Self::load_config(&env)?;
        cfg.guardian.require_auth();
        cancel_proposal(&env, BytesN::from_array(&env, &[0xFE; 32]), proposal_id)
    }

    // -------------------------------------------------------------------------
    // High-Value Timelock Queue Proposal
    // -------------------------------------------------------------------------

    /// Enqueues a high-value payout exceeding instant agent caps into the delayed Timelock queue.
    pub fn propose_timelock(
        env: Env,
        proposer: Address,
        token: Address,
        to: Address,
        amount: i128,
        delay_ledgers: u32,
        memo: Symbol,
    ) -> Result<u64, OrbitError> {
        proposer.require_auth();
        let mut cfg = Self::load_config(&env)?;
        let self_addr = env.current_contract_address();

        if proposer != self_addr {
            let allowed = env
                .storage()
                .persistent()
                .get::<_, bool>(&StorageKey::Proposer(proposer.clone()))
                .unwrap_or(false);
            if !allowed {
                return Err(OrbitError::UnauthorizedProposer);
            }
        }

        let owner_tag = cfg.owner_ed25519.clone();
        let proposal_id = enqueue_proposal(
            &env,
            &mut cfg,
            owner_tag,
            token,
            to,
            amount,
            delay_ledgers,
            memo,
        )?;
        extend_instance_ttl(&env);
        Ok(proposal_id)
    }

    // -------------------------------------------------------------------------
    // Permissionless Soroban Storage TTL Maintenance
    // -------------------------------------------------------------------------

    /// Permissionlessly extends the contract instance TTL and all tracked active `Session`
    /// and recent `Timelock` persistent storage entries, returning the count of extended persistent keys.
    pub fn bump_ttl(env: Env) -> Result<u32, OrbitError> {
        let cfg = Self::load_config(&env)?;
        extend_instance_ttl(&env);

        let now = env.ledger().sequence();
        let idx: Vec<BytesN<32>> = env
            .storage()
            .instance()
            .get(&StorageKey::SessionIndex)
            .unwrap_or_else(|| Vec::new(&env));

        let mut extended: u32 = 0;
        for sid in idx.iter() {
            let key = StorageKey::Session(sid);
            if let Some(policy) = env.storage().persistent().get::<_, SessionPolicy>(&key) {
                if !policy.revoked && now <= policy.expires_ledger {
                    extend_persistent_ttl(&env, &key);
                    extended = extended.saturating_add(1);
                }
            }
        }

        extended = extended.saturating_add(bump_recent_proposals_ttl(
            &env,
            cfg.total_queued_timelocks,
        ));

        Ok(extended)
    }

    // -------------------------------------------------------------------------
    // Read-Only Preflight Simulation & Console Telemetry Views
    // -------------------------------------------------------------------------

    /// Zero-mutation dry-run of `__check_auth` policy enforcement for an AI Agent session key.
    pub fn simulate_session_check(
        env: Env,
        session_id: BytesN<32>,
        auth_contexts: Vec<Context>,
    ) -> SimulationResult {
        let now = env.ledger().sequence();
        let cfg = match Self::load_config(&env) {
            Ok(c) => c,
            Err(e) => {
                return SimulationResult {
                    allowed: false,
                    error_code: e as u32,
                    current_ledger: now,
                    active_window_start: 0,
                    projected_calls_in_window: 0,
                }
            }
        };

        let policy: SessionPolicy = match env
            .storage()
            .persistent()
            .get(&StorageKey::Session(session_id))
        {
            Some(p) => p,
            None => {
                return SimulationResult {
                    allowed: false,
                    error_code: OrbitError::UnknownSessionKey as u32,
                    current_ledger: now,
                    active_window_start: 0,
                    projected_calls_in_window: 0,
                }
            }
        };

        let self_addr = env.current_contract_address();
        let mut parsed = match classify_auth_contexts(&env, &self_addr, &policy, &auth_contexts) {
            Ok(p) => p,
            Err(e) => {
                return SimulationResult {
                    allowed: false,
                    error_code: e as u32,
                    current_ledger: now,
                    active_window_start: policy.window_start_ledger,
                    projected_calls_in_window: policy.calls_in_window,
                }
            }
        };

        let meta = SessionMeta {
            expires_ledger: policy.expires_ledger,
            revoked: policy.revoked,
            window_ledgers: policy.window_ledgers,
            max_calls_per_window: policy.max_calls_per_window,
            window_start_ledger: policy.window_start_ledger,
            calls_in_window: policy.calls_in_window,
            enforce_recipient_allowlist: policy.enforce_recipient_allowlist,
        };

        match evaluate_batch(
            cfg.frozen,
            now,
            &meta,
            &parsed.intents[..parsed.intent_len],
            &mut parsed.buckets[..parsed.bucket_len],
        ) {
            Ok(win) => SimulationResult {
                allowed: true,
                error_code: 0,
                current_ledger: now,
                active_window_start: win.active_window_start,
                projected_calls_in_window: win.new_calls_in_window,
            },
            Err(v) => {
                let (active_start, active_calls) = resolve_active_window(now, &meta);
                SimulationResult {
                    allowed: false,
                    error_code: map_violation(v) as u32,
                    current_ledger: now,
                    active_window_start: active_start,
                    projected_calls_in_window: active_calls,
                }
            }
        }
    }

    pub fn get_config(env: Env) -> Result<AccountConfig, OrbitError> {
        Self::load_config(&env)
    }

    pub fn get_session(env: Env, session_id: BytesN<32>) -> Option<SessionPolicy> {
        env.storage().persistent().get(&StorageKey::Session(session_id))
    }

    pub fn get_timelock(env: Env, proposal_id: u64) -> Option<TimelockProposal> {
        env.storage()
            .persistent()
            .get(&StorageKey::Timelock(proposal_id))
    }

    /// Exports a complete single-RPC dashboard state snapshot for the Web Console & AI Agents.
    pub fn get_snapshot(env: Env) -> Result<AccountSnapshot, OrbitError> {
        let now = env.ledger().sequence();
        let cfg = Self::load_config(&env)?;
        let idx: Vec<BytesN<32>> = env
            .storage()
            .instance()
            .get(&StorageKey::SessionIndex)
            .unwrap_or_else(|| Vec::new(&env));

        let mut sessions = Vec::new(&env);
        for sid in idx.iter() {
            if let Some(mut p) = env
                .storage()
                .persistent()
                .get::<_, SessionPolicy>(&StorageKey::Session(sid))
            {
                // Project effective rolling-window counters at `now` for immediate UI accuracy.
                let meta = SessionMeta {
                    expires_ledger: p.expires_ledger,
                    revoked: p.revoked,
                    window_ledgers: p.window_ledgers,
                    max_calls_per_window: p.max_calls_per_window,
                    window_start_ledger: p.window_start_ledger,
                    calls_in_window: p.calls_in_window,
                    enforce_recipient_allowlist: p.enforce_recipient_allowlist,
                };
                let (active_start, active_calls) = resolve_active_window(now, &meta);
                if active_start != p.window_start_ledger {
                    p.window_start_ledger = active_start;
                    p.calls_in_window = active_calls;
                    for (tok, mut cap) in p.token_caps.iter() {
                        cap.spent_in_window = 0;
                        cap.token_window_start = active_start;
                        p.token_caps.set(tok, cap);
                    }
                }
                sessions.push_back(p);
            }
        }

        let timelocks = list_recent_proposals(&env, cfg.total_queued_timelocks);
        let recent_audit = list_recent_audit(&env);

        Ok(AccountSnapshot {
            current_ledger: now,
            config: cfg,
            sessions,
            timelocks,
            recent_audit,
        })
    }

    fn load_config(env: &Env) -> Result<AccountConfig, OrbitError> {
        env.storage()
            .instance()
            .get(&StorageKey::Config)
            .ok_or(OrbitError::NotInitialized)
    }
}

#[cfg(test)]
mod test;
