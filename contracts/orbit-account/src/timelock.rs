use soroban_sdk::{symbol_short, token, Address, BytesN, Env, Symbol, Vec};

use crate::{
    audit::record_audit, extend_instance_ttl, extend_persistent_ttl, AccountConfig, OrbitError,
    ProposalStatus, StorageKey, TimelockProposal,
};

pub const MAX_TRACKED_TIMELOCKS: u32 = 32;

/// Queues a high-value outflow into the timelock queue instead of executing immediately.
pub fn enqueue_proposal(
    env: &Env,
    cfg: &mut AccountConfig,
    proposer_tag: BytesN<32>,
    token: Address,
    to: Address,
    amount: i128,
    delay_ledgers: u32,
    memo: Symbol,
) -> Result<u64, OrbitError> {
    if cfg.frozen {
        return Err(OrbitError::AccountFrozen);
    }
    if amount <= 0 {
        return Err(OrbitError::InvalidAmount);
    }
    if delay_ledgers < cfg.min_timelock_delay_ledgers {
        return Err(OrbitError::TimelockDelayTooShort);
    }
    let denylisted = env
        .storage()
        .persistent()
        .get::<_, bool>(&StorageKey::Denylist(to.clone()))
        .unwrap_or(false);
    if denylisted {
        return Err(OrbitError::RecipientDenylisted);
    }

    let id = cfg.total_queued_timelocks.saturating_add(1);
    let now_ledger = env.ledger().sequence();
    let eta_ledger = now_ledger.saturating_add(delay_ledgers);

    let proposal = TimelockProposal {
        id,
        token,
        to: to.clone(),
        amount,
        created_ledger: now_ledger,
        eta_ledger,
        memo,
        status: ProposalStatus::Queued,
    };

    cfg.total_queued_timelocks = id;
    env.storage().instance().set(&StorageKey::Config, cfg);
    let tl_key = StorageKey::Timelock(id);
    env.storage().persistent().set(&tl_key, &proposal);
    extend_persistent_ttl(env, &tl_key);

    record_audit(
        env,
        symbol_short!("tl_queue"),
        proposer_tag,
        Some(to),
        amount,
        eta_ledger,
    );

    Ok(id)
}

/// Executes a matured `Queued` timelock proposal (must be called under Owner auth while unfrozen).
pub fn execute_proposal(
    env: &Env,
    cfg: &AccountConfig,
    proposal_id: u64,
) -> Result<TimelockProposal, OrbitError> {
    if cfg.frozen {
        return Err(OrbitError::AccountFrozen);
    }
    let mut proposal: TimelockProposal = env
        .storage()
        .persistent()
        .get(&StorageKey::Timelock(proposal_id))
        .ok_or(OrbitError::TimelockNotFound)?;

    if proposal.status != ProposalStatus::Queued {
        return Err(OrbitError::TimelockAlreadySettled);
    }
    if env.ledger().sequence() < proposal.eta_ledger {
        return Err(OrbitError::TimelockNotReady);
    }

    let denylisted = env
        .storage()
        .persistent()
        .get::<_, bool>(&StorageKey::Denylist(proposal.to.clone()))
        .unwrap_or(false);
    if denylisted {
        return Err(OrbitError::RecipientDenylisted);
    }

    // Mark executed prior to external token transfer (Checks-Effects-Interactions).
    proposal.status = ProposalStatus::Executed;
    let tl_key = StorageKey::Timelock(proposal_id);
    env.storage().persistent().set(&tl_key, &proposal);
    extend_persistent_ttl(env, &tl_key);
    extend_instance_ttl(env);

    let self_addr = env.current_contract_address();
    let token_client = token::Client::new(env, &proposal.token);
    token_client.transfer(&self_addr, &proposal.to, &proposal.amount);

    record_audit(
        env,
        symbol_short!("tl_exec"),
        cfg.owner_ed25519.clone(),
        Some(proposal.to.clone()),
        proposal.amount,
        proposal_id as u32,
    );

    Ok(proposal)
}

/// Cancels a `Queued` timelock proposal (accessible to Owner or Guardian emergency circuit breaker).
pub fn cancel_proposal(
    env: &Env,
    actor_tag: BytesN<32>,
    proposal_id: u64,
) -> Result<TimelockProposal, OrbitError> {
    let mut proposal: TimelockProposal = env
        .storage()
        .persistent()
        .get(&StorageKey::Timelock(proposal_id))
        .ok_or(OrbitError::TimelockNotFound)?;

    if proposal.status != ProposalStatus::Queued {
        return Err(OrbitError::TimelockAlreadySettled);
    }

    proposal.status = ProposalStatus::Cancelled;
    let tl_key = StorageKey::Timelock(proposal_id);
    env.storage().persistent().set(&tl_key, &proposal);
    extend_persistent_ttl(env, &tl_key);
    extend_instance_ttl(env);

    record_audit(
        env,
        symbol_short!("tl_cncl"),
        actor_tag,
        Some(proposal.to.clone()),
        proposal.amount,
        proposal_id as u32,
    );

    Ok(proposal)
}

/// Lists up to `MAX_TRACKED_TIMELOCKS` most recent proposals.
pub fn list_recent_proposals(env: &Env, total: u64) -> Vec<TimelockProposal> {
    let mut out = Vec::new(env);
    if total == 0 {
        return out;
    }
    let cap = MAX_TRACKED_TIMELOCKS as u64;
    let start = if total > cap { total - cap + 1 } else { 1 };
    let mut id = start;
    while id <= total {
        if let Some(p) = env
            .storage()
            .persistent()
            .get::<_, TimelockProposal>(&StorageKey::Timelock(id))
        {
            out.push_back(p);
        }
        id += 1;
    }
    out
}

/// Extends persistent TTL for up to `MAX_TRACKED_TIMELOCKS` most recent existing proposals.
pub fn bump_recent_proposals_ttl(env: &Env, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    let cap = MAX_TRACKED_TIMELOCKS as u64;
    let start = if total > cap { total - cap + 1 } else { 1 };
    let mut extended: u32 = 0;
    let mut id = start;
    while id <= total {
        let key = StorageKey::Timelock(id);
        if env.storage().persistent().has(&key) {
            extend_persistent_ttl(env, &key);
            extended = extended.saturating_add(1);
        }
        id += 1;
    }
    extended
}
