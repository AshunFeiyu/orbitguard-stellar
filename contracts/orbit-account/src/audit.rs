use soroban_sdk::{contractevent, Address, BytesN, Env, Symbol, Vec};

use crate::{extend_persistent_ttl, AuditEntry, StorageKey};

pub const AUDIT_RING_CAPACITY: u32 = 32;

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrbitAuditEvent {
    #[topic]
    pub action: Symbol,
    pub seq: u64,
    pub ledger: u32,
    pub actor_key: BytesN<32>,
    pub target: Option<Address>,
    pub amount: i128,
    pub detail_code: u32,
}

/// Appends a bounded audit record to the 32-slot ring buffer and publishes a typed `#[contractevent]`.
pub fn record_audit(
    env: &Env,
    action: Symbol,
    actor_key: BytesN<32>,
    target: Option<Address>,
    amount: i128,
    detail_code: u32,
) -> u64 {
    let next_seq: u64 = env
        .storage()
        .instance()
        .get::<_, u64>(&StorageKey::AuditSeq)
        .unwrap_or(0)
        .saturating_add(1);

    let ledger = env.ledger().sequence();
    let slot = ((next_seq - 1) % (AUDIT_RING_CAPACITY as u64)) as u32;
    let entry = AuditEntry {
        seq: next_seq,
        ledger,
        timestamp: env.ledger().timestamp(),
        action: action.clone(),
        actor_key: actor_key.clone(),
        target: target.clone(),
        amount,
        detail_code,
    };

    env.storage().instance().set(&StorageKey::AuditSeq, &next_seq);
    let slot_key = StorageKey::AuditSlot(slot);
    env.storage().persistent().set(&slot_key, &entry);
    extend_persistent_ttl(env, &slot_key);

    OrbitAuditEvent {
        action,
        seq: next_seq,
        ledger,
        actor_key,
        target,
        amount,
        detail_code,
    }
    .publish(env);

    next_seq
}

/// Reads up to `AUDIT_RING_CAPACITY` most recent audit entries in chronological order (oldest -> newest).
pub fn list_recent_audit(env: &Env) -> Vec<AuditEntry> {
    let mut out = Vec::new(env);
    let total_seq: u64 = env
        .storage()
        .instance()
        .get(&StorageKey::AuditSeq)
        .unwrap_or(0);
    if total_seq == 0 {
        return out;
    }

    let cap = AUDIT_RING_CAPACITY as u64;
    let start_seq = if total_seq > cap {
        total_seq - cap + 1
    } else {
        1
    };

    let mut seq = start_seq;
    while seq <= total_seq {
        let slot = ((seq - 1) % cap) as u32;
        if let Some(entry) = env
            .storage()
            .persistent()
            .get::<_, AuditEntry>(&StorageKey::AuditSlot(slot))
        {
            out.push_back(entry);
        }
        seq += 1;
    }
    out
}
