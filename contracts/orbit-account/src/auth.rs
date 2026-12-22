use orbit_policy::{evaluate_batch, PolicyViolation, SessionMeta};
use soroban_sdk::{
    auth::Context, crypto::Hash, symbol_short, Address, Bytes, Env, Vec,
};

use crate::{
    audit::record_audit,
    extend_persistent_ttl,
    map_violation,
    parser::classify_auth_contexts,
    AccountConfig, Ed25519Proof, OrbitAuthProof, OrbitError, PasskeyProof, SessionPolicy,
    StorageKey,
};

const BASE64URL_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes a 32-byte digest into standard 43-byte URL-safe Base64 without padding (WebAuthn challenge format).
pub fn base64url_encode_32(input: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut i = 0usize;
    let mut o = 0usize;
    while i + 3 <= 32 {
        let b0 = input[i] as u32;
        let b1 = input[i + 1] as u32;
        let b2 = input[i + 2] as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out[o] = BASE64URL_TABLE[((n >> 18) & 0x3f) as usize];
        out[o + 1] = BASE64URL_TABLE[((n >> 12) & 0x3f) as usize];
        out[o + 2] = BASE64URL_TABLE[((n >> 6) & 0x3f) as usize];
        out[o + 3] = BASE64URL_TABLE[(n & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    // Remaining 2 bytes (bytes 30 and 31) -> 3 base64url chars
    let b0 = input[30] as u32;
    let b1 = input[31] as u32;
    let n = (b0 << 16) | (b1 << 8);
    out[40] = BASE64URL_TABLE[((n >> 18) & 0x3f) as usize];
    out[41] = BASE64URL_TABLE[((n >> 12) & 0x3f) as usize];
    out[42] = BASE64URL_TABLE[((n >> 6) & 0x3f) as usize];
    out
}

fn client_data_contains_challenge(client_data: &Bytes, expected_b64: &[u8; 43]) -> bool {
    let total = client_data.len() as usize;
    if total < 43 || total > 1024 {
        return false;
    }
    let mut buf = [0u8; 1024];
    client_data.copy_into_slice(&mut buf[..total]);

    // Require `"challenge":"<43-byte-base64url>"` pattern inside `clientDataJSON`
    const PREFIX: &[u8; 13] = b"\"challenge\":\"";
    let needle_len = PREFIX.len() + 43 + 1;
    if total < needle_len {
        return false;
    }
    let max_start = total - needle_len;
    let mut pos = 0usize;
    while pos <= max_start {
        if &buf[pos..pos + PREFIX.len()] == PREFIX
            && &buf[pos + PREFIX.len()..pos + PREFIX.len() + 43] == expected_b64
            && buf[pos + PREFIX.len() + 43] == b'"'
        {
            return true;
        }
        pos += 1;
    }
    false
}

fn all_contexts_are_self_recovery(self_addr: &Address, auth_contexts: &Vec<Context>) -> bool {
    if auth_contexts.is_empty() {
        return false;
    }
    for ctx in auth_contexts.iter() {
        match ctx {
            Context::Contract(c) if &c.contract == self_addr => {}
            _ => return false,
        }
    }
    true
}

fn verify_owner_ed25519(
    env: &Env,
    cfg: &AccountConfig,
    payload: &Hash<32>,
    proof: &Ed25519Proof,
) -> Result<(), OrbitError> {
    if proof.pubkey != cfg.owner_ed25519 {
        return Err(OrbitError::UnauthorizedOwner);
    }
    let msg: Bytes = payload.clone().into();
    env.crypto()
        .ed25519_verify(&proof.pubkey, &msg, &proof.signature);
    Ok(())
}

fn verify_owner_passkey(
    env: &Env,
    cfg: &AccountConfig,
    payload: &Hash<32>,
    proof: &PasskeyProof,
) -> Result<(), OrbitError> {
    let expected_pk = cfg
        .owner_passkey
        .as_ref()
        .ok_or(OrbitError::PasskeyNotConfigured)?;
    if &proof.pubkey != expected_pk {
        return Err(OrbitError::UnauthorizedOwner);
    }

    if proof.authenticator_data.is_empty() && proof.client_data_json.is_empty() {
        // Direct secp256r1 hardware/enclave digest verification over Soroban `signature_payload`
        env.crypto()
            .secp256r1_verify(&proof.pubkey, payload, &proof.signature);
        return Ok(());
    }

    // Full W3C WebAuthn assertion verification (`authenticatorData` >= 37 bytes + User Present bit 0x01)
    if proof.authenticator_data.len() < 37 {
        return Err(OrbitError::PasskeyChallengeMismatch);
    }
    let flags = proof.authenticator_data.get_unchecked(32);
    if (flags & 0x01) == 0 {
        return Err(OrbitError::PasskeyChallengeMismatch);
    }

    let payload_arr = payload.to_array();
    let expected_challenge = base64url_encode_32(&payload_arr);
    if !client_data_contains_challenge(&proof.client_data_json, &expected_challenge) {
        return Err(OrbitError::PasskeyChallengeMismatch);
    }

    let client_data_hash = env.crypto().sha256(&proof.client_data_json);
    let mut signed_preimage = proof.authenticator_data.clone();
    signed_preimage.extend_from_array(&client_data_hash.to_array());
    let digest = env.crypto().sha256(&signed_preimage);

    env.crypto()
        .secp256r1_verify(&proof.pubkey, &digest, &proof.signature);
    Ok(())
}

/// Core `__check_auth` dispatcher enforcing Owner vs. Scoped Session Key invariants.
pub fn verify_and_enforce(
    env: &Env,
    signature_payload: Hash<32>,
    signature: OrbitAuthProof,
    auth_contexts: Vec<Context>,
) -> Result<(), OrbitError> {
    let mut cfg: AccountConfig = env
        .storage()
        .instance()
        .get(&StorageKey::Config)
        .ok_or(OrbitError::NotInitialized)?;
    let self_addr = env.current_contract_address();

    match signature {
        OrbitAuthProof::OwnerEd25519(proof) => {
            verify_owner_ed25519(env, &cfg, &signature_payload, &proof)?;
            // While frozen by Guardian, external outflows remain halted until Owner calls self-recovery (`unfreeze` etc.)
            if cfg.frozen && !all_contexts_are_self_recovery(&self_addr, &auth_contexts) {
                return Err(OrbitError::AccountFrozen);
            }
            cfg.total_allowed_txs = cfg.total_allowed_txs.saturating_add(1);
            env.storage().instance().set(&StorageKey::Config, &cfg);
            Ok(())
        }
        OrbitAuthProof::OwnerPasskey(proof) => {
            verify_owner_passkey(env, &cfg, &signature_payload, &proof)?;
            if cfg.frozen && !all_contexts_are_self_recovery(&self_addr, &auth_contexts) {
                return Err(OrbitError::AccountFrozen);
            }
            cfg.total_allowed_txs = cfg.total_allowed_txs.saturating_add(1);
            env.storage().instance().set(&StorageKey::Config, &cfg);
            Ok(())
        }
        OrbitAuthProof::SessionEd25519(proof) => {
            let mut policy: SessionPolicy = env
                .storage()
                .persistent()
                .get(&StorageKey::Session(proof.pubkey.clone()))
                .ok_or(OrbitError::UnknownSessionKey)?;

            // Cryptographically verify the session key over the Host-bound `signature_payload` first.
            let msg: Bytes = signature_payload.into();
            env.crypto()
                .ed25519_verify(&proof.pubkey, &msg, &proof.signature);

            let mut parsed = classify_auth_contexts(env, &self_addr, &policy, &auth_contexts)?;
            let meta = SessionMeta {
                expires_ledger: policy.expires_ledger,
                revoked: policy.revoked,
                window_ledgers: policy.window_ledgers,
                max_calls_per_window: policy.max_calls_per_window,
                window_start_ledger: policy.window_start_ledger,
                calls_in_window: policy.calls_in_window,
                enforce_recipient_allowlist: policy.enforce_recipient_allowlist,
            };

            let current_ledger = env.ledger().sequence();
            let win_update = evaluate_batch(
                cfg.frozen,
                current_ledger,
                &meta,
                &parsed.intents[..parsed.intent_len],
                &mut parsed.buckets[..parsed.bucket_len],
            )
            .map_err(|v: PolicyViolation| map_violation(v))?;

            // Persist updated rolling window counters and per-token spend accumulators.
            policy.window_start_ledger = win_update.active_window_start;
            policy.calls_in_window = win_update.new_calls_in_window;
            for i in 0..parsed.bucket_len {
                if let Some(ref token_addr) = parsed.token_addrs[i] {
                    if let Some(mut cap) = policy.token_caps.get(token_addr.clone()) {
                        let b = &parsed.buckets[i];
                        cap.spent_in_window = b.spent_in_window;
                        cap.total_spent = b.total_spent;
                        cap.token_window_start = b.token_window_start;
                        policy.token_caps.set(token_addr.clone(), cap);
                    }
                }
            }

            let session_key = StorageKey::Session(proof.pubkey.clone());
            env.storage().persistent().set(&session_key, &policy);
            extend_persistent_ttl(env, &session_key);

            cfg.total_allowed_txs = cfg.total_allowed_txs.saturating_add(1);
            env.storage().instance().set(&StorageKey::Config, &cfg);

            record_audit(
                env,
                symbol_short!("sess_ok"),
                proof.pubkey,
                parsed.primary_target,
                parsed.primary_amount,
                win_update.new_calls_in_window,
            );

            Ok(())
        }
    }
}
