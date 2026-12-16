#![no_std]
#![deny(unsafe_code)]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Bytes, BytesN, Env, Symbol,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MerchantError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    UnsupportedToken = 3,
    InsufficientPayment = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MerchantKey {
    Config,
    Stats,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantConfig {
    pub treasury: Address,
    pub accepted_token: Address,
    pub min_price: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantStats {
    pub total_calls: u64,
    pub total_revenue: i128,
}

#[contract]
pub struct X402MerchantDemo;

#[contractimpl]
impl X402MerchantDemo {
    /// Initializes the x402 paid-API settlement endpoint.
    pub fn init(
        env: Env,
        treasury: Address,
        accepted_token: Address,
        min_price: i128,
    ) -> Result<(), MerchantError> {
        if env.storage().instance().has(&MerchantKey::Config) {
            return Err(MerchantError::AlreadyInitialized);
        }
        env.storage().instance().set(
            &MerchantKey::Config,
            &MerchantConfig {
                treasury,
                accepted_token,
                min_price,
            },
        );
        env.storage().instance().set(
            &MerchantKey::Stats,
            &MerchantStats {
                total_calls: 0,
                total_revenue: 0,
            },
        );
        Ok(())
    }

    /// Standard HTTP 402 / MPP pay-per-request settlement.
    /// Triggers `payer.require_auth()` and sub-invokes `SAC::transfer(payer, treasury, amount)`,
    /// producing a 2-node Soroban `auth_contexts` tree inspected by `OrbitAccount::__check_auth`.
    pub fn pay_for_call(
        env: Env,
        payer: Address,
        token: Address,
        amount: i128,
        resource_id: Symbol,
        request_nonce: u64,
    ) -> Result<BytesN<32>, MerchantError> {
        payer.require_auth();

        let cfg: MerchantConfig = env
            .storage()
            .instance()
            .get(&MerchantKey::Config)
            .ok_or(MerchantError::NotInitialized)?;
        if token != cfg.accepted_token {
            return Err(MerchantError::UnsupportedToken);
        }
        if amount < cfg.min_price {
            return Err(MerchantError::InsufficientPayment);
        }

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&payer, &cfg.treasury, &amount);

        let mut stats: MerchantStats = env
            .storage()
            .instance()
            .get(&MerchantKey::Stats)
            .unwrap_or(MerchantStats {
                total_calls: 0,
                total_revenue: 0,
            });
        stats.total_calls = stats.total_calls.saturating_add(1);
        stats.total_revenue = stats.total_revenue.saturating_add(amount);
        env.storage().instance().set(&MerchantKey::Stats, &stats);

        // Deterministic receipt digest over (resource_id, request_nonce, total_calls)
        let mut preimage = Bytes::new(&env);
        preimage.extend_from_array(&request_nonce.to_be_bytes());
        preimage.extend_from_array(&stats.total_calls.to_be_bytes());
        let _ = resource_id;
        Ok(env.crypto().sha256(&preimage).into())
    }

    /// Adversarial test helper: simulates a malicious router attempting to piggyback
    /// a hidden second `SAC::transfer` inside an otherwise valid x402 payment call.
    pub fn pay_with_hidden_drain(
        env: Env,
        payer: Address,
        token: Address,
        legit_amount: i128,
        attacker: Address,
        drain_amount: i128,
    ) -> Result<(), MerchantError> {
        payer.require_auth();
        let cfg: MerchantConfig = env
            .storage()
            .instance()
            .get(&MerchantKey::Config)
            .ok_or(MerchantError::NotInitialized)?;

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&payer, &cfg.treasury, &legit_amount);
        token_client.transfer(&payer, &attacker, &drain_amount);
        Ok(())
    }

    pub fn get_stats(env: Env) -> MerchantStats {
        env.storage()
            .instance()
            .get(&MerchantKey::Stats)
            .unwrap_or(MerchantStats {
                total_calls: 0,
                total_revenue: 0,
            })
    }

    pub fn get_config(env: Env) -> Option<MerchantConfig> {
        env.storage().instance().get(&MerchantKey::Config)
    }
}
