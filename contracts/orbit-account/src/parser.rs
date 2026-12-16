use orbit_policy::{ClassifiedIntent, TokenBucket};
use soroban_sdk::{
    auth::{Context, ContractContext},
    symbol_short, Address, Env, TryFromVal, Vec,
};

use crate::{OrbitError, SessionPolicy, StorageKey};

pub const MAX_CONTEXTS_PER_TX: usize = 16;
pub const MAX_TOKENS_PER_TX: usize = 8;

/// Tracks which `Address` corresponds to each active `TokenBucket` index during a single `__check_auth` evaluation.
pub struct ParsedBatch {
    pub intents: [ClassifiedIntent; MAX_CONTEXTS_PER_TX],
    pub intent_len: usize,
    pub token_addrs: [Option<Address>; MAX_TOKENS_PER_TX],
    pub buckets: [TokenBucket; MAX_TOKENS_PER_TX],
    pub bucket_len: usize,
    pub primary_target: Option<Address>,
    pub primary_amount: i128,
}

impl ParsedBatch {
    pub fn empty() -> Self {
        let zero_bucket = TokenBucket::new(0, 0, 0, 0, 0, 0);
        Self {
            intents: [ClassifiedIntent::AllowedTargetCall; MAX_CONTEXTS_PER_TX],
            intent_len: 0,
            token_addrs: [None, None, None, None, None, None, None, None],
            buckets: [zero_bucket; MAX_TOKENS_PER_TX],
            bucket_len: 0,
            primary_target: None,
            primary_amount: 0,
        }
    }
}

/// Classifies every Soroban `auth_contexts` node against `SessionPolicy` and global denylists.
pub fn classify_auth_contexts(
    env: &Env,
    self_addr: &Address,
    policy: &SessionPolicy,
    auth_contexts: &Vec<Context>,
) -> Result<ParsedBatch, OrbitError> {
    let total = auth_contexts.len() as usize;
    if total > MAX_CONTEXTS_PER_TX {
        return Err(OrbitError::TooManyAuthContexts);
    }

    let mut out = ParsedBatch::empty();
    let transfer_sym = symbol_short!("transfer");

    for ctx in auth_contexts.iter() {
        let intent = match ctx {
            Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
                ClassifiedIntent::HostCreateContract
            }
            Context::Contract(ContractContext {
                contract,
                fn_name,
                args,
            }) => {
                if &contract == self_addr {
                    ClassifiedIntent::SelfContractCall
                } else if let Some(cap) = policy.token_caps.get(contract.clone()) {
                    // Target is a configured SAC / SEP-41 token contract: ONLY `transfer(self, to, amount)` is allowed.
                    if fn_name != transfer_sym {
                        ClassifiedIntent::ForbiddenTokenFn
                    } else if args.len() != 3 {
                        ClassifiedIntent::MalformedTokenTransfer
                    } else {
                        let from_res = Address::try_from_val(env, &args.get_unchecked(0));
                        let to_res = Address::try_from_val(env, &args.get_unchecked(1));
                        let amt_res = i128::try_from_val(env, &args.get_unchecked(2));

                        match (from_res, to_res, amt_res) {
                            (Ok(from), Ok(to), Ok(amount)) => {
                                if &from != self_addr {
                                    ClassifiedIntent::WrongTransferSource
                                } else {
                                    let token_idx = find_or_insert_bucket(
                                        &mut out,
                                        &contract,
                                        TokenBucket::new(
                                            cap.max_per_tx,
                                            cap.timelock_threshold,
                                            cap.window_budget,
                                            cap.spent_in_window,
                                            cap.total_spent,
                                            cap.token_window_start,
                                        ),
                                    )?;

                                    let recipient_denylisted = env
                                        .storage()
                                        .persistent()
                                        .get::<_, bool>(&StorageKey::Denylist(to.clone()))
                                        .unwrap_or(false);
                                    let recipient_allowed = contains_address(&policy.allowed_recipients, &to);

                                    if out.primary_target.is_none() {
                                        out.primary_target = Some(to);
                                    }
                                    out.primary_amount = out.primary_amount.saturating_add(amount);

                                    ClassifiedIntent::TokenTransfer {
                                        token_idx,
                                        amount,
                                        recipient_allowed,
                                        recipient_denylisted,
                                    }
                                }
                            }
                            _ => ClassifiedIntent::MalformedTokenTransfer,
                        }
                    }
                } else if is_allowed_target(policy, &contract, &fn_name) {
                    if out.primary_target.is_none() {
                        out.primary_target = Some(contract);
                    }
                    ClassifiedIntent::AllowedTargetCall
                } else {
                    ClassifiedIntent::UnlistedTargetCall
                }
            }
        };

        out.intents[out.intent_len] = intent;
        out.intent_len += 1;
    }

    Ok(out)
}

fn find_or_insert_bucket(
    batch: &mut ParsedBatch,
    token: &Address,
    initial: TokenBucket,
) -> Result<usize, OrbitError> {
    for i in 0..batch.bucket_len {
        if let Some(ref existing) = batch.token_addrs[i] {
            if existing == token {
                return Ok(i);
            }
        }
    }
    if batch.bucket_len >= MAX_TOKENS_PER_TX {
        return Err(OrbitError::TooManyDistinctTokensInTx);
    }
    let idx = batch.bucket_len;
    batch.token_addrs[idx] = Some(token.clone());
    batch.buckets[idx] = initial;
    batch.bucket_len += 1;
    Ok(idx)
}

fn contains_address(list: &Vec<Address>, target: &Address) -> bool {
    for item in list.iter() {
        if &item == target {
            return true;
        }
    }
    false
}

fn is_allowed_target(
    policy: &SessionPolicy,
    contract: &Address,
    fn_name: &soroban_sdk::Symbol,
) -> bool {
    for t in policy.allowed_targets.iter() {
        if &t.contract == contract && &t.fn_name == fn_name {
            return true;
        }
    }
    false
}
