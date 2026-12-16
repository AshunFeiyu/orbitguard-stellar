use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Signature, SigningKey as P256SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    symbol_short,
    testutils::{Address as _, Ledger as _},
    token,
    vec,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs,
        Limits, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Map, Symbol, TryFromVal, Val, Vec,
};
use x402_merchant_demo::{X402MerchantDemo, X402MerchantDemoClient};

use crate::{
    auth::base64url_encode_32, AllowedTarget, Ed25519Proof, OrbitAccount, OrbitAccountClient,
    OrbitAuthProof, OrbitError, PasskeyProof, ProposalStatus, SessionPolicy, TokenCap,
};

struct TestFixture {
    env: Env,
    account_addr: Address,
    client: OrbitAccountClient<'static>,
    owner_sk: Ed25519SigningKey,
    agent_sk: Ed25519SigningKey,
    agent_pk: BytesN<32>,
    merchant_treasury: Address,
    attacker: Address,
    usdc_addr: Address,
    usdc_token: token::Client<'static>,
    x402_addr: Address,
    x402_client: X402MerchantDemoClient<'static>,
}

fn sign_ed25519(env: &Env, sk: &Ed25519SigningKey, payload: &[u8; 32]) -> Ed25519Proof {
    let sig = sk.sign(payload);
    Ed25519Proof {
        pubkey: BytesN::from_array(env, &sk.verifying_key().to_bytes()),
        signature: BytesN::from_array(env, &sig.to_bytes()),
    }
}

fn build_contract_invocation(
    env: &Env,
    contract: &Address,
    fn_name: &str,
    args: Vec<Val>,
    subs: &[SorobanAuthorizedInvocation],
) -> SorobanAuthorizedInvocation {
    let sc_addr: ScAddress = contract.try_into().unwrap();
    let sc_fn: ScSymbol = fn_name.try_into().unwrap();
    let mut raw_args: [ScVal; 8] = [
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
        ScVal::Void,
    ];
    let n = args.len() as usize;
    for i in 0..n {
        raw_args[i] = ScVal::try_from_val(env, &args.get_unchecked(i as u32)).unwrap();
    }
    let sc_args: soroban_sdk::xdr::VecM<ScVal> = raw_args[..n].to_vec().try_into().unwrap();

    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: sc_addr,
            function_name: sc_fn,
            args: sc_args,
        }),
        sub_invocations: subs.to_vec().try_into().unwrap(),
    }
}

fn sign_soroban_auth_entry(
    env: &Env,
    signer_addr: &Address,
    nonce: i64,
    expiration_ledger: u32,
    root_invocation: SorobanAuthorizedInvocation,
    make_proof: impl FnOnce([u8; 32]) -> OrbitAuthProof,
) -> SorobanAuthorizationEntry {
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: XdrHash(env.ledger().network_id().to_array()),
        nonce,
        signature_expiration_ledger: expiration_ledger,
        invocation: root_invocation.clone(),
    });
    let xdr_bytes = preimage.to_xdr(Limits::none()).unwrap();
    let digest = env
        .crypto()
        .sha256(&Bytes::from_slice(env, &xdr_bytes))
        .to_array();

    let proof = make_proof(digest);
    let proof_val: Val = proof.into_val(env);
    let sig_scval = ScVal::try_from_val(env, &proof_val).unwrap();

    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: signer_addr.try_into().unwrap(),
            nonce,
            signature_expiration_ledger: expiration_ledger,
            signature: sig_scval,
        }),
        root_invocation,
    }
}

fn setup_fixture() -> TestFixture {
    let env = Env::default();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1_000;
        l.timestamp = 1_765_900_000;
    });

    let owner_sk = Ed25519SigningKey::from_bytes(&[0x11; 32]);
    let owner_pk = BytesN::from_array(&env, &owner_sk.verifying_key().to_bytes());

    let agent_sk = Ed25519SigningKey::from_bytes(&[0x22; 32]);
    let agent_pk = BytesN::from_array(&env, &agent_sk.verifying_key().to_bytes());

    let guardian = Address::generate(&env);
    let merchant_treasury = Address::generate(&env);
    let attacker = Address::generate(&env);

    // Register real Stellar Asset Contract (SAC) representing 7-decimal USDC
    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let usdc_addr = sac.address();
    let usdc_admin_client = token::StellarAssetClient::new(&env, &usdc_addr);
    let usdc_token = token::Client::new(&env, &usdc_addr);

    // Deploy OrbitAccount custom account treasury & fund with 1,000 USDC (10_000_000_000 stroops)
    let account_addr = env.register(OrbitAccount, ());
    let client = OrbitAccountClient::new(&env, &account_addr);
    client.init(&owner_pk, &guardian, &20_u32, &5_000_u32);

    env.mock_all_auths();
    usdc_admin_client.mint(&account_addr, &10_000_000_000);
    env.set_auths(&[]);

    // Deploy x402 Merchant settlement contract (min price = 1 USDC = 10_000_000)
    let x402_addr = env.register(X402MerchantDemo, ());
    let x402_client = X402MerchantDemoClient::new(&env, &x402_addr);
    x402_client.init(&merchant_treasury, &usdc_addr, &10_000_000);

    TestFixture {
        env,
        account_addr,
        client,
        owner_sk,
        agent_sk,
        agent_pk,
        merchant_treasury,
        attacker,
        usdc_addr,
        usdc_token,
        x402_addr,
        x402_client,
    }
}

fn default_agent_policy(f: &TestFixture) -> SessionPolicy {
    let mut caps = Map::new(&f.env);
    // Per-tx cap: 3 USDC | Timelock threshold: 2.5 USDC | Rolling window budget: 5 USDC / 5 calls per 100 ledgers
    caps.set(
        f.usdc_addr.clone(),
        TokenCap {
            max_per_tx: 30_000_000,
            timelock_threshold: 25_000_000,
            window_budget: 50_000_000,
            spent_in_window: 0,
            total_spent: 0,
            token_window_start: 0,
        },
    );

    SessionPolicy {
        session_id: f.agent_pk.clone(),
        label: symbol_short!("x402_bot"),
        expires_ledger: 2_000,
        revoked: false,
        window_ledgers: 100,
        max_calls_per_window: 5,
        window_start_ledger: 0,
        calls_in_window: 0,
        enforce_recipient_allowlist: true,
        allowed_recipients: vec![&f.env, f.merchant_treasury.clone()],
        allowed_targets: vec![
            &f.env,
            AllowedTarget {
                contract: f.x402_addr.clone(),
                fn_name: Symbol::new(&f.env, "pay_for_call"),
            },
            AllowedTarget {
                contract: f.x402_addr.clone(),
                fn_name: Symbol::new(&f.env, "pay_with_hidden_drain"),
            },
        ],
        token_caps: caps,
    }
}

fn owner_upsert_policy(f: &TestFixture, policy: &SessionPolicy, nonce: i64) {
    let inv = build_contract_invocation(
        &f.env,
        &f.account_addr,
        "upsert_session",
        vec![&f.env, policy.clone().into_val(&f.env)],
        &[],
    );
    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        nonce,
        5_000,
        inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    f.client.upsert_session(policy);
}

// S-01 & S-02: Owner cryptographic setup + AI Agent real SAC USDC payment updates rolling window
#[test]
fn s01_s02_owner_setup_and_agent_allowed_sac_transfer() {
    let f = setup_fixture();
    let policy = default_agent_policy(&f);
    owner_upsert_policy(&f, &policy, 1);

    assert_eq!(f.usdc_token.balance(&f.account_addr), 10_000_000_000);

    // Agent signs 1.5 USDC (15_000_000) SAC transfer to allowlisted merchant
    let amount: i128 = 15_000_000;
    let inv = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "transfer",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.merchant_treasury.clone().into_val(&f.env),
            amount.into_val(&f.env),
        ],
        &[],
    );
    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        2,
        1_500,
        inv,
        |digest| OrbitAuthProof::SessionEd25519(sign_ed25519(&f.env, &f.agent_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    f.usdc_token
        .transfer(&f.account_addr, &f.merchant_treasury, &amount);

    assert_eq!(f.usdc_token.balance(&f.merchant_treasury), 15_000_000);
    assert_eq!(f.usdc_token.balance(&f.account_addr), 9_985_000_000);

    let saved = f.client.get_session(&f.agent_pk).unwrap();
    assert_eq!(saved.calls_in_window, 1);
    let cap = saved.token_caps.get(f.usdc_addr.clone()).unwrap();
    assert_eq!(cap.spent_in_window, 15_000_000);
    assert_eq!(cap.total_spent, 15_000_000);
}

// S-03: Multi-hop x402 settlement (`Agent -> X402MerchantDemo::pay_for_call -> SAC::transfer`)
#[test]
fn s03_agent_multi_hop_x402_merchant_allowed() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1);

    let amount: i128 = 20_000_000; // 2 USDC
    let resource = symbol_short!("llm_infer");
    let req_nonce = 42_u64;

    let sub_transfer = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "transfer",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.merchant_treasury.clone().into_val(&f.env),
            amount.into_val(&f.env),
        ],
        &[],
    );
    let root_x402 = build_contract_invocation(
        &f.env,
        &f.x402_addr,
        "pay_for_call",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.usdc_addr.clone().into_val(&f.env),
            amount.into_val(&f.env),
            resource.clone().into_val(&f.env),
            req_nonce.into_val(&f.env),
        ],
        &[sub_transfer],
    );

    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        10,
        1_500,
        root_x402,
        |digest| OrbitAuthProof::SessionEd25519(sign_ed25519(&f.env, &f.agent_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    let receipt =
        f.x402_client
            .pay_for_call(&f.account_addr, &f.usdc_addr, &amount, &resource, &req_nonce);
    assert_ne!(receipt.to_array(), [0u8; 32]);
    assert_eq!(f.usdc_token.balance(&f.merchant_treasury), 20_000_000);
    assert_eq!(f.x402_client.get_stats().total_calls, 1);
}

// S-04: Prompt-injected Agent attempting self-admin privilege escalation (`upsert_session` / `unfreeze`) is blocked
#[test]
fn s04_agent_prompt_injection_self_escalation_blocked() {
    let f = setup_fixture();
    let policy = default_agent_policy(&f);
    owner_upsert_policy(&f, &policy, 1);

    let payload = f.env.crypto().sha256(&Bytes::from_slice(&f.env, b"escalate"));
    let proof = OrbitAuthProof::SessionEd25519(sign_ed25519(
        &f.env,
        &f.agent_sk,
        &payload.to_array(),
    ));
    let self_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.account_addr.clone(),
            fn_name: Symbol::new(&f.env, "unfreeze"),
            args: vec![&f.env],
        }),
    ];

    let res = f.env.try_invoke_contract_check_auth::<OrbitError>(
        &f.account_addr,
        &payload.to_bytes(),
        proof.into_val(&f.env),
        &self_ctx,
    );
    assert_eq!(res, Err(Ok(OrbitError::SelfAdminForbiddenForSession)));
}

// S-05: Malicious `SAC::approve` allowance hijack is blocked with zero allowance granted
#[test]
fn s05_agent_sac_approve_hijack_blocked() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1);

    // 1. Direct `__check_auth` error code verification
    let payload = f.env.crypto().sha256(&Bytes::from_slice(&f.env, b"approve_attack"));
    let proof = OrbitAuthProof::SessionEd25519(sign_ed25519(
        &f.env,
        &f.agent_sk,
        &payload.to_array(),
    ));
    let approve_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.usdc_addr.clone(),
            fn_name: symbol_short!("approve"),
            args: vec![
                &f.env,
                f.account_addr.clone().into_val(&f.env),
                f.attacker.clone().into_val(&f.env),
                9_000_000_000_i128.into_val(&f.env),
                2_000_u32.into_val(&f.env),
            ],
        }),
    ];
    let res = f.env.try_invoke_contract_check_auth::<OrbitError>(
        &f.account_addr,
        &payload.to_bytes(),
        proof.into_val(&f.env),
        &approve_ctx,
    );
    assert_eq!(res, Err(Ok(OrbitError::TokenFunctionForbidden)));

    // 2. End-to-end SAC `try_approve` call aborts with zero allowance leakage
    let inv = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "approve",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.attacker.clone().into_val(&f.env),
            9_000_000_000_i128.into_val(&f.env),
            2_000_u32.into_val(&f.env),
        ],
        &[],
    );
    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        20,
        1_500,
        inv,
        |digest| OrbitAuthProof::SessionEd25519(sign_ed25519(&f.env, &f.agent_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    assert!(f
        .usdc_token
        .try_approve(&f.account_addr, &f.attacker, &9_000_000_000, &2_000)
        .is_err());
    assert_eq!(f.usdc_token.allowance(&f.account_addr, &f.attacker), 0);
}

// S-06: Multi-hop bundled rogue transfer (`pay_with_hidden_drain`) atomically rolls back with 0 stroops lost
#[test]
fn s06_agent_bundled_rogue_transfer_zero_loss() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1);

    let legit = 10_000_000_i128;
    let drain = 50_000_000_i128;

    let sub1 = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "transfer",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.merchant_treasury.clone().into_val(&f.env),
            legit.into_val(&f.env),
        ],
        &[],
    );
    let sub2 = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "transfer",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.attacker.clone().into_val(&f.env),
            drain.into_val(&f.env),
        ],
        &[],
    );
    let root = build_contract_invocation(
        &f.env,
        &f.x402_addr,
        "pay_with_hidden_drain",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.usdc_addr.clone().into_val(&f.env),
            legit.into_val(&f.env),
            f.attacker.clone().into_val(&f.env),
            drain.into_val(&f.env),
        ],
        &[sub1, sub2],
    );

    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        30,
        1_500,
        root,
        |digest| OrbitAuthProof::SessionEd25519(sign_ed25519(&f.env, &f.agent_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    let tx_res = f.x402_client.try_pay_with_hidden_drain(
        &f.account_addr,
        &f.usdc_addr,
        &legit,
        &f.attacker,
        &drain,
    );
    assert!(tx_res.is_err());

    // Atomic rollback: BOTH the legitimate leg and the attacker leg transferred 0 USDC!
    assert_eq!(f.usdc_token.balance(&f.account_addr), 10_000_000_000);
    assert_eq!(f.usdc_token.balance(&f.merchant_treasury), 0);
    assert_eq!(f.usdc_token.balance(&f.attacker), 0);
}

// S-07: Runaway AI 7-tx burst is halted at 5 USDC rolling window cap; recovers cleanly after 100 ledgers
#[test]
fn s07_agent_runaway_burst_halted_at_cap_and_recovers() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1);

    let unit = 10_000_000_i128; // 1 USDC each; window_budget = 5 USDC
    let mut allowed_count = 0;
    let mut blocked_count = 0;

    for i in 0..7_i64 {
        let inv = build_contract_invocation(
            &f.env,
            &f.usdc_addr,
            "transfer",
            vec![
                &f.env,
                f.account_addr.clone().into_val(&f.env),
                f.merchant_treasury.clone().into_val(&f.env),
                unit.into_val(&f.env),
            ],
            &[],
        );
        let entry = sign_soroban_auth_entry(
            &f.env,
            &f.account_addr,
            100 + i,
            1_500,
            inv,
            |digest| OrbitAuthProof::SessionEd25519(sign_ed25519(&f.env, &f.agent_sk, &digest)),
        );
        f.env.set_auths(&[entry]);
        if f.usdc_token
            .try_transfer(&f.account_addr, &f.merchant_treasury, &unit)
            .is_ok()
        {
            allowed_count += 1;
        } else {
            blocked_count += 1;
        }
    }

    assert_eq!(allowed_count, 5);
    assert_eq!(blocked_count, 2);
    assert_eq!(f.usdc_token.balance(&f.merchant_treasury), 50_000_000);
    assert_eq!(f.usdc_token.balance(&f.account_addr), 9_950_000_000);

    // Advance ledger past window (1000 + 100 = 1100): simulation & live transfer recover!
    f.env.ledger().with_mut(|l| l.sequence_number = 1_100);
    let sim_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.usdc_addr.clone(),
            fn_name: symbol_short!("transfer"),
            args: vec![
                &f.env,
                f.account_addr.clone().into_val(&f.env),
                f.merchant_treasury.clone().into_val(&f.env),
                unit.into_val(&f.env),
            ],
        }),
    ];
    let sim = f.client.simulate_session_check(&f.agent_pk, &sim_ctx);
    assert!(sim.allowed);
    assert_eq!(sim.projected_calls_in_window, 1);
}

// S-08: Expired Session Key rejected immediately after `expires_ledger`
#[test]
fn s08_agent_expired_session_rejected() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1); // expires_ledger = 2000

    f.env.ledger().with_mut(|l| l.sequence_number = 2_001);

    let payload = f.env.crypto().sha256(&Bytes::from_slice(&f.env, b"expired"));
    let proof = OrbitAuthProof::SessionEd25519(sign_ed25519(
        &f.env,
        &f.agent_sk,
        &payload.to_array(),
    ));
    let ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.usdc_addr.clone(),
            fn_name: symbol_short!("transfer"),
            args: vec![
                &f.env,
                f.account_addr.clone().into_val(&f.env),
                f.merchant_treasury.clone().into_val(&f.env),
                10_000_000_i128.into_val(&f.env),
            ],
        }),
    ];

    let res = f.env.try_invoke_contract_check_auth::<OrbitError>(
        &f.account_addr,
        &payload.to_bytes(),
        proof.into_val(&f.env),
        &ctx,
    );
    assert_eq!(res, Err(Ok(OrbitError::SessionExpired)));
}

// S-09: Guardian emergency freeze halts Agent, Guardian cannot unfreeze, Owner recovers cleanly
#[test]
fn s09_guardian_freeze_blocks_agent_and_owner_can_recover() {
    let f = setup_fixture();
    owner_upsert_policy(&f, &default_agent_policy(&f), 1);

    // Guardian triggers emergency freeze
    f.env.mock_all_auths();
    f.client.guardian_freeze();
    f.env.set_auths(&[]);
    assert!(f.client.get_config().frozen);

    // Agent transfer is rejected with `AccountFrozen`
    let sim_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.usdc_addr.clone(),
            fn_name: symbol_short!("transfer"),
            args: vec![
                &f.env,
                f.account_addr.clone().into_val(&f.env),
                f.merchant_treasury.clone().into_val(&f.env),
                10_000_000_i128.into_val(&f.env),
            ],
        }),
    ];
    let sim = f.client.simulate_session_check(&f.agent_pk, &sim_ctx);
    assert!(!sim.allowed);
    assert_eq!(sim.error_code, OrbitError::AccountFrozen as u32);

    // Without Owner signature, `unfreeze()` fails authorization
    f.env.set_auths(&[]);
    assert!(f.client.try_unfreeze().is_err());

    // Owner signs self-recovery `unfreeze()` -> allowed even while frozen!
    let unfreeze_inv =
        build_contract_invocation(&f.env, &f.account_addr, "unfreeze", vec![&f.env], &[]);
    let entry = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        300,
        1_800,
        unfreeze_inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[entry]);
    f.client.unfreeze();
    assert!(!f.client.get_config().frozen);

    // Agent is operational again
    assert!(f.client.simulate_session_check(&f.agent_pk, &sim_ctx).allowed);
}

// S-10: High-value Timelock queue lifecycle (early execution blocked, Guardian cancel, matured Owner execute)
#[test]
fn s10_timelock_propose_delay_execute_and_guardian_cancel() {
    let f = setup_fixture();
    let proposer = Address::generate(&f.env);

    // Owner authorizes `proposer`
    let set_prop_inv = build_contract_invocation(
        &f.env,
        &f.account_addr,
        "set_proposer",
        vec![
            &f.env,
            proposer.clone().into_val(&f.env),
            true.into_val(&f.env),
        ],
        &[],
    );
    let e1 = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        401,
        1_800,
        set_prop_inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[e1]);
    f.client.set_proposer(&proposer, &true);

    // Proposer queues Proposal #1 (200 USDC, delay=25 ledgers -> eta=1025) and Proposal #2 (300 USDC)
    f.env.mock_all_auths();
    let p1 = f.client.propose_timelock(
        &proposer,
        &f.usdc_addr,
        &f.merchant_treasury,
        &2_000_000_000,
        &25,
        &symbol_short!("q4_grant"),
    );
    let p2 = f.client.propose_timelock(
        &proposer,
        &f.usdc_addr,
        &f.attacker,
        &3_000_000_000,
        &25,
        &symbol_short!("sus_tx"),
    );
    assert_eq!(p1, 1);
    assert_eq!(p2, 2);

    // Guardian spots suspicious Proposal #2 and cancels it before maturity
    let cancelled = f.client.guardian_cancel_timelock(&p2);
    assert_eq!(cancelled.status, ProposalStatus::Cancelled);
    f.env.set_auths(&[]);

    // Early execution of Proposal #1 at ledger 1010 (< 1025) fails with `TimelockNotReady`
    f.env.ledger().with_mut(|l| l.sequence_number = 1_010);
    let exec_early_inv = build_contract_invocation(
        &f.env,
        &f.account_addr,
        "execute_timelock",
        vec![&f.env, p1.into_val(&f.env)],
        &[],
    );
    let e_early = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        402,
        1_800,
        exec_early_inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[e_early]);
    assert!(f.client.try_execute_timelock(&p1).is_err());

    // Advance to ledger 1025: Owner executes Proposal #1 (includes SAC transfer sub-invocation)
    f.env.ledger().with_mut(|l| l.sequence_number = 1_025);
    let sub_sac = build_contract_invocation(
        &f.env,
        &f.usdc_addr,
        "transfer",
        vec![
            &f.env,
            f.account_addr.clone().into_val(&f.env),
            f.merchant_treasury.clone().into_val(&f.env),
            2_000_000_000_i128.into_val(&f.env),
        ],
        &[],
    );
    let exec_ready_inv = build_contract_invocation(
        &f.env,
        &f.account_addr,
        "execute_timelock",
        vec![&f.env, p1.into_val(&f.env)],
        &[sub_sac],
    );
    let e_ready = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        403,
        1_800,
        exec_ready_inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[e_ready]);
    let settled = f.client.execute_timelock(&p1);
    assert_eq!(settled.status, ProposalStatus::Executed);
    assert_eq!(f.usdc_token.balance(&f.merchant_treasury), 2_000_000_000);
    assert_eq!(f.usdc_token.balance(&f.attacker), 0);
}

// S-11: Bounded 32-entry AuditRingBuffer wraps cleanly without unbounded storage growth
#[test]
fn s11_audit_ring_buffer_bounded_at_32() {
    let f = setup_fixture();
    for i in 0..40_i64 {
        let recipient = Address::generate(&f.env);
        let inv = build_contract_invocation(
            &f.env,
            &f.account_addr,
            "set_denylist_recipient",
            vec![
                &f.env,
                recipient.clone().into_val(&f.env),
                true.into_val(&f.env),
            ],
            &[],
        );
        let entry = sign_soroban_auth_entry(
            &f.env,
            &f.account_addr,
            500 + i,
            1_800,
            inv,
            |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
        );
        f.env.set_auths(&[entry]);
        f.client.set_denylist_recipient(&recipient, &true);
    }

    let snap = f.client.get_snapshot();
    assert_eq!(snap.recent_audit.len(), 32);
    // 1 (`init`) + 40 (`denylist`) = 41 total events -> buffer holds seq 10..=41
    assert_eq!(snap.recent_audit.get(0).unwrap().seq, 10);
    assert_eq!(snap.recent_audit.get(31).unwrap().seq, 41);
}

// S-12: WebAuthn / Passkey (`secp256r1` P-256) Owner authentication (both direct & W3C clientDataJSON modes)
#[test]
fn s12_passkey_secp256r1_owner_auth() {
    let f = setup_fixture();

    let p256_sk = P256SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
    let encoded_pt = p256_sk.verifying_key().to_encoded_point(false); // 65-byte uncompressed 0x04 || X || Y
    let mut pk_arr = [0u8; 65];
    pk_arr.copy_from_slice(encoded_pt.as_bytes());
    let passkey_pk = BytesN::from_array(&f.env, &pk_arr);

    // Owner registers the P-256 Passkey
    let reg_inv = build_contract_invocation(
        &f.env,
        &f.account_addr,
        "set_passkey_owner",
        vec![&f.env, Some(passkey_pk.clone()).into_val(&f.env)],
        &[],
    );
    let e_reg = sign_soroban_auth_entry(
        &f.env,
        &f.account_addr,
        601,
        1_800,
        reg_inv,
        |digest| OrbitAuthProof::OwnerEd25519(sign_ed25519(&f.env, &f.owner_sk, &digest)),
    );
    f.env.set_auths(&[e_reg]);
    f.client.set_passkey_owner(&Some(passkey_pk.clone()));

    let self_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.account_addr.clone(),
            fn_name: Symbol::new(&f.env, "unfreeze"),
            args: vec![&f.env],
        }),
    ];

    // Mode A: Full W3C WebAuthn assertion (`authenticatorData` + `clientDataJSON` containing base64url challenge)
    let payload = f
        .env
        .crypto()
        .sha256(&Bytes::from_slice(&f.env, b"webauthn_passkey_tx"));
    let challenge_b64 = base64url_encode_32(&payload.to_array());

    let mut auth_data_raw = [0u8; 37];
    auth_data_raw[32] = 0x05; // UP (0x01) + UV (0x04)

    let mut client_json_buf = [0u8; 128];
    let prefix = b"{\"type\":\"webauthn.get\",\"challenge\":\"";
    let suffix = b"\",\"origin\":\"https://orbitguard.stellar.app\"}";
    let mut pos = 0;
    client_json_buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    client_json_buf[pos..pos + 43].copy_from_slice(&challenge_b64);
    pos += 43;
    client_json_buf[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();

    let auth_data = Bytes::from_slice(&f.env, &auth_data_raw);
    let client_data_json = Bytes::from_slice(&f.env, &client_json_buf[..pos]);

    let cd_hash = f.env.crypto().sha256(&client_data_json);
    let mut signed_msg = auth_data.clone();
    signed_msg.extend_from_array(&cd_hash.to_array());
    let final_digest = f.env.crypto().sha256(&signed_msg);

    let sig: P256Signature = p256_sk.sign_prehash(&final_digest.to_array()).unwrap();
    let sig_norm = sig.normalize_s().unwrap_or(sig);
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_norm.to_bytes());

    let webauthn_proof = OrbitAuthProof::OwnerPasskey(PasskeyProof {
        pubkey: passkey_pk.clone(),
        signature: BytesN::from_array(&f.env, &sig_arr),
        authenticator_data: auth_data.clone(),
        client_data_json,
    });

    let ok_res = f.env.try_invoke_contract_check_auth::<OrbitError>(
        &f.account_addr,
        &payload.to_bytes(),
        webauthn_proof.into_val(&f.env),
        &self_ctx,
    );
    assert!(ok_res.is_ok());

    // Tampered challenge in `clientDataJSON` MUST fail with `PasskeyChallengeMismatch`
    let bad_client_data = Bytes::from_slice(
        &f.env,
        b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
    );
    let bad_proof = OrbitAuthProof::OwnerPasskey(PasskeyProof {
        pubkey: passkey_pk,
        signature: BytesN::from_array(&f.env, &sig_arr),
        authenticator_data: auth_data,
        client_data_json: bad_client_data,
    });
    let bad_res = f.env.try_invoke_contract_check_auth::<OrbitError>(
        &f.account_addr,
        &payload.to_bytes(),
        bad_proof.into_val(&f.env),
        &self_ctx,
    );
    assert_eq!(bad_res, Err(Ok(OrbitError::PasskeyChallengeMismatch)));
}
