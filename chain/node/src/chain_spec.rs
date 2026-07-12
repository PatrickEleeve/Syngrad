use sc_service::{ChainType, GenericChainSpec, Properties};
use sp_core::{Pair, ed25519, sr25519};
use sp_runtime::{
    MultiSigner,
    traits::{IdentifyAccount, Verify},
};

pub type ChainSpec = GenericChainSpec;

fn wasm_binary() -> Result<&'static [u8], String> {
    flchain_runtime::WASM_BINARY.ok_or_else(|| {
        "FLChain runtime wasm binary is unavailable. Rebuild with wasm target enabled.".into()
    })
}

fn chain_properties() -> Properties {
    let mut properties = Properties::new();
    properties.insert("tokenDecimals".into(), 12.into());
    properties.insert("tokenSymbol".into(), "FLC".into());
    properties
}

type AccountPublic = <flchain_runtime::Signature as Verify>::Signer;

pub fn account_id_from_seed(seed: &str) -> flchain_runtime::AccountId {
    let pair = sr25519::Pair::from_string(&format!("//{seed}"), None)
        .expect("static dev account seed is valid");
    AccountPublic::from(MultiSigner::from(pair.public())).into_account()
}

fn dpos_candidate(seed: &str, stake: u128, reputation: u32) -> serde_json::Value {
    serde_json::json!({
        "delegate_id": account_id_from_seed(seed),
        "stake": stake,
        "reputation": reputation,
    })
}

fn endowed_account(seed: &str, balance: u128) -> serde_json::Value {
    serde_json::json!([account_id_from_seed(seed), balance])
}

/// Session-keys genesis triple for one validator seed:
/// `(account, validator_id, { aura: sr25519, grandpa: ed25519 })`, both
/// session keys derived from the same dev seed (matching what `--alice`
/// etc. load into the node keystore).
///
/// NOTE: aura/grandpa genesis authorities must stay EMPTY — pallet-session's
/// `on_genesis_session` seeds them, and double initialization panics with
/// "Authorities are already initialized!".
fn session_keys(seed: &str) -> serde_json::Value {
    let account = account_id_from_seed(seed);
    let aura = sr25519::Pair::from_string(&format!("//{seed}"), None)
        .expect("static dev seed is valid")
        .public();
    let grandpa = ed25519::Pair::from_string(&format!("//{seed}"), None)
        .expect("static dev seed is valid")
        .public();
    serde_json::json!([
        account,
        account_id_from_seed(seed),
        {
            "aura": aura,
            "grandpa": grandpa,
        }
    ])
}

pub fn development_config() -> Result<ChainSpec, String> {
    Ok(ChainSpec::builder(wasm_binary()?, Default::default())
        .with_name("FLChain Development")
        .with_id("flchain-dev")
        .with_chain_type(ChainType::Development)
        .with_protocol_id("flchain")
        .with_properties(chain_properties())
        .with_genesis_config_patch(serde_json::json!({
            "sudo": {
                "key": account_id_from_seed("Alice"),
            },
            "balances": {
                "balances": [
                    endowed_account("Alice", 1_000_000_000_000_000u128),
                    endowed_account("Bob", 1_000_000_000_000_000u128),
                    endowed_account("Charlie", 1_000_000_000_000_000u128),
                ],
            },
            "dpos": {
                "candidates": [
                    dpos_candidate("Alice", 1_000_000, 9_500),
                ],
            },
            "session": {
                "keys": [
                    session_keys("Alice"),
                ],
            },
            // Dev chain accepts the fast insecure demo RSA group so the local
            // smoke path works without minutes-long safe-prime generation.
            // Production chain specs omit this (defaults to strict / false).
            "flPow": {
                "allowInsecureDemoParams": true,
                // M7: dev/local chains disable the conservative on-chain DP
                // budget ceiling (the demo sigma/step defaults would exhaust
                // an epsilon-8 budget in one round). Production chain specs
                // omit this so the strict runtime default (8000 milli)
                // applies.
                "dpBudgetLimitMilli": 0,
            },
        }))
        .build())
}

pub fn local_testnet_config() -> Result<ChainSpec, String> {
    Ok(ChainSpec::builder(wasm_binary()?, Default::default())
        .with_name("FLChain Local Testnet")
        .with_id("flchain-local")
        .with_chain_type(ChainType::Local)
        .with_protocol_id("flchain")
        .with_properties(chain_properties())
        .with_genesis_config_patch(serde_json::json!({
            "sudo": {
                "key": account_id_from_seed("Alice"),
            },
            "balances": {
                "balances": [
                    endowed_account("Alice", 1_000_000_000_000_000u128),
                    endowed_account("Bob", 1_000_000_000_000_000u128),
                    endowed_account("Charlie", 1_000_000_000_000_000u128),
                    endowed_account("Dave", 1_000_000_000_000_000u128),
                    endowed_account("Eve", 1_000_000_000_000_000u128),
                ],
            },
            "dpos": {
                "candidates": [
                    dpos_candidate("Alice", 1_000_000, 9_500),
                    dpos_candidate("Bob", 800_000, 9_000),
                    dpos_candidate("Charlie", 600_000, 8_500),
                ],
            },
            "session": {
                "keys": [
                    session_keys("Alice"),
                    session_keys("Bob"),
                    session_keys("Charlie"),
                ],
            },
            // Local testnet accepts the fast insecure demo RSA group. Production
            // chain specs omit this (defaults to strict / false).
            "flPow": {
                "allowInsecureDemoParams": true,
                // M7: dev/local chains disable the conservative on-chain DP
                // budget ceiling (the demo sigma/step defaults would exhaust
                // an epsilon-8 budget in one round). Production chain specs
                // omit this so the strict runtime default (8000 milli)
                // applies.
                "dpBudgetLimitMilli": 0,
            },
        }))
        // NOTE: do NOT call `.with_genesis_config_preset_name(...)` here. That
        // action *replaces* the genesis build action, discarding the patch above
        // (balances, sudo, dpos candidates) and leaving the local chain with an
        // empty genesis (no authorities, no funds). The patch is the source of
        // truth for the local testnet genesis.
        .build())
}
