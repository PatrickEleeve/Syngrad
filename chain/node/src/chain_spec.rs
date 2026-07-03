use sc_service::{ChainType, GenericChainSpec, Properties};
use sp_core::{Pair, sr25519};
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
        }))
        // NOTE: do NOT add `.with_genesis_config_preset_name(...)` here. The
        // chain-spec builder keeps a single genesis source, so a preset call
        // overrides the `with_genesis_config_patch` above and ships an empty
        // `RuntimeGenesisConfig::default()` genesis (no sudo key, no balances, no
        // DPoS candidates) — which left `local` with only the single-Alice Aura
        // fallback and a broken sudo/task bootstrap.
        .build())
}
