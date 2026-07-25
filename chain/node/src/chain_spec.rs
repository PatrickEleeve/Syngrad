use sc_network::config::MultiaddrWithPeerId;
use sc_service::{ChainType, GenericChainSpec, Properties};
use sc_telemetry::TelemetryEndpoints;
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
                // budget ceiling. Production uses the checked-in explicit
                // 100000 milli-epsilon policy, which admits one default
                // sigma=0.8 / 50-step round under the conservative bound.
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
                    // Ferdie funds the 5th devnet worker signer
                    // (deployment.DEV_WORKER_SIGNER_URIS ends at //Ferdie).
                    endowed_account("Ferdie", 1_000_000_000_000_000u128),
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
                // budget ceiling. Production uses the checked-in explicit
                // 100000 milli-epsilon policy, which admits one default
                // sigma=0.8 / 50-step round under the conservative bound.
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

/// Comma-separated `--bootnodes` multiaddrs from `FLCHAIN_BOOTNODES`, e.g.
/// `/dns/boot-0.testnet.flchain.io/tcp/30333/p2p/12D3Koo...,/ip4/.../p2p/...`.
/// Returns `Ok(None)` when unset/empty; `Err` on a malformed multiaddr.
fn public_testnet_boot_nodes() -> Result<Option<Vec<MultiaddrWithPeerId>>, String> {
    let raw = match std::env::var("FLCHAIN_BOOTNODES") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => return Ok(None),
    };
    let mut nodes = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let addr = entry
            .parse::<MultiaddrWithPeerId>()
            .map_err(|err| format!("invalid bootnode multiaddr {entry:?}: {err}"))?;
        nodes.push(addr);
    }
    Ok((!nodes.is_empty()).then_some(nodes))
}

/// Telemetry endpoint from `FLCHAIN_TELEMETRY_URL` (e.g.
/// `wss://telemetry.polkadot.io/submit/`) with verbosity `0..=9` from
/// `FLCHAIN_TELEMETRY_VERBOSITY` (default `0`). Returns `Ok(None)` when the URL
/// is unset so the public testnet spec stays telemetry-free unless configured.
fn public_testnet_telemetry() -> Result<Option<TelemetryEndpoints>, String> {
    let url = match std::env::var("FLCHAIN_TELEMETRY_URL") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => return Ok(None),
    };
    let verbosity: u8 = std::env::var("FLCHAIN_TELEMETRY_VERBOSITY")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    let endpoints = TelemetryEndpoints::new(vec![(url, verbosity)])
        .map_err(|err| format!("invalid telemetry endpoint: {err}"))?;
    Ok(Some(endpoints))
}

/// Public testnet chain spec: production security posture (strict RSA params,
/// no unattested finalize, explicit on-chain DP budget) plus operator-supplied
/// bootnodes + telemetry via `FLCHAIN_BOOTNODES` / `FLCHAIN_TELEMETRY_URL`.
///
/// The genesis validator/sudo set below uses well-known dev seeds as a runnable
/// bootstrap TEMPLATE. For a real public deployment, `build-spec` this into a
/// raw spec and replace the sudo key + session keys with rotated production
/// keys (see docs/DEPLOYMENT.md → "Public testnet node operators"). The
/// production security flags here match `chain/specs/production-genesis-patch.json`
/// and are enforced by `scripts/check_prod_spec.py`.
pub fn public_testnet_config() -> Result<ChainSpec, String> {
    let mut builder = ChainSpec::builder(wasm_binary()?, Default::default())
        .with_name("FLChain Public Testnet")
        .with_id("flchain-testnet")
        .with_chain_type(ChainType::Live)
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
            // Production security posture (must match production-genesis-patch.json):
            // strict RSA params (no fast insecure demo group), an explicit
            // nonzero on-chain DP budget ceiling.
            "flPow": {
                "allowInsecureDemoParams": false,
                "dpBudgetLimitMilli": 100_000,
                // P2a (docs/FLPOW_SECURITY.md S1): commitments MUST carry the
                // Proof of Training Transcript binding. Without it a
                // commitment is unauditable — the chain cannot distinguish
                // real training from a well-formed fabrication — so a
                // production chain that leaves this false has no
                // compute-integrity guarantee at all.
                "requireTranscript": true,
            },
            // Phase-2 unattested-finalize bridge disabled on production chains.
            "aggregation": {
                "allowUnattestedFinalize": false,
            },
            // A2 (docs/PRODUCTION_READINESS.md): a NONZERO unbonding delay is
            // what keeps a cheater's bond slashable until the probabilistic
            // audit resolves. The runtime default is 0 (instant unreserve),
            // so omitting this re-opened the exact escape A2 closed — 14 days
            // at 6s blocks, matching production-genesis-patch.json.
            "taskRegistry": {
                "unbondingDelayBlocks": 201_600,
                // S8 (docs/FLPOW_SECURITY.md): every task must declare an
                // expected_round_cost so the economic safety condition
                // P_audit * f_slash * bond > lambda * C_round is checkable.
                // An unpriced task is one the bond cannot be SHOWN to deter.
                "allowUnpricedTasks": false,
            },
        }));

    if let Some(boot_nodes) = public_testnet_boot_nodes()? {
        builder = builder.with_boot_nodes(boot_nodes);
    }
    if let Some(telemetry_endpoints) = public_testnet_telemetry()? {
        builder = builder.with_telemetry_endpoints(telemetry_endpoints);
    }

    Ok(builder.build())
}
