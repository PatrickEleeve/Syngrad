use sc_network::config::MultiaddrWithPeerId;
use sc_service::{ChainType, GenericChainSpec, Properties};
use sc_telemetry::TelemetryEndpoints;
use sp_core::{Pair, crypto::DEV_PHRASE, ed25519, sr25519};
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
    // LOW-6: the on-chain Compute Token is $CMP per the token table in
    // CLAUDE.md / docs/TOKENOMICS.md — keep the symbol aligned with the docs.
    properties.insert("tokenSymbol".into(), "CMP".into());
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

/// Build an `AccountId` from an operator-supplied seed URI or mnemonic.
/// `Pair::from_string` accepts both a mnemonic phrase and a `//dev`-style
/// SURI. Used ONLY for the public testnet, where the deployer supplies real
/// secrets via `FLCHAIN_TESTNET_SUDO_SEED` / `FLCHAIN_TESTNET_VALIDATOR_SEEDS`;
/// dev/local specs keep using `account_id_from_seed` (well-known `//Alice`
/// etc.).
fn account_id_from_uri(uri: &str) -> Result<flchain_runtime::AccountId, String> {
    let pair = sr25519::Pair::from_string(uri, None)
        .map_err(|err| format!("invalid testnet seed URI {uri:?}: {err}"))?;
    Ok(AccountPublic::from(MultiSigner::from(pair.public())).into_account())
}

/// Session-keys genesis triple for one operator validator SURI, mirroring
/// `session_keys` but deriving from the raw SURI (not a `//`-prefixed dev
/// name). The same SURI seeds both the Aura (sr25519) and GRANDPA (ed25519)
/// keys, matching how the dev template derives them; production deployments
/// typically rotate these to two distinct secrets per validator node.
fn session_keys_from_uri(uri: &str) -> Result<serde_json::Value, String> {
    let account = account_id_from_uri(uri)?;
    let aura = sr25519::Pair::from_string(uri, None)
        .map_err(|err| format!("invalid testnet Aura seed URI {uri:?}: {err}"))?
        .public();
    let grandpa = ed25519::Pair::from_string(uri, None)
        .map_err(|err| format!("invalid testnet GRANDPA seed URI {uri:?}: {err}"))?
        .public();
    Ok(serde_json::json!([
        account,
        account_id_from_uri(uri)?,
        {
            "aura": aura,
            "grandpa": grandpa,
        }
    ]))
}

fn endowed_account_uri(uri: &str, balance: u128) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!([account_id_from_uri(uri)?, balance]))
}

fn dpos_candidate_uri(
    uri: &str,
    stake: u128,
    reputation: u32,
) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "delegate_id": account_id_from_uri(uri)?,
        "stake": stake,
        "reputation": reputation,
    }))
}

/// Well-known development seed NAMES that MUST NOT seed a `ChainType::Live`
/// chain: their private keys are public (every `//name` SURI derives from the
/// empty seed), so a chain governed by them can be upgraded, stalled or
/// finalized by anyone.
const DEV_SEED_NAMES: &[&str] = &[
    "Alice", "Bob", "Charlie", "Dave", "Eve", "Ferdie", "One", "Two", "Three", "Four", "Five",
    "Six", "Seven", "Eight", "Nine", "Ten",
];

/// BIP39 fixtures published in the spec / Trezor vectors. Anyone can derive
/// the matching private keys, so they are as Live-illegal as `//Alice`.
const WELL_KNOWN_BIP39: &[&str] = &[
    "test test test test test test test test test test test junk",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
];

/// Mnemonic (or whole URI) with whitespace collapsed, used to match published
/// BIP39 fixtures even when a derivation path is appended.
fn normalized_mnemonic_prefix(uri: &str) -> String {
    let stem = if let Some(idx) = uri.find("//") {
        &uri[..idx]
    } else if uri.contains(' ') {
        uri.split('/').next().unwrap_or(uri)
    } else {
        uri
    };
    stem.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// True when `uri` is backed by a well-known public key and must never govern
/// a `ChainType::Live` chain.
///
/// The rule is broader than the named dev accounts: Substrate treats ANY
/// `//<path>` SURI without a mnemonic as derived from the well-known empty
/// dev phrase, so `//ci-sudo-…`, `//prod-signer` or `//Alice//stash` all have
/// publicly reproducible private keys. Reject every `//`-prefixed SURI, not
/// just the canonical names. Published BIP39 test vectors are rejected for
/// the same reason.
fn is_dev_seed_uri(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.starts_with("//") {
        return true;
    }
    // Belt-and-suspenders: a bare well-known dev name is not a valid mnemonic
    // and can only be a misconfiguration.
    if DEV_SEED_NAMES.contains(&uri) {
        return true;
    }
    // Canonical public development mnemonic, with or without a derivation
    // path (`DEV_PHRASE//Alice`). `Pair::from_string` accepts both.
    if uri == DEV_PHRASE || uri.starts_with(&format!("{DEV_PHRASE}/")) {
        return true;
    }
    let prefix = normalized_mnemonic_prefix(uri);
    WELL_KNOWN_BIP39.contains(&prefix.as_str())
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
                    endowed_account("Dave", 1_000_000_000_000_000u128),
                    endowed_account("Eve", 1_000_000_000_000_000u128),
                    endowed_account("Ferdie", 1_000_000_000_000_000u128),
                    endowed_account("One", 1_000_000_000_000_000u128),
                    endowed_account("Two", 1_000_000_000_000_000u128),
                    endowed_account("Three", 1_000_000_000_000_000u128),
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
            // Dev/local genesis opts back into the permissive dev posture.
            "aggregation": {
                "allowUnattestedFinalize": true,
            },
            "taskRegistry": {
                "allowUnpricedTasks": true,
                "unbondingDelayBlocks": 0,
            },
            // Dev chain accepts the fast insecure demo RSA group so the local
            // smoke path works without minutes-long safe-prime generation.
            // Production chain specs omit this (defaults to strict / false).
            "flPow": {
                "allowInsecureDemoParams": true,
                // M7: dev/local chains disable the conservative on-chain DP
                // budget ceiling. The public testnet uses an explicit
                // 100000 milli-epsilon ceiling matching the checked-in
                // production genesis patch.
                "dpBudgetLimitMilli": 0,
                // FL-005: legacy fixtures remain available only on explicit
                // dev/local policy.
                "requirePayloadRoot": false,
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
                    endowed_account("Ferdie", 1_000_000_000_000_000u128),
                    endowed_account("One", 1_000_000_000_000_000u128),
                    endowed_account("Two", 1_000_000_000_000_000u128),
                    endowed_account("Three", 1_000_000_000_000_000u128),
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
            // Dev/local genesis opts back into the permissive dev posture.
            "aggregation": {
                "allowUnattestedFinalize": true,
            },
            "taskRegistry": {
                "allowUnpricedTasks": true,
                "unbondingDelayBlocks": 0,
            },
            // Local testnet accepts the fast insecure demo RSA group. Production
            // chain specs omit this (defaults to strict / false).
            "flPow": {
                "allowInsecureDemoParams": true,
                // M7: dev/local chains disable the conservative on-chain DP
                // budget ceiling. The public testnet uses an explicit
                // 100000 milli-epsilon policy, which admits ~1 default
                // sigma=0.8 / 50-step round under the conservative bound.
                "dpBudgetLimitMilli": 0,
                "requirePayloadRoot": false,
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

/// Operator-supplied public-testnet keys, via `FLCHAIN_TESTNET_SUDO_SEED` (one
/// SURI/mnemonic) and `FLCHAIN_TESTNET_VALIDATOR_SEEDS` (comma-separated
/// SURI/mnemonics).
///
/// A `ChainType::Live` spec must NEVER be built from the well-known dev seeds
/// (`//Alice`, `//Bob`, ...) — those private keys are public, so a chain
/// governed by them can be upgraded or stalled by anyone. Returns `Err` when
/// the operator leaves them unset or passes a dev seed, so the testnet spec
/// fails closed instead of shipping a runnable-but-capturable genesis.
fn public_testnet_authorities() -> Result<(String, Vec<String>), String> {
    let sudo = std::env::var("FLCHAIN_TESTNET_SUDO_SEED")
        .map_err(|_| {
            "FLCHAIN_TESTNET_SUDO_SEED is unset: a ChainType::Live public testnet \
             requires an operator-supplied sudo key (well-known dev seeds are \
             forbidden)"
                .to_string()
        })?
        .trim()
        .to_string();
    if sudo.is_empty() || is_dev_seed_uri(&sudo) {
        return Err(format!(
            "FLCHAIN_TESTNET_SUDO_SEED must be a real operator key, got {sudo:?} \
             (well-known dev seeds and published BIP39 fixtures are forbidden on a Live chain)"
        ));
    }

    let raw = std::env::var("FLCHAIN_TESTNET_VALIDATOR_SEEDS").map_err(|_| {
        "FLCHAIN_TESTNET_VALIDATOR_SEEDS is unset: a ChainType::Live public testnet \
         requires operator-supplied validator keys (well-known dev seeds are forbidden)"
            .to_string()
    })?;
    let mut validators = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if is_dev_seed_uri(entry) {
            return Err(format!(
                "FLCHAIN_TESTNET_VALIDATOR_SEEDS contains well-known dev seed or \
                 published BIP39 fixture {entry:?}"
            ));
        }
        validators.push(entry.to_string());
    }
    reject_duplicate_validator_accounts(&validators)?;
    if validators.is_empty() {
        return Err("FLCHAIN_TESTNET_VALIDATOR_SEEDS has no validator entries".to_string());
    }
    Ok((sudo, validators))
}

/// Two SURIs that derive the same AccountId would insert a duplicate DPoS
/// candidate while `CandidateCount` still counts the vector length, and the
/// session-keys / balances lists would contain the same account twice.
#[cfg(test)]
fn unique_endowment_account_count(
    sudo_seed: &str,
    validator_seeds: &[String],
) -> Result<usize, String> {
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(account_id_from_uri(sudo_seed)?);
    for seed in validator_seeds {
        seen.insert(account_id_from_uri(seed)?);
    }
    Ok(seen.len())
}

fn reject_duplicate_validator_accounts(seeds: &[String]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for seed in seeds {
        let account = account_id_from_uri(seed)?;
        if !seen.insert(account) {
            return Err(format!(
                "FLCHAIN_TESTNET_VALIDATOR_SEEDS contains duplicate validator \
                 account derived from {seed:?}"
            ));
        }
    }
    Ok(())
}

const AUDIT_POLICY_PATH_ENV: &str = "FLCHAIN_AUDIT_POLICY_PATH";

fn public_testnet_seed_audit_policy() -> serde_json::Value {
    serde_json::json!({
        "epsilonQuantized": 8_000_000,
        "epsilonScale": 6,
        "minReexecutedSteps": 3,
        "modelRuntimeFingerprint": (vec![1u8; 32]),
        "calibrationManifestHash": (vec![2u8; 32]),
    })
}

/// Parse either a direct camelCase audit-policy object or a generated
/// candidate whose top-level `policy` field contains that object. Candidates
/// are accepted for a live chain only when their held-out validation gate
/// marked them production-eligible.
fn parse_audit_policy_document(document: &str) -> Result<serde_json::Value, String> {
    let root: serde_json::Value = serde_json::from_str(document)
        .map_err(|err| format!("audit policy is not valid JSON: {err}"))?;
    let policy = if let Some(policy) = root.get("policy") {
        if root.get("artifact").and_then(|value| value.as_str())
            != Some("flchain-pott-audit-policy-candidate")
        {
            return Err(
                "wrapped audit policy must be an FLChain audit-policy candidate".to_string(),
            );
        }
        if root.get("schema_version").and_then(|value| value.as_u64()) != Some(1) {
            return Err("audit-policy candidate schema_version must be 1".to_string());
        }
        if root
            .get("production_eligible")
            .and_then(|value| value.as_bool())
            != Some(true)
        {
            return Err("audit-policy candidate must set production_eligible=true".to_string());
        }
        policy
    } else {
        &root
    };

    let object = policy
        .as_object()
        .ok_or_else(|| "audit policy must be a JSON object".to_string())?;
    const POLICY_FIELDS: [&str; 5] = [
        "epsilonQuantized",
        "epsilonScale",
        "minReexecutedSteps",
        "modelRuntimeFingerprint",
        "calibrationManifestHash",
    ];
    if object.len() != POLICY_FIELDS.len()
        || POLICY_FIELDS
            .iter()
            .any(|field| !object.contains_key(*field))
    {
        return Err(
            "audit policy must contain exactly the runtime's five known fields".to_string(),
        );
    }

    let positive_u64 = |field: &str| -> Result<u64, String> {
        let value = object
            .get(field)
            .and_then(|value| value.as_u64())
            .ok_or_else(|| format!("audit policy {field} must be an unsigned integer"))?;
        if value == 0 {
            return Err(format!("audit policy {field} must be greater than zero"));
        }
        Ok(value)
    };

    let epsilon_quantized = positive_u64("epsilonQuantized")?;
    let epsilon_scale = object
        .get("epsilonScale")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| "audit policy epsilonScale must be an unsigned integer".to_string())?;
    if epsilon_scale > 18 {
        return Err("audit policy epsilonScale must be at most 18".to_string());
    }
    let min_reexecuted_steps = positive_u64("minReexecutedSteps")?;
    if min_reexecuted_steps > u64::from(flchain_runtime::AUDITED_STEPS_PER_ROUND) {
        return Err(format!(
            "audit policy minReexecutedSteps exceeds runtime AuditedStepsPerRound ({})",
            flchain_runtime::AUDITED_STEPS_PER_ROUND
        ));
    }

    let hash32 = |field: &str| -> Result<Vec<u8>, String> {
        let values = object
            .get(field)
            .and_then(|value| value.as_array())
            .ok_or_else(|| format!("audit policy {field} must be a 32-byte array"))?;
        if values.len() != 32 {
            return Err(format!(
                "audit policy {field} must contain exactly 32 bytes"
            ));
        }
        let bytes = values
            .iter()
            .map(|value| {
                value
                    .as_u64()
                    .filter(|byte| *byte <= u8::MAX.into())
                    .map(|byte| byte as u8)
                    .ok_or_else(|| {
                        format!("audit policy {field} bytes must be integers in 0..=255")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(format!("audit policy {field} must not be all zero"));
        }
        Ok(bytes)
    };

    let model_runtime_fingerprint = hash32("modelRuntimeFingerprint")?;
    let calibration_manifest_hash = hash32("calibrationManifestHash")?;

    // Return only the runtime's five known fields. Candidate metadata belongs
    // to the off-chain provenance artifact and must not leak into genesis.
    Ok(serde_json::json!({
        "epsilonQuantized": epsilon_quantized,
        "epsilonScale": epsilon_scale,
        "minReexecutedSteps": min_reexecuted_steps,
        "modelRuntimeFingerprint": model_runtime_fingerprint,
        "calibrationManifestHash": calibration_manifest_hash,
    }))
}

fn public_testnet_audit_policy() -> Result<serde_json::Value, String> {
    let Some(path) = std::env::var_os(AUDIT_POLICY_PATH_ENV) else {
        return Ok(public_testnet_seed_audit_policy());
    };
    if path.is_empty() {
        return Err(format!("{AUDIT_POLICY_PATH_ENV} is set but empty"));
    }
    let path = std::path::PathBuf::from(path);
    let document = std::fs::read_to_string(&path).map_err(|err| {
        format!(
            "cannot read {AUDIT_POLICY_PATH_ENV} file {}: {err}",
            path.display()
        )
    })?;
    parse_audit_policy_document(&document).map_err(|err| {
        format!(
            "invalid {AUDIT_POLICY_PATH_ENV} file {}: {err}",
            path.display()
        )
    })
}

/// Public testnet chain spec: production security posture (strict RSA params,
/// no unattested finalize, explicit on-chain DP budget) plus operator-supplied
/// sudo/validator keys and bootnodes + telemetry from the environment.
///
/// Public testnet builder: live genesis requires deployer-supplied keys, never
/// the well-known dev seeds.
fn public_testnet_genesis_patch(
    sudo_seed: &str,
    validator_seeds: &[String],
    default_audit_policy: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // Endow the sudo account and every validator; the DPoS candidate set is
    // the validator set itself (stake/reputation descend like the old dev
    // template, without hardcoding a fixed validator count).
    // Endow each derived account only once.
    const ENDOWMENT: u128 = 1_000_000_000_000_000u128;
    let mut endowed_accounts = std::collections::BTreeSet::new();
    let mut balances = Vec::new();
    for seed in std::iter::once(sudo_seed).chain(validator_seeds.iter().map(String::as_str)) {
        let account = account_id_from_uri(seed)?;
        if endowed_accounts.insert(account) {
            balances.push(endowed_account_uri(seed, ENDOWMENT)?);
        }
    }
    let mut candidates = Vec::new();
    for (i, seed) in validator_seeds.iter().enumerate() {
        candidates.push(dpos_candidate_uri(
            seed,
            1_000_000u128
                .saturating_sub((i as u128) * 200_000u128)
                .max(100_000),
            9_500u32.saturating_sub((i as u32) * 500).max(5_000),
        )?);
    }
    let session_keys = validator_seeds
        .iter()
        .map(|seed| session_keys_from_uri(seed))
        .collect::<Result<Vec<_>, _>>()?;
    let sudo_account = account_id_from_uri(sudo_seed)?;

    Ok(serde_json::json!({
        "sudo": {
            "key": sudo_account,
        },
        "balances": {
            "balances": balances,
        },
        "dpos": {
            "candidates": candidates,
        },
        "session": {
            "keys": session_keys,
        },
        // Production security posture (must match production-genesis-patch.json):
        // strict RSA params (no fast insecure demo group), an explicit
        // nonzero on-chain DP budget ceiling.
        "flPow": {
            "allowInsecureDemoParams": false,
            // Match the checked-in production patch: an explicit,
            // conservative nonzero budget ceiling. Operators may choose
            // a deployment-specific task policy below this chain limit.
            "dpBudgetLimitMilli": 100_000,
            // P2a (docs/FLPOW_SECURITY.md S1): commitments MUST carry the
            // Proof of Training Transcript binding. Without it a
            // commitment is unauditable — the chain cannot distinguish
            // real training from a well-formed fabrication — so a
            // production chain that leaves this false has no
            // compute-integrity guarantee at all.
            "requireTranscript": true,
            // FL-005: a chain commitment is not admissible until it binds
            // the exact ordered set of masked transport chunks.
            "requirePayloadRoot": true,
            // FL-002: a calibrated default audit-execution policy. The
            // values here are the testnet calibration seed; a real
            // deployment supplies FLCHAIN_AUDIT_POLICY_PATH before
            // generating and freezing its raw spec.
            "defaultAuditPolicy": default_audit_policy,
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
    }))
}

pub fn public_testnet_config() -> Result<ChainSpec, String> {
    let (sudo_seed, validator_seeds) = public_testnet_authorities()?;
    // FL-002: an operator may inject a production-eligible calibration
    // candidate before freezing the raw chain spec. With no override, retain
    // the explicit public-testnet seed policy; it is structurally valid but
    // is not evidence of fleet calibration.
    let default_audit_policy = public_testnet_audit_policy()?;
    let genesis_patch =
        public_testnet_genesis_patch(&sudo_seed, &validator_seeds, default_audit_policy)?;

    let mut builder = ChainSpec::builder(wasm_binary()?, Default::default())
        .with_name("FLChain Public Testnet")
        .with_id("flchain-testnet")
        .with_chain_type(ChainType::Live)
        .with_protocol_id("flchain")
        .with_properties(chain_properties())
        .with_genesis_config_patch(genesis_patch);

    if let Some(boot_nodes) = public_testnet_boot_nodes()? {
        builder = builder.with_boot_nodes(boot_nodes);
    }
    if let Some(telemetry_endpoints) = public_testnet_telemetry()? {
        builder = builder.with_telemetry_endpoints(telemetry_endpoints);
    }

    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::{
        parse_audit_policy_document, public_testnet_genesis_patch,
        public_testnet_seed_audit_policy, reject_duplicate_validator_accounts,
    };

    const MNEMONIC_A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const MNEMONIC_B: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    #[test]
    fn rejects_duplicate_validator_account_ids() {
        let seed = MNEMONIC_A.to_string();
        let err = reject_duplicate_validator_accounts(&[seed.clone(), seed])
            .expect_err("duplicate SURIs must fail closed");
        assert!(err.contains("duplicate validator"));
    }

    #[test]
    fn accepts_distinct_validator_accounts() {
        assert!(
            reject_duplicate_validator_accounts(&[MNEMONIC_A.to_string(), MNEMONIC_B.to_string()])
                .is_ok()
        );
    }

    #[test]
    fn sudo_overlapping_a_validator_is_endowed_once() {
        use super::unique_endowment_account_count;
        let sudo = MNEMONIC_A.to_string();
        let validators = vec![MNEMONIC_A.to_string(), MNEMONIC_B.to_string()];
        assert_eq!(
            unique_endowment_account_count(&sudo, &validators).expect("valid SURIs"),
            2
        );
    }

    #[test]
    fn malformed_testnet_seed_uri_returns_error() {
        let err = super::account_id_from_uri("%%%not-a-seed%%%").expect_err("typo must not panic");
        assert!(
            err.contains("invalid testnet seed URI"),
            "unexpected diagnostic: {err}"
        );
    }

    /// Exercise the same RFC 7386 merge performed by `GenericChainSpec` so
    /// this test asks the native runtime to deserialize and build the complete
    /// public-testnet genesis patch, including nested custom pallet types.
    fn merge_json(target: &mut serde_json::Value, patch: serde_json::Value) {
        if let serde_json::Value::Object(patch) = patch {
            if !target.is_object() {
                *target = serde_json::json!({});
            }
            let target = target.as_object_mut().expect("target was made an object");
            for (key, value) in patch {
                if value.is_null() {
                    target.remove(&key);
                } else {
                    merge_json(target.entry(key).or_insert(serde_json::Value::Null), value);
                }
            }
        } else {
            *target = patch;
        }
    }

    #[test]
    fn public_testnet_genesis_patch_decodes_and_builds_runtime_storage() {
        use sp_runtime::BuildStorage;

        // These deterministic keys are test-only inputs to the extracted
        // patch builder; `public_testnet_config` still rejects public dev
        // seeds and requires operator-supplied secrets.
        let sudo = format!("0x{}", "11".repeat(32));
        let validators = vec![
            format!("0x{}", "22".repeat(32)),
            format!("0x{}", "33".repeat(32)),
            format!("0x{}", "44".repeat(32)),
        ];
        let patch =
            public_testnet_genesis_patch(&sudo, &validators, public_testnet_seed_audit_policy())
                .expect("valid public-testnet patch");

        let mut full = serde_json::to_value(flchain_runtime::RuntimeGenesisConfig::default())
            .expect("default runtime genesis serializes");
        merge_json(&mut full, patch);
        let genesis: flchain_runtime::RuntimeGenesisConfig =
            serde_json::from_value(full).expect("public-testnet genesis decodes");
        let policy = genesis
            .fl_pow
            .default_audit_policy
            .expect("public-testnet default audit policy is present");
        assert_eq!(policy.epsilon_quantized, 8_000_000);
        assert_eq!(policy.epsilon_scale, 6);
        assert_eq!(policy.min_reexecuted_steps, 3);
        assert!(genesis.fl_pow.require_payload_root);

        genesis
            .build_storage()
            .expect("public-testnet genesis builds runtime storage");
    }

    #[test]
    fn rejects_canonical_development_mnemonic() {
        use super::is_dev_seed_uri;
        use sp_core::crypto::DEV_PHRASE;

        const HEX_A: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

        assert!(is_dev_seed_uri(DEV_PHRASE));
        assert!(is_dev_seed_uri(&format!("{DEV_PHRASE}//Alice")));
        assert!(is_dev_seed_uri(&format!("{DEV_PHRASE}/1")));
        assert!(is_dev_seed_uri("//Alice"));
        assert!(is_dev_seed_uri(MNEMONIC_A));
        assert!(is_dev_seed_uri(
            "test test test test test test test test test test test junk"
        ));
        assert!(is_dev_seed_uri(&format!("{MNEMONIC_A}//0")));
        assert!(is_dev_seed_uri(&format!("{MNEMONIC_A}/0")));
        assert!(!is_dev_seed_uri(HEX_A));
    }

    fn valid_audit_policy() -> serde_json::Value {
        serde_json::json!({
            "epsilonQuantized": 122_071,
            "epsilonScale": 9,
            "minReexecutedSteps": 3,
            "modelRuntimeFingerprint": (vec![7u8; 32]),
            "calibrationManifestHash": (vec![9u8; 32]),
        })
    }

    #[test]
    fn parses_direct_audit_policy() {
        let policy = valid_audit_policy();
        assert_eq!(
            parse_audit_policy_document(&policy.to_string()).expect("valid direct policy"),
            policy
        );
    }

    #[test]
    fn parses_production_eligible_candidate_and_strips_metadata() {
        let policy = valid_audit_policy();
        let candidate = serde_json::json!({
            "artifact": "flchain-pott-audit-policy-candidate",
            "schema_version": 1,
            "production_eligible": true,
            "policy": policy,
            "report_sha256": "metadata-does-not-enter-genesis",
        });

        assert_eq!(
            parse_audit_policy_document(&candidate.to_string()).expect("eligible candidate"),
            valid_audit_policy()
        );
    }

    #[test]
    fn rejects_candidate_that_did_not_pass_production_gate() {
        let candidate = serde_json::json!({
            "artifact": "flchain-pott-audit-policy-candidate",
            "schema_version": 1,
            "production_eligible": false,
            "policy": valid_audit_policy(),
        });
        let err = parse_audit_policy_document(&candidate.to_string())
            .expect_err("ineligible candidate must fail closed");
        assert!(err.contains("production_eligible=true"));
    }

    #[test]
    fn rejects_degenerate_audit_policy_fields() {
        let invalid = [
            ("zero epsilon", serde_json::json!(0), "epsilonQuantized"),
            ("large scale", serde_json::json!(19), "epsilonScale"),
            ("zero steps", serde_json::json!(0), "minReexecutedSteps"),
            (
                "too many steps",
                serde_json::json!(flchain_runtime::AUDITED_STEPS_PER_ROUND + 1),
                "AuditedStepsPerRound",
            ),
        ];
        for (case, replacement, expected) in invalid {
            let mut policy = valid_audit_policy();
            let field = match case {
                "zero epsilon" => "epsilonQuantized",
                "large scale" => "epsilonScale",
                "zero steps" => "minReexecutedSteps",
                "too many steps" => "minReexecutedSteps",
                _ => unreachable!(),
            };
            policy[field] = replacement;
            let err = parse_audit_policy_document(&policy.to_string())
                .expect_err("degenerate field must fail closed");
            assert!(err.contains(expected), "unexpected {case} error: {err}");
        }
    }

    #[test]
    fn rejects_unknown_policy_fields_and_fake_wrappers() {
        let mut direct = valid_audit_policy();
        direct["ignoredTypo"] = serde_json::json!(true);
        assert!(
            parse_audit_policy_document(&direct.to_string())
                .expect_err("unknown policy field must fail closed")
                .contains("exactly")
        );

        let fake = serde_json::json!({
            "artifact": "operator-invented-wrapper",
            "schema_version": 1,
            "production_eligible": true,
            "policy": valid_audit_policy(),
        });
        assert!(
            parse_audit_policy_document(&fake.to_string())
                .expect_err("fake wrapper must fail closed")
                .contains("FLChain audit-policy candidate")
        );
    }

    #[test]
    fn rejects_malformed_or_zero_hashes() {
        let cases = [
            (serde_json::json!((vec![1u8; 31])), "exactly 32 bytes"),
            (serde_json::json!((vec![0u8; 32])), "must not be all zero"),
            (
                serde_json::Value::Array(
                    std::iter::once(serde_json::json!(256))
                        .chain(std::iter::repeat_n(serde_json::json!(1), 31))
                        .collect(),
                ),
                "0..=255",
            ),
        ];
        for (replacement, expected) in cases {
            let mut policy = valid_audit_policy();
            policy["modelRuntimeFingerprint"] = replacement;
            let err = parse_audit_policy_document(&policy.to_string())
                .expect_err("malformed hash must fail closed");
            assert!(err.contains(expected), "unexpected hash error: {err}");
        }
    }
}
