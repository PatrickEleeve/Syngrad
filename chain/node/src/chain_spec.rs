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
/// SURI. Used only by the trusted-offline compatibility path, where the
/// deployer supplies real secrets via `FLCHAIN_TESTNET_SUDO_SEED` /
/// `FLCHAIN_TESTNET_VALIDATOR_SEEDS`; release CI consumes public identities,
/// while dev/local specs keep using `account_id_from_seed` (well-known
/// `//Alice`, etc.).
fn account_id_from_uri(uri: &str) -> Result<flchain_runtime::AccountId, String> {
    let pair = sr25519::Pair::from_string(uri, None)
        .map_err(|_| "invalid testnet seed URI (secret value redacted)".to_string())?;
    Ok(AccountPublic::from(MultiSigner::from(pair.public())).into_account())
}

#[derive(Clone, Debug)]
struct PublicTestnetValidator {
    account_id: flchain_runtime::AccountId,
    aura_public_key: sr25519::Public,
    grandpa_public_key: ed25519::Public,
}

enum PublicTestnetAuthorities {
    /// Preferred release/CI path: genesis consumes public identities only.
    Public {
        sudo_account_id: flchain_runtime::AccountId,
        validators: Vec<PublicTestnetValidator>,
    },
    /// Backward-compatible, trusted offline path. Never use this in release CI.
    LegacySeeds {
        sudo_seed: String,
        validator_seeds: Vec<String>,
    },
}

/// Derive one legacy validator identity from an operator SURI. The public-key
/// release path bypasses this helper and supplies distinct public keys.
fn validator_from_uri(uri: &str) -> Result<PublicTestnetValidator, String> {
    let account = account_id_from_uri(uri)?;
    let aura = sr25519::Pair::from_string(uri, None)
        .map_err(|_| "invalid testnet Aura seed URI (secret value redacted)".to_string())?
        .public();
    let grandpa = ed25519::Pair::from_string(uri, None)
        .map_err(|_| "invalid testnet GRANDPA seed URI (secret value redacted)".to_string())?
        .public();
    Ok(PublicTestnetValidator {
        account_id: account,
        aura_public_key: aura,
        grandpa_public_key: grandpa,
    })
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

/// Mnemonic (or whole URI) with whitespace collapsed and lowercased, used to
/// match `DEV_PHRASE` and published BIP39 fixtures even when a derivation path
/// or irregular whitespace is supplied.
fn normalized_mnemonic_prefix(uri: &str) -> String {
    let stem = uri.split('/').next().unwrap_or(uri);
    stem.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Decode a `0x<64 hex>` raw seed into its 32 bytes; `None` when malformed.
fn decode_hex_seed(seed: &str) -> Option<[u8; 32]> {
    let hex = seed.strip_prefix("0x")?;
    if hex.len() != 64 {
        return None;
    }
    let mut decoded = [0u8; 32];
    for (index, output) in decoded.iter_mut().enumerate() {
        *output = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(decoded)
}

/// True when `uri` is backed by a well-known public key or a trivially
/// guessable seed and must never govern a `ChainType::Live` chain.
///
/// The rule is broader than the named dev accounts: Substrate treats ANY
/// `/<path>` or `//<path>` SURI without a mnemonic as derived from the
/// well-known empty dev phrase, so `/0`, `//ci-sudo-…`, `//prod-signer` or
/// `//Alice//stash` all have publicly reproducible private keys. Reject every
/// `/`-prefixed SURI, not just `//` or the canonical names. Published BIP39
/// test vectors and normalized forms of `DEV_PHRASE` are rejected for the same
/// reason. A raw `0x<32-byte>` seed whose bytes are all identical
/// (`0x00..00`, `0x11..11`, …) is no better: its private key is guessable in
/// a single try, so it is Live-illegal as well.
fn is_dev_seed_uri(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.starts_with('/') {
        return true;
    }
    // Belt-and-suspenders: a bare well-known dev name is not a valid mnemonic
    // and can only be a misconfiguration.
    if DEV_SEED_NAMES.contains(&uri) {
        return true;
    }
    // Degenerate raw hex seeds. The check reads only the trimmed seed stem so
    // a derivation path (`0x11..11//stash`, `0x11..11/0`) cannot slip the same
    // publicly reproducible key past this gate.
    if let Some(seed) = decode_hex_seed(uri.split('/').next().unwrap_or(uri).trim())
        && seed.iter().all(|byte| *byte == seed[0])
    {
        return true;
    }
    let prefix = normalized_mnemonic_prefix(uri);
    prefix == DEV_PHRASE || WELL_KNOWN_BIP39.contains(&prefix.as_str())
}

/// Reject a missing or publicly reproducible Live-chain seed without ever
/// echoing the supplied SURI/mnemonic into an error that may reach CI logs.
fn require_private_live_seed(uri: &str, context: &str) -> Result<(), String> {
    if uri.trim().is_empty() || is_dev_seed_uri(uri) {
        return Err(format!(
            "{context} must be a private operator key; well-known dev seeds and published BIP39 fixtures are forbidden (secret value redacted)"
        ));
    }
    Ok(())
}

pub fn development_config() -> Result<ChainSpec, String> {
    Ok(ChainSpec::builder(wasm_binary()?, Default::default())
        .with_name("FLChain Development")
        .with_id("flchain-dev")
        .with_chain_type(ChainType::Development)
        .with_protocol_id("flchain")
        .with_properties(chain_properties())
        .with_genesis_config_patch(serde_json::json!({
            "computeGovernance": {"rewardsHalted": false},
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
            "computeSettlement": { "enabled": true },
            // Dev/local genesis opts back into the permissive dev posture.
            "aggregation": {
                "allowUnattestedFinalize": true,
            },
            "taskRegistry": {
                "allowUnpricedTasks": true,
                "unbondingDelayBlocks": 0,
            },
            "flPow": {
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
            "computeGovernance": {"rewardsHalted": false},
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
            "flPow": {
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

const PUBLIC_TESTNET_SUDO_ACCOUNT_ENV: &str = "FLCHAIN_TESTNET_SUDO_ACCOUNT_ID";
const PUBLIC_TESTNET_VALIDATORS_ENV: &str = "FLCHAIN_TESTNET_VALIDATORS_JSON";

/// Public keys of the well-known development identities, derived at check
/// time so nothing here hardcodes a key that could drift away from
/// `account_id_from_seed`. Covers the sr25519 (account / Aura) and ed25519
/// (GRANDPA) derivations of every `DEV_SEED_NAMES` entry: a `ChainType::Live`
/// spec must never carry a public key whose private key is public.
fn dev_public_keys() -> &'static std::collections::BTreeSet<[u8; 32]> {
    static KEYS: std::sync::LazyLock<std::collections::BTreeSet<[u8; 32]>> =
        std::sync::LazyLock::new(|| {
            let mut keys = std::collections::BTreeSet::new();
            for name in DEV_SEED_NAMES {
                let suri = format!("//{name}");
                if let Ok(pair) = sr25519::Pair::from_string(&suri, None) {
                    keys.insert(pair.public().0);
                }
                if let Ok(pair) = ed25519::Pair::from_string(&suri, None) {
                    keys.insert(pair.public().0);
                }
            }
            keys
        });
    &KEYS
}

fn decode_public_hex_32(value: &str, context: &str) -> Result<[u8; 32], String> {
    let bytes = value.as_bytes();
    if bytes.len() != 66 || &bytes[..2] != b"0x" {
        return Err(format!(
            "{context} must be exactly 0x followed by 64 hexadecimal characters (input not echoed)"
        ));
    }

    fn nibble(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }

    let mut decoded = [0u8; 32];
    for (index, output) in decoded.iter_mut().enumerate() {
        let offset = 2 + index * 2;
        let high = nibble(bytes[offset]).ok_or_else(|| {
            format!("{context} contains a non-hexadecimal character (input not echoed)")
        })?;
        let low = nibble(bytes[offset + 1]).ok_or_else(|| {
            format!("{context} contains a non-hexadecimal character (input not echoed)")
        })?;
        *output = high << 4 | low;
    }
    if decoded == [0u8; 32] {
        return Err(format!(
            "{context} must not be the all-zero identity (input not echoed)"
        ));
    }
    if dev_public_keys().contains(&decoded) {
        return Err(format!(
            "{context} must not be a well-known development public key (input not echoed)"
        ));
    }
    Ok(decoded)
}

/// Matches `pallet_dpos::Config::MaxActiveDelegates` in `flchain-runtime` (21)
/// and stays strictly within `pallet_dpos::Config::MaxCandidates` (128), so
/// live genesis never silently truncates validators or panics DPoS genesis.
const MAX_PUBLIC_TESTNET_VALIDATORS: usize = 21;

fn validate_public_testnet_validator_count(count: usize, context: &str) -> Result<(), String> {
    if count == 0 {
        return Err(format!("{context} must contain at least one validator"));
    }
    if count > MAX_PUBLIC_TESTNET_VALIDATORS {
        return Err(format!(
            "{context} may contain at most {MAX_PUBLIC_TESTNET_VALIDATORS} validators (got {count})"
        ));
    }
    Ok(())
}

fn parse_public_testnet_validators(document: &str) -> Result<Vec<PublicTestnetValidator>, String> {
    let value: serde_json::Value = serde_json::from_str(document).map_err(|_| {
        format!("{PUBLIC_TESTNET_VALIDATORS_ENV} must be valid JSON (input not echoed)")
    })?;
    let entries = value.as_array().ok_or_else(|| {
        format!("{PUBLIC_TESTNET_VALIDATORS_ENV} must be a JSON array (input not echoed)")
    })?;
    validate_public_testnet_validator_count(entries.len(), PUBLIC_TESTNET_VALIDATORS_ENV)?;

    const FIELDS: [&str; 3] = ["account_id", "aura_public_key", "grandpa_public_key"];
    let mut validators = Vec::with_capacity(entries.len());
    let mut accounts = std::collections::BTreeMap::<[u8; 32], usize>::new();
    let mut aura_keys = std::collections::BTreeMap::<[u8; 32], usize>::new();
    let mut grandpa_keys = std::collections::BTreeMap::<[u8; 32], usize>::new();

    for (index, entry) in entries.iter().enumerate() {
        let object = entry.as_object().ok_or_else(|| {
            format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entry {index} must be an object (input not echoed)"
            )
        })?;
        if object.len() != FIELDS.len() || FIELDS.iter().any(|field| !object.contains_key(*field)) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entry {index} must contain exactly account_id, aura_public_key, and grandpa_public_key (input not echoed)"
            ));
        }

        let read_key = |field: &str| -> Result<[u8; 32], String> {
            let context = format!("{PUBLIC_TESTNET_VALIDATORS_ENV} entry {index} field {field}");
            let encoded = object
                .get(field)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("{context} must be a string (input not echoed)"))?;
            decode_public_hex_32(encoded, &context)
        };
        let account_id = read_key("account_id")?;
        let aura_public_key = read_key("aura_public_key")?;
        let grandpa_public_key = read_key("grandpa_public_key")?;

        if let Some(first_index) = accounts.insert(account_id, index) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entries {first_index} and {index} contain the same account_id"
            ));
        }
        if let Some(first_index) = aura_keys.insert(aura_public_key, index) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entries {first_index} and {index} contain the same aura_public_key"
            ));
        }
        if let Some(first_index) = grandpa_keys.insert(grandpa_public_key, index) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entries {first_index} and {index} contain the same grandpa_public_key"
            ));
        }
        if let Some(&other_index) = aura_keys.get(&account_id) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entry {index} account_id overlaps entry {other_index} aura_public_key"
            ));
        }
        if let Some(&other_index) = accounts.get(&aura_public_key) {
            return Err(format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} entry {index} aura_public_key overlaps entry {other_index} account_id"
            ));
        }

        validators.push(PublicTestnetValidator {
            account_id: account_id.into(),
            aura_public_key: sr25519::Public::from_raw(aura_public_key),
            grandpa_public_key: ed25519::Public::from_raw(grandpa_public_key),
        });
    }
    Ok(validators)
}

fn reject_sudo_validator_overlap(
    sudo_account_id: &flchain_runtime::AccountId,
    validators: &[PublicTestnetValidator],
) -> Result<(), String> {
    let sudo_bytes: &[u8; 32] = sudo_account_id.as_ref();
    for (index, validator) in validators.iter().enumerate() {
        if &validator.account_id == sudo_account_id {
            return Err(format!(
                "sudo account must be role-separated from validator entry {index} account_id"
            ));
        }
        if validator.aura_public_key.0 == *sudo_bytes {
            return Err(format!(
                "sudo account must be role-separated from validator entry {index} aura_public_key"
            ));
        }
    }
    Ok(())
}

fn optional_utf8_env(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} must be valid UTF-8 (input not echoed)"))
        }
    }
}

/// Preferred release/CI input: `FLCHAIN_TESTNET_SUDO_ACCOUNT_ID` is one strict
/// 0x-prefixed 32-byte AccountId and `FLCHAIN_TESTNET_VALIDATORS_JSON` is an
/// array of `{account_id,aura_public_key,grandpa_public_key}` public identities.
/// No release job needs access to a SURI or mnemonic.
///
/// The legacy seed variables remain available only for trusted offline spec
/// generation. Public and legacy inputs are never combined: a partial or mixed
/// configuration fails closed.
fn public_testnet_authorities() -> Result<PublicTestnetAuthorities, String> {
    let public_sudo = optional_utf8_env(PUBLIC_TESTNET_SUDO_ACCOUNT_ENV)?;
    let public_validators = optional_utf8_env(PUBLIC_TESTNET_VALIDATORS_ENV)?;
    let legacy_sudo_present = std::env::var_os("FLCHAIN_TESTNET_SUDO_SEED").is_some();
    let legacy_validators_present = std::env::var_os("FLCHAIN_TESTNET_VALIDATOR_SEEDS").is_some();

    if public_sudo.is_some() || public_validators.is_some() {
        if legacy_sudo_present || legacy_validators_present {
            return Err(
                "public testnet identity variables must not be combined with legacy seed variables"
                    .to_string(),
            );
        }
        let sudo = public_sudo.ok_or_else(|| {
            format!(
                "{PUBLIC_TESTNET_SUDO_ACCOUNT_ENV} is required when {PUBLIC_TESTNET_VALIDATORS_ENV} is set"
            )
        })?;
        let validator_document = public_validators.ok_or_else(|| {
            format!(
                "{PUBLIC_TESTNET_VALIDATORS_ENV} is required when {PUBLIC_TESTNET_SUDO_ACCOUNT_ENV} is set"
            )
        })?;
        let sudo_account_id = decode_public_hex_32(&sudo, PUBLIC_TESTNET_SUDO_ACCOUNT_ENV)?.into();
        let validators = parse_public_testnet_validators(&validator_document)?;
        reject_sudo_validator_overlap(&sudo_account_id, &validators)?;
        return Ok(PublicTestnetAuthorities::Public {
            sudo_account_id,
            validators,
        });
    }

    let (sudo_seed, validator_seeds) = legacy_public_testnet_authorities()?;
    Ok(PublicTestnetAuthorities::LegacySeeds {
        sudo_seed,
        validator_seeds,
    })
}

/// Backward-compatible operator-supplied public-testnet keys, via
/// `FLCHAIN_TESTNET_SUDO_SEED` (one SURI/mnemonic) and
/// `FLCHAIN_TESTNET_VALIDATOR_SEEDS` (comma-separated SURI/mnemonics).
///
/// A `ChainType::Live` spec must NEVER be built from the well-known dev seeds
/// (`//Alice`, `//Bob`, ...) — those private keys are public, so a chain
/// governed by them can be upgraded or stalled by anyone. Returns `Err` when
/// the operator leaves them unset or passes a dev seed, so the testnet spec
/// fails closed instead of shipping a runnable-but-capturable genesis.
fn legacy_public_testnet_authorities() -> Result<(String, Vec<String>), String> {
    let sudo = std::env::var("FLCHAIN_TESTNET_SUDO_SEED")
        .map_err(|_| {
            "FLCHAIN_TESTNET_SUDO_SEED is unset: a ChainType::Live public testnet \
             requires an operator-supplied sudo key (well-known dev seeds are \
             forbidden)"
                .to_string()
        })?
        .trim()
        .to_string();
    require_private_live_seed(&sudo, "FLCHAIN_TESTNET_SUDO_SEED")?;

    let raw = std::env::var("FLCHAIN_TESTNET_VALIDATOR_SEEDS").map_err(|_| {
        "FLCHAIN_TESTNET_VALIDATOR_SEEDS is unset: a ChainType::Live public testnet \
         requires operator-supplied validator keys (well-known dev seeds are forbidden)"
            .to_string()
    })?;
    let mut validators = Vec::new();
    for (index, entry) in raw.split(',').enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        require_private_live_seed(
            entry,
            &format!("FLCHAIN_TESTNET_VALIDATOR_SEEDS entry {index}"),
        )?;
        validators.push(entry.to_string());
    }
    validate_public_testnet_validator_count(validators.len(), "FLCHAIN_TESTNET_VALIDATOR_SEEDS")?;
    reject_duplicate_validator_accounts(&validators)?;
    Ok((sudo, validators))
}

fn reject_duplicate_validator_accounts(seeds: &[String]) -> Result<(), String> {
    let mut seen = std::collections::BTreeMap::new();
    for (index, seed) in seeds.iter().enumerate() {
        let account = account_id_from_uri(seed)?;
        if let Some(first_index) = seen.insert(account, index) {
            return Err(format!(
                "FLCHAIN_TESTNET_VALIDATOR_SEEDS entries {first_index} and {index} \
                 derive the same duplicate validator account (secret values redacted)"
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
        "minReexecutedSteps": flchain_runtime::AUDITED_STEPS_PER_ROUND,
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
    validate_public_testnet_validator_count(
        validator_seeds.len(),
        "FLCHAIN_TESTNET_VALIDATOR_SEEDS",
    )?;
    let sudo_account_id = account_id_from_uri(sudo_seed)?;
    let validators = validator_seeds
        .iter()
        .map(|seed| validator_from_uri(seed))
        .collect::<Result<Vec<_>, _>>()?;
    reject_sudo_validator_overlap(&sudo_account_id, &validators)?;
    Ok(public_testnet_genesis_patch_from_public(
        &sudo_account_id,
        &validators,
        default_audit_policy,
    ))
}

fn public_testnet_genesis_patch_from_public(
    sudo_account_id: &flchain_runtime::AccountId,
    validators: &[PublicTestnetValidator],
    default_audit_policy: serde_json::Value,
) -> serde_json::Value {
    // Endow the sudo account and every validator; the DPoS candidate set is
    // the validator set itself (stake/reputation descend like the old dev
    // template, without hardcoding a fixed validator count).
    // Endow each derived account only once.
    const ENDOWMENT: u128 = 1_000_000_000_000_000u128;
    let mut endowed_accounts = std::collections::BTreeSet::new();
    let mut balances = Vec::new();
    for account in std::iter::once(sudo_account_id)
        .chain(validators.iter().map(|validator| &validator.account_id))
    {
        if endowed_accounts.insert(account.clone()) {
            balances.push(serde_json::json!([account, ENDOWMENT]));
        }
    }
    let mut candidates = Vec::new();
    for (index, validator) in validators.iter().enumerate() {
        candidates.push(serde_json::json!({
            "delegate_id": validator.account_id.clone(),
            "stake": 1_000_000u128
                .saturating_sub((index as u128) * 200_000u128)
                .max(100_000),
            "reputation": 9_500u32
                .saturating_sub((index as u32) * 500)
                .max(5_000),
        }));
    }
    let session_keys = validators
        .iter()
        .map(|validator| {
            serde_json::json!([
                validator.account_id.clone(),
                validator.account_id.clone(),
                {
                    "aura": validator.aura_public_key.clone(),
                    "grandpa": validator.grandpa_public_key.clone(),
                }
            ])
        })
        .collect::<Vec<_>>();

    serde_json::json!({
        "sudo": {
            "key": sudo_account_id,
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
        "computeGovernance": {
            "rewardsHalted": true,
        },
        // Production security posture (must match production-genesis-patch.json):
        // an explicit nonzero on-chain DP budget ceiling.
        "flPow": {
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
    })
}

pub fn public_testnet_config() -> Result<ChainSpec, String> {
    let authorities = public_testnet_authorities()?;
    // FL-002: an operator may inject a production-eligible calibration
    // candidate before freezing the raw chain spec. With no override, retain
    // the explicit public-testnet seed policy; it is structurally valid but
    // is not evidence of fleet calibration.
    let default_audit_policy = public_testnet_audit_policy()?;
    let genesis_patch = match authorities {
        PublicTestnetAuthorities::Public {
            sudo_account_id,
            validators,
        } => public_testnet_genesis_patch_from_public(
            &sudo_account_id,
            &validators,
            default_audit_policy,
        ),
        PublicTestnetAuthorities::LegacySeeds {
            sudo_seed,
            validator_seeds,
        } => public_testnet_genesis_patch(&sudo_seed, &validator_seeds, default_audit_policy)?,
    };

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
        account_id_from_uri, decode_public_hex_32, parse_audit_policy_document,
        parse_public_testnet_validators, public_testnet_genesis_patch,
        public_testnet_genesis_patch_from_public, public_testnet_seed_audit_policy,
        reject_duplicate_validator_accounts, reject_sudo_validator_overlap,
        require_private_live_seed,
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
        assert!(err.contains("entries 0 and 1"));
        assert!(
            !err.contains(MNEMONIC_A),
            "error leaked validator seed: {err}"
        );
    }

    #[test]
    fn accepts_distinct_validator_accounts() {
        assert!(
            reject_duplicate_validator_accounts(&[MNEMONIC_A.to_string(), MNEMONIC_B.to_string()])
                .is_ok()
        );
    }

    #[test]
    fn legacy_sudo_validator_role_overlap_is_rejected_without_echo() {
        let sudo = MNEMONIC_A.to_string();
        let validators = vec![sudo.clone(), MNEMONIC_B.to_string()];
        let err =
            public_testnet_genesis_patch(&sudo, &validators, public_testnet_seed_audit_policy())
                .expect_err("sudo and validator roles must be separated");
        assert!(err.contains("validator entry 0"));
        assert!(!err.contains(MNEMONIC_A), "error leaked sudo seed: {err}");
    }

    #[test]
    fn malformed_testnet_seed_uri_returns_error() {
        let secret = "%%%not-a-seed%%%";
        let err = account_id_from_uri(secret).expect_err("typo must not panic");
        assert!(
            err.contains("invalid testnet seed URI"),
            "unexpected diagnostic: {err}"
        );
        assert!(!err.contains(secret), "error leaked malformed seed: {err}");
    }

    #[test]
    fn live_seed_policy_errors_redact_supplied_values() {
        for (context, secret) in [
            ("FLCHAIN_TESTNET_SUDO_SEED", "//release-sudo-secret"),
            ("FLCHAIN_TESTNET_VALIDATOR_SEEDS entry 7", MNEMONIC_A),
        ] {
            let err = require_private_live_seed(secret, context)
                .expect_err("publicly reproducible seed must fail closed");
            assert!(
                err.contains(context),
                "missing safe location context: {err}"
            );
            assert!(!err.contains(secret), "error leaked supplied seed: {err}");
        }
    }

    fn public_key(byte: u8) -> String {
        format!("0x{}", format!("{byte:02x}").repeat(32))
    }

    fn public_validator(account: u8, aura: u8, grandpa: u8) -> serde_json::Value {
        serde_json::json!({
            "account_id": public_key(account),
            "aura_public_key": public_key(aura),
            "grandpa_public_key": public_key(grandpa),
        })
    }

    #[test]
    fn strict_public_identity_decoder_rejects_length_and_redacts_input() {
        for invalid in [
            "11".repeat(32),
            format!("0x{}", "11".repeat(31)),
            format!("0x{}1z", "11".repeat(31)),
            public_key(0),
        ] {
            let err = decode_public_hex_32(&invalid, "validator entry 4 account_id")
                .expect_err("malformed public identity must fail closed");
            assert!(err.contains("validator entry 4 account_id"));
            assert!(
                !err.contains(&invalid),
                "error echoed invalid identity: {err}"
            );
        }
    }

    #[test]
    fn public_sudo_validator_role_overlap_is_rejected_by_index() {
        let validator_document =
            serde_json::json!([public_validator(1, 2, 3), public_validator(4, 5, 6)]).to_string();
        let validators = parse_public_testnet_validators(&validator_document)
            .expect("valid public validator identities");
        let sudo: flchain_runtime::AccountId = decode_public_hex_32(&public_key(4), "sudo")
            .expect("valid sudo account")
            .into();
        let err = reject_sudo_validator_overlap(&sudo, &validators)
            .expect_err("sudo and validator roles must be separated");
        assert!(err.contains("validator entry 1"));
        assert!(
            !err.contains(&public_key(4)),
            "error echoed public identity: {err}"
        );
    }

    #[test]
    fn public_validator_parser_rejects_duplicate_public_identities_by_index() {
        for duplicated_field in ["account_id", "aura_public_key", "grandpa_public_key"] {
            let mut second = public_validator(4, 5, 6);
            second[duplicated_field] = public_validator(1, 2, 3)[duplicated_field].clone();
            let document = serde_json::json!([public_validator(1, 2, 3), second,]).to_string();
            let err = parse_public_testnet_validators(&document)
                .expect_err("duplicate public identity must fail closed");
            assert!(
                err.contains("entries 0 and 1"),
                "missing safe indexes: {err}"
            );
            assert!(err.contains(duplicated_field), "missing field name: {err}");
            assert!(
                !err.contains(&document),
                "error echoed validator JSON: {err}"
            );
        }
    }

    #[test]
    fn public_validator_parser_rejects_malformed_json_without_echoing_it() {
        let malformed = r#"[{"account_id":"operator-input-that-must-not-be-echoed"}"#;
        let err = parse_public_testnet_validators(malformed)
            .expect_err("malformed public validator JSON must fail closed");
        assert!(err.contains("must be valid JSON"));
        assert!(
            !err.contains(malformed),
            "error echoed validator JSON: {err}"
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

        // These deterministic legacy SURIs are test-only inputs to the
        // compatibility patch builder. Release CI uses public identities.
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
        assert_eq!(
            u32::from(policy.min_reexecuted_steps),
            flchain_runtime::AUDITED_STEPS_PER_ROUND
        );
        assert!(genesis.fl_pow.require_payload_root);
        assert!(genesis.compute_governance.rewards_halted);

        genesis
            .build_storage()
            .expect("public-testnet genesis builds runtime storage");
    }

    #[test]
    fn public_identity_genesis_patch_decodes_and_builds_runtime_storage() {
        use sp_runtime::BuildStorage;

        let validators = parse_public_testnet_validators(
            &serde_json::json!([
                public_validator(2, 12, 22),
                public_validator(3, 13, 23),
                public_validator(4, 14, 24),
            ])
            .to_string(),
        )
        .expect("valid public validator identities");
        let sudo: flchain_runtime::AccountId = decode_public_hex_32(&public_key(1), "sudo")
            .expect("valid sudo account")
            .into();
        let patch = public_testnet_genesis_patch_from_public(
            &sudo,
            &validators,
            public_testnet_seed_audit_policy(),
        );

        let mut full = serde_json::to_value(flchain_runtime::RuntimeGenesisConfig::default())
            .expect("default runtime genesis serializes");
        merge_json(&mut full, patch);
        let genesis: flchain_runtime::RuntimeGenesisConfig =
            serde_json::from_value(full).expect("public-identity genesis decodes");
        assert_eq!(genesis.session.keys.len(), 3);
        assert_eq!(genesis.dpos.candidates.len(), 3);
        genesis
            .build_storage()
            .expect("public-identity genesis builds runtime storage");
    }

    #[test]
    fn rejects_canonical_development_mnemonic() {
        use super::is_dev_seed_uri;
        use sp_core::crypto::DEV_PHRASE;

        const HEX_A: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
        const HEX_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
        // A raw seed whose 32 bytes are NOT all identical remains a
        // legitimate operator input.
        const HEX_OPERATOR: &str =
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
        // Degenerate raw seeds — every byte identical — are as guessable as
        // the named dev keys, including under a derivation path.
        assert!(is_dev_seed_uri(HEX_ZERO));
        assert!(is_dev_seed_uri(HEX_A));
        assert!(is_dev_seed_uri(&format!("0x{}", "ff".repeat(32))));
        assert!(is_dev_seed_uri(&format!("{HEX_A}//stash")));
        assert!(is_dev_seed_uri(&format!("{HEX_A}/0")));
        assert!(!is_dev_seed_uri(HEX_OPERATOR));
        assert!(!is_dev_seed_uri(&format!("{HEX_OPERATOR}//stash")));
    }

    fn public_hex_key(public: [u8; 32]) -> String {
        format!(
            "0x{}",
            public
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }

    #[test]
    fn strict_public_identity_decoder_rejects_well_known_dev_keys() {
        use sp_core::Pair;
        use sp_core::{ed25519, sr25519};

        for name in ["Alice", "Bob", "Charlie", "Dave", "Eve", "Ferdie"] {
            let suri = format!("//{name}");
            let aura = sr25519::Pair::from_string(&suri, None)
                .expect("dev sr25519 derivation is static")
                .public()
                .0;
            let grandpa = ed25519::Pair::from_string(&suri, None)
                .expect("dev ed25519 derivation is static")
                .public()
                .0;
            for public in [aura, grandpa] {
                let encoded = public_hex_key(public);
                let err = decode_public_hex_32(&encoded, "validator entry 0 account_id")
                    .expect_err("a dev public key must fail closed");
                assert!(
                    err.contains("development public key"),
                    "unexpected diagnostic: {err}"
                );
                assert!(!err.contains(&encoded), "error echoed input: {err}");
            }
        }
    }

    #[test]
    fn public_validator_parser_rejects_dev_account_id() {
        use sp_core::{Pair, sr25519};

        let alice = sr25519::Pair::from_string("//Alice", None)
            .expect("dev sr25519 derivation is static")
            .public()
            .0;
        let validator = serde_json::json!({
            "account_id": public_hex_key(alice),
            "aura_public_key": public_key(2),
            "grandpa_public_key": public_key(3),
        });
        let err = parse_public_testnet_validators(&serde_json::json!([validator]).to_string())
            .expect_err("a validator account built on a dev key must fail closed");
        assert!(
            err.contains("development public key"),
            "unexpected diagnostic: {err}"
        );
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

    #[test]
    fn rejects_single_slash_and_unnormalized_dev_phrase_uris() {
        use super::is_dev_seed_uri;
        use sp_core::crypto::DEV_PHRASE;

        assert!(is_dev_seed_uri("/Alice"));
        assert!(is_dev_seed_uri("/0"));
        assert!(is_dev_seed_uri("/prod-signer"));
        assert!(is_dev_seed_uri("///password"));

        let spaced_dev = DEV_PHRASE.replace(' ', "  ");
        assert!(is_dev_seed_uri(&spaced_dev));
        assert!(is_dev_seed_uri(&format!("{spaced_dev} //Alice")));
        assert!(is_dev_seed_uri(&format!("{DEV_PHRASE}/0//Alice")));
        assert!(is_dev_seed_uri(&DEV_PHRASE.to_ascii_uppercase()));
        assert!(is_dev_seed_uri(&format!("{MNEMONIC_A}/0//Alice")));
    }

    #[test]
    fn public_sudo_validator_aura_key_overlap_is_rejected() {
        let validator_document =
            serde_json::json!([public_validator(1, 2, 3), public_validator(4, 5, 6)]).to_string();
        let validators = parse_public_testnet_validators(&validator_document)
            .expect("valid public validator identities");
        let sudo: flchain_runtime::AccountId = decode_public_hex_32(&public_key(5), "sudo")
            .expect("valid sudo account")
            .into();
        let err = reject_sudo_validator_overlap(&sudo, &validators)
            .expect_err("sudo key must not overlap a validator Aura key");
        assert!(err.contains("validator entry 1"), "unexpected error: {err}");
        assert!(err.contains("aura_public_key"), "unexpected error: {err}");
        assert!(
            !err.contains(&public_key(5)),
            "error echoed public identity: {err}"
        );
    }

    #[test]
    fn public_validator_parser_rejects_account_and_aura_key_overlap() {
        for document in [
            serde_json::json!([public_validator(1, 2, 3), public_validator(4, 1, 6)]).to_string(),
            serde_json::json!([public_validator(1, 2, 3), public_validator(2, 5, 6)]).to_string(),
            serde_json::json!([public_validator(1, 1, 3)]).to_string(),
        ] {
            let err = parse_public_testnet_validators(&document)
                .expect_err("account_id/aura_public_key overlap must fail closed");
            assert!(err.contains("overlaps"), "unexpected error: {err}");
            assert!(
                !err.contains(&document),
                "error echoed validator JSON: {err}"
            );
        }
    }

    #[test]
    fn validator_count_upper_bounds_are_enforced_for_public_and_legacy_modes() {
        let max_valid: Vec<_> = (0..21u8)
            .map(|i| public_validator(i + 1, i + 40, i + 80))
            .collect();
        let parsed = parse_public_testnet_validators(&serde_json::json!(max_valid).to_string())
            .expect("21 distinct validators fit MaxActiveDelegates");
        assert_eq!(parsed.len(), 21);

        for count in [22usize, 129usize] {
            let too_many: Vec<_> = (0..count).map(|_| public_validator(1, 2, 3)).collect();
            let err = parse_public_testnet_validators(&serde_json::json!(too_many).to_string())
                .expect_err("validator count above MaxActiveDelegates must fail closed");
            assert!(err.contains("at most 21"), "unexpected error: {err}");

            let sudo = format!("0x{}", "11".repeat(32));
            let legacy_seeds: Vec<String> =
                (0..count).map(|i| format!("0x{:064x}", i + 1)).collect();
            let err = public_testnet_genesis_patch(
                &sudo,
                &legacy_seeds,
                public_testnet_seed_audit_policy(),
            )
            .expect_err("legacy validator count above MaxActiveDelegates must fail closed");
            assert!(err.contains("at most 21"), "unexpected error: {err}");
        }

        let sudo = format!("0x{}", "11".repeat(32));
        let err = public_testnet_genesis_patch(&sudo, &[], public_testnet_seed_audit_policy())
            .expect_err("empty legacy validator set must fail closed");
        assert!(err.contains("at least one"), "unexpected error: {err}");
    }
}
