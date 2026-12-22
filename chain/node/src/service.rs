use std::sync::Arc;

use sc_basic_authorship::ProposerFactory;
use sc_consensus::LongestChain;
use sc_consensus_aura::{ImportQueueParams, SlotProportion, StartAuraParams};
use sc_executor::WasmExecutor;
use sc_network::{
    Litep2pNetworkBackend, config::FullNetworkConfiguration, service::NotificationMetrics,
};
use sc_service::{
    ChainType, Configuration, PartialComponents, TFullBackend, TFullClient, TaskManager,
};
use sc_telemetry::{Telemetry, TelemetryWorker};
use sc_transaction_pool_api::OffchainTransactionPoolFactory;
use sp_consensus_aura::sr25519::AuthorityPair as AuraPair;
use sp_keystore::Keystore;
use sp_runtime::traits::Block as BlockT;

/// Aura keystore key type (`b"aura"`).
const AURA_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"aura");
/// GRANDPA keystore key type (`b"gran"`, ed25519 voter key).
const GRANDPA_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"gran");
/// Blocks between persisted GRANDPA justifications (standard default).
const GRANDPA_JUSTIFICATION_PERIOD: u32 = 512;
/// Buffered messages retained by the telemetry worker before backpressure.
const TELEMETRY_BUFFER_SIZE: usize = 16;

pub type Block = flchain_runtime::Block;
pub type FullBackend = TFullBackend<Block>;
pub type FullExecutor = WasmExecutor<sp_io::SubstrateHostFunctions>;
pub type FullClient = TFullClient<Block, flchain_runtime::RuntimeApi, FullExecutor>;
pub type FullSelectChain = LongestChain<FullBackend, Block>;
pub type FullPool = sc_transaction_pool::TransactionPoolHandle<Block, FullClient>;
pub type GrandpaBlockImport =
    sc_consensus_grandpa::GrandpaBlockImport<FullBackend, Block, FullClient, FullSelectChain>;
pub type GrandpaLinkHalf = sc_consensus_grandpa::LinkHalf<Block, FullClient, FullSelectChain>;

#[allow(clippy::result_large_err, clippy::type_complexity)]
pub fn new_partial(
    config: &Configuration,
) -> Result<
    PartialComponents<
        FullClient,
        FullBackend,
        FullSelectChain,
        sc_consensus::import_queue::BasicQueue<Block>,
        FullPool,
        (GrandpaBlockImport, GrandpaLinkHalf, Option<Telemetry>),
    >,
    sc_service::Error,
> {
    let telemetry = config
        .telemetry_endpoints
        .clone()
        .filter(|endpoints| !endpoints.is_empty())
        .map(|endpoints| -> Result<_, sc_telemetry::Error> {
            let worker = TelemetryWorker::new(TELEMETRY_BUFFER_SIZE)?;
            let telemetry = worker.handle().new_telemetry(endpoints);
            Ok((worker, telemetry))
        })
        .transpose()?;

    let executor = sc_service::new_wasm_executor(&config.executor);
    let (client, backend, keystore_container, task_manager) =
        sc_service::new_full_parts::<Block, flchain_runtime::RuntimeApi, _>(
            config,
            telemetry.as_ref().map(|(_, telemetry)| telemetry.handle()),
            executor,
        )?;
    let client = Arc::new(client);
    let telemetry = telemetry.map(|(worker, telemetry)| {
        task_manager
            .spawn_handle()
            .spawn("telemetry", None, worker.run());
        telemetry
    });
    let select_chain = LongestChain::new(backend.clone());

    let transaction_pool = Arc::new(
        sc_transaction_pool::Builder::new(
            task_manager.spawn_essential_handle(),
            client.clone(),
            config.role.is_authority().into(),
        )
        .with_options(config.transaction_pool.clone())
        .with_prometheus(config.prometheus_config.as_ref().map(|cfg| &cfg.registry))
        .build(),
    );

    // GRANDPA wraps the client's block import so imported blocks carry
    // finality metadata, and acts as the justification import for blocks
    // finalized by the voter set.
    let (grandpa_block_import, grandpa_link) = sc_consensus_grandpa::block_import(
        client.clone(),
        GRANDPA_JUSTIFICATION_PERIOD,
        &client,
        select_chain.clone(),
        telemetry.as_ref().map(|telemetry| telemetry.handle()),
    )?;

    let slot_duration = sc_consensus_aura::slot_duration(&*client)?;

    let import_queue = sc_consensus_aura::import_queue::<AuraPair, _, _, _, _, _>(
        ImportQueueParams {
            block_import: grandpa_block_import.clone(),
            justification_import: Some(Box::new(grandpa_block_import.clone())),
            client: client.clone(),
            create_inherent_data_providers: move |_, ()| async move {
                let timestamp = sp_timestamp::InherentDataProvider::from_system_time();
                let slot =
                    sp_consensus_aura::inherents::InherentDataProvider::from_timestamp_and_slot_duration(
                        *timestamp,
                        slot_duration,
                    );
                Ok((slot, timestamp))
            },
            spawner: &task_manager.spawn_essential_handle(),
            registry: config.prometheus_config.as_ref().map(|cfg| &cfg.registry),
            check_for_equivocation: Default::default(),
            telemetry: telemetry.as_ref().map(|telemetry| telemetry.handle()),
            compatibility_mode: Default::default(),
        },
    )?;

    Ok(PartialComponents {
        client,
        backend,
        task_manager,
        keystore_container,
        select_chain,
        import_queue,
        transaction_pool,
        other: (grandpa_block_import, grandpa_link, telemetry),
    })
}

#[allow(clippy::result_large_err)]
pub fn new_full(config: Configuration) -> Result<TaskManager, sc_service::Error> {
    if config.dev_key_seed.is_some() && config.chain_spec.chain_type() == ChainType::Live {
        return Err(sc_service::Error::Other(
            "dev_key_seed injection is forbidden on ChainType::Live chains".into(),
        ));
    }
    let role = config.role;
    let prometheus_registry = config
        .prometheus_config
        .as_ref()
        .map(|cfg| cfg.registry.clone());
    let PartialComponents {
        client,
        backend,
        mut task_manager,
        keystore_container,
        select_chain,
        import_queue,
        transaction_pool,
        other: (grandpa_block_import, grandpa_link, mut telemetry),
    } = new_partial(&config)?;

    // Insert the Aura authoring key derived from the dev seed so keyring
    // authorities (`--alice`, `--bob`, ...) author out of the box. The runtime's
    // `SessionKeys::generate_session_keys` now also derives this key when
    // `sc_service`'s standard dev-key path invokes it, but that path goes
    // through the *on-chain* runtime — a chain whose runtime predates the
    // `generate_session_keys` fix (spec_version < 5) would still insert
    // nothing, leaving the node an AUTHORITY with an empty keystore, unable to
    // sign an Aura slot (stuck at #0). Inserting here is idempotent (same seed
    // → same key) and keeps keyring nodes authoring regardless of the on-chain
    // runtime version. Production validators supply their own key with
    // `flchain-node key insert --key-type aura --suri <secret>`.
    if let Some(seed) = config.dev_key_seed.as_ref() {
        keystore_container
            .keystore()
            .sr25519_generate_new(AURA_KEY_TYPE, Some(seed.as_str()))
            .map_err(|err| {
                sc_service::Error::Other(format!(
                    "failed to insert dev Aura key from seed {seed:?}: {err}"
                ))
            })?;
        // Same rationale for the GRANDPA voter key (ed25519): the keyring
        // authorities must be able to vote finality out of the box.
        keystore_container
            .keystore()
            .ed25519_generate_new(GRANDPA_KEY_TYPE, Some(seed.as_str()))
            .map_err(|err| {
                sc_service::Error::Other(format!(
                    "failed to insert dev GRANDPA key from seed {seed:?}: {err}"
                ))
            })?;
    }

    let mut net_config = FullNetworkConfiguration::<
        Block,
        <Block as BlockT>::Hash,
        Litep2pNetworkBackend,
    >::new(&config.network, prometheus_registry.clone());
    let metrics = NotificationMetrics::new(prometheus_registry.as_ref());
    let peer_store_handle = net_config.peer_store_handle();

    // Register the GRANDPA gossip protocol before the network is built —
    // finality votes travel over their own notification protocol.
    let grandpa_protocol_name = sc_consensus_grandpa::protocol_standard_name(
        &client.chain_info().genesis_hash,
        &config.chain_spec,
    );
    let (grandpa_protocol_config, grandpa_notification_service) =
        sc_consensus_grandpa::grandpa_peers_set_config::<Block, Litep2pNetworkBackend>(
            grandpa_protocol_name.clone(),
            metrics.clone(),
            peer_store_handle,
        );
    net_config.add_notification_protocol(grandpa_protocol_config);

    let (network, system_rpc_tx, tx_handler_controller, sync_service) =
        sc_service::build_network(sc_service::BuildNetworkParams {
            config: &config,
            net_config,
            client: client.clone(),
            transaction_pool: transaction_pool.clone(),
            spawn_handle: task_manager.spawn_handle(),
            import_queue,
            block_announce_validator_builder: None,
            warp_sync_config: None,
            block_relay: None,
            metrics,
        })?;

    sc_service::spawn_tasks(sc_service::SpawnTasksParams {
        config,
        client: client.clone(),
        backend: backend.clone(),
        task_manager: &mut task_manager,
        keystore: keystore_container.keystore(),
        transaction_pool: transaction_pool.clone(),
        rpc_builder: Box::new(move |_| crate::rpc::create_full().map_err(Into::into)),
        network: network.clone(),
        system_rpc_tx,
        tx_handler_controller,
        sync_service: sync_service.clone(),
        telemetry: telemetry.as_mut(),
        tracing_execute_block: None,
    })?;

    if role.is_authority() {
        let proposer_factory = ProposerFactory::new(
            task_manager.spawn_handle(),
            client.clone(),
            transaction_pool.clone(),
            prometheus_registry.as_ref(),
            telemetry.as_ref().map(|telemetry| telemetry.handle()),
        );

        let slot_duration = sc_consensus_aura::slot_duration(&*client)?;

        let aura = sc_consensus_aura::start_aura::<AuraPair, _, _, _, _, _, _, _, _, _, _>(
            StartAuraParams {
                slot_duration,
                client: client.clone(),
                select_chain,
                block_import: grandpa_block_import,
                proposer_factory,
                create_inherent_data_providers: move |_, ()| async move {
                    let timestamp = sp_timestamp::InherentDataProvider::from_system_time();
                    let slot =
                        sp_consensus_aura::inherents::InherentDataProvider::from_timestamp_and_slot_duration(
                            *timestamp,
                            slot_duration,
                        );
                    Ok((slot, timestamp))
                },
                force_authoring: false,
                backoff_authoring_blocks: Option::<()>::None,
                keystore: keystore_container.keystore(),
                sync_oracle: sync_service.clone(),
                justification_sync_link: sync_service.clone(),
                block_proposal_slot_portion: SlotProportion::new(2f32 / 3f32),
                max_block_proposal_slot_portion: None,
                telemetry: telemetry.as_ref().map(|telemetry| telemetry.handle()),
                compatibility_mode: Default::default(),
            },
        )?;

        task_manager
            .spawn_essential_handle()
            .spawn_blocking("aura", Some("block-authoring"), aura);
    }

    // The GRANDPA voter runs on every node that holds a voter key; other
    // nodes still run the observer side implicitly via justification import.
    // Voting requires the keystore (a node without a `gran` key participates
    // as a full node and simply follows finality).
    let grandpa_config = sc_consensus_grandpa::Config {
        gossip_duration: std::time::Duration::from_millis(333),
        justification_generation_period: GRANDPA_JUSTIFICATION_PERIOD,
        name: None,
        observer_enabled: false,
        keystore: if role.is_authority() {
            Some(keystore_container.keystore())
        } else {
            None
        },
        local_role: role,
        telemetry: telemetry.as_ref().map(|telemetry| telemetry.handle()),
        protocol_name: grandpa_protocol_name,
    };

    let grandpa_voter =
        sc_consensus_grandpa::run_grandpa_voter(sc_consensus_grandpa::GrandpaParams {
            config: grandpa_config,
            link: grandpa_link,
            network: network.clone(),
            sync: Arc::new(sync_service.clone()),
            notification_service: grandpa_notification_service,
            voting_rule: sc_consensus_grandpa::VotingRulesBuilder::default().build(),
            prometheus_registry,
            shared_voter_state: sc_consensus_grandpa::SharedVoterState::empty(),
            telemetry: telemetry.as_ref().map(|telemetry| telemetry.handle()),
            offchain_tx_pool_factory: OffchainTransactionPoolFactory::new(transaction_pool.clone()),
        })?;

    task_manager
        .spawn_essential_handle()
        .spawn_blocking("grandpa-voter", None, grandpa_voter);

    Ok(task_manager)
}
