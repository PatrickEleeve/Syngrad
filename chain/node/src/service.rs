use std::sync::Arc;

use sc_basic_authorship::ProposerFactory;
use sc_consensus::LongestChain;
use sc_consensus_aura::{ImportQueueParams, SlotProportion, StartAuraParams};
use sc_executor::WasmExecutor;
use sc_network::{
    Litep2pNetworkBackend, config::FullNetworkConfiguration, service::NotificationMetrics,
};
use sc_service::{Configuration, PartialComponents, TFullBackend, TFullClient, TaskManager};
use sp_consensus_aura::sr25519::AuthorityPair as AuraPair;
use sp_keystore::Keystore;
use sp_runtime::traits::Block as BlockT;

/// Aura keystore key type (`b"aura"`).
const AURA_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"aura");

pub type Block = flchain_runtime::Block;
pub type FullBackend = TFullBackend<Block>;
pub type FullExecutor = WasmExecutor<sp_io::SubstrateHostFunctions>;
pub type FullClient = TFullClient<Block, flchain_runtime::RuntimeApi, FullExecutor>;
pub type FullSelectChain = LongestChain<FullBackend, Block>;
pub type FullPool = sc_transaction_pool::TransactionPoolHandle<Block, FullClient>;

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
        (),
    >,
    sc_service::Error,
> {
    let executor = sc_service::new_wasm_executor(&config.executor);
    let (client, backend, keystore_container, task_manager) =
        sc_service::new_full_parts::<Block, flchain_runtime::RuntimeApi, _>(
            config, None, executor,
        )?;
    let client = Arc::new(client);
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

    let slot_duration = sc_consensus_aura::slot_duration(&*client)?;

    let import_queue = sc_consensus_aura::import_queue::<AuraPair, _, _, _, _, _>(
        ImportQueueParams {
            block_import: client.clone(),
            justification_import: None,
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
            telemetry: None,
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
        other: (),
    })
}

#[allow(clippy::result_large_err)]
pub fn new_full(config: Configuration) -> Result<TaskManager, sc_service::Error> {
    let role = config.role;
    let PartialComponents {
        client,
        backend,
        mut task_manager,
        keystore_container,
        select_chain,
        import_queue,
        transaction_pool,
        ..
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
    }

    let net_config =
        FullNetworkConfiguration::<Block, <Block as BlockT>::Hash, Litep2pNetworkBackend>::new(
            &config.network,
            config
                .prometheus_config
                .as_ref()
                .map(|cfg| cfg.registry.clone()),
        );
    let metrics =
        NotificationMetrics::new(config.prometheus_config.as_ref().map(|cfg| &cfg.registry));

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
        network,
        system_rpc_tx,
        tx_handler_controller,
        sync_service: sync_service.clone(),
        telemetry: None,
        tracing_execute_block: None,
    })?;

    if role.is_authority() {
        let proposer_factory = ProposerFactory::new(
            task_manager.spawn_handle(),
            client.clone(),
            transaction_pool.clone(),
            None,
            None,
        );

        let slot_duration = sc_consensus_aura::slot_duration(&*client)?;

        let aura = sc_consensus_aura::start_aura::<AuraPair, _, _, _, _, _, _, _, _, _, _>(
            StartAuraParams {
                slot_duration,
                client: client.clone(),
                select_chain,
                block_import: client.clone(),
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
                telemetry: None,
                compatibility_mode: Default::default(),
            },
        )?;

        task_manager
            .spawn_essential_handle()
            .spawn_blocking("aura", Some("block-authoring"), aura);
    }

    Ok(task_manager)
}
