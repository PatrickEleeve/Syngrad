use std::sync::Arc;

use futures::channel::mpsc;
use sc_basic_authorship::ProposerFactory;
use sc_consensus::LongestChain;
use sc_consensus_manual_seal::{ManualSealParams, import_queue, run_manual_seal};
use sc_executor::WasmExecutor;
use sc_network::{Litep2pNetworkBackend, config::FullNetworkConfiguration, service::NotificationMetrics};
use sc_service::{
    Configuration, PartialComponents, TFullBackend, TFullClient, TaskManager,
};
use sp_runtime::traits::Block as BlockT;

pub type Block = flchain_runtime::Block;
pub type FullBackend = TFullBackend<Block>;
pub type FullExecutor = WasmExecutor<sp_io::SubstrateHostFunctions>;
pub type FullClient = TFullClient<Block, flchain_runtime::RuntimeApi, FullExecutor>;
pub type FullSelectChain = LongestChain<FullBackend, Block>;
pub type FullPool = sc_transaction_pool::TransactionPoolHandle<Block, FullClient>;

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
            config,
            None,
            executor,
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

    let import_queue = import_queue(
        Box::new(client.clone()),
        &task_manager.spawn_essential_handle(),
        config.prometheus_config.as_ref().map(|cfg| &cfg.registry),
    );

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

pub fn new_full(config: Configuration) -> Result<TaskManager, sc_service::Error> {
    let role = config.role.clone();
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

    let net_config = FullNetworkConfiguration::<Block, <Block as BlockT>::Hash, Litep2pNetworkBackend>::new(
        &config.network,
        config.prometheus_config.as_ref().map(|cfg| cfg.registry.clone()),
    );
    let metrics = NotificationMetrics::new(config.prometheus_config.as_ref().map(|cfg| &cfg.registry));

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

    let (command_sink, commands_stream) = mpsc::channel(16);
    let rpc_command_sink = command_sink.clone();

    sc_service::spawn_tasks(sc_service::SpawnTasksParams {
        config,
        client: client.clone(),
        backend: backend.clone(),
        task_manager: &mut task_manager,
        keystore: keystore_container.keystore(),
        transaction_pool: transaction_pool.clone(),
        rpc_builder: Box::new(move |_| {
            crate::rpc::create_full(crate::rpc::FullDeps {
                command_sink: rpc_command_sink.clone(),
            })
            .map_err(Into::into)
        }),
        network,
        system_rpc_tx,
        tx_handler_controller,
        sync_service,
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

        task_manager.spawn_essential_handle().spawn(
            "manual-seal",
            Some("block-authoring"),
            run_manual_seal(ManualSealParams {
                block_import: client.clone(),
                env: proposer_factory,
                client,
                pool: transaction_pool,
                commands_stream,
                select_chain,
                consensus_data_provider: None,
                create_inherent_data_providers: |_, _| async { Ok(()) },
            }),
        );
    }

    Ok(task_manager)
}
