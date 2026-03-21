use futures::channel::mpsc;
use jsonrpsee::RpcModule;
use sc_consensus_manual_seal::rpc::{EngineCommand, ManualSeal, ManualSealApiServer};

use crate::service::Block;

pub struct FullDeps {
    pub command_sink: mpsc::Sender<EngineCommand<<Block as sp_runtime::traits::Block>::Hash>>,
}

pub fn create_full(
    deps: FullDeps,
) -> Result<RpcModule<()>, Box<dyn std::error::Error + Send + Sync>> {
    let mut module = RpcModule::new(());
    module.merge(ManualSeal::new(deps.command_sink).into_rpc())?;
    Ok(module)
}
