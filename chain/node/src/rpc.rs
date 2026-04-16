use jsonrpsee::RpcModule;

pub fn create_full() -> Result<RpcModule<()>, Box<dyn std::error::Error + Send + Sync>> {
    let module = RpcModule::new(());
    Ok(module)
}
