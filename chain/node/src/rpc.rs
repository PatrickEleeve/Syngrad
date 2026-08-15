use jsonrpsee::RpcModule;

// Standard Substrate RPC only; no custom or transaction-payment methods.
pub fn create_full() -> Result<RpcModule<()>, Box<dyn std::error::Error + Send + Sync>> {
    let module = RpcModule::new(());
    Ok(module)
}
