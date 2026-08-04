use jsonrpsee::RpcModule;

// LOW-5: this module intentionally exposes NO custom RPCs. In particular the
// `transaction_payment` RPC (query_fee_details / query_info) is NOT mounted:
// the runtime does not implement
// `pallet_transaction_payment_rpc_runtime_api::TransactionPaymentApi`, and
// adding it would require a new node-crate dependency
// (`pallet-transaction-payment-rpc`), which this project deliberately avoids.
//
// Impact is limited for a testnet: clients can still estimate fees via the
// signed-extension path and read balances through the substrate RPC layer.
// Revisit when a wallet/UI integration needs exact fee details.
pub fn create_full() -> Result<RpcModule<()>, Box<dyn std::error::Error + Send + Sync>> {
    let module = RpcModule::new(());
    Ok(module)
}
