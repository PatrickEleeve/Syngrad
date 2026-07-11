use substrate_wasm_builder::WasmBuilder;

fn main() {
    WasmBuilder::new()
        .with_current_project()
        .import_memory()
        .export_heap_base()
        // rustc >= 1.96 ships an lld that no longer implicitly allows
        // undefined wasm symbols; Substrate host functions (ext_storage_*,
        // ext_crypto_*, ...) are exactly such imports, resolved by the node
        // at instantiation. Without this the runtime fails to link.
        .append_to_rust_flags("-C link-arg=--allow-undefined")
        .build();
}
