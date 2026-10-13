fn main() {
    // Cargo does not add the macOS dynamic-lookup flags that maturin supplies.
    // PyO3 applies these to the extension cdylib only and leaves Linux unchanged.
    pyo3_build_config::add_extension_module_link_args();
}
