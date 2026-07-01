# Weights & Benchmarking

FLChain pallet weights are expressed behind a `WeightInfo` trait so they are
pluggable and benchmark-ready.

## Current state

- The **DPoS pallet** (`chain/pallets/dpos`) has `frame-benchmarking` v2
  benchmarks for every extrinsic (`register_candidate`, `unregister_candidate`,
  `run_election`, `delegate`, `undelegate`) in `src/benchmarking.rs`.
- The benchmarks **execute on-hardware in CI** via the generated test suite
  (`impl_benchmark_test_suite!`):

  ```bash
  cargo test -p flchain-dpos --features runtime-benchmarks
  ```

  This validates that the benchmark setup + extrinsic logic run correctly; it
  does not emit weight constants.

- The checked-in weights are the **conservative `DbWeight`-scaled bounds** in
  `chain/pallets/dpos/src/weights.rs` (`SubstrateWeight<T>`). They are a safe
  over-estimate — appropriate for the testnet — not machine-measured numbers.

> **Why not commit measured numbers?** Weight constants are only meaningful when
> measured on representative validator hardware. Numbers measured on a CI runner
> are not representative and must not be shipped as production weights.

## Generating production weights

On a representative validator host:

1. Add the node `benchmark` subcommand (wire `frame-benchmarking-cli`'s
   `BenchmarkCmd` into `chain/node/src/cli.rs` + `main.rs`, and add a
   `runtime-benchmarks` feature to the runtime that enables
   `flchain-dpos/runtime-benchmarks` and registers the pallet via
   `define_benchmarks!` + the `frame_benchmarking::Benchmark` runtime API).
2. Build the node with the feature and run:

   ```bash
   cargo build -p flchain-node --release --features runtime-benchmarks
   ./target/release/flchain-node benchmark pallet \
       --chain dev --pallet pallet_dpos --extrinsic '*' \
       --steps 50 --repeat 20 \
       --output chain/pallets/dpos/src/weights.rs
   ```
3. Point `type WeightInfo` at the generated `weights.rs` in the runtime (replace
   `SubstrateWeight<Runtime>`), rerun the workspace tests, and commit.

The `WeightInfo` indirection means step 3 is a drop-in replacement — no pallet
code changes are required to adopt benchmarked weights.
