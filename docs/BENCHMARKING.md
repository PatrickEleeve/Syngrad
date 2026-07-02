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
- The **FL-PoW pallet** (`chain/pallets/fl-pow`) now exposes the same
  `WeightInfo` trait (`chain/pallets/fl-pow/src/weights.rs`). Its
  `submit_commitment` weight carries a large conservative `ref_time` for the VSS
  NIZK verification (tens of 2048-bit modular exponentiations) plus a
  `proof_size` allowance — replacing the previous hardcoded 2 ms that
  under-counted the on-chain verification and allowed block-stuffing. This is
  still a bound pending on-hardware benchmarking, not a measured constant.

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

---

## Whitepaper evaluation reproduction pipeline

Every table in the whitepaper's evaluation section is regenerated from CSV data,
so no number is hand-written. The tables are `\input` from
`docs/whitepaper/sections/generated/` and are produced by
`scripts/make_whitepaper_tables.py`, which reads CSVs from
`docs/whitepaper/data/`.

Each table is labelled by provenance: **measured** (real micro-benchmark),
**simulation** (discrete-event / surrogate model), or **analytic** (cost model).
There is intentionally **no** large-scale GPU-testnet data — the convergence
study uses a small surrogate objective, and any table whose data CSV is absent
renders as a visible "pending" placeholder rather than shipping stale numbers.

### 1. Generate parameters (for the measured proof benchmarks)

```bash
# Real 2048-bit parameters (CPU-intensive, minutes). Requires the flchain_privacy wheel:
#   maturin build --release -m privacy/python/Cargo.toml && pip install the wheel
python scripts/gen_params.py --rsa-bits 2048 --num-shards 4 --threshold 2 --out params.json
```

### 2. Produce the data CSVs

```bash
mkdir -p docs/whitepaper/data
# Simulations / analytic models (no wheel required):
python simulation/sim_consensus.py       --csv docs/whitepaper/data/sim_consensus.csv
python simulation/sim_convergence.py     --csv docs/whitepaper/data/sim_convergence.csv
python simulation/sim_privacy_budget.py  --csv docs/whitepaper/data/sim_privacy_budget.csv
python simulation/sim_secagg_overhead.py --csv docs/whitepaper/data/sim_secagg_overhead.csv
# Measured proof benchmarks (require real params for production-representative numbers):
python scripts/benchmark.py --mode all       --params-file params.json --csv docs/whitepaper/data/benchmark.csv
python scripts/benchmark.py --mode breakdown --params-file params.json --csv docs/whitepaper/data/benchmark_breakdown.csv
```

Running `benchmark.py` **without** `--params-file` uses the insecure demo group;
every result is then labelled `params=demo` and must not be used for headline
figures.

### 3. Regenerate the tables

```bash
python scripts/make_whitepaper_tables.py
# then build the PDF:
cd docs/whitepaper && pdflatex main.tex   # (or tectonic main.tex)
```

> **Release note.** Any change to the VSS crypto (e.g. proof-size or timing
> changes) invalidates the measured proof tables — regenerate `benchmark.csv`
> and re-run `make_whitepaper_tables.py` before cutting a release. This is on the
> `docs/RELEASE.md` checklist.
