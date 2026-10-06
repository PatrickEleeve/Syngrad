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
  `WeightInfo` trait (`chain/pallets/fl-pow/src/weights.rs`). Since spec 40
  (ADR 0047) `submit_commitment` no longer verifies the VSS NIZKs on chain; its
  non-storage weight is `SUBMIT_VERIFY_REF_TIME` = 20 ms (proof decoding and
  structural validation, measured ~1.1 ms in wasm32) plus a `proof_size`
  allowance. This is still a bound pending on-hardware benchmarking, not a
  measured constant.

> **Why not commit measured numbers?** Weight constants are only meaningful when
> measured on representative validator hardware. Numbers measured on a CI runner
> are not representative and must not be shipped as production weights.

## Measured: on-chain VSS verification exceeds the block (2026-09-26)

**Resolved in spec 40 (ADR 0047):** the runtime no longer runs these
verifications. What `submit_commitment` still does with the proofs, decoding
and structural validation, measures ~0.5 ms native and ~1.1 ms in wasm32 (the
"residual" line of the same example). The non-storage weight is now 20 ms.
The measurement below is kept as the basis for that decision.

Before spec 40, `submit_commitment` verified one range proof and two mod proofs. Measured at
the production 2048-bit modulus width with
`privacy/examples/verify_cost.rs`:

| Environment | Range proof | Mod proof ×2 | Total |
|---|---:|---:|---:|
| native x86_64, release | ~207 ms | ~2 × 18 ms | **~243 ms** |
| wasm32 (V8/WASI), release | ~1072 ms | ~2 × 90 ms | **~1252 ms** |

(Best of 5, 4-vCPU cloud container. Substrate's wasmtime/Cranelift executor is
expected within tens of percent of V8, which should be confirmed on target
hardware.)

**Pre-spec-40 state (historical).** Up to spec 39 the weight charged
`NIZK_VERIFY_REF_TIME` = **120 ms**. The runtime uses `frame_system`'s default
`BlockWeights`: a **1 s** block ref-time budget, 75 % (750 ms) of it for normal
extrinsics. So, before spec 40:

* **The weight under-counted by about 10×.** A block can admit about
  6 commitments by weight, which was about 7 s of real execution against a
  3 s slot. Fees also charged a tenth of the real cost.
* **Correcting only the constant makes admission impossible.** One honestly
  weighted commitment (≥1.25 s) exceeds the whole 750 ms normal-class budget,
  so no block could include it.
* **The live smoke never exercised this.** It runs the insecure 143-bit demo
  parameters, whose modexps are orders of magnitude cheaper.

This was a launch blocker that needed a design decision, not just a weight
update. Spec 40 removed the on-chain verification (ADR 0047).

Reproduce:

```bash
cargo run -p flchain-privacy --release --example verify_cost
rustup target add wasm32-wasip1
cargo build -p flchain-privacy --release --example verify_cost --target wasm32-wasip1
node scripts/run_wasi.mjs target/wasm32-wasip1/release/examples/verify_cost.wasm
```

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
