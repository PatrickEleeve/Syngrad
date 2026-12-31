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
  `WeightInfo` trait (`chain/pallets/fl-pow/src/weights.rs`). Since spec 44
  (ADR 0055) commitments carry no VSS proofs at all; `submit_commitment`'s
  non-storage weight is still `SUBMIT_VERIFY_REF_TIME` = 20 ms (structural
  validation; the spec-40 proof decoding it was sized for measured ~1.1 ms in
  wasm32) plus a `proof_size` allowance. This is still a bound pending on-hardware benchmarking, not a
  measured constant.

> **Why not commit measured numbers?** Weight constants are only meaningful when
> measured on representative validator hardware. Numbers measured on a CI runner
> are not representative and must not be shipped as production weights.

## Measured: on-chain VSS verification exceeds the block (2026-09-26, historical)

Spec 44 (ADR 0055) removed VSS from commitments; this section is kept as the
measurement that motivated ADR 0047.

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

1. Install the SDK-matched standalone bencher once (a newer one fails with a
   `TrackedStorageKey` SCALE-decode trap against this runtime):

   ```bash
   cargo install frame-omni-bencher --version 0.17.3 --locked
   ```

   The node needs no `benchmark` subcommand: the runtime exposes the
   `Benchmark` runtime API under its `runtime-benchmarks` feature, and
   `frame-benchmarking-cli` is deliberately not linked into the node (it pulls
   in the polkadot/xcm tree, whose `runtime-benchmarks` features do not
   compile together here).
2. Run the wrapper, which builds the benchmark runtime WASM and drives it:

   ```bash
   scripts/benchmark_weights.sh pallet_dpos     # STEPS=50 REPEAT=20 by default
   ```

   Output lands in `target/benchmarks/<pallet>_weights.rs`. It does not touch
   the checked-in `weights.rs`: merge by hand, keeping hand-tuned entries that
   have no benchmark (for example `crank_delegation_cleanup`). Covered:
   all of `pallet_dpos`, `pallet_fl_pow::{update_worker_record,
   register_vrf_key}` and `pallet_aggregation::set_paused`.

   **Not benchmarkable in-runtime, stays hand-tuned:** `submit_commitment`
   verifies an sr25519 VRF proof, and the wasm runtime has no VRF signing
   host function to build one in a benchmark setup. The audit-committee calls
   and the aggregation round lifecycle need bonded workers, tasks and Merkle
   openings that would have to be shipped as fixtures. Measuring those needs
   either such fixtures or a host-side harness. For `submit_commitment` alone
   there is now a host-side timing sample (below); the other calls remain
   future work. A host
   sample on a 4-vCPU VM put the three covered calls at 5-13 us of compute
   (not hardware-representative), well under the existing DB-derived bounds.
3. Point `type WeightInfo` at the generated `weights.rs` in the runtime (replace
   `SubstrateWeight<Runtime>`), rerun the workspace tests, and commit.

The `WeightInfo` indirection means step 3 is a drop-in replacement — no pallet
code changes are required to adopt benchmarked weights.

---

### Host-side sample of `submit_commitment`

```bash
cargo test -p flchain-fl-pow --release measure_submit_commitment_cost \
    -- --ignored --nocapture
```

This times 200 real `submit_commitment` dispatches (sr25519 VRF verification,
claim checks, in-memory mock storage) through a fresh pallet test fixture per
dispatch. Historical sample before VSS removal on a 4-vCPU VM, native,
143-bit demo parameters: min 108.9 us, median
109.7 us, p95 123.9 us, max 143.6 us, against the 20 ms
`SUBMIT_VERIFY_REF_TIME` the weight charges.

That historical sample does not measure the current protocol: spec 44 removed
VSS and its scalar proofs. Rerun the harness against the current checkout for
current native timings. Neither result includes a real database or substitutes
for wasm measurements on target hardware; do not copy it into `weights.rs`.

## Whitepaper evaluation reproduction pipeline

The [Syngrad whitepaper](whitepaper/) separates experiments in section 8
from simulations and analytic estimates in section 9. The four tables in
section 9 come from the CSVs under `docs/whitepaper/data/`.
`scripts/make_whitepaper_tables.py` regenerates their LaTeX fragments in
`docs/whitepaper/sections/generated/`. Missing inputs produce explicit
placeholders. Review any placeholder before distributing a build.

### Local observations in section 8

From the repository root, use the [Python demo setup](../README.md#quick-start)
and run the two commands below. The [observation record](whitepaper/data/local_demos.json)
preserves the tested commit, actual environment, selected output fields and
per-round losses. Its Windows CPU environment used PyTorch 2.15.0+cpu.
This single run leaves the qualified runtime profiles and replay tolerances
unchanged.

```sh
python scripts/demo_verifiable_training.py --json
python scripts/phase4_chaos.py
```

Compare verdicts, abstention and dropout recovery separately from elapsed
times. The training fixture uses an in-memory chain and eight steps per
round. The scalar recovery fixture uses loopback gRPC. The GPU evidence is
archived separately in the [two-host report](GENERAL_TWO_HOST_GPU_CANDIDATE.md)
and [recovery report](WAN_SERVICE_RECOVERY.md).

### Release configuration in section 8

The [v0.5.0 assets](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.5.0)
include `release-manifest.json` and `flchain-public-testnet-raw-v0.5.0.json`.
Check the raw file's SHA-256 against its manifest entry and the recorded
Git revision against the tag. Run the following from the repository root,
using the local path to the downloaded raw specification.

```sh
python scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json
python scripts/check_prod_spec.py --allow-seed-audit-policy flchain-public-testnet-raw-v0.5.0.json
```

Repeating each command without the exception rejects the seed placeholders.
These checks establish the candidate settings only. The [fleet procedure](FLEET_CALIBRATION.md)
requires independently validated calibration artifacts.

### 1. Produce the data CSVs

```bash
mkdir -p docs/whitepaper/data
# Simulations / analytic models (no wheel required):
python simulation/sim_consensus.py       --csv docs/whitepaper/data/sim_consensus.csv
python simulation/sim_convergence.py     --csv docs/whitepaper/data/sim_convergence.csv
python simulation/sim_privacy_budget.py  --csv docs/whitepaper/data/sim_privacy_budget.csv
python simulation/sim_secagg_overhead.py --csv docs/whitepaper/data/sim_secagg_overhead.csv
```

The consensus and convergence defaults use seed 42. The timing CSV records
completed rounds. Its table reports the population standard deviation. The
training CSV starts *after* the first update. Derive the pre-training loss
from `L(0) = (0 - 5)² / 2`. Accepted updates include any adversarial ones the
synthetic filter missed. The accounting example uses a hypothetical sample
rate of 64/10,000. Five batches of this size cannot fit a T1 audit.
The byte model compares two hypothetical message sets. Its control columns
exclude the common vector, while the final column uses total bytes.

### 2. Regenerate the tables

```bash
python scripts/make_whitepaper_tables.py
mkdir -p output/pdf
tectonic --outdir output/pdf docs/whitepaper/main.tex
```

Tectonic runs BibTeX and resolves cross-references. For a TeX Live build, run
`latexmk -pdf main.tex` inside `docs/whitepaper/`.

> **Release note.** Any change to the simulations or analytic models
> invalidates the generated tables — regenerate the CSVs and re-run
> `make_whitepaper_tables.py` before cutting a release.
