# Weights & Benchmarking

FLChain pallet weights are expressed behind a `WeightInfo` trait so they are
pluggable and benchmark-ready.

## Spec 59 global capacity checks

[ADR 0096](adr/0096-global-shard-capacity.md) charges scheduling against
320 active workers and a page of one to eight attempts. The graph allows
16 shards and 80 placements per task. It receives each worker's free
slots across all retained schedules. A failed search or a fully blocked
page can still read the entire active pool. Use the requested page size
clamped to those bounds even when no assignment succeeds.

| Operation at runtime bounds | Reads | Writes | Declared ms | Estimated proof bytes |
| --- | ---: | ---: | ---: | ---: |
| Direct assignment | 971 | 85 | 87.91626 | 4,014,080 |
| One queue attempt | 971 | 86 | 87.98626 | 4,030,464 |
| Eight queue attempts | 1,013 | 681 | 498.33508 | 4,259,840 |
| Complete and release up to 80 positions | 192 | 104 | 18.26000 | 802,816 |
| One two-task migration hook, including marker probes | 174 | 165 | 26.47200 | 778,240 |

These are dispatch and hook budgets. They exclude extrinsic overhead,
fees and other pallets' hooks. The scheduler includes fingerprint reads
and policy resolution. At 25 µs per read and 100 µs per write, add
database time once to these compute allowances:

- Each task gets `(80 + 3) × (320 + 16 + 2)² × 5,000 ps` for search.
  Account loading gets 16 µs per active account once per page. Allow
  32 µs per potential placement even if multiple slots share one owner.
  The base is 20 µs per queue call and 50 µs for a direct assignment.
- Completion and backfill each get 500 µs plus 32 µs per possible row.
  A version check and a separate blocked-state check each add one read,
  1 µs and 4,096 proof bytes. Only the version check persists after
  backfill. The upgrade and initialization hooks can run two pages in
  the first block. A final probe can consume an entire page budget.
- The epoch observer reserves up to two one-task passes and its separate
  queue checks. Unit tests inspect the actual dispatch info, including
  requests of zero and `u32::MAX`, and exercise the two hooks on 320
  retained rows. Proof figures are allowances, not measured state proofs.

Enable `occupancy_benchmarks` in **Live smoke** on the exact candidate,
or on hosted Linux run:

```bash
STEPS=12 REPEAT=6 OUT_DIR=target/capacity-measurements \
  bash scripts/benchmark_weights.sh pallet_task_registry
```

Review `occupancy-wasm-measurements` for the commit, lockfile and Wasm
hashes, machine and generated estimates. The fixtures cover direct
assignment, a full 64-task queue with two slots per worker, a blocked
page with one per worker, completion with an escrow refund and backfill
of two 80-row tasks. The standalone setup initializes the registry version
before timing. Compare **three times** fitted compute plus measured
database cost **once** to the dispatch charge. Also compare proof sizes
and read/write counts separately. Recheck on representative validators
before release. The benchmark never overwrites production constants.

Spec 58 charged 400.46008 ms for eight tasks with no global occupancy
index. Keep that result separate. Rerun admission, voting, settlement,
pruning and hook benchmarks when assessing total capacity. The spec 57
throughput estimates below apply only to their original fixtures.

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
- Since spec 55 (ADR 0092) the **FL-PoW** and **aggregation** hot paths are
  benchmarked too: `submit_commitment_storage` (every storage step of
  `submit_commitment` after the VRF check), the audit-selection queue
  (`audit_queue_pin`, `audit_queue_empty_drain`,
  `audit_queue_resolve_unselected`, `audit_queue_resolve_committee`) and the
  aggregation round (`crank_round`, `close_commits`, `finalize_seed`,
  `submit_openings`, `close_openings`, `propose_aggregate`, with real depth-28
  Merkle openings), plus the audit vote (`commit_audit_vote`,
  `reveal_audit_vote`, and both outcomes of `close_audit_vote`, which
  declares its worst case and refunds to the committee it had). Their `SubstrateWeight` uses the measured compute times
  three (`COMPUTE_MARGIN`) and the measured read/write counts. Storage is
  priced at RocksDB reference costs (`DbWeight = RocksDbWeight`).
- The sr25519 VRF check in `submit_commitment` cannot run inside a benchmark
  (the wasm runtime has no VRF signing host function to build a proof). It is
  measured off-chain with the runtime's schnorrkel code (~0.35 ms) and
  charged twice, times three.

> **Measurement host.** The spec-55 numbers come from a 4-vCPU 2.3 GHz cloud
> VM, not validator hardware. The 3x compute margin is what keeps a full block
> inside its slot on a slower validator; re-run the benchmarks on target
> hardware before production and keep the margin.

### Spec 55 measurements (wasm, 4-vCPU Xeon 2.3 GHz, steps 10-20, repeat 10)

| Call | Measured compute | Reads | Writes |
|---|---|---:|---:|
| `submit_commitment` storage side (reward escrow funded, DP budget charged) | 107-155 us + 0.8-1.6 us x commitments in task + 0.9-1.4 us x queued | 41 | 31 |
| sr25519 VRF verify (off-chain) | ~350 us, one per call | - | - |
| `audit_queue_pin` | 17.9 us | 5 | 1 |
| `audit_queue_empty_drain` | 7.0 us | 3 | 1 |
| `audit_queue_resolve_unselected` | 85.6 us | 11 | 10 |
| `audit_queue_resolve_committee(v)` | 203 us + 17.5 us x v | 24 + 4v | 23 |
| `submit_openings(o, p)` | 16.1 us x o + 7.0 us x p | 6 + p | 1 |
| `close_openings(n)` (no anomaly) | 39.4 us + 43.1 us x n | 5 + n | 4 |
| `propose_aggregate(n)` | 47.3 us + 10.3 us x n | 5 + n | 1 |
| `crank_round(n)` | 95.7 us + 0.08 us x n | 10 | 10 |
| `close_commits` | 33.3 us | 3 | 1 |
| `finalize_seed` | 32.0 us | 4 | 1 |
| `commit_audit_vote` | 55.3 us | 4 | 1 |
| `reveal_audit_vote` | 75.8 us | 6 | 1 |
| `close_audit_vote_settled(m)` | 92.5 us + 7.4 us x m | 5 + m | 7 + m |
| `close_audit_vote_settled_missed(s)` (32 members, `s` slashed non-revealers) | + 46.7 us x s | + 3s | + 3s |
| `close_audit_vote_inconclusive(m, l)` | 251 us + 52.7 us x m + 6.6 us x l | 27 + 4m + l | 23 + 4m + l |

`p` is the number of earlier submitters in the round, `n` the participants,
`v` the verifier pool. Runs on the same VM varied by up to ~30 %; the weights
use the higher run.

### Spec 56 measurements (same VM, steps 20, repeat 10)

Spec 56 (ADR 0093) draws committees from the verifier fingerprint index, so
`v` now counts the verifiers in one index entry and costs no reads.

| Call | Measured compute | Reads | Writes |
|---|---|---:|---:|
| `audit_queue_resolve_committee(v)` | 173.1 us + 0.2 us x v | 24 | 23 |
| `verifier_index_remove` (all 8 entries full) | 68.3 us | 9 | 8 |
| `verifier_index_insert` (end of all 8 full entries) | 173.5 us | 13 | 8 |

The committee draw is charged 174 us + 1 us per verifier at the 64-verifier
bound, times three, about 3.6 ms with storage (13.5 ms before). Each
verifier slash charges one `verifier_index_remove`; `bond_verifier`,
`unbond_verifier`, `claim_unbonded_verifier` and
`set_verifier_runtime_fingerprints` charge one remove plus one insert.

### Spec 57 measurements (same VM, steps 32, repeat 20)

Spec 57 (ADR 0094) adds `submit_commitment_batch`. The benchmark runs the real
call for 1 to 32 leaves, each with a real sr25519 signature, the reward escrow
funded, the DP budget charged, transcript and payload roots required and
`VerifiedCommitments` prefilled to its bound.

| Call | Measured compute | Reads | Writes |
|---|---|---:|---:|
| `submit_commitment_batch(b)` | 206-233 us + 221-239 us x b | 29 + 15 b | 16 + 15 b |

Charged at 250 us + 245 us per leaf (the upper envelope of the low-noise
points), times three, with one extra base write: a full batch is about
86.7 ms, about 2.71 ms per leaf against about 6.33 ms for `submit_commitment`.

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
   have no benchmark (for example `crank_delegation_cleanup`) and the 3x
   compute margin. Covered: all of `pallet_dpos`, the `pallet_fl_pow` calls
   and queue steps listed above plus `update_worker_record` and
   `register_vrf_key`, and the `pallet_aggregation` round path plus
   `set_paused`. For example:

   ```bash
   STEPS=20 REPEAT=10 scripts/benchmark_weights.sh pallet_fl_pow pallet_aggregation
   ```

   **Still hand-tuned:** the audit vote/challenge calls, `attest_round`,
   `finalize_unattested`, `settle_round`, `prune_round`, round challenges
   and loss reports, and the anomaly-audit path of `close_openings`. They
   now pay for their declared storage access. Several rewards and compute-*
   calls use hard-coded weights that do not count storage.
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

### 1. Produce the data CSVs

```bash
mkdir -p docs/whitepaper/data
# Simulations / analytic models (no wheel required):
python simulation/sim_consensus.py       --csv docs/whitepaper/data/sim_consensus.csv
python simulation/sim_convergence.py     --csv docs/whitepaper/data/sim_convergence.csv
python simulation/sim_privacy_budget.py  --csv docs/whitepaper/data/sim_privacy_budget.csv
python simulation/sim_secagg_overhead.py --csv docs/whitepaper/data/sim_secagg_overhead.csv
```

The VSS proof benchmark tables (`benchmark.csv`, `benchmark_breakdown.csv`)
left with VSS in FL protocol 9 (ADR 0055).

### 2. Regenerate the tables

```bash
python scripts/make_whitepaper_tables.py
# then build the PDF:
cd docs/whitepaper && pdflatex main.tex   # (or tectonic main.tex)
```

> **Release note.** Any change to the simulations or analytic models
> invalidates the generated tables — regenerate the CSVs and re-run
> `make_whitepaper_tables.py` before cutting a release.
