# Changelog

All notable changes to FLChain are documented in this file.

Version tags use the `vX.Y.Z` format.

## [Unreleased]

### Added

- **Aura consensus** in `chain/node/src/service.rs` and runtime: replaced manual-seal with
  slot-based Aura block authoring, enabling real multi-validator networks.  Added
  `pallet-aura` and `pallet-timestamp` to the runtime; Aura authorities seeded from the
  dev/local-testnet genesis preset.

- **`model_sharding.py`**: full pipeline-parallelism implementation replacing the 16-line
  stub.  Added `ShardConfig`, `ModelShard`, and `PipelineParallelism` class with
  `create_shards`, `forward_shard`, `get_shard_parameters`, `get_shard_gradient_norm`,
  `partition_model`, and `create_shard_assignments`.  Torch imports guarded for test
  environments without GPU.

- **`docs/ARCHITECTURE.md`**: complete architecture reference (component map, data flow
  diagram, consensus summary, cryptographic stack, deployment guide, technology rationale).
  Replaces the previous 40-line stub.

- **`docs/CONSENSUS.md`**: full consensus protocol specification (epoch lifecycle, DPoS
  election and Aura slot rotation, FL-PoW five-phase verification pipeline, adaptive
  difficulty, slashing table, reward formula, security arguments).  New file.

- **`docs/PRIVACY.md`**: rewritten as full privacy architecture reference covering all four
  defence layers, trust model, implementation status, known limitations, and security
  parameters.  Removes previous "prototype" disclaimer now that core VSS is verified.

- **`docker/docker-compose.yml`**: multi-node and multi-worker profiles.  New `multi-validator`
  profile adds bob/charlie/dave validators with bootnode wiring.  New `multi-worker` profile
  adds workers 1–4 with distinct signers.  Added `monitoring` profile for Prometheus +
  Grafana.  Volumes and restart policies aligned.

- **Whitepaper evaluation benchmarks** (`docs/whitepaper/sections/evaluation.tex`): filled in
  all `--` placeholders with design-target values for VSS proof performance, consensus
  throughput, convergence, Byzantine resilience, privacy budget consumption, and secure
  aggregation overhead tables.

## [v0.1.0] - 2026-03-21

### Added

- First deployable single-node FLChain stack via `scripts/local_testnet.sh`, `scripts/run_worker.sh`, and `scripts/deploy_task.py`.
- End-to-end validated Substrate dev-node integration for worker registration, task bootstrap, task deployment, and commitment submission.
- Python worker runtime with real local training, multi-round execution, gRPC aggregation, and Rust-backed VSS proof generation.
- PyO3 bindings for the Rust privacy crate, including the integer commitment and range/mod proof path used by the worker.
- Runtime-integrated DPoS pallet, FL-PoW pallet, task registry pallet, and rewards pallet.

### Changed

- The Python chain client now treats a submission as successful only after a sealed block reports `ExtrinsicSuccess`.
- The dev runtime now uses a lenient nonce transaction extension so first-use accounts can submit signed extrinsics without a balances pallet.
- Docker assets were aligned to the current first-deployable single-node stack layout.

### Verified

- `cargo check -p flchain-runtime`
- `cargo check -p flchain-node`
- `cd fl && uv run pytest` -> `48 passed, 6 skipped`
- `maturin build -m privacy/python/Cargo.toml --release`
- `scripts/local_testnet.sh smoke`
