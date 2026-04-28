# Changelog

All notable changes to FLChain are documented in this file.

Version tags use the `vX.Y.Z` format.

## [Unreleased]

### Added

- **Aura consensus** in `chain/node/src/service.rs` and runtime: replaced manual-seal with
  slot-based Aura block authoring, enabling real multi-validator networks. Aura authorities
  are seeded from the dev/local-testnet genesis preset.
- **`model_sharding.py`**: full pipeline-parallelism implementation replacing the stub.
  Added `ShardConfig`, `ModelShard`, and `PipelineParallelism` with shard creation,
  forward execution, shard parameter access, gradient norm measurement, model partitioning,
  and worker assignment helpers.
- **`docs/CONSENSUS.md`**: full consensus protocol specification covering epoch lifecycle,
  DPoS election and Aura slot rotation, FL-PoW verification, adaptive difficulty, slashing,
  rewards, and security arguments.
- **`docker/docker-compose.yml`**: multi-node, multi-worker, and monitoring profiles with
  additional validators, workers, Prometheus, and Grafana.
- **Whitepaper evaluation benchmarks** in `docs/whitepaper/sections/evaluation.tex`.

### Changed

- Added `[dependency-groups] dev` in `fl/pyproject.toml` (PEP 735) so `uv sync`
  always installs pytest, hypothesis, and grpcio-tools. Previously, `uv run pytest`
  fell back to the global pytest tool (Python 3.11), causing the cryptography / grpc
  test files to be skipped incorrectly.
- Removed unused `VrfOutput` import from `chain/pallets/fl-pow/src/tests.rs`.
- Rewrote `docs/ARCHITECTURE.md` as a complete architecture reference covering component
  maps, data flow, consensus, cryptographic stack, deployment, and technology rationale.
- Rewrote `docs/PRIVACY.md` as a full privacy architecture reference covering defence
  layers, trust model, implementation status, limitations, and security parameters.
- Refreshed README and the CLAUDE.md tree comment to match the current codebase: test
  counts, executor, dev consensus, and protoc/WASM build prerequisites.

### Fixed

- Removed spurious `unused import: VrfOutput` warnings from
  `chain/pallets/fl-pow/src/tests.rs` and `chain/runtime/src/lib.rs`.
- Updated `chain/runtime/build.rs` to use explicit `WasmBuilder` API to
  suppress the `wasm32v1-none` informational warnings from substrate-wasm-builder.

### Verified

- `cargo check --workspace` (requires `protobuf-compiler` system package)
- `cargo test --workspace` — 43 tests, 0 failures, 0 warnings in own code
- `cd fl && uv run pytest` — 55 passed, 5 skipped (expected: flchain_privacy wheel, torch, substrate-interface)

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
