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
- Docker hardening for the local stack: non-root containers, read-only service filesystems,
  bounded logs, localhost-bound published ports, a monitor service, and Grafana provisioning.
- `scripts/local_testnet.sh` now supports `FLCHAIN_SKIP_NODE_BUILD=1` and
  `FLCHAIN_NODE_BIN=/path/to/flchain-node` so repeated local smoke runs can reuse an
  existing node binary.
- DPoS genesis candidates can now be seeded from the chain spec, and dev/local configs
  start with active delegates elected at genesis.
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
- `fl/flchain_fl/chain_client.py` now waits for inclusion on newly authored blocks when
  `CHAIN_AUTO_SEAL=0`, instead of relying on `substrate-interface` inclusion receipts.
- `scripts/run_worker.sh`, `scripts/local_testnet.sh`, `scripts/deploy_task.py`, and direct
  `flchain_fl.worker` substrate runs now default to `CHAIN_AUTO_SEAL=0`; `CHAIN_AUTO_SEAL=1`
  remains the explicit legacy manual-seal override.
- `proto/worker.proto` now encodes `masked_norm` as a signed integer so pairwise masks that
  go negative do not crash worker submission after the on-chain commitment succeeds.
- `README.md` now reflects the current `WasmExecutor`-based node path, DPoS/Aura dev
  authoring, and the faster repeat-smoke workflow.

### Fixed

- Removed spurious `unused import: VrfOutput` warnings from
  `chain/pallets/fl-pow/src/tests.rs` and `chain/runtime/src/lib.rs`.
- Updated `chain/runtime/build.rs` to use explicit `WasmBuilder` API to
  suppress the `wasm32v1-none` informational warnings from substrate-wasm-builder.
- Marked production RSA parameter-generation smoke tests as ignored by default so
  `cargo test --workspace` does not spend minutes generating 2048-bit safe primes.

### Verified

- `CARGO_TARGET_DIR=/tmp/flchain-cargo-target cargo check --workspace`
- `CARGO_TARGET_DIR=/tmp/flchain-cargo-target cargo test --workspace` — 87 passed, 2 ignored
- `cd fl && .venv/bin/python -m pytest -vv -s` — 76 passed, 6 skipped
- `docker compose -f docker/docker-compose.yml config`
- `docker compose -f docker/docker-compose.yml --profile multi-validator --profile multi-worker --profile monitoring config`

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
