# Changelog

All notable changes to FLChain are documented in this file.

Version tags use the `vX.Y.Z` format.

## [Unreleased]

### Changed

- Refreshed README, `docs/ARCHITECTURE.md`, and the CLAUDE.md tree comment to match the v0.1.0 codebase (accurate test counts, current executor, manual-seal dev consensus, protoc/wasm32 build prerequisites).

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
