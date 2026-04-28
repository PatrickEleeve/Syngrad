# FLChain

Decentralized compute network that replaces wasteful PoW hash computation with useful Federated Learning training tasks. Workers earn rewards by contributing verified gradient updates to global model training through a hybrid FL-PoW + DPoS consensus.

**Cryptographic foundation**: Verifiable Secret Sharing over rings with Integer Commitments in RSA groups (QR_N), adapted from *"A Proof System for Rings"* (Chen, Guo, Liu — NYU Shanghai, 2025).

## Project Status

Python FL services are runnable end-to-end: the worker executes a real local
training loop, the aggregator exposes a gRPC server, PyO3 bindings build via
`maturin`, and the Rust VSS backend submits commitments over gRPC. The
Substrate client is validated end-to-end against a live dev node: worker
registration, sudo task/bootstrap calls, task deployment, multi-round worker
execution, and Rust VSS commitment submission all work against a running chain.
A deployable single-node stack is available via `scripts/local_testnet.sh`
(host-based) or `docker-compose up` (containerised).

| Component | Status | Tests |
|---|---|---|
| `privacy/` — VSS, NIZK, secure aggregation, DP | Done | 13 unit + 2 integration |
| `chain/pallets/fl-pow/` — FRAME pallet, on-chain NIZK verification | Done | 6 |
| `chain/pallets/task-registry/` — task lifecycle, shard scheduler | Done | 5 |
| `chain/pallets/rewards/` — Shapley weights, slashing, reputation | Done | 5 |
| `chain/pallets/dpos/` — DPoS pallet, election, rotation | Partial | 6 |
| `chain/runtime/` — `construct_runtime!`, runtime APIs, WASM blob | Done | 6 |
| `chain/node/` — Substrate node binary (manual-seal) | Done | — |
| `fl/` — Python worker, trainer integration, gRPC aggregator, DP | Done | 41 passed / 7 skipped |

### Development Phases

```
Phase 1  Foundation          [##########] complete
Phase 2  Privacy / VSS       [##########] complete
Phase 3  Incentives & Scale  [#########-] ~90%  (DPoS slot authoring deferred)
Phase 4  Hardening           [##--------] ~20% (test suite done; Byzantine + IPFS prod pending)
```

### Known Gaps

- **DPoS block authoring**: The DPoS pallet handles delegate election and slot rotation, but the node still uses manual-seal instead of timed delegate slots. Acceptable for dev/testnet; production needs BABE-style slot integration.
- **Docker / multi-node testnet**: Docker files are present and aligned for the single-node stack; multi-node image builds still need validation in an environment with Docker available.
- **Pure-Python VSS fallback**: The in-Python Σ-protocol path uses a simplified proof. The Rust/PyO3 backend (`USE_RUST_VSS=1`) carries the full Boudot-style range proof and is the production path.
- **Dev-chain nonce**: The runtime uses `LenientCheckNonce` so first-use accounts can submit extrinsics without a Balances pallet. Not suitable for production (no fee/spam protection).
- **Node-side workspace build**: Full workspace builds require `protoc` and the configured WASM targets; pallet and privacy crates can be checked/tested without either.
- **RSA trusted setup**: The VSS scheme requires honest safe-prime generation for the RSA modulus. See `docs/PRIVACY.md` for migration paths.

## Layout

```
privacy/                       Rust: integer commitments, VSS, Σ-protocol NIZKs, DP, secure agg
chain/
  runtime/                     WASM runtime (construct_runtime! with 4 pallets)
  node/                        Substrate node binary (manual-seal consensus)
  pallets/
    fl-pow/                    On-chain gradient commitment verification
    task-registry/             Training task lifecycle & shard assignment
    rewards/                   Shapley rewards, escalating slashing, EMA reputation
    dpos/                      Delegate election & slot rotation pallet
fl/                            Python: FL worker, VSS prover, aggregator, DP, quantizer
proto/                         Protobuf message definitions
docs/                          Architecture & privacy documentation
scripts/                       Helper scripts (smoke tests)
```

## Quick Start

```bash
# Run Python tests
cd fl && uv run pytest

# Build the PyO3 bindings
maturin build -m privacy/python/Cargo.toml --release

# Check Rust crates compile
cargo check --workspace

# Deployable local stack smoke test
scripts/local_testnet.sh smoke
scripts/local_testnet.sh down
```

## Deployment

For the first deployable version, use the host-based deployment scripts:

```bash
# Start the node + aggregator control plane
scripts/local_testnet.sh up

# Optionally deploy / inspect the task bootstrap on the live chain
python3 scripts/deploy_task.py --rpc ws://127.0.0.1:9944 --task-id 0

# Run a persistent worker daemon
WORKER_ID=worker-0 MAX_ROUNDS=0 scripts/run_worker.sh

# Or let the helper start one in the background
scripts/local_testnet.sh worker worker-0

# Check status / logs / tear down
scripts/local_testnet.sh status
scripts/local_testnet.sh logs node
scripts/local_testnet.sh down
```

## Releases

- Track version history in `CHANGELOG.md`.
- Follow the release checklist in `docs/RELEASE.md`.
- Create and push a version tag with `scripts/release.sh vX.Y.Z`.

## Tech Stack

| Layer | Technology |
|---|---|
| Blockchain | Substrate (Polkadot SDK), FRAME pallets |
| Consensus | Manual-seal (dev), planned: DPoS + FL-PoW hybrid |
| Cryptography | Integer Commitments over QR_N, Σ-protocol NIZKs (Fiat-Shamir) |
| FL Engine | Python: worker/aggregator with pairwise masking secure aggregation |
| Privacy | Differential privacy (Gaussian noise), VSS input validation |

## References

1. Z. Chen, K. Guo, P. Liu. *"A Proof System for Rings."* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *"Efficient proofs that a committed number lies in an interval."* EUROCRYPT '00.
3. K. Bonawitz et al. *"Practical Secure Aggregation for Privacy-Preserving Machine Learning."* CCS '17.

See `CLAUDE.md` for full architecture specification and `AGENTS.md` for design details.
