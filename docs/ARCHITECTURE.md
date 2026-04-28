# FLChain Architecture

FLChain is a decentralised compute network where miners earn block rewards by contributing verified gradient updates to global model training instead of computing useless hashes.

The repository has shipped its first deployable single-node stack (`v0.1.0`).
The protocol still targets hybrid FL-PoW + DPoS consensus; the current dev node
uses manual-seal block production while the FL-PoW and DPoS pallets are wired
into the runtime.

## Layer Diagram

```
┌─────────────────────────────────────────────────────────┐
│  Layer 4: Application                                   │
│  Task submission · Model marketplace · REST/gRPC API    │
├─────────────────────────────────────────────────────────┤
│  Layer 3: Coordination                                  │
│  Task scheduler · Secure aggregator · Validator pool    │
├─────────────────────────────────────────────────────────┤
│  Layer 2: Blockchain                                     │
│  FL-PoW consensus · FRAME pallets · State ledger        │
├─────────────────────────────────────────────────────────┤
│  Layer 1: Compute Nodes                                  │
│  GPU workers · CPU workers · Edge devices · Storage     │
├─────────────────────────────────────────────────────────┤
│  Layer 0: Private Data Silos                             │
│  Hospitals · Banks · IoT · Enterprises (data in-situ)   │
└─────────────────────────────────────────────────────────┘
```

## Dual-Track Consensus

Two consensus tracks run asynchronously and synchronise at epoch boundaries (every 200 blocks, ≈ 10 minutes).

| Property | DPoS Track | FL-PoW Track |
|---|---|---|
| Purpose | Block production, tx ordering | Compute contribution proof |
| Cycle time | ~3 s (block) | ~30 s (training round) |
| Participants | 21 elected delegates | All registered workers |
| Finality | GRANDPA-style (manual-seal in dev) | Per-epoch aggregation |
| Output | Finalized block | Verified gradient commitment |

## Component Status

### Rust Crates (`chain/` + `privacy/`)

| Crate | Path | Status | Notes |
|---|---|---|---|
| `flchain-privacy` | `privacy/` | ✅ Complete | Integer commitments over QR_N, Boudot range proofs, shifted-base mod proofs, VSS protocol, DP noise, secure agg helpers |
| `flchain-privacy-python` | `privacy/python/` | ✅ Complete | PyO3 bindings exposing PublicParams, commitment generation, proof generation/verification to Python |
| `flchain-fl-pow` | `chain/pallets/fl-pow/` | ✅ Complete | On-chain NIZK verification (R_range + R_mod), adaptive difficulty, VRF audit selection, gradient commitment storage |
| `flchain-task-registry` | `chain/pallets/task-registry/` | ✅ Complete | Task CRUD, worker capability tracking, stake-weighted shard assignment |
| `flchain-rewards` | `chain/pallets/rewards/` | ✅ Complete | Shapley contribution weights, six slashing conditions, EMA reputation scoring |
| `flchain-dpos` | `chain/pallets/dpos/` | ✅ Complete | Delegate candidate registry, stake-weighted top-N election, round-robin slot rotation |
| `flchain-runtime` | `chain/runtime/` | ✅ Complete | `construct_runtime!` with all four pallets + Sudo; WASM blob built by `substrate-wasm-builder` |
| `flchain-node` | `chain/node/` | ✅ Complete | Substrate node binary; manual-seal consensus for dev/testnet; WasmExecutor |

### Python Packages (`fl/`)

| Module | Path | Status | Notes |
|---|---|---|---|
| Worker daemon | `fl/flchain_fl/worker.py` | ✅ Complete | Full training loop: DP-SGD, VSS commitment, masked gradient, multi-round |
| Local trainer | `fl/flchain_fl/trainer.py` | ✅ Complete | PyTorch SGD with per-sample gradient clipping |
| VSS prover | `fl/flchain_fl/vss_prover.py` | ✅ Complete | Python fallback + Rust/PyO3 backend auto-selected at runtime |
| Gradient quantizer | `fl/flchain_fl/gradient_quantizer.py` | ✅ Complete | float → fixed-point integer, deterministic, configurable precision |
| Differential privacy | `fl/flchain_fl/dp.py` | ✅ Complete | Opacus DP-SGD wrapper, RDP accountant for epsilon tracking |
| Secure aggregation | `fl/flchain_fl/secure_agg.py` | ✅ Complete | Bonawitz pairwise masking (semi-honest; VSS pre-validates inputs) |
| Aggregator server | `fl/flchain_fl/aggregator.py` | ✅ Complete | gRPC service; worker registration, masked input collection, unmasking phase |
| Chain client | `fl/flchain_fl/chain_client.py` | ✅ Complete | Substrate RPC bridge; in-memory fallback for tests |
| Flower strategy | `fl/flchain_fl/strategy.py` | ✅ Complete | FedAvgChain: Shapley-weighted aggregation, on-chain commitment gate |
| IPFS client | `fl/flchain_fl/ipfs_client.py` | ✅ Complete | `ipfshttpclient` with automatic `LocalFileStorage` fallback |
| Model sharding | `fl/flchain_fl/model_sharding.py` | ✅ Complete | Pipeline-parallel shard spec; 7B → 4 shards, 70B → 8 shards |
| Model registry | `fl/models/registry.py` | ✅ Complete | Hash → architecture mapping; `demo-gpt-7b` registered |
| Config | `fl/flchain_fl/config.py` | ✅ Complete | Typed config with env-var overrides |

### Infrastructure

| Component | Path | Status | Notes |
|---|---|---|---|
| Protobuf definitions | `proto/` | ✅ Complete | 4 `.proto` files covering all message types; Python stubs generated |
| Docker node image | `docker/Dockerfile.node` | ✅ Ready | Multi-stage build; Rust 1.93 stable; `wasm32-unknown-unknown` target |
| Docker worker image | `docker/Dockerfile.worker` | ✅ Ready | Python 3.13; maturin builds PyO3 wheel in builder stage |
| Docker aggregator image | `docker/Dockerfile.aggregator` | ✅ Ready | Python 3.13 slim |
| Docker Compose | `docker/docker-compose.yml` | ✅ Ready | node + aggregator + worker; health checks; named volume |
| Testnet script | `scripts/local_testnet.sh` | ✅ Working | Host-based orchestration; smoke tests; no Docker dependency |
| Task deploy script | `scripts/deploy_task.py` | ✅ Working | Submits training task via Substrate RPC |
| Monitor script | `scripts/monitor.py` | ✅ Working | Prometheus queries + worker heartbeat dashboard |
| Benchmark script | `scripts/benchmark.py` | ✅ Working | Throughput, latency, and privacy budget profiling |

### Simulation (`simulation/`)

| Script | Status |
|---|---|
| `sim_consensus.py` | ✅ FL-PoW round completion times with adaptive difficulty |
| `sim_incentives.py` | ✅ Game-theoretic equilibrium, Shapley reward distribution |
| `sim_convergence.py` | ✅ Model convergence under Byzantine workers |
| `sim_privacy_budget.py` | ✅ RDP epsilon accumulation across epochs |
| `notebooks/analysis.ipynb` | ✅ Parameter sweeps and visualisation |

## Key Data Flows

### Task Submission → Gradient Commitment

```
Task creator  → deploy_task.py       → Substrate RPC  → task-registry pallet
Worker        → get_shard_assignment → chain_client   → task-registry pallet
Worker        → train_local()        → PyTorch + DP   → gradient vector
Worker        → vss_prover.commit()  → Rust PyO3      → (C_S, π_range, π_mod)
Worker        → submit_commitment()  → chain_client   → fl-pow pallet
fl-pow pallet → verify_commitment()  → verify_range_proof + verify_mod_proof
fl-pow pallet → VRF audit (5%)       → schedule_audit()
```

### Secure Aggregation

```
Worker     → SecureAggClient.register()          → gRPC aggregator
Worker     → X25519 key exchange                 → all peers
Worker     → masked_gradient = g_i + Σ PRG(k_ij) → aggregator
Aggregator → collect all masked inputs           → sum → masks cancel
Aggregator → Σ g_i / n                           → FedAvgChain strategy
Strategy   → upload_checkpoint()                 → IPFS / LocalFileStorage
Strategy   → record_checkpoint()                 → chain_client
```

## Known Limitations

- **Block authoring**: Dev node uses manual-seal (instant sealing) rather than DPoS delegate slots with timed intervals. For production, integrate BABE-style slot authoring using `ActiveDelegates` from the DPoS pallet.
- **Lenient nonce check**: The runtime uses `LenientCheckNonce` so first-use accounts can submit extrinsics without a Balances pallet. Production deployments should require stake/balance to prevent spam.
- **RSA trusted setup**: The VSS scheme requires honest generation of the RSA modulus N = P'Q'. Mitigate with distributed RSA key generation (Boneh-Franklin) or migrate to Class Groups (no trusted setup). See `docs/PRIVACY.md`.
- **Scalar-only commitment**: Workers commit to the gradient *norm* (scalar), not the full gradient vector. Full-vector privacy is delegated to the pairwise-masking secure aggregation layer.
