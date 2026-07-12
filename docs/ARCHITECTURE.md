# FLChain Architecture

FLChain is a decentralized compute network that replaces Proof-of-Work hash computation
with useful Federated Learning training tasks.  This document describes the system
architecture, component interactions, and design decisions.

---

## System Layers

```
┌─────────────────────────────────────────────────────────┐
│  Layer 4: Application                                   │
│  Task submission · Model marketplace · REST/gRPC API    │
├─────────────────────────────────────────────────────────┤
│  Layer 3: Coordination                                  │
│  Task scheduler · Secure aggregator · Validator pool    │
├─────────────────────────────────────────────────────────┤
│  Layer 2: Blockchain                                    │
│  FL-PoW consensus · Smart contracts · State ledger      │
├─────────────────────────────────────────────────────────┤
│  Layer 1: Compute Nodes                                 │
│  GPU workers · CPU workers · Edge devices · Storage     │
├─────────────────────────────────────────────────────────┤
│  Layer 0: Private Data Silos                            │
│  Hospitals · Banks · IoT · Enterprises (data in-situ)   │
└─────────────────────────────────────────────────────────┘
```

---

## Component Map

### Blockchain Node (`chain/`)

Built on [Substrate](https://substrate.io/) (Polkadot SDK).  All consensus logic lives in
custom FRAME pallets compiled to WASM; the node binary wraps the standard Substrate service.

```
chain/
├── node/                   # Binary: CLI, networking, RPC, block authoring
│   └── src/
│       ├── main.rs         # Entry point
│       ├── cli.rs          # Argument parsing (subcommands: run, key, purge-chain)
│       ├── service.rs      # Service builder: Aura block authoring + networking
│       ├── rpc.rs          # Custom JSON-RPC endpoints (manual-seal control)
│       └── chain_spec.rs   # Genesis configuration (dev / local-testnet presets)
│
├── runtime/                # WASM runtime (deterministic, forklessly upgradeable)
│   └── src/lib.rs          # construct_runtime! — all pallets composed here
│
└── pallets/
    ├── fl-pow/             # FL-PoW consensus: commitment storage + NIZK verification
    ├── task-registry/      # Training task lifecycle: create → assign → complete
    ├── rewards/            # Token economics: ContributionWeight rewards + slashing + reputation
    └── dpos/               # DPoS: delegate election + round-robin slot rotation
```

#### Pallets Summary

| Pallet | Responsibility | Key extrinsics |
|---|---|---|
| `fl-pow` | Accept and verify gradient commitments (VSS NIZKs) | `submit_commitment`, `set_public_params`, `update_worker_record` |
| `task-registry` | Task lifecycle, shard assignment, aggregator registry & leader election | `create_task` (signed + reward escrow), `assign_task`, `register_worker`, `complete_task`, `bond_aggregator`, `record_round`, `rotate_aggregator` |
| `rewards` | Escrow-funded rewards, slashing, reputation | `settle_epoch_rewards_batch` (permissionless crank), `record_epoch_sketch_status` (bonded aggregator), `fund_account` / `slash_account` (Root testnet tooling) |
| `dpos` | Elect block-producing delegates | `register_candidate`, `run_election`, `rotate_slot` |

### Privacy Library (`privacy/`)

Pure Rust crate (no `unsafe`, no `std` required for core logic).  Implements the VSS
scheme from *"A Proof System for Rings"* (Chen, Guo, Liu, 2025).

```
privacy/src/
├── commitment/             # Integer commitments: C_S = g^S · h^r mod N
├── vss/                    # VSS protocol: Share → Verify → Reconst
├── nizk/                   # Σ-protocols + Fiat-Shamir: R_range, R_mod
├── secure_agg/             # Bonawitz pairwise masking + threshold shares
└── dp/                     # Gaussian noise generation + RDP accountant

privacy/python/             # PyO3 / maturin bindings (exposes PublicParams,
                            # prove_secret, verify_commitment to Python)
```

The `fl-pow` pallet links against `privacy` at compile time to run on-chain NIZK
verification.  The Python worker links against `privacy/python` at runtime via the
`flchain_privacy` wheel built with `maturin`.

### FL Engine (`fl/`)

Python 3.11+ package (`flchain_fl`).  Each component is independently testable.

```
fl/flchain_fl/
├── worker.py           # Worker daemon: register → train → commit → aggregate
├── aggregator.py       # gRPC aggregation server (SecureAggregator + AggregatorGrpcServer)
├── trainer.py          # LocalTrainer: PyTorch local SGD loop + optional L2 gradient clipping
├── chain_client.py     # Substrate RPC bridge: submit extrinsics, query state
├── vss_prover.py       # VSS commitment + proof generation (Python + Rust path)
├── gradient_quantizer.py  # float32 gradient norm → fixed-point integer S
├── secure_agg.py       # Bonawitz full-width modular masking (Z_2^k) + threshold unmask
├── dp.py               # scalar-norm DP + RDP accountant + optional Opacus DP-SGD (attach_dp_to_model)
├── strategy.py         # FedAvgChain: contribution-weighted (Shapley-style) aggregation + IPFS upload
├── model_sharding.py   # PipelineParallelism: layer partitioning + shard management
├── ipfs_client.py      # IPFS upload/download (falls back to LocalFileStorage)
├── data_loader.py      # Privacy-preserving batched data loading
└── config.py           # Global hyperparameters and network config
```

### gRPC / Protobuf (`proto/`)

Four `.proto` files define the wire protocol between components:

| File | Purpose |
|---|---|
| `flchain.proto` | Core types: `WorkerCapability`, `ModelSpec`, `TaskStatus` |
| `worker.proto` | Worker ↔ Aggregator: `RegisterWorker`, `SubmitGradient`, `Heartbeat` |
| `chain.proto` | Chain ↔ FL bridge: `CommitmentSubmission`, `EpochResult` |
| `task.proto` | Task submission and status queries |

Generated stubs (`fl/flchain_fl/proto/`) are committed so the package works without a
local `protoc` installation.

---

## Data Flow: Single Training Epoch

```
Task submitter
    │  create_task(model_spec, crt_primes, num_shards, min_steps)
    ▼
TaskRegistry pallet                    (on-chain)
    │  assign_task() → ShardAssignment per worker
    ▼
Worker daemon                          (off-chain Python)
    │  1. Pull shard weights from IPFS (model_cid)
    │  2. Train k steps with DP-SGD on local data
    │  3. Quantize gradient norm: S = int(‖∇‖ * 2^bits)
    │  4. Lift: S_lifted = S + u * p_0
    │  5. Commit: C_S = g^S_lifted · h^r mod N
    │  6. Prove: π_range (Boudot), π_mod (Σ-protocol)
    │  7. submit_commitment(C_S, π_range, π_mod, S_lifted, ...) → on-chain
    │  8. submit_masked_gradient(g_i + mask) → aggregator gRPC
    ▼
FL-PoW pallet                          (on-chain NIZK verification)
    │  Phase 1: structural checks (model hash, num_steps)
    │  Phase 2: verify π_range via Boudot sub-proofs
    │  Phase 3: verify π_mod via Σ-protocol equation
    │  Phase 4: VRF audit selection (5%)
    │  Phase 5: statistical anomaly check (norm deviation)
    │  → store in VerifiedCommitments[task_id]
    ▼
SecureAggregator                       (off-chain Python gRPC server)
    │  Collect masked inputs from surviving workers (≥ ⌈2n/3⌉)
    │  Unmask dropped workers via threshold shares
    │  Σ masked_inputs → Σ g_i (masks cancel)
    │  Upload new checkpoint to IPFS → new_cid
    ▼
Rewards pallet                         (on-chain)
    │  ContributionWeight (Shapley-style approximation, permutation sampling)
    │  × audit pass rate × reliability × clipped loss delta (spec 14)
    │  R_i = 0.6·ΔL_i + 0.2·Rep_i + 0.2·Stake_i
    │  settle_epoch_rewards_batch (pays from the task-escrow-funded pool)
    ▼
Next epoch begins
```

---

## Consensus: DPoS + FL-PoW Hybrid

Two tracks run asynchronously and synchronise at **epoch** boundaries.

### DPoS Track (block production)

- **Delegate election**: top-21 by stake weight, run each epoch via `Dpos::run_election`
- **Block authoring**: Aura slot-based (3 s/slot, round-robin among delegates)
- **Fork choice**: longest chain (`sc-consensus::LongestChain`); the node ships **no finality gadget**, so blocks have **probabilistic finality** only. Deterministic BFT finality (e.g. GRANDPA) is future work — see the note below.
- **Purpose**: fast transaction ordering (task dispatch, reward settlement, governance)

> **Finality status (as implemented).** The node authors blocks with Aura over the DPoS-elected authority set and selects the canonical chain by longest-chain rule. There is no GRANDPA/BABE integration in the codebase today (`chain/node/src/service.rs` wires only `sc_consensus_aura`). Any "instant finality" / "BFT finality" wording in earlier drafts described a target design, not the shipped node. Integrating a finality gadget is tracked as future work.

### FL-PoW Track (compute verification)

- **Participants**: all registered workers
- **Cycle**: one round per epoch (~10 min = 200 DPoS blocks)
- **Work**: `k` local SGD steps (adaptive, targeting 30 s/round)
- **Proof**: VSS integer commitment + Σ-protocol NIZKs (on-chain verified)
- **Purpose**: cryptographic proof of useful compute contribution

### Why Hybrid?

Pure FL-PoW limits TPS to the training round frequency (~1 block/30 s).  DPoS handles
high-frequency transactions at 3 s while FL-PoW completes at its natural cadence.  The
decoupling also means a stalled training task never halts block production.

---

## Cryptographic Stack

```
Gradient norm (float)
    │  gradient_quantizer.py
    ▼
Quantized integer S  (32-bit fixed-point)
    │  vss_prover.py / privacy/src/vss/share.rs
    ▼
Lifted integer S_lifted = S + u·p_0
    │  privacy/src/commitment/integer_commit.rs
    ▼
Integer commitment  C_S = g^S_lifted · h^r mod N  (2048-bit RSA group)
    │  privacy/src/nizk/range_proof.rs    →  π_range
    │  privacy/src/nizk/mod_proof.rs      →  π_mod
    ▼
On-chain NIZK transcript
    │  chain/pallets/fl-pow/src/verification.rs
    ▼
Verified commitment stored on-chain
```

---

## Deployment

### Single-node Dev Stack (current default)

```bash
scripts/local_testnet.sh up      # node + aggregator
scripts/local_testnet.sh worker  # one worker
python scripts/deploy_task.py    # submit training task
```

Components started:
- Substrate node (Aura / DPoS-gated dev consensus, `--chain dev`)
- Python gRPC aggregator (`AGGREGATOR_PORT=8080`)
- Python worker (`CHAIN_BACKEND=substrate`, `CHAIN_RPC_URL=ws://localhost:9944`)

### Multi-node Testnet (Docker Compose)

```bash
cd docker && docker compose up -d
```

Starts:
- 1 Substrate validator node (alice, Aura authority)
- 1 gRPC aggregator
- 1 worker (configurable via `docker compose scale worker=N`)

For a full 21-delegate DPoS testnet, run multiple node instances with `--bob`, `--charlie`,
etc. and connect them via `--bootnodes`.  The `local_testnet.sh` script handles this for
up to 4 validators.

### Production Checklist

- [ ] Replace demo RSA parameters with distributed key generation (Boneh-Franklin MPC)
- [ ] Configure IPFS nodes with adequate pinning/storage
- [ ] Set `target_epsilon` and `noise_multiplier` per privacy budget policy
- [ ] Enable Prometheus scraping (`--prometheus-external`)
- [ ] Set `--max-runtime-instances` and `--wasm-execution Compiled` for throughput
- [ ] Use a dedicated keystore (not `--alice` dev key)
- [ ] Review `AUDIT_PROBABILITY` and `SLASH_FRACTION` for economic parameters

---

## Technology Choices

| Component | Technology | Rationale |
|---|---|---|
| Blockchain | Substrate (Polkadot SDK) | Pallet modularity; WASM forkless upgrades; future parachain path |
| Consensus | DPoS (Aura slots) + FL-PoW | Fast tx ordering decoupled from training cycle; longest-chain fork choice, probabilistic finality (no finality gadget yet) |
| VSS / NIZKs | Integer commitments over QR_N + Σ-protocols | No trusted setup per circuit; ~25x faster than EZKL/Groth16 |
| FL framework | Custom gRPC strategy | ContributionWeight (Shapley-style) weighting; chain-aware filtering; avoids Flower's round-trip latency |
| Training | PyTorch + DeepSpeed (optional) | Industry standard; GPU + CPU fallback |
| DP | Custom scalar-norm DP + RDP accountant (Opacus DP-SGD available) | Worker commits a DP-noised gradient norm; the full Mironov RDP accountant tracks epsilon. Opacus per-sample DP-SGD is available via `dp.attach_dp_to_model` but is not the default worker path. |
| Secure aggregation | Bonawitz protocol (semi-honest) | VSS pre-validation removes need for malicious-secure variant |
| Model storage | IPFS + local fallback | Content-addressed; decentralised; fallback for dev |
| P2P networking | libp2p (Substrate built-in) | Battle-tested; supports multiple transports |
| Serialization | SCALE (on-chain) + Protobuf (FL) | SCALE for deterministic on-chain encoding; Protobuf for gRPC |
