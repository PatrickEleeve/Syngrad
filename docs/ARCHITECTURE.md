# FLChain Architecture

FLChain is a decentralized compute network that replaces Proof-of-Work hash computation
with useful Federated Learning training tasks.  This document describes the system
architecture, component interactions, and design decisions.

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
| Capability | Value |
|---|---:|
| Runtime `spec_version` | `42` |
| FL protocol version | `8` |
| Consensus | `aura, grandpa` |
| Validator source | `dpos-session` |
| Audit probability (bps) | `2500` |
| Audited PoTT steps per round | `3` |
| Base audit committee size | `7` |
| Minimum eligible audit verifiers | `7` |
| Minimum assigned workers per shard | `3` |
| Audit commit phase (blocks) | `100` |
| Audit vote total window (blocks) | `200` |
| Audit outcomes | `PASS, FAIL, INCONCLUSIVE` |
| `INCONCLUSIVE` reward policy | `withhold-task-no-slash` |
| `retry_audit_committee` call index | `18` |
| Reward funding model | `task-reserve-to-sovereign-pot` |
| Reward sovereign `PalletId` | `fl/rewar` |
| Reward claimable on chain | `True` |
| Reward maturity policy | `audit-finality-then-delay` |
| Reward maturity delay (blocks) | `1` |
| Reward maturity batch cap | `64` |
| `mature_rewards` / `claim_rewards` call indices | `10` / `11` |
| Legacy Root reward funding | `False` |
| Undrawn task escrow policy | `refund-creator` |
| Reward slash/residue sink | `burn` |
| Per-epoch reward backing | `strict-per-epoch-pool-equality` |
| Legacy epoch-pool rollout | `fail-closed-reset-required` |
| Task completion policy | `creator-request-permissionless-drained-finalize` |
| Task completion request/finalize call indices | `18` / `4` |
| Task completion cooldown (blocks) | `1400` |
| Task completion drain scope | `aggregation-audit-reward` |
| Rejects new commitments after completion request | `True` |
| Completion escrow recipient | `stored-task-creator` |
| Completion snapshot policy | `transactional-bounded-shard-snapshot` |
| Missing completion snapshot | `fail-closed-reset-required` |
| Completion request weight bound | `MaxAssignmentsPerTask` |
| Completion carry policy | `preserve-barrier-carry-drain-admitted-only` |
| Completion guard storage | `TaskRegistry.TaskCompletionRequests, Aggregation.CompletionDrainStatus, Aggregation.CompletionDrainPendingShards, FlPow.PendingSelectionsByTask, FlPow.VerifiedV2CommitmentShards, Rewards.UnsettledRewardEpochsByTask` |
| Closing-epoch terminal failure | `closing-epoch-withhold-no-worker-fault` |
| Creator reward escrow accounting | `aggregate-named-reserve-equality` |
| Creator reward escrow storage | `TaskRegistry.CreatorRewardEscrowTotal` |
| Commitment profiles | `v1-dev, v2-legacy, v2.1` |
| Runtime pallets | `System, Balances, TransactionPayment, Sudo, Dpos, TaskRegistry, FlPow, Rewards, Timestamp, Authorship, Session, Historical, Aura, Grandpa, Offences, Aggregation` |
| Protobuf package | `flchain.v1` |
| Protobuf `protocol_version` fields | `18` |
| Protobuf `protocol_version` read defaults | `0` |
| Python min supported runtime spec | `42` |
| PoTT required in production | `True` |
| Payload root required in production | `True` |
| Default audit policy configured in production | `True` |
| Unattested finalize allowed in production | `False` |
| Per-shard aggregation rounds | `True` |
| Production insecure demo RSA params | `False` |
| Production unpriced tasks | `False` |

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->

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
│  Aura/GRANDPA consensus · FL verification · State ledger│
├─────────────────────────────────────────────────────────┤
│  Layer 1: Compute Nodes                                 │
│  GPU workers · CPU workers · Edge devices · Storage     │
├─────────────────────────────────────────────────────────┤
│  Layer 0: Private Data Silos                            │
│  Data stays local except bounded records disclosed by   │
│  selected T1 audits to their verifier committee         │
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
    ├── fl-pow/             # FL contribution verification, PoTT audits, committee voting
    ├── task-registry/      # Training task lifecycle: create → assign → complete
    ├── rewards/            # Per-commitment rewards + quality factor + slashing/reputation
    ├── aggregation/        # Per-shard commit → opening → proposal → attestation rounds
    └── dpos/               # DPoS election + Session validator/key rotation
```

#### Pallets Summary

| Pallet | Responsibility | Key extrinsics |
|---|---|---|
| `fl-pow` | Verify commitments, schedule PoTT audits, manage bonded committee votes and chain-owned audit policies | `submit_commitment`, `set_public_params`, `set_audit_execution_policy`, `assign_task_audit_policy` |
| `task-registry` | Task lifecycle, two-phase guarded completion, assignments, dataset commitments, reward escrow, and worker/aggregator/verifier bonds | `create_task`, `assign_task`, `request_task_completion`, `complete_task`, `register_worker`, `commit_task_dataset`, `bond_aggregator`, `bond_verifier` |
| `aggregation` | Per-shard round state machine, openings, proposals, attestations, challenges, and epoch barrier | `crank_round`, `submit_openings`, `propose_aggregate`, `attest_round` |
| `rewards` | Sovereign-pot-backed reward settlement, maturity, claims, slashing, and reputation | `settle_epoch_rewards_batch`, `mature_rewards` (permissionless cranks), `claim_rewards` (beneficiary), `record_epoch_sketch_status` (bonded aggregator), `slash_account` (Root) |
| `dpos` | Elect the Session validator set used by Aura and GRANDPA | `register_candidate`, `delegate`, `run_election` |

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

The `fl-pow` pallet links against `privacy` at compile time to decode and
claim-check the NIZK payload; since spec 40 it no longer verifies the NIZKs on
chain (ADR 0047). The Python worker loads `privacy/python` at runtime through the
`flchain_privacy` wheel. Release CI builds that wheel with `maturin`; ordinary
v0.4.0 installations select and verify the prebuilt wheel from
`release-manifest.json` and do not carry a Rust toolchain.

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
├── strategy.py         # Strict Flower 1.27 simulation-only compatibility adapter
├── model_sharding.py   # PipelineParallelism: layer partitioning + shard management
├── ipfs_client.py      # IPFS upload/download (falls back to LocalFileStorage)
├── data_loader.py      # Privacy-preserving batched data loading
└── config.py           # Global hyperparameters and network config
```

The optional `strategy.py` surface is deliberately outside the production data
flow. It subclasses concrete Flower 1.27 `FedAvg`, but a normal `FitRes` cannot
reproduce the salted V2 Merkle root, coordinate openings, or authenticated
aggregation transcript. The adapter therefore rejects production deployment
and all former chain-admission arguments. In simulations it consumes only
`FitRes.parameters`, freezes an ordered server-owned tensor schema from the
initial model, requires the current model/schema roots to be echoed, and
rejects a malformed client update in full. Only float16/32/64 parameters are
accepted. Aggregation is uniform unless the server provides an explicit
positive finite client-weight map; worker loss and sample counts do not select
fit weights. The output is a Flower `Parameters` object. Production continues
through `AggregatorGrpcServer` below.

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
    │  2. Train k steps; per-sample DP-SGD is optional, not chain-enforced
    │  3. Quantize DP-noised per-step mean norm telemetry (not training proof)
    │  4. Lift: S_lifted = S + u * p_0
    │  5. Commit: C_S = g^S_lifted · h^r mod N
    │  6. Prove: π_range (Boudot), π_mod (Σ-protocol)
    │  7. submit_commitment(C_S, π_range, π_mod, S_lifted, ...) → on-chain
    │  8. submit_masked_gradient(g_i + mask) → aggregator gRPC
    ▼
FL-PoW pallet                          (commitment admission checks)
    │  Phase 1: structural checks (model hash, num_steps)
    │  Phase 2: decode π_range, check its claimed value (not verified, spec 40)
    │  Phase 3: decode π_mod, check prime/residue claims (not verified, spec 40)
    │  Phase 4: delayed VRF audit selection (25% in the current manifest)
    │  Phase 5: worker/VRF identity checks; norm telemetry has no security role
    │  → store in VerifiedCommitments[task_id]
    │  If selected: retain reward escrow; worker publishes an authenticated
    │  reveal; an exact 7/7 eligible committee votes in separate commit/reveal
    │  phases. PASS/FAIL is provisional through the challenge window;
    │  missing/unverifiable input is INCONCLUSIVE and withholds only that task
    │  contribution without worker FAIL/slash. Call 18 retries a missing draw.
    ▼
SecureAggregator                       (off-chain Python gRPC server)
    │  Collect masked inputs from surviving workers (≥ ⌈2n/3⌉)
    │  Apply the profile's configured masking/dropout path
    │  Σ masked_inputs → Σ g_i (masks cancel)
    │  Publish the checkpoint through the configured DA backend
    ▼
Rewards pallet                         (on-chain)
    │  Wait until delayed selection and every provisional/challenge audit is
    │  terminal; unresolved workers remain escrowed behind a bounded cursor
    │  Draw real creator escrow into the fl/rewar sovereign pot before
    │  recording the corresponding epoch-pool liability
    │  BaseRewardPerCommitment × commitment count × worker-local quality
    │  quality = audit pass rate × reliability × clipped
    │  round-loss-delta/leave-one-out-alignment performance factor
    │  settle_epoch_rewards_batch → one-block-delayed PendingRewards
    │  mature_rewards (bounded crank) → ClaimableRewards
    │  claim_rewards (beneficiary signature) → real pot transfer
    │  Reward slashes and epoch residue burn matching pot currency
    │  request_task_completion closes commitment admission; after 1,400
    │  blocks and aggregation+audit+reward drain, any signer may complete;
    │  undrawn escrow always returns to the stored creator
    ▼
Next epoch begins
```

The reward pot is a custody account, not an issuance source. Its free balance
must cover the sum of live epoch-pool liability plus effective pending and
claimable rewards; each `EpochRewardPool` must also exactly equal its local
`BackedEpochRewardPool`. A creator's shared named reserve must equal
`CreatorRewardEscrowTotal`, preventing sibling-task reserve confusion. The
pre-spec-34 `RewardBalances` storage prefix is retained only as a frozen,
unbacked compatibility ledger and cannot be claimed. Runtime spec 34
introduces this state model as a testnet-reset boundary; old non-zero epoch
pools fail closed rather than borrowing new backing. The FL wire protocol
remains version 3.

---

## Consensus: DPoS + FL-PoW Hybrid

Two tracks run asynchronously and synchronise at **epoch** boundaries.

### DPoS Track (block production)

- **Delegate election**: top-21 by stake weight, run each epoch via `Dpos::run_election`
- **Block authoring**: Aura slot-based (3 s/slot, round-robin among DPoS-elected delegates)
- **Finality**: GRANDPA. Session keys rotate atomically with the DPoS election, so Aura authoring keys and GRANDPA voter keys follow the elected validator set.
- **Purpose**: fast transaction ordering (task dispatch, reward settlement, governance)

> **Finality status (as implemented).** `chain/node/src/service.rs` wires
> `sc_consensus_aura` and `sc_consensus_grandpa`. Pre-finalization best-chain
> blocks can still reorg; wait for the GRANDPA-finalized head before treating
> a block as settled. Earlier drafts that describe "no finality gadget" or
> "GRANDPA future work" are superseded.

### FL-PoW Track (contribution checks and sampled audits)

- **Participants**: all registered workers
- **Cycle**: one round per epoch (~10 min = 200 DPoS blocks)
- **Claimed work**: `k` local SGD steps (adaptive, targeting 30 s/round)
- **Evidence**: VSS scalar commitment/NIZKs plus separate vector roots/openings
- **Purpose**: check the submitted scalar/vector bindings and probabilistically
  check useful work by re-executing every selected step. This is an `m`-of-`k`
  spot check, not a cryptographic proof that all claimed training ran.

### Why Hybrid?

Pure FL-PoW limits TPS to the training round frequency (~1 block/30 s).  DPoS handles
high-frequency transactions at 3 s while FL-PoW completes at its natural cadence.  The
decoupling also means a stalled training task never halts block production.

---

## Cryptographic Stack

```
Worker-selected norm telemetry (float; untrusted by consensus)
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
On-chain NIZK transcript (carried; verified off chain only since spec 40)
    │  chain/pallets/fl-pow/src/verification.rs
    ▼
Scalar commitment stored on-chain (telemetry; ADR 0047)
```

---

## Deployment

### Single-node Dev Stack (current default)

```bash
export FLCHAIN_VERSION=v0.4.0
scripts/local_testnet.sh up      # verified prebuilt node + aggregator
scripts/local_testnet.sh worker  # one worker
python scripts/deploy_task.py    # submit training task
```

The default helper downloads the manifest-selected node into the user release
cache. It never creates `target/`; a source build requires the explicit
developer setting `FLCHAIN_BUILD_FROM_SOURCE=1`.

Components started:
- Substrate node (Aura / DPoS-gated dev consensus, `--chain dev`)
- Python gRPC aggregator (`AGGREGATOR_PORT=8080`)
- Python worker (`CHAIN_BACKEND=substrate`, `CHAIN_RPC_URL=ws://localhost:9944`)

### Multi-node Testnet (Docker Compose)

```bash
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml pull
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --no-build
```

Starts:
- 1 Substrate validator node (alice, Aura authority)
- 1 gRPC aggregator
- 1 worker (configurable via `docker compose scale worker=N`)

The node-only artifact is in the tens-of-megabytes class. Worker deployments
remain larger because the worker runtime includes PyTorch, but the published
runtime images contain no Cargo registry, Rust compiler, or build cache.

For a full 21-delegate DPoS testnet, run multiple node instances with `--bob`, `--charlie`,
etc. and connect them via `--bootnodes`.  The `local_testnet.sh` script handles this for
up to 4 validators.

Source compilation is reserved for protocol and image developers and is
documented under “Developer Source Build” in the project README.

### Production launch gates

The authoritative checklist is `docs/PRODUCTION_READINESS.md`. In particular,
launch still requires an independently reviewed RSA ceremony, held-out fleet
calibration bound into genesis, target-hardware runtime weights and a real Linux
WASM build, production acceptance of the protocol-5 S3 audit-reveal controls,
dedicated keys and governance, plus multi-host WAN/finality/failure-injection
soak evidence.
Completing a single-host Compose rehearsal does not satisfy those gates.

---

## Technology Choices

| Component | Technology | Rationale |
|---|---|---|
| Blockchain | Substrate (Polkadot SDK) | Pallet modularity; WASM forkless upgrades; future parachain path |
| Consensus | Aura + GRANDPA, DPoS-elected authorities | Fast tx ordering, BFT finality; session rotation keeps consensus keys aligned with the DPoS election |
| VSS / NIZKs | Integer commitments over QR_N + Σ-protocols | Bounds and binds public scalar telemetry without trusted setup per circuit; does not prove training provenance |
| FL framework | Custom gRPC orchestration | Chain-aware round state and secure aggregation; the deprecated Flower 1.27 adapter is simulation-only and rejects production mode |
| Training | PyTorch + DeepSpeed (optional) | Industry standard; GPU + CPU fallback |
| DP | Scalar telemetry noise + declared-policy RDP projection (Opacus DP-SGD available) | Worker commits a DP-noised telemetry scalar; the Python RDP accountant tracks the declared-policy epsilon projection. That projection is a DP guarantee only when the matching mechanism actually executes. Opacus per-sample DP-SGD is available via `dp.attach_dp_to_model` but is not the default worker path. |
| Secure aggregation | Bonawitz protocol (semi-honest) | Lower-overhead confidentiality design; malicious-input validity remains a separate vector/audit concern |
| Model storage | IPFS + local fallback | Content-addressed; decentralised; fallback for dev |
| P2P networking | libp2p (Substrate built-in) | Battle-tested; supports multiple transports |
| Serialization | SCALE (on-chain) + Protobuf (FL) | SCALE for deterministic on-chain encoding; Protobuf for gRPC |
