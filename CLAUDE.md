# CLAUDE.md — FLChain: Federated Learning Blockchain Compute Network

> **Authoritative coding rules & protocol facts:** Read [`AGENTS.md`](AGENTS.md)
> first. For exact current runtime `spec_version`, `FL_PROTOCOL_VERSION`, pallet
> list, slashing rates, and production genesis flags, treat the machine-checked
> [`protocol/current-capabilities.json`](protocol/current-capabilities.json) and
> [`docs/COMPAT.md`](docs/COMPAT.md) as authoritative over prose summaries below.

## Project Overview

FLChain is a decentralized large-scale compute network in which Federated
Learning contributions — not wasteful hash computation — can earn rewards.
The chain admits commitments after structural, policy, and cryptographic checks
and uses sampled audit evidence; it does not verify every training step or prove
the provenance of every submitted update.

**What secures the chain (read this before sizing the security budget).** Chain
safety comes entirely from DPoS + Aura + GRANDPA. FL-PoW contributes NOTHING to
block security: it is a contribution-admission and sampled-audit layer that
governs reward eligibility and slashing, not a Sybil-resistance mechanism.
Rewriting history costs an attacker stake, not training compute. "FL-PoW" keeps
the name for continuity with the literature; it must not be read as proof that
all claimed work ran or as work that orders blocks.

**Target scenario**: Distributed training across heterogeneous nodes with data
normally kept at its origin. Selected T1 audits disclose bounded records to an
authorized committee; T2/T3 no-record-disclosure profiles are future work.

**Core thesis**: Compute spent to earn rewards should produce real ML value. Block
production (DPoS) is decoupled from contribution checks and sampled audits so the chain
stays fast while training stays useful — and so that a training outage degrades
rewards, never liveness.

**Cryptographic foundation**: Commitments bind the submitted update with a
salted payload root and sketch, and the claimed trajectory with a PoTT
training-transcript root. Sampled PoTT re-execution by a bonded committee is
the only evidence that training ran. Pairwise masking provides confidentiality
under its documented semi-honest/collusion assumptions. Runtime spec 44 /
FL protocol 9 removed the scalar VSS layer (integer commitments over QR_N with
range and mod NIZKs) from the production profile (ADR 0055): it only ever
bound and bounded a worker-selected norm scalar, nothing read it since spec 39,
and its proofs were not verified on chain since spec 40.

---

## Architecture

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
│  Hospitals · Banks · IoT · Enterprises (data in-situ)   │
└─────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```
flchain/
├── CLAUDE.md                          # This file — read first
├── README.md
├── Cargo.toml                         # Workspace root
│
├── chain/                             # Substrate blockchain node
│   ├── node/                          # Node binary, CLI, RPC setup
│   │   ├── src/
│   │   │   ├── main.rs
│   │   │   ├── cli.rs
│   │   │   ├── service.rs             # Service builder (Aura over DPoS-elected authorities + GRANDPA; manual-seal for dev)
│   │   │   ├── rpc.rs                 # Custom RPC endpoints
│   │   │   └── chain_spec.rs          # Genesis config (testnet / devnet)
│   │   └── Cargo.toml
│   │
│   ├── runtime/                       # WASM runtime (all pallets composed here)
│   │   ├── src/lib.rs                 # Runtime construction macro
│   │   └── Cargo.toml
│   │
│   └── pallets/                       # Custom Substrate pallets
│       ├── fl-pow/                    # FL contribution verification pallet
│       │   ├── src/
│       │   │   ├── lib.rs             # Pallet entry: storage, events, errors, calls
│       │   │   ├── types.rs           # GradientCommitment (update/transcript roots, DP policy, VRF)
│       │   │   ├── verification.rs    # Structural, policy and binding admission checks
│       │   │   ├── difficulty.rs      # Adaptive difficulty (min training steps k)
│       │   │   ├── vrf.rs             # VRF-based audit selection
│       │   │   └── tests.rs
│       │   └── Cargo.toml
│       │
│       ├── task-registry/             # Training task lifecycle management
│       │   ├── src/
│       │   │   ├── lib.rs             # Task creation, assignment, completion
│       │   │   ├── types.rs           # Task, ModelSpec, ShardAssignment
│       │   │   ├── scheduler.rs       # Shard-to-worker assignment algorithm
│       │   │   └── tests.rs
│       │   └── Cargo.toml
│       │
│       ├── rewards/                   # Token economics & reward distribution
│       │   ├── src/
│       │   │   ├── lib.rs
│       │   │   ├── contribution.rs    # ContributionWeight helper + live quality factor
│       │   │   ├── slashing.rs        # Slashing conditions & execution
│       │   │   ├── reputation.rs      # On-chain reputation scoring
│       │   │   └── tests.rs
│       │   └── Cargo.toml
│       │
│       ├── dpos/                      # DPoS delegate election & block authoring
│       │   ├── src/
│       │   │   ├── lib.rs
│       │   │   ├── election.rs        # Top-N stake-weighted delegate selection
│       │   │   ├── rotation.rs        # Round-robin slot assignment
│       │   │   └── tests.rs
│       │   └── Cargo.toml
│       │
│       ├── aggregation/               # Per-shard round state machine
│       │   ├── src/
│       │   │   ├── lib.rs             # Rounds, deadlines, leader election, epoch barrier
│       │   │   ├── types.rs           # RoundPhase, RoundState, attempt records
│       │   │   ├── binding.rs         # V2.1 coordinate-opening Merkle binding (Rust twin of sketch.py)
│       │   │   ├── alignment.rs       # Per-worker contribution signal from opened projections
│       │   │   ├── robust.rs          # Robust outlier statistic over opened coordinates
│       │   │   ├── weights.rs         # Extrinsic weight info
│       │   │   └── tests.rs
│       │   └── Cargo.toml
│       │
│       ├── compute-settlement/        # General-compute job leases, unit receipts, claims & refunds
│       ├── compute-economics/         # General-compute tier pricing & fee splits
│       └── compute-governance/        # Compute governance & ADR 0088 RewardsHalted kill-switch
│
├── fl/                                # Federated Learning engine (Python)
│   ├── pyproject.toml                 # Project config (uv / pip)
│   ├── flchain_fl/
│   │   ├── __init__.py
│   │   ├── worker.py                  # Worker daemon: train loop, gradient commit
│   │   ├── aggregator.py             # Secure aggregation server
│   │   ├── strategy.py               # Strict Flower 1.46 simulation adapter
│   │   ├── dp.py                      # Differential privacy wrapper (Opacus)
│   │   ├── secure_agg.py             # Bonawitz et al. pairwise masking protocol (semi-honest)
│   │   ├── round_commitment.py       # Round commitment bundle (DP attestation, shard, identity)
│   │   ├── gradient_quantizer.py     # float32 update → fixed-point integers (quantize_vector)
│   │   ├── chain_client.py           # Python ↔ Substrate RPC bridge
│   │   ├── model_sharding.py         # Pipeline parallelism shard manager
│   │   ├── data_loader.py            # Privacy-preserving local data loading
│   │   └── config.py                 # All hyperparameters & network config
│   │
│   ├── models/                        # Model definitions for training tasks
│   │   ├── __init__.py
│   │   ├── gpt_7b.py                 # GPT-style 7B architecture (reference)
│   │   └── registry.py               # Model registry (hash ↔ architecture mapping)
│   │
│   └── tests/
│       ├── test_worker.py
│       ├── test_aggregator.py
│       ├── test_secure_agg.py
│       ├── test_gradient_quantizer.py
│       └── test_strategy.py
│
├── privacy/                           # Privacy computation library (Rust + Python bindings)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── secure_agg/
│   │   │   ├── mod.rs
│   │   │   ├── masking.rs             # Pairwise DH masking (semi-honest confidentiality model)
│   │   │   ├── threshold.rs           # t-of-n secret sharing for dropout resilience
│   │   │   └── protocol.rs            # Bonawitz protocol; input-integrity controls are separate
│   │   └── dp/
│   │       ├── mod.rs
│   │       ├── noise.rs               # Calibrated Gaussian noise generation
│   │       └── accountant.rs          # RDP (Rényi DP) privacy budget tracker
│   │
│   ├── python/                        # PyO3 bindings
│   │   ├── src/lib.rs
│   │   └── Cargo.toml
│   └── tests/
│
├── proto/                             # Protobuf / gRPC service definitions
│   ├── flchain.proto                  # Core message types
│   ├── worker.proto                   # Worker ↔ Aggregator communication
│   ├── chain.proto                    # Chain ↔ FL bridge messages
│   └── task.proto                     # Task submission & status
│
├── scripts/                           # DevOps & tooling
│   ├── local_testnet.sh               # Spin up N-node local testnet (Docker Compose)
│   ├── run_worker.sh                  # Launch FL worker connected to testnet
│   ├── deploy_task.py                 # Submit a training task via RPC
│   ├── monitor.py                     # Live dashboard (Prometheus query + print)
│   └── benchmark.py                   # Throughput & latency benchmarks
│
├── docker/
│   ├── Dockerfile.node                # Substrate node image
│   ├── Dockerfile.worker              # FL worker image (CUDA-enabled)
│   ├── Dockerfile.aggregator          # Aggregator image
│   └── docker-compose.yml             # Full local testnet: 4 validators + 10 workers + 1 aggregator
│
├── docs/
│   ├── whitepaper/                    # LaTeX whitepaper (Overleaf-compatible)
│   │   ├── main.tex
│   │   ├── sections/
│   │   └── references.bib
│   ├── ARCHITECTURE.md                # Detailed architecture deep-dive
│   ├── CONSENSUS.md                   # FL-PoW + DPoS protocol formal spec
│   ├── PRIVACY.md                     # Privacy guarantees & threat model
│   └── TOKENOMICS.md                  # Token economics model
│
└── simulation/                        # Python simulation for protocol validation
    ├── sim_consensus.py               # Simulate FL-PoW round completion times
    ├── sim_incentives.py              # Game-theoretic equilibrium analysis
    ├── sim_convergence.py             # Model convergence under Byzantine workers
    ├── sim_privacy_budget.py          # Epsilon accumulation over training rounds
    └── notebooks/
        └── analysis.ipynb             # Visualization & parameter sweeps
```

---

## Consensus Protocol: FL-PoW + DPoS Hybrid

### Dual-Track Design

Block consensus and FL contribution verification run asynchronously and meet
through on-chain state transitions:

| Property | Block Consensus | FL Verification |
|---|---|---|
| Purpose | Block production, tx ordering | Contribution admission and sampled audit |
| Cycle time | ~3 seconds (block) | ~30 seconds (training round) |
| Participants | 21 elected delegates | All registered workers |
| Finality | GRANDPA (voter set rotated per session from the DPoS election via pallet-session) | Per-epoch aggregation |
| Output | Authored block | Admitted commitment (structural, policy and binding checks) |

### Epoch Lifecycle

```
Epoch N (10 minutes)
├── [DPoS] Delegate election (stake-weighted top-21)
├── [DPoS] Round-robin block production (3s interval, ~200 blocks/epoch)
├── [FL-PoW] Task scheduler assigns model shards to workers
├── [FL-PoW] Workers claim k local SGD steps and prepare commitments/evidence
├── [FL-PoW] Workers submit gradient commitments (update root + transcript root + DP policy)
├── [FL-PoW] On-chain admission: structural, policy and binding checks (no VSS since spec 44)
├── [FL-PoW] Probabilistic audit: 25% selected; every chosen PoTT step re-executed
├── [FL-PoW] Protocol-admitted commitments recorded in DPoS blocks
├── [Aggregation] Secure aggregation of admitted masked updates
├── [Aggregation] Global model checkpoint updated
├── [Rewards] Per-commitment payout scaled by a worker-local quality factor
└── Epoch N+1 begins (new delegate set, updated difficulty)
```

### Key Constants

```rust
// chain/runtime/src/lib.rs — parameter_types! and pallet Config values.
// (The fl-pow pallet exposes these as Config items; the runtime fixes the
// values below.)

// === Consensus parameters ===
pub const SessionPeriod: u64 = 200;                 // One chain epoch: ~10 min at 3s blocks
type BlockTimeMs = ConstU64<3_000>;                 // 3 second block time
type MaxActiveDelegates = ConstU32<21>;             // Active DPoS delegates
type MinTrainSteps = ConstU32<50>;                  // Minimum k (adaptive)
type MaxTrainSteps = ConstU32<500>;                 // Upper bound for k
pub const AuditProbability: Perbill = Perbill::from_percent(25);
                                                  // 25% (raised in S8: P2b made
                                                  // an audit cost ~0.6% of a round)
type AuditedStepsPerRound = ConstU32<AUDITED_STEPS_PER_ROUND>; // = 5 (includes 3-step rollout window).
// The real T1 leak is `AuditedStepsPerRound * batch_size` records per
// audited round (capped by `pott.MAX_AUDIT_RECORDS_PER_ROUND = 256`); check 4
// re-executes a step and needs the WHOLE batch that produced it, so it cannot
// be sampled down. See docs/PRIVACY.md.
// The legacy `AUDIT_SAMPLE_SIZE = 64` figure never existed in code.
// The audit re-executes `AuditedStepsPerRound` steps of the worker's
// committed transcript and compares the recomputed parameter state under an
// L-inf tolerance ε (see fl/flchain_fl/transcript_audit.py); the legacy
// `COSINE_SIM_THRESHOLD = 0.95` figure never existed in code either.
type AuditFailureSlashBps = ConstU16<1_000>;        // 10% audit-failure slash
type MinWorkersPerShard = ConstU32<3>;              // Same-shard cohort floor
// `MAX_GRADIENT_NORM` (default 10.0) is a worker/verifier env var
// (fl/flchain_fl/worker.py, scripts/verifier_loop.py), not a chain constant.

// === VSS parameters: removed in spec 44 (ADR 0055) ===
// RSA_MODULUS_BITS, SECURITY_SLACK_BITS, P_min and L are gone. TrainingTask
// still carries `crt_primes` as a legacy field that only fixes the shard
// count; the task's `params_id` is an opaque non-zero tag.

// === PoTT parameters (P2a, docs/FLPOW_SECURITY.md S1) ===
// `TrainingTranscriptMetaData.scale_log2` — fixed-point exponent every
// transcript state hash uses. Default 16 (`pott.DEFAULT_SCALE_LOG2`),
// accepted range [8, 40]. CONSENSUS-RELEVANT and load-bearing for P2b:
// perturbations below 2^-scale_log2 are invisible to a state hash, so the
// audit tolerance ε can never be set below one quantization unit.
// Quantization is `int(round(x * 2^s))` — IEEE-754 round-half-to-even — so a
// Rust twin must NOT use `f64::round()` (half-away-from-zero).
//
// `FlPow::RequireTranscript` — genesis flag, default false for rollout.
// Production genesis MUST set it true (`scripts/check_prod_spec.py` asserts
// this): a chain that accepts commitments without a transcript binding has
// no compute-integrity guarantee at all.
```

### Gradient Commitment Structure

Spec 44 (ADR 0055) removed the VSS integer commitment, its range and mod
proofs and the on-chain `gradient_norm_quantized` scalar. The commitment now
binds the update and the training transcript, not a norm. Abridged from
`chain/pallets/fl-pow/src/types.rs`:

```rust
pub struct GradientCommitmentData<AccountId> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub shard_index: u16,
    pub epoch: u32,
    pub num_samples: u32,                 // Worker-declared, bounded; not proof of use
    pub num_steps: u32,                   // Worker-declared; must equal transcript leaves
    pub dp_sigma_quantized: u64,          // Declared DP sigma, billed against the DP budget
    pub dp_noise_commitment: [u8; 32],    // H(seed || sigma || policy); not execution proof
    pub vrf_output: VrfOutputData,        // Delayed audit selection
    pub submitted_at: u64,
    pub model_hash: ModelHash,            // Must match the task's model
    pub verification_profile: VerificationProfile,
    pub update_root: [u8; 32],            // Salted Merkle root over the quantized update
    pub masked_payload_hash: [u8; 32],
    pub params_id: [u8; 32],              // Opaque task tag == SketchConfig::params_id
    pub vector_meta: Option<VectorCommitmentMetaData>,
    pub dp_policy: Option<DpPolicyData>,
    pub transcript_meta: Option<TrainingTranscriptMetaData>, // PoTT binding
}
```

### FL-PoW Admission

`verification.rs::verify_commitment` runs structural and policy checks only:
model hash, epoch, step and sample bounds, DP attestation and sigma bounds,
DP policy, shard index, a registered worker with a valid VRF proof, and the
PoTT transcript binding (`num_leaves == num_steps`, non-zero roots, and
`RequireTranscript` on production genesis). Audit selection happens later from
the verified VRF pre-output plus post-submission entropy.
`scripts/check_protocol_manifest.py` fails if `VSS_IN_COMMITMENT` is set or the
retired VSS fields return to the commitment.

### Adaptive Difficulty

```rust
// chain/pallets/fl-pow/src/difficulty.rs

/// Adjusts minimum training steps (k) to target ~30s per FL-PoW round.
/// Similar to Bitcoin's difficulty adjustment but for compute tasks.
pub fn adjust_difficulty(
    current_k: u32,
    actual_round_time_ms: u64,
    target_round_time_ms: u64,  // 30_000
) -> u32 {
    // target/actual, NOT actual/target: rounds FASTER than target mean the
    // network has spare capacity, so k goes UP (more useful work per round).
    // (Matches chain/pallets/fl-pow/src/difficulty.rs.)
    let ratio = target_round_time_ms as f64 / actual_round_time_ms as f64;

    // Clamp adjustment to ±25% per epoch to prevent oscillation
    let clamped_ratio = ratio.clamp(0.75, 1.25);
    let new_k = (current_k as f64 * clamped_ratio) as u32;

    new_k.clamp(MIN_TRAIN_STEPS, MAX_TRAIN_STEPS)
}
```

---

## Privacy Computation Stack

### Three-Layer Defense

Spec 44 / protocol 9 removed the scalar VSS layer (ADR 0055). The DP budget and
`gradient_quantizer.quantize_vector` stay; the DP helpers live in
`fl/flchain_fl/dp.py`.

```
Layer 1: Optional Differential Privacy profile (conditional protection)
   └── Opacus can provide per-sample clipping + Gaussian DP-SGD when wired in
   └── Default worker noises only public scalar telemetry, not the update vector
   └── Declared-policy RDP budget does not prove the mechanism executed

Layer 2: Secure Aggregation (protects individual gradient vectors)
   └── Pairwise Diffie-Hellman key exchange per epoch
   └── Additive secret sharing: worker_i sends g_i + mask_i
   └── Masks cancel on summation: Σ mask_i = 0
   └── t-of-n threshold: tolerates up to 1/3 dropout
   └── Semi-honest confidentiality assumption; input validity is separate
       (payload roots, sampled openings, robust filtering)

Layer 3: Probabilistic Audit (sampled computation evidence)
   └── VRF-based random selection (25% of submissions)         [implemented]
   └── DP policy/seed reveal verified against a pre-commitment [implemented]
   └── Sampled, bonded audit committee + commit-reveal votes   [implemented: P1]
   └── Dataset pre-commitment (S2: commit_task_dataset)        [implemented: P2a]
   └── Training-transcript commitment (S1: PoTT hash chain)    [implemented: P2a]
   └── Beacon-selected step indices (AuditBeacons)             [implemented: P2b]
   └── Off-chain re-execution of selected steps                [implemented: P2b]
   └── Tolerance comparison on the recomputed state            [implemented: P2b]
   └── Cohort-relative norm anomaly detection                  [retired in spec 39]
   └── Leave-one-out per-worker contribution signal            [implemented: S5]
   └── Robust outlier statistic on the opened projection       [implemented: S6a]
   └── Verdict fraud proofs (challenge_audit_verdict)          [implemented: S3.3]
   └── Economic safety condition enforced at task creation     [implemented: S8]
   └── Slashing for audit failures                             [implemented]
   └── S6b whole-cohort evidence gate (fail-closed in prod)    [implemented: S6b]
   └── TEE tier for silos that permit no leak                  [DEFERRED: P6]

   ** Sampled PoTT re-execution provides probabilistic evidence of training; it
   is not a proof of the entire run. Four bounds on that, all documented in
   docs/FLPOW_SECURITY.md §0:

   1. Detection is a SPOT CHECK, not a proof: skipping j/k steps evades all
      m probes with probability ((k-j)/k)^m.
   2. ε is calibrated IN-PROCESS only (0 false positives on one machine).
      That proves the encode/restore path is exact, not the fleet spread.
      Run scripts/calibrate_audit_epsilon.py across heterogeneous hardware
      before production.
   3. S6a+S6b enforces a fail-closed whole-cohort evidence gate in production
      (rather than silently excluding individual flagged workers in-place);
      see docs/FLPOW_SECURITY.md for exact exclusion/abort semantics.
   4. S8's economics rest on a creator-declared C_round and a conventional
      lambda = 3, neither derived from a measured attacker model. **
```

### Trust Model

| Party | Sees | Trust assumption |
|---|---|---|
| Worker | Own data, own gradient | Potentially malicious; checked by admission, payload bindings and sampled audits |
| Aggregator | Sum of masked gradients only | Semi-honest confidentiality assumption; input validity is separate |
| Blockchain | Commitments, roots, audit votes | Trustless for the structural, policy and binding checks it runs |
| Other workers | Nothing about peer data | No trust required |

### Round Commitment (Python Worker Side)

`fl/flchain_fl/round_commitment.py::build_commitment_bundle` validates the DP
declaration and returns a `CommitmentBundle`: the DP noise commitment, the
quantized sigma the chain bills, the optional DP policy, the shard index and
the SCALE-encoded worker identity the aggregator binds to. Its
`quantized_norm` is worker-selected telemetry that never reaches the chain.

### Gradient Quantization

`fl/flchain_fl/gradient_quantizer.py::quantize_vector(values, scale=1 << 16,
clip_norm=None)` optionally L2-clips, then rounds each coordinate to a signed
128-bit fixed-point integer, deterministically so an auditor re-quantizing the
same delta gets identical integers. The salted payload root is computed over
these integers.

### Secure Aggregation Protocol (Semi-Honest Confidentiality Model)

```python
# fl/flchain_fl/secure_agg.py (conceptual overview; production uses protocol-6 dual-secret threshold unmasking)

"""
Bonawitz et al. (Google, CCS 2017) secure aggregation protocol,
adapted for blockchain-aware FL with dual-secret (PAIRWISE_MASK_KEY +
SELF_MASK_SEED) threshold dropout recovery.

The masking protocol provides confidentiality under its documented semi-honest
and collusion assumptions. It does not validate the masked model-update vector.
Vector payload roots/openings, robust filtering, dropout handling, abort behavior, and
sampled PoTT evidence are separate controls and remain necessary.

Protocol phases per epoch:
  Phase 0: Advertise — workers register for this epoch
  Phase 1: ShareKeys — pairwise DH key exchange (Curve25519) + dual-secret Shamir envelopes
  Phase 2: MaskedInput — each worker sends g_i + PRG(b_i) + Σ_j PRG(shared_key_ij)
  Phase 3: Unmasking — surviving workers reveal threshold shares for dropped peers / survivor self-masks
  Phase 4: Aggregate — aggregator reconstructs Σ g_i (masks cancel)

Dropout tolerance: works as long as ≥ t out of n workers survive
through Phase 2. We set t = ceil(2n/3).
"""

from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey
)

@dataclass
class SecureAggConfig:
    min_workers: int = 3           # Matches MinWorkersPerShard = 3
    dropout_threshold: float = 0.67  # t/n ratio
    key_exchange_timeout_s: int = 30
    masked_input_timeout_s: int = 60
    unmask_timeout_s: int = 30

class SecureAggregationServer:
    """Runs on the aggregator node. Orchestrates the 4-phase protocol."""

    def __init__(self, config: SecureAggConfig):
        self.config = config
        self.phase = 0
        self.registered_workers = {}
        self.public_keys = {}
        self.masked_inputs = {}
        self.unmasked_seeds = {}

    async def run_epoch(self, epoch_id: int) -> AggregatedGradient:
        # Phase 0
        workers = await self.collect_registrations(timeout=10)
        n = len(workers)
        t = math.ceil(n * self.config.dropout_threshold)

        # Phase 1: Key exchange
        public_keys = await self.collect_public_keys(workers, timeout=30)

        # Phase 2: Masked inputs
        # Each worker computes: masked_g_i = g_i + Σ_{j>i} PRG(DH(sk_i, pk_j))
        #                                       - Σ_{j<i} PRG(DH(sk_i, pk_j))
        masked = await self.collect_masked_inputs(workers, timeout=60)
        survivors = set(masked.keys())
        assert len(survivors) >= t, f"Only {len(survivors)}/{t} survived"

        # Phase 3: Unmask dropped workers
        dropped = set(workers) - survivors
        if dropped:
            seeds = await self.collect_unmask_shares(survivors, dropped, timeout=30)
            # Reconstruct masks for dropped workers and cancel them
            self.cancel_dropped_masks(seeds, dropped)

        # Phase 4: Sum all masked inputs → masks cancel → get Σ g_i
        aggregate = self.sum_masked_inputs(masked)
        return aggregate / len(survivors)
```

### Differential Privacy Configuration

```python
# fl/flchain_fl/dp.py

"""
DP-SGD wrapper using Opacus.
Per-sample gradient clipping + Gaussian noise.
RDP accountant for tight privacy budget tracking.
"""

from opacus import PrivacyEngine
from opacus.accountants import RDPAccountant

@dataclass
class DPConfig:
    max_grad_norm: float = 1.0           # Per-sample clipping bound C
    noise_multiplier: float = 1.1        # σ (noise_multiplier * C = noise std)
    target_epsilon: float = 8.0          # Total privacy budget
    target_delta: float = 1e-5           # Delta parameter
    accountant_type: str = "rdp"         # RDP gives tighter bounds than basic composition

def attach_dp_to_model(model, optimizer, data_loader, config: DPConfig):
    """Wrap model + optimizer with Opacus DP-SGD."""
    privacy_engine = PrivacyEngine(accountant=config.accountant_type)
    model, optimizer, data_loader = privacy_engine.make_private_with_epsilon(
        module=model,
        optimizer=optimizer,
        data_loader=data_loader,
        epochs=1,  # per-epoch; cumulative tracking across epochs
        target_epsilon=config.target_epsilon,
        target_delta=config.target_delta,
        max_grad_norm=config.max_grad_norm,
    )
    return model, optimizer, data_loader, privacy_engine
```

---

## FL Training Engine

### Worker Daemon

```python
# fl/flchain_fl/worker.py

"""
Worker daemon lifecycle:
  1. Register with chain (stake CMP tokens)
  2. Receive shard assignment for current epoch
  3. Pull model shard weights from IPFS
  4. Train on local data for k steps (DP-SGD only in an explicitly wrapped profile)
  5. Quantize the update and build its salted payload root and PoTT transcript root
  6. Build the round commitment bundle (DP attestation, shard, identity)
  7. Submit the gradient commitment to chain
  8. Apply secure aggregation mask (confidentiality; input checks are separate)
  9. Wait for epoch completion, receive rewards
"""

class FLWorker:
    def __init__(self, config: WorkerConfig):
        self.chain_client = ChainClient(config.chain_rpc_url)
        self.model_shard = None
        self.dp_engine = None

    async def run_epoch(self, epoch_id: int):
        # 1. Get assignment
        assignment = await self.chain_client.get_shard_assignment(
            self.account_id, epoch_id
        )

        # 2. Load model shard
        self.model_shard = await self.load_shard_from_ipfs(
            assignment.model_cid, assignment.shard_index
        )

        # 3. Train with DP
        gradient, dp_metadata = self.train_local(
            model=self.model_shard,
            data_loader=self.local_data,
            num_steps=assignment.min_steps,
        )

        # 4. Build the round bundle: DP attestation, shard, identity
        bundle = build_commitment_bundle(
            quantized_norm=self.quantizer.quantize_norm(torch.norm(gradient).item()),
            shard_index=assignment.shard_index,
            dp_noise_seed=dp_metadata.noise_seed,
            dp_sigma=dp_metadata.sigma,
        )

        # 5. Build the commitment: update root, transcript root, DP policy
        commitment = self.build_commitment(bundle, gradient, transcript)

        # 6. Submit to chain (structural, policy and binding checks)
        await self.chain_client.submit_commitment(commitment)

        # 7. Participate in secure aggregation (confidentiality model only)
        await self.secure_agg_client.submit_masked_gradient(
            epoch_id, gradient
        )
```

### Model Sharding for Large Models

```python
# fl/flchain_fl/model_sharding.py

"""
Pipeline parallelism for FL:
- 7B model → 4 shards (~1.75B params each)
- 70B model → 8 shards (~8.75B params each)

Each worker trains 1-2 shards. Aggregation is per-shard.
Workers within a shard group exchange activations via gRPC.
"""

@dataclass
class ShardConfig:
    total_params: int                    # e.g. 7_000_000_000
    num_shards: int                      # e.g. 4
    layers_per_shard: list[tuple[int, int]]  # [(start_layer, end_layer), ...]
    activation_checkpointing: bool = True
    micro_batch_size: int = 4

def create_shard_assignments(
    task: TrainingTask,
    available_workers: list[WorkerInfo],
) -> dict[int, ShardAssignment]:
    """
    Assign workers to shards based on:
    - GPU memory capacity (larger shards → more VRAM)
    - Network bandwidth (same-shard workers should be geographically close)
    - Reputation score (higher rep → more critical shards)
    """
    shards = partition_model(task.model_spec, task.shard_config)
    assignments = {}

    # Sort workers by capability
    ranked = sorted(available_workers, key=lambda w: (
        w.gpu_memory_gb, w.reputation_score
    ), reverse=True)

    for shard_idx, shard in enumerate(shards):
        # Assign top-k workers per shard for redundancy
        shard_workers = ranked[
            shard_idx * task.workers_per_shard:
            (shard_idx + 1) * task.workers_per_shard
        ]
        for worker in shard_workers:
            assignments[worker.id] = ShardAssignment(
                shard_index=shard_idx,
                layer_range=shard.layer_range,
                model_cid=shard.ipfs_cid,
                min_steps=task.current_k,
            )

    return assignments
```

### Legacy / simulation Flower Strategy

```python
# fl/flchain_fl/strategy.py

"""
FedAvgChain is a deprecated Flower 1.46 compatibility facade for simulations.
It is not an alternate production aggregation or chain-verification path.
"""

from flwr.common import ndarrays_to_parameters, parameters_to_ndarrays
from flwr.server.strategy import FedAvg

class FedAvgChain(FedAvg):
    def __init__(self, *, initial_parameters, parameter_names,
                 model_version_root, deployment_mode="local", **kwargs):
        # Production is rejected. A normal FitRes lacks the salts/openings
        # needed to reproduce the protocol-6 V2 update_root.
        ...

    def aggregate_fit(self, server_round, results, failures):
        # Read only fit_res.parameters. Validate every tensor position against
        # the server-owned count/name/shape/dtype/vector-length schema and
        # require the current model/schema roots echoed in scalar metrics.
        accepted = []
        for client_proxy, fit_res in results:
            arrays = parameters_to_ndarrays(fit_res.parameters)
            accepted.append(strict_validate(arrays))

        # Uniform by default, or an explicit server-owned client weight map.
        # Worker loss and num_examples do not control model weights.
        aggregated = strict_weighted_average(accepted, server_weights)
        return ndarrays_to_parameters(aggregated), metrics
```

The constructor requires `initial_parameters`, ordered `parameter_names`, and
a matching `model_version_root`; these freeze one positional model schema.
Clients receive the current model/schema roots in fit config and must echo them
in `FitRes.metrics` to prevent accidental stale-round mixing. Those roots are
simulation consistency guards, not the salted V2 chain commitment. The adapter
rejects legacy `chain_client`, task/epoch/shard/account mapping, `verified`,
`update_root`, `commitment_ref`, and metric-carried `model_update` interfaces.
Install the exact supported line with `flchain-fl[flower]` (`flwr>=1.46,<1.47`).
Without that optional extra the module remains importable, while construction
fails with an explicit installation error. Production always uses
`AggregatorGrpcServer`.

---

## Token Economics

### Token Types

| Token | Symbol | Transferable | Purpose |
|---|---|---|---|
| Compute Token | $CMP | Design target | Current task escrow/rewards use native balances |
| Reputation Score | REP | No | Current on-chain settlement quality and penalty score |
| Governance Token | $GOV | Future | Separate governance asset/voting remains a design target |

### Current Reward Formula

```
R_i = min(pool_remaining,
          BaseRewardPerCommitment × admitted_commitments_i × quality_i / 10_000)
```

`quality_i` is a worker-local, batch-size-independent factor derived from audit
pass rate, task-registry reliability, and a clipped performance signal combining
the committee-median round loss delta with that worker's leave-one-out update
alignment. Stake is not an additive payout term. The `ContributionWeight`
permutation helper in `rewards/contribution.rs` computes marginals over a
concave resource/quality utility, but current settlement does not use those
normalized weights. A true model-update Shapley reward based on held-out
coalition validation remains future work.

### Slashing Conditions

The executable `SlashReason` variants and fractions live in
`chain/pallets/rewards/src/slashing.rs`. Runtime spec 39 does not slash on the
worker-selected norm or emit the legacy `StatisticalAnomaly` path. Failed
committee audits and defined aggregation faults can slash; inconclusive audit
evidence withholds the affected contribution without converting missing or
malformed verifier input into worker guilt.

---

## Tech Stack Summary

| Component | Technology | Language |
|---|---|---|
| Blockchain framework | Substrate (Polkadot SDK) | Rust |
| Consensus | Aura slots over DPoS-elected authorities + GRANDPA finality (voter set rotated per session from the DPoS election) | Rust |
| Update commitments | Salted Merkle payload root + sketch, PoTT transcript root (SHA-256 / blake2) | Rust + Python |
| Gradient quantization | Fixed-point integer encoding (`quantize_vector`, scale 2^16) | Python |
| FL framework | Native worker/aggregator path; Flower 1.46 adapter is simulation-only and production-disabled | Python |
| Training | PyTorch (`torch==2.13.0+cpu` reference CPU / `torch==2.10.0+cu128` reference CUDA) | Python |
| Differential privacy | Optional Opacus DP-SGD; scalar-policy attestation by default | Python |
| Secure aggregation | Bonawitz protocol v6 dual-secret threshold unmasking (semi-honest confidentiality model) | Python + Rust |
| Model / reveal storage | IPFS (checkpoints), S3 / GCS (audit reveals) | Python |
| P2P networking | libp2p (Substrate built-in) | Rust |
| Gradient transport | gRPC (`grpcio` / `tonic`) | Rust + Python |
| Serialization | Protobuf + SCALE (Substrate native) | Cross-language |
| Monitoring | Prometheus + Grafana (optional profile) | — |
| Container | Docker + Docker Compose | — |

---

## Development Phases

### Phase 1: Foundation (Weeks 1–3)

**Goal**: Minimal chain + single-worker FL loop, no privacy.

- [ ] Scaffold Substrate node with custom runtime
- [ ] Implement `fl-pow` pallet: `GradientCommitment` storage, `submit_commitment` extrinsic, basic structural verification (no ZK yet)
- [ ] Implement `task-registry` pallet: task creation, shard assignment (round-robin)
- [ ] Implement `dpos` pallet: delegate election, round-robin block authoring
- [ ] Python FL worker: training loop with PyTorch, submit commitment via RPC
- [ ] Python aggregator: simple FedAvg (no secure aggregation yet)
- [ ] Docker Compose: 4 validator nodes + 1 worker + 1 aggregator
- [ ] End-to-end test: submit task → worker trains → gradient recorded on chain

### Phase 2: Privacy (Weeks 4–6)

**Goal**: Privacy stack integrated. (A scalar VSS layer was built here and
later removed in spec 44 / protocol 9, ADR 0055.)

- [ ] Implement `fl/flchain_fl/gradient_quantizer.py`: float → fixed-point integer quantization
- [ ] Integrate Opacus DP-SGD into worker training loop
- [x] Implement Bonawitz secure aggregation under an explicit semi-honest model; input validity is a separate control
- [ ] RDP accountant: track cumulative epsilon across epochs
- [ ] Privacy integration tests: aggregator cannot reconstruct individual gradients

### Phase 3: Incentives & Scale (Weeks 7–9)

**Goal**: Token economics live, multi-worker testnet.

- [x] Implement `rewards` pallet: per-commitment payout, worker-local quality factor, and slashing
- [ ] Evaluate a validation-set-backed model-update Shapley design before calling rewards "Shapley-weighted"
- [ ] Reputation system: on-chain score updated per epoch
- [ ] Adaptive difficulty adjustment for training steps k
- [ ] VRF-based probabilistic audit system
- [ ] Scale testnet to 10+ workers across multiple machines
- [ ] Model sharding: pipeline parallelism for 7B model across 4 shards
- [ ] Benchmark: throughput, convergence rate, privacy budget consumption

### Phase 4: Hardening (Weeks 10–12)

**Goal**: Production-ready testnet.

- [ ] Byzantine fault tolerance testing: inject malicious gradients, verify slashing
- [ ] Dropout resilience: test secure aggregation with 30% worker churn
- [ ] IPFS integration for checkpoint persistence
- [ ] Monitoring dashboard: Prometheus + Grafana for chain metrics, W&B for training
- [ ] Comprehensive test suite: unit + integration + property-based tests
- [ ] Documentation: whitepaper draft, architecture docs, API reference

---

## Build & Run

### Prerequisites

The ordinary setup path uses the v0.5.0 release (its freeze target is the
runtime spec / FL protocol recorded in `protocol/current-capabilities.json`
on the tag commit — see `docs/RELEASE.md` for the release posture; not
published until its tag is cut). Node-only setup verifies
the exact Release `SHA256SUMS` entry without requiring Python; Python roles also
validate `release-manifest.json` and runtime/protocol compatibility. It does not
invoke Cargo or `maturin` and does not create `target/`:

```bash
export FLCHAIN_VERSION=v0.5.0
bash scripts/setup.sh          # or: bash scripts/setup.sh doctor

# Docker is optional for the containerised path.
docker compose version  # >= 2.20
```

The standalone node binary is in the tens-of-megabytes class. The worker image
is much larger because it includes PyTorch, but published runtime images contain
no Rust compiler, Cargo registry, or build cache.

### Quick Start

```bash
# 1. Node-only operators download just the verified binary.
export FLCHAIN_VERSION=v0.5.0
bash scripts/setup.sh
bash scripts/local_testnet.sh node

# 2. For an all-in-one local FL test, install the worker superset once.
FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1 bash scripts/setup.sh --role worker
bash scripts/local_testnet.sh up

# 3. Launch a worker (runs training rounds against the local node).
bash scripts/local_testnet.sh worker worker-0

# 4. Run a single-round smoke test (node + aggregator + one worker).
bash scripts/local_testnet.sh smoke

# 5. Monitor status.
bash scripts/local_testnet.sh status

# Or consume the fixed images without building locally.
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml pull
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --no-build
open http://localhost:3000  # Grafana dashboard (if monitoring stack added)
```

### Developer Source Build (Explicit Opt-In)

Local Rust/Substrate builds can consume many gigabytes. Use them only for
protocol or image development:

```bash
export FLCHAIN_BUILD_FROM_SOURCE=1
bash scripts/setup.sh              # installs Rust and builds privacy bindings
bash scripts/local_testnet.sh up   # builds the node into target/

# Developer-only container image build.
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.build.yml up -d --build
```

### Testing

Testing is a developer workflow and assumes the explicit
`FLCHAIN_BUILD_FROM_SOURCE=1` environment described above.

```bash
# Rust unit tests (all pallets + privacy crate)
cargo test --workspace

# Python tests (requires flchain_privacy wheel installed — see Prerequisites)
cd fl && pytest tests/ -v

# Integration tests (requires running testnet)
cd scripts && python benchmark.py --mode integration

# Privacy stack tests specifically
cd fl && pytest tests/test_dh_secure_agg.py tests/test_byzantine.py \
              tests/test_dropout.py -v
```

---

## Coding Conventions

### Rust (chain/ and privacy/)
- Edition 2021; avoid `unsafe` in pallet logic
- All public types derive `Encode, Decode, Clone, TypeInfo, MaxEncodedLen`
- Pallet errors as enum variants in `Error<T>`
- Events for every state transition
- Weight annotations on all extrinsics (`#[pallet::weight(...)]`)
- Tests in each pallet's `tests.rs` using `sp_io::TestExternalities`
- Cryptographic hashing: `sha2` crate (SHA-256) and blake2 as the binding specs require

### Python (fl/)
- Python 3.11+, type hints everywhere
- `dataclass` or `pydantic.BaseModel` for config objects
- `async/await` for all I/O (chain RPC, network, IPFS)
- `pytest` + `pytest-asyncio` for tests
- `ruff` for linting, `black` for formatting
- Logging via `structlog` (JSON structured logs)

### Proto (proto/)
- proto3 syntax
- Package namespace: `flchain.v1`
- Generates Rust (tonic) + Python (grpcio) stubs

### Git
- Conventional commits: `feat(fl-pow):`, `fix(worker):`, `docs:`, `test:`
- Branch naming: `feat/fl-pow-verification`, `fix/secure-agg-dropout`
- PR template: description, testing steps, breaking changes

---

## Key Design Decisions & Rationale

1. **Substrate over Cosmos SDK**: Pallets allow modular FL verification without rewriting the Aura/GRANDPA consensus layer. WASM runtime enables forkless upgrades critical for a research chain. Future Polkadot parachain option.

2. **Custom gRPC orchestration for the production path**: The secure-aggregation round state and chain bindings use the repository's gRPC services. `FedAvgChain` is a legacy/simulation integration and must not be treated as the production trust boundary.

3. **No proof system in the production commitment** (ADR 0055): an earlier
   scalar VSS layer (integer commitments over QR_N with Σ-protocol range and
   mod proofs) bound only a worker-selected norm, cost ~2–4 KB per commitment,
   needed an RSA ceremony, and could not be verified within the block budget
   (ADR 0047). Spec 44 / protocol 9 removed it. Update integrity comes from
   payload roots and sampled openings; training evidence comes from PoTT.

4. **Bonawitz Secure Aggregation (semi-honest confidentiality model)**: Pairwise masking hides individual updates under the documented non-collusion and threshold assumptions. Masking does not make vectors well formed, so payload-root binding, sampled opened-coordinate checks, robust filtering and abort handling remain necessary. The protocol has O(n²) key exchange and O(n) masked-input traffic.

5. **DPoS + FL-PoW hybrid over pure FL-PoW**: DPoS handles high-frequency transactions (task dispatch, reward settlement) at 3s blocks while FL-PoW handles contribution commitments and sampled audits at training cadence. FL-PoW does not secure fork choice or prove every step.

6. **Pipeline parallelism as an experimental large-model direction**: 7B+ models do not fit on a single commodity GPU, but the current production-claimed T1 profile is horizontal adapter FL. Cross-node activation/model-parallel profiles remain experimental and carry a different privacy boundary.

7. **Probabilistic audit over full re-execution**: Full re-execution of every gradient is O(n × training_cost) — infeasible. Sampling plus slashing aims to deter cheating while keeping verification cost at O(P_audit · n); negative expected value remains conditional on the documented detection, bond, collusion, and attack-gain assumptions.

   **As implemented**: an audit re-executes `AuditedStepsPerRound` (5) of
   the worker's `k` committed transcript steps — ~1.0% of the round at
   k=500 (including a 3-step continuous rollout window). That is what let
   `AUDIT_PROBABILITY` rise 5% → 25%, which in turn cuts the bond the S8
   safety condition demands by 5× for identical deterrence. The inequality
   `P_audit · f_slash · Bond > λ · C_round` is now enforced at task creation
   and asserted on production genesis; see docs/TOKENOMICS.md for the worked
   numbers and the assumptions it rests on.

---

## Appendix A: References

1. K. Bonawitz et al. "Practical Secure Aggregation for Privacy-Preserving Machine Learning." CCS '17.
2. M. Abadi et al. "Deep Learning with Differential Privacy." CCS '16.
3. I. Mironov. "Rényi Differential Privacy." CSF '17.

The retired VSS design history (ADR 0041, 0047, 0055) is in `docs/adr/`.
