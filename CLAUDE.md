# CLAUDE.md — FLChain: Federated Learning Blockchain Compute Network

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

**Cryptographic foundation**: The verification layer uses a Verifiable Secret Sharing (VSS) construction over rings, based on Integer Commitments over Groups of Unknown Order and adapted from *"A Proof System for Rings"* (Chen, Guo, Liu — NYU Shanghai Capstone, Fall 2025, supervised by Mingyuan Wang). In the deployed protocol the VSS proof binds and bounds one worker-selected scalar; it does not prove that training produced that scalar or validate the masked update vector. Payload commitments, sampled PoTT re-execution and robust aggregation remain separate controls. Pairwise masking provides confidentiality under its documented semi-honest/collusion assumptions rather than deriving malicious-input security from VSS.

**Reference**: The VSS construction uses Integer Commitments in QR_N (quadratic residues mod RSA modulus N), with two NIZK relations: R_range (Boudot square decomposition for integer range proofs) and R_mod (shifted-base Σ-protocol for modular consistency). See `docs/PRIVACY.md` for full formal specification.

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
│       │   │   ├── types.rs           # GradientCommitment (VSS-based), IntegerCommitment, RangeProof, ModProof
│       │   │   ├── verification.rs    # VSS NIZKs plus structural/policy checks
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
│       └── dpos/                      # DPoS delegate election & block authoring
│           ├── src/
│           │   ├── lib.rs
│           │   ├── election.rs        # Top-N stake-weighted delegate selection
│           │   ├── rotation.rs        # Round-robin slot assignment
│           │   └── tests.rs
│           └── Cargo.toml
│
├── fl/                                # Federated Learning engine (Python)
│   ├── pyproject.toml                 # Project config (uv / pip)
│   ├── flchain_fl/
│   │   ├── __init__.py
│   │   ├── worker.py                  # Worker daemon: train loop, gradient commit
│   │   ├── aggregator.py             # Secure aggregation server
│   │   ├── strategy.py               # Strict Flower 1.27 simulation adapter
│   │   ├── dp.py                      # Differential privacy wrapper (Opacus)
│   │   ├── secure_agg.py             # Bonawitz et al. pairwise masking protocol (semi-honest)
│   │   ├── vss_prover.py             # VSS commitment + NIZK proof generation (wraps Rust via PyO3)
│   │   ├── gradient_quantizer.py     # float32 gradient → fixed-point integer for VSS commitment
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
│       ├── test_vss_prover.py
│       ├── test_gradient_quantizer.py
│       └── test_strategy.py
│
├── privacy/                           # Privacy computation library (Rust + Python bindings)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── commitment/
│   │   │   ├── mod.rs
│   │   │   ├── integer_commit.rs      # Pedersen commitment over RSA group QR_N: C = g^S * h^r mod N
│   │   │   ├── rsa_group.rs           # Safe prime generation, QR_N group setup, Strong RSA assumption
│   │   │   └── params.rs              # Public parameters: {N, g, h, P, T, t, P_min, L}
│   │   ├── vss/
│   │   │   ├── mod.rs
│   │   │   ├── share.rs               # CRT-based sharing: s_i = S mod p_i, lifting S = s + u*p_0
│   │   │   ├── verify.rs              # Verification: range proof + modular consistency check
│   │   │   ├── reconstruct.rs         # CRT reconstruction with uniqueness guarantee (S < P_min)
│   │   │   └── protocol.rs            # Full VSS protocol state machine (Share → Verify → Reconst)
│   │   ├── nizk/
│   │   │   ├── mod.rs
│   │   │   ├── sigma.rs               # Generic Σ-protocol framework + Fiat-Shamir transform
│   │   │   ├── range_proof.rs         # R_range: Boudot square decomposition (0 ≤ S < P_min)
│   │   │   ├── mod_proof.rs           # R_mod: shifted-base proof (S ≡ s_i mod p_i)
│   │   │   └── verifier.rs            # On-chain NIZK verifier (used in fl-pow pallet)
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
| Output | Authored block | Admitted commitment (proofs decoded and claim-checked; NIZKs not verified on chain since spec 40) |

### Epoch Lifecycle

```
Epoch N (10 minutes)
├── [DPoS] Delegate election (stake-weighted top-21)
├── [DPoS] Round-robin block production (3s interval, ~200 blocks/epoch)
├── [FL-PoW] Task scheduler assigns model shards to workers
├── [FL-PoW] Workers claim k local SGD steps and prepare commitments/evidence
├── [FL-PoW] Workers submit gradient commitments (VSS integer commit + NIZK proofs)
├── [FL-PoW] On-chain verification: structural/policy checks; R_range/R_mod proofs decoded and claim-checked but NOT verified (spec 40, ADR 0047)
├── [FL-PoW] Probabilistic audit: 25% selected; every chosen PoTT step re-executed
├── [FL-PoW] Protocol-admitted commitments recorded in DPoS blocks
├── [Aggregation] Secure aggregation of admitted masked updates
├── [Aggregation] Global model checkpoint updated
├── [Rewards] Per-commitment payout scaled by a worker-local quality factor
└── Epoch N+1 begins (new delegate set, updated difficulty)
```

### Key Constants

```rust
// chain/pallets/fl-pow/src/lib.rs

// === Consensus parameters ===
pub const EPOCH_DURATION_BLOCKS: u32 = 200;        // ~10 min at 3s blocks
pub const BLOCK_TIME_MS: u64 = 3000;               // 3 second block time
pub const NUM_DELEGATES: u32 = 21;                  // Active DPoS delegates
pub const MIN_TRAIN_STEPS: u32 = 50;                // Minimum k (adaptive)
pub const MAX_TRAIN_STEPS: u32 = 500;               // Upper bound for k
pub const AUDIT_PROBABILITY: f64 = 0.25;            // 25% (raised in S8: P2b made
                                                    // an audit cost ~0.6% of a round)
// SUPERSEDED by P2b/S7. The real T1 leak is `AuditedStepsPerRound *
// batch_size` records per audited round (~192 deployed), NOT 64 — check 4
// re-executes a step and needs the WHOLE batch that produced it, so it
// cannot be sampled down. The enforced bound is
// `pott.MAX_AUDIT_RECORDS_PER_ROUND = 256`; see docs/PRIVACY.md.
pub const AUDIT_SAMPLE_SIZE: usize = 64;            // (superseded, unused)
// SUPERSEDED by P2b. The audit no longer compares gradient statistics by
// cosine similarity — it re-executes `AuditedStepsPerRound` steps of the
// worker's committed transcript and compares the recomputed parameter
// state under an L-inf tolerance ε (see fl/flchain_fl/transcript_audit.py).
// This constant is unused; kept only so the delta against the original
// design is legible.
pub const COSINE_SIM_THRESHOLD: f64 = 0.95;         // (superseded)
pub const SLASH_FRACTION: Perbill = Perbill::from_percent(10);
pub const MAX_GRADIENT_NORM: f64 = 10.0;            // Gradient clipping bound
pub const MIN_WORKERS_PER_EPOCH: u32 = 10;          // Minimum for aggregation

// === VSS parameters (from "A Proof System for Rings") ===
pub const RSA_MODULUS_BITS: u32 = 2048;             // Security parameter λ for RSA group
pub const QUANTIZATION_BITS: u32 = 32;              // Fixed-point precision for gradient → integer
pub const SECURITY_SLACK_BITS: u32 = 128;           // Slack ℓ for statistical hiding in Σ-protocols
// CRT primes {p_0, p_1, ..., p_n} are configured per-task in TrainingTask.crt_primes
// P_min = min over T-subsets of Π p_i — reconstruction uniqueness bound
// L = randomness bound such that p_0 · L ≪ P_min
// These are derived at task creation time based on num_shards and security parameter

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

The gradient commitment is based on Integer Commitments over Groups of Unknown Order (RSA group QR_N),
following the VSS scheme from "A Proof System for Rings" (Chen, Guo, Liu 2025). The worker commits
to a quantized integer representation of the gradient, enabling native range proofs and modular
consistency checks without finite-field encoding overhead.

```rust
// chain/pallets/fl-pow/src/types.rs

/// Integer commitment in RSA group: C_S = g^S * h^r mod N
/// where g, h ∈ QR_N and log_g(h) is unknown (Strong RSA assumption).
#[derive(Encode, Decode, Clone, TypeInfo)]
pub struct IntegerCommitment {
    pub value: BoundedVec<u8, ConstU32<512>>,  // C_S mod N (up to 4096-bit RSA modulus)
}

/// NIZK proof for R_range: proves 0 ≤ S < P_min via Boudot square decomposition.
/// S = Σ w_j², so S ≥ 0; and (P_min - 1 - S) = Σ w_j², so S < P_min.
/// Each auxiliary commitment E_j commits to w_j, with sub-proof that E_j is a square.
#[derive(Encode, Decode, Clone, TypeInfo)]
pub struct RangeProof {
    pub auxiliary_commitments: BoundedVec<IntegerCommitment, ConstU32<8>>,  // E_1..E_4 (lower) + E_5..E_8 (upper)
    pub square_proofs: BoundedVec<BoundedVec<u8, ConstU32<1024>>, ConstU32<8>>,  // Σ-protocol transcripts
}

/// NIZK proof for R_mod: proves S ≡ s_i (mod p_i) via shifted-base Σ-protocol.
/// Prover shows knowledge of integer quotient k_i and randomness r such that
/// C_S · g^(-s_i) ≡ (g^p_i)^k_i · h^r (mod N).
/// Transcript: (T, z_k, z_r) where e = H(N||g||h||C_S||p_i||s_i||T).
#[derive(Encode, Decode, Clone, TypeInfo)]
pub struct ModProof {
    pub commitment_t: BoundedVec<u8, ConstU32<512>>,   // First-move commitment T
    pub response_zk: BoundedVec<u8, ConstU32<512>>,    // Response z_k (integer, unbounded in Z)
    pub response_zr: BoundedVec<u8, ConstU32<512>>,    // Response z_r (integer, unbounded in Z)
}

#[derive(Encode, Decode, Clone, TypeInfo)]
pub struct GradientCommitment<AccountId, BlockNumber> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub shard_index: u16,
    pub epoch: u32,

    // === VSS Integer Commitment (replaces simple hash) ===
    // C_S = g^S * h^r mod N, where S is worker-selected norm telemetry
    pub gradient_commitment: IntegerCommitment,

    // === NIZK Proofs (Σ-protocol + Fiat-Shamir) ===
    // Proves only: 0 ≤ S < P_min (the chosen scalar is in range)
    pub range_proof: RangeProof,
    // Proves only: S ≡ s_i (mod p_i) for the public residue
    // (does not bind the masked model update or its shard contents)
    pub mod_proof: ModProof,

    // === Public worker telemetry (not security/reward evidence) ===
    pub gradient_norm_quantized: u128,    // S: worker-selected scalar bound by VSS
    pub num_samples: u32,                 // Worker-declared count; bounded, not proof of use
    pub num_steps: u32,                   // Worker-declared count; sampled PoTT evidence only

    // === DP attestation ===
    pub dp_noise_commitment: H256,        // H(seed || declared policy); not execution proof

    // === Audit ===
    pub vrf_output: VRFOutput,            // For probabilistic audit selection

    // === Metadata ===
    pub submitted_at: BlockNumber,
    pub model_hash: H256,                 // Must match task's model architecture
}
```

### FL-PoW Verification Algorithm

> **Spec 40 (ADR 0047):** the runtime no longer runs Phase 2/3 below. At the
> production 2048-bit width the three NIZK verifications cost ~1.25 s in
> wasm32, more than the 750 ms normal-class block budget, and they bind only
> the spec-39 telemetry scalar. The proofs are still decoded and claim-checked;
> `scripts/check_protocol_manifest.py` fails if `verify_commitment` calls a
> NIZK verifier again. The snippet is kept as the original design.

The verification pipeline uses the VSS scheme's NIZK proofs (Σ-protocol + Fiat-Shamir)
instead of Groth16 circuits. This is cheaper (no trusted setup, no pairing operations),
works natively over integers (no field encoding), and the proofs are self-contained.

```rust
// chain/pallets/fl-pow/src/verification.rs

use crate::nizk::{verify_range_proof, verify_mod_proof};

/// Full verification pipeline for a gradient commitment.
/// Implements the VSS Verify protocol from "A Proof System for Rings":
///   1. Verify R_range: the committed scalar is within CRT bounds
///   2. Verify R_mod: the public residue is consistent with that scalar
///   3. Structural + contextual checks
pub fn verify_commitment<T: Config>(
    commitment: &GradientCommitment<T::AccountId, T::BlockNumber>,
    task: &TrainingTask,
    pp: &PublicParams,  // {N, g, h, P, T, t, P_min, L}
) -> DispatchResult {

    // Phase 1: Structural checks (O(1), always run)
    ensure!(commitment.model_hash == task.model_hash, Error::<T>::ModelMismatch);
    ensure!(commitment.num_steps >= T::MinTrainSteps::get(), Error::<T>::InsufficientSteps);

    // Phase 2: NIZK Range Proof verification — R_range (O(1), always run, ~50ms)
    // Verifies: 0 ≤ S < P_min via Boudot square decomposition.
    //
    // For lower bound (S ≥ 0):
    //   Check Π E_j ≡ C_S (mod N), where each E_j commits to w_j²
    //   This proves S = Σ w_j² ≥ 0
    //
    // For upper bound (S < P_min):
    //   Check Π E_j ≡ C_S^(-1) · g^(P_min - 1) (mod N)
    //   This proves (P_min - 1 - S) = Σ w_j² ≥ 0, hence S < P_min
    ensure!(
        verify_range_proof(
            pp,
            &commitment.gradient_commitment,
            &commitment.range_proof,
        ),
        Error::<T>::RangeProofInvalid
    );

    // Phase 3: NIZK Modular Consistency Proof — R_mod (O(1), always run, ~30ms)
    // Verifies: S ≡ s_i (mod p_i) for this worker's shard.
    //
    // Verification equation (Σ-protocol, Fiat-Shamir):
    //   Let C' = C_S · g^(-s_i), g_tilde = g^(p_i)
    //   Reconstruct challenge: e = H(N || g || h || C_S || p_i || s_i || T)
    //   Check: g_tilde^(z_k) · h^(z_r) ≡ T · (C')^e  (mod N)
    let shard_prime = task.crt_primes[commitment.shard_index as usize];
    let shard_residue = commitment.gradient_norm_quantized % shard_prime as u128;
    ensure!(
        verify_mod_proof(
            pp,
            &commitment.gradient_commitment,
            shard_prime,
            shard_residue,
            &commitment.mod_proof,
        ),
        Error::<T>::ModProofInvalid
    );

    // Phase 4: VRF-based probabilistic audit.
    // SUPERSEDED (FL-001, historical snippet): the live runtime samples at
    // 25% (runtime AuditProbability) with PoTT transcript re-execution; do
    // not copy this pre-S8 5% pseudocode into new code.
    let block_hash = <frame_system::Pallet<T>>::block_hash(
        <frame_system::Pallet<T>>::block_number()
    );
    let audit_seed = vrf::evaluate(&commitment.vrf_output, &block_hash);
    if audit_seed.to_f64() < T::AuditProbability::get() {
        Self::schedule_audit(commitment)?;
    }

    // Phase 5: Require the worker record/VRF key. Runtime spec 39 does not
    // compare worker-selected norm telemetry with self-history or a cohort.
    let worker_record = WorkerRecords::<T>::get(&commitment.worker)
        .ok_or(Error::<T>::WorkerNotRegistered)?;
    ensure!(worker_record.vrf_public_key.is_some(), Error::<T>::VrfKeyMissing);

    Ok(())
}
```

### NIZK Verifier Implementation (On-Chain)

```rust
// privacy/src/nizk/verifier.rs
// This module is compiled to WASM and called from the fl-pow pallet.

use num_bigint::BigUint;
use sha2::{Sha256, Digest};

/// Verify R_mod: S ≡ s_i (mod p_i)
/// Σ-protocol verification equation:
///   g_tilde^(z_k) · h^(z_r) ≡ T · (C')^e  (mod N)
pub fn verify_mod_proof(
    pp: &PublicParams,
    c_s: &BigUint,          // Integer commitment C_S = g^S · h^r mod N
    p_i: u64,               // CRT prime for this shard
    s_i: u64,               // Share value (public)
    proof: &ModProof,       // (T, z_k, z_r)
) -> bool {
    let n = &pp.rsa_modulus;
    let g = &pp.generator_g;
    let h = &pp.generator_h;

    // Shifted commitment: C' = C_S · g^(-s_i) mod N
    let g_inv_si = mod_exp(g, &BigUint::from(s_i), n).modinv(n).unwrap();
    let c_prime = (c_s * &g_inv_si) % n;

    // Shifted generator: g_tilde = g^(p_i) mod N
    let g_tilde = mod_exp(g, &BigUint::from(p_i), n);

    // Reconstruct challenge via Fiat-Shamir
    let mut hasher = Sha256::new();
    hasher.update(n.to_bytes_be());
    hasher.update(g.to_bytes_be());
    hasher.update(h.to_bytes_be());
    hasher.update(c_s.to_bytes_be());
    hasher.update(p_i.to_be_bytes());
    hasher.update(s_i.to_be_bytes());
    hasher.update(&proof.commitment_t);
    let e = BigUint::from_bytes_be(&hasher.finalize());

    // Verification: g_tilde^(z_k) · h^(z_r) == T · (C')^e  (mod N)
    let lhs = (mod_exp(&g_tilde, &proof.response_zk, n)
             * mod_exp(h, &proof.response_zr, n)) % n;
    let rhs = (&proof.commitment_t_val * mod_exp(&c_prime, &e, n)) % n;

    lhs == rhs
}

/// Verify R_range: 0 ≤ S < P_min via Boudot square decomposition.
/// Checks that auxiliary commitments E_1..E_4 multiply to C_S (lower bound)
/// and E_5..E_8 multiply to g^(P_min-1) / C_S (upper bound).
pub fn verify_range_proof(
    pp: &PublicParams,
    c_s: &BigUint,
    proof: &RangeProof,
) -> bool {
    let n = &pp.rsa_modulus;

    // Lower bound: Π_{j=1..4} E_j ≡ C_S (mod N) => S = Σ w_j² ≥ 0
    let product_lower: BigUint = proof.auxiliary_commitments[0..4]
        .iter()
        .fold(BigUint::from(1u32), |acc, e| (acc * &e.value) % n);
    if product_lower != c_s % n {
        return false;
    }

    // Upper bound: Π_{j=5..8} E_j ≡ g^(P_min-1) · C_S^(-1) (mod N)
    let g_pmin = mod_exp(&pp.generator_g, &(&pp.p_min - 1u32), n);
    let c_s_inv = c_s.modinv(n).unwrap();
    let target_upper = (&g_pmin * &c_s_inv) % n;
    let product_upper: BigUint = proof.auxiliary_commitments[4..8]
        .iter()
        .fold(BigUint::from(1u32), |acc, e| (acc * &e.value) % n);
    if product_upper != target_upper {
        return false;
    }

    // Verify each E_j commits to a perfect square (sub-proofs)
    proof.square_proofs.iter().enumerate().all(|(j, sp)| {
        verify_square_commitment(pp, &proof.auxiliary_commitments[j], sp)
    })
}
```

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

### Four-Layer Defense (VSS-Integrated)

The privacy stack includes the VSS scheme from "A Proof System for Rings".
Its deployed proofs bind and bound one worker-selected public scalar; they do
not validate the full update or justify the separate semi-honest aggregation
assumption. Runtime spec 39 treats that scalar as telemetry only.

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
   └── Semi-honest confidentiality assumption; malicious-input validity is separate

Layer 3: Verifiable Secret Sharing — VSS (scalar binding/range only)
   └── Integer Commitment over Group of Unknown Order (RSA group QR_N)
   └── Commit gradient as integer: C_S = g^S · h^r mod N
   └── R_range NIZK: Boudot square decomposition proves 0 ≤ S < P_min
   └── R_mod NIZK: shifted-base Σ-protocol proves S ≡ s_i (mod p_i)
   └── Does not prove that S came from training or equals the update-vector norm

Layer 4: Probabilistic Audit (sampled computation evidence)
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
   └── Excluding flagged workers from the aggregate            [DEFERRED: S6b]
   └── TEE tier for silos that permit no leak                  [DEFERRED: P6]

   ** Sampled PoTT re-execution provides probabilistic evidence of training; it
   does not turn the public norm scalar into a proof of the entire run.
   Four bounds on that, all documented in docs/FLPOW_SECURITY.md §0:

   1. Detection is a SPOT CHECK, not a proof: skipping j/k steps evades all
      m probes with probability ((k-j)/k)^m.
   2. ε is calibrated IN-PROCESS only (0 false positives on one machine).
      That proves the encode/restore path is exact, not the fleet spread.
      Run scripts/calibrate_audit_epsilon.py across heterogeneous hardware
      before production.
   3. S6a DETECTS Byzantine updates but does not EXCLUDE them — flagged
      workers still fold into the aggregate until S6b lands.
   4. S8's economics rest on a creator-declared C_round and a conventional
      lambda = 3, neither derived from a measured attacker model. **
```

### Why VSS Replaces EZKL/Groth16

| Property | Old (EZKL + Groth16) | New (VSS + Σ-protocols) |
|---|---|---|
| Arithmetic domain | Finite field (F_p) | Native integers / rings (Z) |
| Gradient encoding | float → int → field element (lossy) | float → fixed-point int (direct) |
| Trusted setup | Required per circuit | **None** (RSA modulus only*) |
| Proof size | ~128 bytes (constant) | ~2-4 KB (linear in security param) |
| Prover cost | ~5s (GPU, EZKL compile + prove) | ~200ms (CPU, modular exponentiation) |
| Verifier cost | ~200ms (pairing operation) | ~50ms (modular exponentiation) |
| What it proves | "gradient comes from declared architecture" | "a worker-selected scalar is bounded and commitment-consistent" |
| Security assumption | Knowledge of exponent + pairing | Strong RSA assumption |

*Note: RSA modulus N requires trusted generation of safe primes P', Q'. For decentralized
setup, use distributed RSA key generation (Boneh-Franklin protocol) or migrate to Class
Groups of imaginary quadratic fields (transparent, no trusted setup — see Future Work).

### Trust Model

| Party | Sees | Trust assumption |
|---|---|---|
| Worker | Own data, own gradient | Potentially malicious; VSS proves only scalar range/consistency |
| Aggregator | Sum of masked gradients only | Semi-honest confidentiality assumption; input validity is separate |
| Blockchain | Commitments + NIZK proofs | Trustless for what it checks; Σ-protocol NIZKs are verifiable off chain only (spec 40, ADR 0047) |
| Other workers | Nothing about peer data | No trust required |

### VSS Commitment & Proof Generation (Python Worker Side)

```python
# fl/flchain_fl/vss_prover.py

"""
VSS-based gradient commitment and NIZK proof generation.
Wraps the Rust privacy library via PyO3 bindings.

The worker commits to a quantized integer representation of the gradient norm,
then generates two NIZK proofs:
  1. R_range: gradient norm is within valid bounds [0, P_min)
  2. R_mod: gradient shard is modularly consistent with global commitment

This replaces the previous EZKL-based ZK circuit approach. Key advantages:
  - No finite-field encoding overhead (gradients stay as integers)
  - No per-circuit trusted setup (only RSA modulus generation)
  - Faster proving (~200ms CPU vs ~5s GPU for EZKL)
  - Proofs bind and range-check the scalar without validating the update vector

Reference: "A Proof System for Rings" (Chen, Guo, Liu, 2025), Sections 5.1-5.4
"""

from flchain_privacy import (  # PyO3 bindings to Rust privacy crate
    PublicParams,
    IntegerCommitment,
    generate_range_proof,
    generate_mod_proof,
    verify_range_proof,
    verify_mod_proof,
)
from dataclasses import dataclass
import hashlib

@dataclass
class VSSConfig:
    rsa_bits: int = 2048                  # RSA modulus size (security parameter λ)
    quantization_bits: int = 32           # Fixed-point precision for gradient → integer
    crt_primes: list[int] = None          # Per-shard CRT primes {p_1, ..., p_n}
    p_min: int = 0                        # Reconstruction bound (product of T smallest primes)
    randomness_bound_l: int = 0           # L such that p_0 · L ≪ P_min

class VSSProver:
    """Generates VSS commitments and NIZK proofs for gradient submissions."""

    def __init__(self, pp: PublicParams, config: VSSConfig):
        self.pp = pp          # {N, g, h, primes, T, t, P_min, L}
        self.config = config

    def quantize_gradient_norm(self, gradient_norm: float) -> int:
        """Convert float gradient L2 norm to fixed-point integer for commitment."""
        scale = 2 ** self.config.quantization_bits
        return int(gradient_norm * scale)

    def commit_and_prove(
        self,
        gradient_norm: float,
        shard_index: int,
        dp_noise_seed: bytes,
        dp_sigma: float,
    ) -> dict:
        """
        Full VSS commitment pipeline:
          1. Quantize gradient norm to integer S
          2. Lift: S_lifted = S + u * p_0 (add randomness for privacy)
          3. Commit: C_S = g^S_lifted * h^r mod N
          4. Generate R_range proof: 0 ≤ S_lifted < P_min
          5. Generate R_mod proof: S_lifted ≡ s_i (mod p_i) for this shard
          6. Generate DP noise attestation: H(noise_seed || sigma)
        """
        # Step 1: Quantize
        s = self.quantize_gradient_norm(gradient_norm)

        # Step 2: Lift with randomness (Section 5.4.1 of paper)
        import secrets
        u = secrets.randbelow(self.config.randomness_bound_l)
        p_0 = self.config.crt_primes[0]  # Secret space modulus
        s_lifted = s + u * p_0
        assert s_lifted < self.config.p_min, "S exceeds P_min, resample u"

        # Step 3: Integer commitment (Rust FFI)
        r = secrets.randbits(self.config.rsa_bits + 128)  # Blinding factor
        commitment = IntegerCommitment.create(self.pp, s_lifted, r)

        # Step 4: Range proof (Boudot square decomposition)
        range_proof = generate_range_proof(
            self.pp, commitment, s_lifted, r, self.config.p_min
        )

        # Step 5: Modular consistency proof
        p_i = self.config.crt_primes[shard_index + 1]  # +1 because p_0 is secret space
        s_i = s_lifted % p_i  # Share for this shard
        mod_proof = generate_mod_proof(
            self.pp, commitment, p_i, s_i, s_lifted, r
        )

        # Step 6: DP noise attestation
        dp_commitment = hashlib.sha256(dp_noise_seed + str(dp_sigma).encode()).digest()

        return {
            "commitment": commitment,
            "range_proof": range_proof,
            "mod_proof": mod_proof,
            "gradient_norm_quantized": s_lifted,
            "shard_residue": s_i,
            "dp_noise_commitment": dp_commitment,
        }
```

### Gradient Quantization

```python
# fl/flchain_fl/gradient_quantizer.py

"""
Converts floating-point gradients to fixed-point integer representation
suitable for VSS integer commitments.

The quantization scheme must satisfy:
  1. The quantized norm S fits within the CRT reconstruction bound: S < P_min
  2. Sufficient precision to distinguish meaningful gradient differences
  3. Deterministic: same gradient always produces same integer (for audit reproducibility)
"""

import torch
import numpy as np

@dataclass
class QuantizationConfig:
    bits: int = 32                    # Fixed-point precision
    max_norm: float = 10.0            # Maximum expected gradient norm
    symmetric: bool = True            # Center around zero

def quantize_gradient_stats(gradient: torch.Tensor, config: QuantizationConfig) -> dict:
    """
    Quantize gradient statistics for VSS commitment.
    We commit to the gradient NORM (scalar), not the full gradient vector.
    The full gradient vector is handled by secure aggregation (Layer 2).
    """
    norm = torch.norm(gradient).item()
    scale = (2 ** config.bits) / config.max_norm

    return {
        "norm_quantized": int(norm * scale),       # S: committed via VSS
        "norm_float": norm,                         # For display / logging
        "num_elements": gradient.numel(),
        "scale_factor": scale,
    }

def dequantize_norm(quantized_norm: int, config: QuantizationConfig) -> float:
    """Reconstruct float norm from quantized integer (for verification)."""
    scale = (2 ** config.bits) / config.max_norm
    return quantized_norm / scale
```

### Secure Aggregation Protocol (Semi-Honest Confidentiality Model)

```python
# fl/flchain_fl/secure_agg.py

"""
Bonawitz et al. (Google, CCS 2017) secure aggregation protocol,
adapted for blockchain-aware FL with dropout tolerance.

The masking protocol provides confidentiality under its documented semi-honest
and collusion assumptions. The VSS proof binds and bounds only a worker-chosen
scalar; it does not validate or bind the masked model-update vector. Vector
payload roots/openings, robust filtering, dropout handling, abort behavior, and
sampled PoTT evidence are separate controls and remain necessary.

Protocol phases per epoch:
  Phase 0: Advertise — workers register for this epoch
  Phase 1: ShareKeys — pairwise DH key exchange (Curve25519)
  Phase 2: MaskedInput — each worker sends g_i + Σ_j PRG(shared_key_ij)
  Phase 3: Unmasking — surviving workers reveal seeds for dropped peers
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
    min_workers: int = 10          # Minimum n for aggregation to proceed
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
  5. Quantize gradient norm to fixed-point integer
  6. Generate VSS integer commitment + NIZK proofs (range + mod consistency)
  7. Submit gradient commitment to chain (proofs carried, not verified on chain since spec 40)
  8. Apply secure aggregation mask (confidentiality; input checks are separate)
  9. Wait for epoch completion, receive rewards
"""

class FLWorker:
    def __init__(self, config: WorkerConfig):
        self.chain_client = ChainClient(config.chain_rpc_url)
        self.model_shard = None
        self.dp_engine = None
        self.vss_prover = VSSProver(config.public_params, config.vss_config)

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

        # 4. Generate VSS commitment + NIZK proofs (~200ms CPU)
        #    - Quantizes gradient norm to fixed-point integer S
        #    - Creates integer commitment C_S = g^S · h^r mod N
        #    - Generates R_range proof (S < P_min) via square decomposition
        #    - Generates R_mod proof (S ≡ s_i mod p_i) for shard consistency
        vss_result = self.vss_prover.commit_and_prove(
            gradient_norm=torch.norm(gradient).item(),
            shard_index=assignment.shard_index,
            dp_noise_seed=dp_metadata.noise_seed,
            dp_sigma=dp_metadata.sigma,
        )

        # 5. Build commitment (for on-chain submission)
        commitment = GradientCommitment(
            gradient_commitment=vss_result["commitment"],
            range_proof=vss_result["range_proof"],
            mod_proof=vss_result["mod_proof"],
            gradient_norm_quantized=vss_result["gradient_norm_quantized"],
            num_samples=len(self.local_data),
            num_steps=assignment.min_steps,
            dp_noise_commitment=vss_result["dp_noise_commitment"],
        )

        # 6. Submit to chain (spec 40: NIZKs carried but not verified on chain)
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
FedAvgChain is a deprecated Flower 1.27 compatibility facade for simulations.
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
Install the exact supported line with `flchain-fl[flower]` (`flwr>=1.27,<1.28`).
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
| Smart contracts | ink! (native) + EVM pallet (Solidity) | Rust / Solidity |
| Consensus | Aura slots over DPoS-elected authorities + GRANDPA finality (voter set rotated per session from the DPoS election) | Rust |
| VSS / commitments | Integer Commitments over QR_N (RSA group) + num-bigint | Rust |
| NIZK proofs | Σ-protocols (Fiat-Shamir): Boudot range proof + shifted-base mod proof | Rust |
| Gradient quantization | Fixed-point integer encoding (32-bit) | Python + Rust |
| FL framework | Native worker/aggregator path; Flower 1.27 adapter is simulation-only and production-disabled | Python |
| Training | PyTorch + DeepSpeed ZeRO-3 + Megatron-LM | Python |
| Differential privacy | Optional Opacus DP-SGD; scalar-policy attestation by default | Python |
| Secure aggregation | Bonawitz protocol (semi-honest confidentiality model) | Python + Rust |
| Model storage | IPFS + Filecoin | Go |
| P2P networking | libp2p (Substrate built-in) | Rust |
| Gradient transport | gRPC (tonic) | Rust + Python |
| Serialization | Protobuf + SCALE (Substrate native) | Cross-language |
| Monitoring | Prometheus + Grafana + W&B | — |
| Container | Docker + Docker Compose (dev) + K8s (staging) | — |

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

### Phase 2: Privacy — VSS Integration (Weeks 4–6)

**Goal**: Full VSS-based privacy stack integrated, replacing EZKL/Groth16.

- [ ] Implement `privacy/src/commitment/`: RSA group setup, integer commitment C_S = g^S * h^r mod N
- [ ] Implement `privacy/src/nizk/range_proof.rs`: Boudot square decomposition for R_range
- [ ] Implement `privacy/src/nizk/mod_proof.rs`: shifted-base Σ-protocol for R_mod
- [ ] Implement `privacy/src/nizk/sigma.rs`: generic Σ-protocol + Fiat-Shamir transform
- [ ] Implement `privacy/src/vss/`: full VSS protocol (Share → Verify → Reconst)
- [ ] PyO3 bindings: expose VSSProver, generate_range_proof, generate_mod_proof to Python
- [ ] Implement `fl/flchain_fl/vss_prover.py`: Python wrapper for commitment + proof generation
- [ ] Implement `fl/flchain_fl/gradient_quantizer.py`: float → fixed-point integer quantization
- [ ] On-chain NIZK verifier in `fl-pow` pallet (verify_range_proof, verify_mod_proof)
- [ ] Integrate Opacus DP-SGD into worker training loop
- [x] Implement Bonawitz secure aggregation under an explicit semi-honest model; scalar VSS does not validate vectors
- [ ] RDP accountant: track cumulative epsilon across epochs
- [ ] Privacy integration tests: verify VSS proofs are sound, aggregator cannot reconstruct individual gradients
- [ ] Benchmark: VSS proof generation time, on-chain verification gas cost, proof size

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

The ordinary setup path uses the v0.5.0 release (prepared for the spec 43 /
protocol 8 freeze line; not published until its tag is cut — see
`docs/RELEASE.md`). Node-only setup verifies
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
cd fl && pytest tests/test_vss_prover.py tests/test_dh_secure_agg.py \
              tests/test_byzantine.py tests/test_dropout.py -v
```

---

## Coding Conventions

### Rust (chain/ and privacy/)
- Edition 2021, `#![forbid(unsafe_code)]` in pallets
- All public types derive `Encode, Decode, Clone, TypeInfo, MaxEncodedLen`
- Pallet errors as enum variants in `Error<T>`
- Events for every state transition
- Weight annotations on all extrinsics (`#[pallet::weight(...)]`)
- Tests in each pallet's `tests.rs` using `sp_io::TestExternalities`
- Big integer arithmetic: `num-bigint` + `num-traits` for RSA group operations
- Cryptographic hashing for Fiat-Shamir: `sha2` crate (SHA-256)
- Modular exponentiation: `num-bigint::BigUint::modpow()` — avoid rolling custom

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

3. **VSS with Integer Commitments over EZKL/Groth16**: Based on "A Proof System for Rings" (Chen, Guo, Liu, NYU Shanghai 2025). Integer commitments avoid a finite-field encoding step and require no per-circuit trusted setup. The deployed relation binds and range-checks a scalar only; it does not establish update-vector validity or training provenance. Performance figures remain benchmark targets, not a substitute for those missing relations.

4. **Σ-protocols (Fiat-Shamir) over Groth16/Plonk** (on-chain verification removed in spec 40 — measured ~1.25 s/commitment in wasm32 at 2048 bits, over the block budget; ADR 0047): Trade-off: proofs are larger (~2-4 KB vs 128 bytes) but verification is faster (~50ms modular exponentiation vs ~200ms pairing). No trusted setup per circuit — critical for a network where model architectures change frequently. The Strong RSA assumption is well-studied and conservative. Future migration path: Class Groups eliminate even the RSA trusted setup.

5. **Bonawitz Secure Aggregation (semi-honest confidentiality model)**: Pairwise masking hides individual updates under the documented non-collusion and threshold assumptions. The scalar VSS relation does not make masked vectors well formed, so payload-root binding, sampled opened-coordinate checks, robust filtering and abort handling remain necessary. The protocol has O(n²) key exchange and O(n) masked-input traffic.

6. **DPoS + FL-PoW hybrid over pure FL-PoW**: DPoS handles high-frequency transactions (task dispatch, reward settlement) at 3s blocks while FL-PoW handles contribution commitments and sampled audits at training cadence. FL-PoW does not secure fork choice or prove every step.

7. **Pipeline parallelism as an experimental large-model direction**: 7B+ models do not fit on a single commodity GPU, but the current production-claimed T1 profile is horizontal adapter FL. Cross-node activation/model-parallel profiles remain experimental and carry a different privacy boundary.

8. **Probabilistic audit over full re-execution**: Full re-execution of every gradient is O(n × training_cost) — infeasible. Sampling plus slashing aims to deter cheating while keeping verification cost at O(P_audit · n); negative expected value remains conditional on the documented detection, bond, collusion, and attack-gain assumptions.

   **As implemented**: an audit re-executes `AuditedStepsPerRound` (3) of
   the worker's `k` committed transcript steps — ~0.6% of the round at
   k=500. That is what let `AUDIT_PROBABILITY` rise 5% → 25%, which in turn
   cuts the bond the S8 safety condition demands by 5× for identical
   deterrence. The inequality `P_audit · f_slash · Bond > λ · C_round` is
   now enforced at task creation and asserted on production genesis; see
   docs/TOKENOMICS.md for the worked numbers and the assumptions it rests
   on.

---

## Appendix A: VSS Formal Specification

### Reference

*"A Proof System for Rings"*, Zhiqian Chen, Kaiyue Guo, Puming Liu.
NYU Shanghai Computer Science Capstone Report, Fall 2025. Supervised by Mingyuan Wang.

This section formally specifies the VSS scheme as adapted for FLChain. Implementers should
follow these definitions exactly. All notation matches the source paper.

### A.1 System Setup

`Setup(1^λ)` generates public parameters `pp`:

1. **RSA Group Generation**:
   - Choose two large safe primes P', Q' (each λ/2 bits)
   - Compute RSA modulus N = P' · Q'
   - Select generators g, h ∈ QR_N such that log_g(h) is unknown
   - Security assumption: Strong RSA holds for QR_N

2. **CRT Parameters**:
   - Select pairwise coprime primes P = {p_0, p_1, ..., p_n}
   - p_0: secret space modulus (for the gradient value domain)
   - p_1...p_n: one prime per model shard (n = num_shards)
   - T: reconstruction threshold (minimum shards for CRT recovery)
   - t: privacy threshold (max colluding shards that learn nothing)
   - P_min := min over T-subsets I ⊆ {1..n} of (Π_{i∈I} p_i)
   - L: randomness bound, chosen so that p_0 · L ≪ P_min

3. **Constraint**: gcd(N, Π_{i=0}^{n} p_i) = 1

4. **Output**: pp = {N, g, h, P, T, t, P_min, L}

### A.2 NP Relations

Two NIZK relations, instantiated via Σ-protocols + Fiat-Shamir:

**R_range** (Integer Range):
```
R_range = { ((pp, C_S); (S, r)) |  C_S ≡ g^S · h^r (mod N)  ∧  0 ≤ S < P_min }
```
Instantiation: Boudot square decomposition. Prover shows S = Σ_{j=1}^{4} w_j²
(hence S ≥ 0) and (P_min - 1 - S) = Σ_{j=1}^{4} w_j² (hence S < P_min).
Each w_j² is committed as E_j and proven to be a perfect square.

**R_mod** (Modular Consistency):
```
R_mod = { ((pp, C_S, p_i, s_i); (S, r)) |  C_S ≡ g^S · h^r (mod N)  ∧  S ≡ s_i (mod p_i) }
```
Instantiation: Shifted-base Σ-protocol. Define C' = C_S · g^(-s_i) and g̃ = g^(p_i).
Prover shows knowledge of integer quotient k_i and randomness r such that
C' ≡ g̃^(k_i) · h^r (mod N).

### A.3 VSS Protocol Π_VSS = (Share, Verify, Reconst)

**Share(pp, s)**:  (executed by worker with gradient norm s ∈ Z_{p_0})
```
1. LIFT:     sample u ← {0,...,L-1};  S = s + u · p_0;  abort if S ≥ P_min
2. COMMIT:   sample r ← {0,...,2^(λ·N)};  C_S = g^S · h^r mod N
3. PROVE:    π_range ← Prove(R_range, (pp, C_S), (S, r))
4. SHARD:    for each shard i: s_i = S mod p_i;  π_i ← Prove(R_mod, (pp, C_S, p_i, s_i), (S, r))
5. PUBLISH:  broadcast τ = (C_S, π_range);  send (s_i, π_i) to shard group i
```

**Verify(pp, τ, s_i, π_i)**:  (executed by validators / on-chain)
```
1. Check VerifyNIZK(R_range, (pp, C_S), π_range) = 1    // S is bounded
2. Check VerifyNIZK(R_mod, (pp, C_S, p_i, s_i), π_i) = 1  // shard is consistent
3. Accept if both pass, reject otherwise
```

**Reconst(pp, {(i, s_i)}_{i∈I})**:  (executed by aggregator, |I| ≥ T)
```
1. CRT interpolation: find unique S* such that S* ≡ s_i (mod p_i) ∀i∈I, 0 ≤ S* < Π_{i∈I} p_i
2. By soundness of π_range: S < P_min ≤ Π_{i∈I} p_i, so S* = S
3. Extract: s = S* mod p_0
```

### A.4 Security Properties

**Completeness**: If the worker is honest and S < P_min (guaranteed by parameter constraints),
all verification checks pass with probability 1. (Theorem 4 of paper)

**Soundness (Binding)**: Under the Strong RSA assumption, a malicious worker cannot produce
an accepted commitment that opens to two different secrets. The probability of forging
a valid proof for a false statement is negl(λ). (Theorem 2 of paper, via Forking Lemma)

**Privacy (Zero-Knowledge)**: The commitment C_S and any set of ≤ t shares reveal no information
about the secret s. There exists a simulator that produces indistinguishable transcripts
without knowing the witness. (Theorem 3 of paper, statistical ZK in ROM)

### A.5 Mapping to FLChain Concepts

| VSS Concept | FLChain Mapping |
|---|---|
| Secret s ∈ Z_{p_0} | Quantized gradient L2 norm (fixed-point integer) |
| Master integer S = s + u·p_0 | Lifted gradient norm with randomness for privacy |
| CRT primes {p_1,...,p_n} | One prime per model shard |
| Share s_i = S mod p_i | Shard-local gradient statistic |
| C_S = g^S · h^r mod N | On-chain integer commitment (in GradientCommitment struct) |
| π_range | RangeProof (in GradientCommitment struct) |
| π_i for R_mod | ModProof (in GradientCommitment struct) |
| P_min | CRT reconstruction uniqueness bound for the committed scalar |
| Reconstruction | VSS primitive can reconstruct the scalar; production aggregation does not treat it as a global update norm |
| VSS Verify | On-chain fl-pow pallet verification (verify_commitment) |
| Deployed VSS guarantee | Binds/bounds a worker-selected scalar; does not validate the full update or training provenance |

### A.6 Known Limitations & Future Work

1. **RSA Trusted Setup**: N = P'Q' requires honest generation of safe primes. Mitigations:
   - Short-term: Use MPC-based distributed RSA key generation (Boneh-Franklin)
   - Long-term: Migrate to Class Groups of imaginary quadratic fields (transparent setup, no trusted party). See Couteau et al. [17] in the source paper.

2. **Proof Size**: Σ-protocol proofs are ~2-4 KB vs Groth16's 128 bytes. Acceptable for our
   use case (one commitment per worker per epoch, ~200 blocks between proofs).

3. **Scalar Commitment Only**: We commit to worker-selected norm telemetry, not the full gradient
   vector. The full vector's confidentiality is handled by secure aggregation (Layer 2), while
   validity and provenance require separate controls. Extending to
   commit to full high-dimensional gradient vectors would require commitments to each coordinate
   or a vector commitment scheme — future work.

4. **Dynamic Range Overflow**: If the model changes during training (architecture updates), the
   CRT parameters must be reconfigured. We handle this by including crt_primes in the
   TrainingTask on-chain, re-derived at task creation.

---

## Appendix B: References

1. Y. Ishai, E. Kushilevitz, R. Ostrovsky, A. Sahai. "Zero-knowledge from secure multiparty computation." STOC '07.
2. S. Garg, A. Jain, P. Mukherjee, M. Wang. "Scalable multiparty computation from non-linear secret sharing." ePrint 2025/1007.
3. Z. Chen, K. Guo, P. Liu. "A Proof System for Rings." NYU Shanghai CS Capstone, Fall 2025. Supervised by M. Wang.
4. F. Boudot. "Efficient proofs that a committed number lies in an interval." EUROCRYPT '00.
5. G. Couteau, M. Klooß, H. Lin, M. Reichle. "Efficient range proofs with transparent setup from bounded integer commitments." ePrint 2021/540.
6. K. Bonawitz et al. "Practical Secure Aggregation for Privacy-Preserving Machine Learning." CCS '17.
7. I. Damgård. "On Σ-protocols." Lecture Notes, Aarhus University, 2002.
