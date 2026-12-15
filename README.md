# Syngrad

**Syngrad** is a verifiable, blockchain-incentivized distributed compute network
— working toward a **decentralized Modal**-style compute platform with on-chain
settlement, cryptographically auditable execution, and native support for
large-scale collaborative and federated AI training.

Today's `v0.5.0` release candidate implements the hardest foundational layer
first: an independent Substrate chain (DPoS + Aura + GRANDPA) paired with
**Proof-of-Training-Transcript (PoTT)** deterministic step re-execution,
**Bonawitz secure aggregation**, and on-chain escrow/slashing — alongside early
general-compute pallets (`ComputeSettlement`, `ComputeEconomics`,
`ComputeGovernance`) and an OCI-isolated worker service.

**Experimental, with rewards halted in the public-testnet candidate.**
The seed audit policy cannot form an audit committee. Syngrad has not had
an independent security audit. Use synthetic data and keep real funds off
the network. See [security boundaries](docs/THREAT_MODEL.md) and
[private reporting](SECURITY.md).

[Quick start](#quick-start) · [Roadmap](ROADMAP.md) ·
[Research & reproducibility](docs/RESEARCH_REPRODUCIBILITY.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[General compute](docs/GENERAL_COMPUTE.md) ·
[Governance](GOVERNANCE.md) · [Maintainers](MAINTAINERS.md) ·
[Contribute](CONTRIBUTING.md) · [Release checklist](docs/RELEASE.md)

## Quick Start

### 1. Verifiable Training Demo (5-Minute Quickstart): All 5 Core Guarantees

![Syngrad core mechanism and five-outcome audit flow](docs/assets/core-mechanism.svg)

Watch 3 honest workers and 1 cheating worker train a real PyTorch model on CPU
(no GPU, Rust, Docker, or blockchain node required — runs in ~4 seconds). In one
command, `scripts/demo_verifiable_training.py` exercises all five protocol
guarantees using the real `TranscriptAuditor` + `TorchStepReexecutor`:

- **Honest training → `PASS`**: sampled steps (including Protocol 13's 3-step
  continuous rollout window) re-execute within tolerance `ε` and aggregate into
  the global model.
- **Fabricated training → `FAIL`**: a worker that skips real forward/backward
  steps with a structurally valid Merkle transcript is caught by deterministic
  replay (`reexecution_mismatch`), excluded, slashed, and evicted once its bond
  is depleted.
- **Tampered training transcript → `FAIL`**: mutating a committed reveal state
  fails cryptographic Merkle verification (`transcript_path_invalid`) before
  replay.
- **Verifier infrastructure fault → `INCONCLUSIVE`**: a simulated verifier
  runtime failure returns `not_reexecutable` and abstains with **zero slash**
  (infrastructure failure is never scored as worker `FAIL`).
- **Real on-chain rewards → `DISABLED`**: checked live against
  `chain/specs/production-genesis-patch.json` (`computeGovernance.rewardsHalted`,
  [ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md)).

On **Linux, macOS or WSL2**, run from the repository root:

```sh
git clone https://github.com/PatrickEleeve/Syngrad.git
cd Syngrad
python3 -m venv .run/demo
.run/demo/bin/python -m pip install ./fl numpy==2.3.5
# CPU-only PyTorch (skip if torch is already installed)
.run/demo/bin/python -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
.run/demo/bin/python scripts/demo_verifiable_training.py
```

On **Windows PowerShell**, use the Python launcher:

```powershell
py -3.12 -m venv .run/demo
.\.run\demo\Scripts\python.exe -m pip install ./fl numpy==2.3.5
# CPU-only PyTorch (skip if torch is already installed)
.\.run\demo\Scripts\python.exe -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
.\.run\demo\Scripts\python.exe scripts/demo_verifiable_training.py
```

Expected headline output:

```text
============================================================================
 Core Protocol Guarantees (5-Outcome Verification)
============================================================================
  Honest training       : PASS           (all honest rounds re-executed within ε)
  Fabricated training   : FAIL           (reexecution_mismatch → excluded & slashed)
  Tampered transcript   : FAIL           (transcript_path_invalid → caught pre-replay)
  Verifier infra fault  : INCONCLUSIVE   (not_reexecutable → abstain, zero slash)
  Real on-chain rewards : DISABLED       (ADR 0088 kill-switch in chain/specs/production-genesis-patch.json)
============================================================================
  Global MSE loss: 8.8846 → 0.0110 (99.88% reduction)
  Result: DEMO PASSED — 5/5 guarantees verified, honest model converged
```

Pass `--json` for machine-readable output. This is a single-machine local
simulation using `InMemoryChainClient` and a local bond/reward ledger (auditing
100% of active workers per round rather than the 25% VRF committee sampling
used on chain); on-chain reward payouts remain halted in the public-testnet
candidate.

### 2. Zero-Torch Dropout Recovery Demo (gRPC Secure Aggregation)

Try a Bonawitz dropout recovery round on one computer with only Git and Python
3.11–3.13 (no PyTorch required). The example uses a temporary loopback gRPC
server.

On **Linux, macOS or WSL2**, run from the repository root:

```sh
python3 -m venv .run/demo
.run/demo/bin/python -m pip install ./fl
.run/demo/bin/python scripts/phase4_chaos.py
```

On **Windows PowerShell**, use the Python launcher:

```powershell
py -3.12 -m venv .run/demo
.\.run\demo\Scripts\python.exe -m pip install ./fl
.\.run\demo\Scripts\python.exe scripts/phase4_chaos.py
```

Four workers register. One drops out. The aggregator must wait for recovery
shares, reject a tampered opening, then recover the expected weighted average
from the three remaining workers. Look for these fields in `summary`.

```json
{"success": true, "survivors": 3, "tamper_rejected": true, "aggregate_error": 0.0}
```

This exercises scalar masking on synthetic inputs. Vector training, threshold
recovery, on-chain audits and settlement require the full stack. For a long-run
Byzantine filtering simulation, run `scripts/long_run_convergence.py --rounds 1000`
with the same interpreter.

**Running the full stack.** Use the [source build](#developer-source-build-explicit-opt-in)
until the [v0.5.0 release](https://github.com/PatrickEleeve/Syngrad/releases)
and public images are available. The [prebuilt installers](#prebuilt-installation)
pin that version. Older releases are incompatible with the current client.

## Vision & Roadmap

Syngrad is built in two stages so that trust, verification, and economic
settlement are proven before opening arbitrary remote compute:

| Stage | Focus | Status |
|---|---|---|
| **Stage 1 (`v0.5`, current)** | **Verifiable collaborative & federated AI training** — independent Substrate chain (`Dpos`, `TaskRegistry`, `FlPow`, `Aggregation`, `Rewards`), PoTT deterministic replay, Bonawitz SecAgg, S3/GCS audit reveals, and on-chain governance reward kill-switch ([ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md)). | Testnet candidate implemented; multi-host soak & B4 GPU fleet calibration pending |
| **Stage 2 (`v0.6+`, in progress)** | **General verifiable compute platform ("decentralized Modal")** — target architecture for containerized GPU/CPU jobs scheduled across independent hosts with verified workload receipts and on-chain settlement via `ComputeSettlement`, `ComputeEconomics`, and `ComputeGovernance`. Current compute adapters execute **pinned, operator-registered workloads** only (no arbitrary untrusted container/code execution yet). | Foundation pallets, PostgreSQL scheduler, OCI executor, and HTTPS worker/artifact transport in development; **production compute admission & incentives remain disabled by default** ([general compute docs](docs/GENERAL_COMPUTE.md), [API](docs/COMPUTE_API.md), [service](docs/COMPUTE_SERVICE.md), [coverage](docs/COMPUTE_DESIGN_COVERAGE.md)) |

## How a round works

```mermaid
flowchart LR
    W[Workers] --> C[Commit] --> M[Mask] --> O[Opening]
    O --> P[Propose] --> A[Attest] --> S[Settle]
    C --> V[Sampled audit] --> S
    D[DPoS session] --> B[Aura blocks] --> F[GRANDPA finality]
```

The top path shows the contribution lifecycle. The candidate blocks reward
payouts on chain ([ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md)).
A sampled audit covers only the selected steps. It cannot establish the
provenance of every update. See [FL verification](docs/FLPOW_SECURITY.md)
and [consensus](docs/CONSENSUS.md).

Syngrad was previously named FLChain. Crates, Python packages, commands,
images and `FLCHAIN_*` settings keep their existing identifiers for compatibility.

<details>
<summary>Cryptography and current protocol capabilities</summary>

**Cryptographic foundation**: salted Merkle commitments to the quantized update
vector, sr25519 VRF audit selection, pairwise-masked secure aggregation
(Bonawitz) with threshold dropout recovery, and sampled Proof-of-Training-
Transcript re-execution. Since FL protocol 9 / runtime spec 44 commitments carry
no VSS integer commitment or range proof
([ADR 0055](docs/adr/0055-vss-in-the-production-profile.md)): it bound only a
worker-chosen scalar and nothing in production verified it after spec 40.

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
| Capability | Value |
|---|---:|
| Runtime `spec_version` | `54` |
| FL protocol version | `13` |
| Consensus | `aura, grandpa` |
| Validator source | `dpos-session` |
| Audit probability (bps) | `2500` |
| Audited PoTT steps per round | `5` |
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
| Runtime pallets | `System, Balances, TransactionPayment, Sudo, Dpos, TaskRegistry, FlPow, Rewards, Timestamp, Authorship, Session, Historical, Aura, Grandpa, Offences, Aggregation, ComputeSettlement, ComputeEconomics, ComputeGovernance` |
| Protobuf package | `flchain.v1` |
| Protobuf `protocol_version` fields | `18` |
| Protobuf `protocol_version` read defaults | `0` |
| Python min supported runtime spec | `54` |
| PoTT required in production | `True` |
| Payload root required in production | `True` |
| Default audit policy configured in production | `True` |
| Unattested finalize allowed in production | `False` |
| Per-shard aggregation rounds | `True` |
| VSS in commitments | `False` |
| Production unpriced tasks | `False` |

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->

The table above is generated from `protocol/current-capabilities.json` and
describes this unreleased source tree. The release being prepared is `v0.5.0`;
its freeze target is stated in `docs/RELEASE.md` and resolves to the
`spec_version` / `FL_PROTOCOL_VERSION` recorded in
`protocol/current-capabilities.json` on the tag commit.

</details>

## Project Status

Python FL services are runnable end-to-end: the worker executes a real local
training loop, the aggregator exposes a gRPC server, and the worker submits
commitments over gRPC. The PyO3 bindings ship as a manifest-verified wheel
built by release CI (or built locally via `maturin` in developer source mode). The
Substrate client is validated end-to-end against a live dev node: worker
registration, sudo task/bootstrap calls, task deployment, multi-round worker
execution, and commitment submission all work against the running
chain. The dev chain now seeds DPoS delegates at genesis and auto-produces
blocks from delegate slots, while the Python client waits for inclusion on new
heads instead of forcing `engine_createBlock` in the default script path. A
first deployable single-node stack is available through the local deployment
scripts. By default those scripts download and verify the pinned `v0.5.0` node
release instead of creating a local Cargo build (use `FLCHAIN_BUILD_FROM_SOURCE=1`
to build from source). The single-node Docker Compose path pulls versioned
runtime images (or builds them locally with the developer build overlay), with
non-root Python containers, privilege dropping for the node, localhost-bound
published ports, read-only root filesystems for the Python services, bounded
container logs, and safer RPC defaults.

> **Scope of "end-to-end" today.** The current worker trains a small
> demonstration model on synthetic data. The V2 vector-aggregation →
> model-update loop (per `docs/V2_DESIGN.md`) is wired end-to-end at demo scale:
> masked vector chunks are opened, checked, aggregated, folded into the global
> model, and redistributed. Protocol 6 supplies the chain-authorized
> dual-secret threshold-unmask control plane for dropout recovery; large-model
> checkpoint transport and a production multi-machine deployment remain
> incomplete;
> distributed pre-training of a 7B+ LLM is a target scenario, not a current
> capability. Block authoring is Aura and finality is GRANDPA; both authority
> keys rotate atomically from the DPoS-elected session set.
>
> **Security semantics, honestly stated** (see `docs/THREAT_MODEL.md`): the
> V1Norm profile is a research prototype — it carries only worker-selected scalar
> telemetry with no proof attached (the VSS NIZKs were removed in spec 44), and
> nothing in it establishes the gradient vector or training
> correctness (that is probabilistic audit + economics). The DP layer is a
> policy *attestation* over the norm path, not enforced per-sample DP-SGD. A
> V2 round record is an accountable claim by a bonded, leader-elected
> aggregator, with chain-side vector binding and aggregate-sketch recomputation.
> Since runtime spec 9 the
> normal protocol path (task creation → verification → audit → settlement →
> pruning) requires **no Root**: tasks are creator-funded (reward escrow),
> rewards are conservation-bound to that escrow. PoTT audit committees are
> sampled from a bonded verifier pool after at least seven eligible bonded
> verifiers remain after excluding the audited worker; before the one-way
> bootstrap latch closes, the active DPoS delegates are the fallback.
> Round-finalization attestations remain a separate DPoS-delegate committee.

| Component | Mechanism status |
|---|---|
| `privacy/` — modular secure aggregation, threshold recovery, DP | Implemented; production policy gates still apply |
| `chain/pallets/fl-pow/` — commitment verification and probabilistic audits | Implemented; fleet calibration and independent verifier capacity remain launch gates |
| `chain/pallets/task-registry/` — task lifecycle and shard scheduler | Implemented |
| `chain/pallets/rewards/` — contribution scoring, slashing and reputation | Implemented with bounded settlement |
| `chain/pallets/dpos/` + runtime/node | Aura/GRANDPA session rotation implemented; real multi-host soak remains a launch gate |
| `fl/` — Python worker, trainer, aggregator and verifier | Implemented for the admitted profiles; protocol-6 threshold-unmask and protocol-5 remote-reveal multi-host acceptance evidence remain launch gates |

### Protocol Hardening Now Enforced

- gRPC submissions carry `proof_worker` so the aggregator binds each registered worker to the same account identity the chain sees.
- The aggregator rejects missing `proof_worker`, unregistered workers, unassigned shards, missing DH key shares, and invalid DP noise commitments.
- Payload-root workers (current payload protocol 5) freeze the complete
  chain-assigned DH cohort before
  commitment, fsync the exact masked chunks, and bind them with a canonical
  payload Merkle root. The aggregator verifies every path against the exact
  finalized commitment before storage; production rejects rootless V1/legacy
  V2 submissions. Per-chunk V3 signatures are transport acknowledgements.
  Protocol 6 emits slashable completion evidence only after the full ordered
  payload matches the commitment and the worker's opening is durable, and the
  chain also requires that exact current-attempt opening before a challenge.
- Protocol-6 secure aggregation freezes one chain-bound cohort, distributes
  dealer-signed pairwise-DH and independent self-mask shares as
  holder-encrypted X25519/HKDF/ChaCha20-Poly1305 envelopes, and waits for
  holder fsync ACKs before masked input. One GRANDPA-finalized immutable plan
  permits pairwise-secret recovery only for dropped dealers and self-mask
  release only for survivors (directly or by threshold fallback); both secret
  kinds for one dealer/plan are rejected. Plan admission reserves one extra
  survivor beyond the reconstruction threshold, and scalar norms use a
  self-mask transcript disjoint from every vector-stream coordinate.
- Runtime spec 38 schedules three distinct worker accounts per shard with a
  deterministic capacity matcher, making that threshold cohort reachable from
  ordinary task assignment. A single machine may host the three worker
  processes for functional testing; operator independence still requires a
  real multi-host campaign.
- The FL-PoW pallet rejects mismatched task epochs, unassigned shard submissions, missing DP attestations, malformed setup parameters, and forged VRF audit proofs.
- VRF-selected commitments enter an on-chain pending-audit queue; audit resolutions are stored on-chain for later slashing/reputation workflows.
- Protocol-5 audit reveals are finite, resource-bounded,
  worker-sr25519-signed v3 envelopes. One finalized chain context binds the
  genesis, audit selection, exact policy and commitment roots; FlPow call 19
  anchors SHA-256 of the exact signed bytes before S3-compatible publication.
  Missing, malformed, wrong-digest, authentication-invalid or resource-excess
  input is `INCONCLUSIVE` and makes the verifier abstain; it is never worker
  `FAIL` or `PASS`. Base/challenge committees use distinct commit–reveal calls,
  and chain/object state is retained through the fraud-challenge lifecycle.

### Security-Audit Remediation (2026-06)

Two audit rounds plus follow-ups (see `CHANGELOG.md`) hardened the stack:

- **Secure aggregation** now masks over the output group `Z_{2^k}` (default 64-bit, configurable) with full-width masks combined modulo `2^k`, so a single masked value is uniformly random to an honest-but-curious aggregator (previously 48-bit, non-modular).
- **Declared DP policy and budget are enforced on-chain; DP-SGD execution is not**: commitments bind sigma, sample rate, clip norm and accountant id, while `MinDpSigmaQuantized` plus the per-worker/task budget reject under-declared or exhausted policies. Selected audits verify disclosure consistency for the delayed chain beacon, immutable-key VRF and reproducible scalar-noise attestation. These checks do not prove that the model update used that noise or that Opacus per-sample DP-SGD ran.
- **Consensus safety**: length-safe parent-hash handling (no `on_initialize`
  panic), legacy norm-record sentinels are inert compatibility data under spec
  39, and DPoS weights are declared via a benchmark-ready `WeightInfo` trait.
- **Compose security defaults fail closed**: production mode keeps insecure
  gRPC and dev keys off, and the aggregator refuses plaintext public binds.
  These defaults are not a production-readiness claim; the remaining launch
  gates are tracked in `docs/PRODUCTION_READINESS.md`.

### Deployment evidence

See [production readiness](docs/PRODUCTION_READINESS.md) for the evidence
behind each launch decision. Outstanding work includes
[fleet calibration](docs/FLEET_CALIBRATION.md), independent verifier
capacity and [multi-host testing](docs/WAN_NETWORK_ACCEPTANCE.md).

### Known Gaps

- **Block authoring is validated end-to-end.** Aura authoring works out of the
  box for keyring nodes (the runtime implements `generate_session_keys`, and the
  node additionally inserts the dev-authority Aura key from the dev seed), the
  `local` chain spec ships its intended genesis (Alice sudo, endowed balances,
  Alice/Bob/Charlie DPoS candidates → three Aura authorities), and the
  multi-validator Docker topology forms a network (corrected bootnode peer id +
  pinned per-node keys). Verified against running nodes: a single `--alice` node
  authors a block every ~3s, and on `local` both Alice and Bob author their
  round-robin slots while additional validators sync. Aura and GRANDPA are both
  wired into the node service (`sc_consensus_aura` + `sc_consensus_grandpa`);
  consensus keys rotate with the DPoS session. The remaining operational gap is
  multi-machine finality soak validation, not the missing finality gadget.
- **V2 vector aggregation closed loop is now wired end-to-end at demo scale.**
  Workers train from the shared global model, commit the update on-chain
  (V2Sketch), upload pairwise-masked vector chunks, and open delayed-shared-seed
  sketch coordinates; the aggregator unmasks the coordinate-wise sum, audits it
  against the Merkle-verified openings, folds the FedAvg mean delta into the
  global model, and redistributes it for the next round
  (`scripts/local_testnet.sh experiment --v2-loop`). Protocol 6 adds the
  dual-secret threshold-unmask gRPC lifecycle used for dropout recovery. It
  purpose-separates pairwise masking keys from self-mask seeds and relay keys,
  durably acknowledges encrypted holder shares, and authorizes reveal from a
  finalized immutable chain plan. Remaining V2 work is CID/IPFS-based
  checkpoint transport for large models (the global delta ships inline over
  gRPC today) and real multi-machine deployment. Distributed 7B+ LLM
  pre-training remains the target scenario, not the current scale.
- **Multi-machine topology**: a single-host 3-validator Docker Compose stack now
  forms a network, and the devnet generator provisions per-host libp2p keys,
  external bootnode/reserved-peer addresses and role-specific identities. A
  production multi-*machine* authority/control-plane bundle and WAN/finality
  soak are not yet shipped. Protocol 5 now provides a chain-anchored,
  role-scoped S3-compatible audit-reveal path; production multi-host launch
  still requires reviewed bucket/IAM/KMS retention controls and real failure/
  soak evidence. SSE-KMS is not committee-only client encryption, and an
  unavailable object remains unattributable and therefore `INCONCLUSIVE`.
  Protocol 6's encrypted threshold-share relay and durable holder-ACK barrier
  likewise have no real multi-host partition/restart/holder-independence
  acceptance result yet; missing state or shares fail closed and are not
  worker fault.
  Docker Compose is secure-by-default (`FLCHAIN_DEPLOYMENT_MODE=production`,
  insecure gRPC and dev keys off); local dev opts down via the banner-marked
  `docker/compose.env.example`, and `production` mode rejects dev authority flags,
  Unsafe RPC, `rpc-cors=all`, and public binds unless an operator explicitly opts
  in.
- **Pallet weights** are conservative `DbWeight`-scaled bounds behind a `WeightInfo` trait; the DPoS benchmarks run on-hardware in CI, but generating tuned production weight constants on representative validator hardware remains an ops step (see [docs/BENCHMARKING.md](docs/BENCHMARKING.md)).
- **Transaction validity** now uses standard `CheckNonce` plus balances and transaction payment in the runtime. Remaining production work is operational funding/key management for non-dev accounts, not a custom nonce bypass.
- **Distribution size** is role-specific. The standalone node binary is in the
  tens-of-megabytes class and does not require Rust or Cargo. The worker image
  is larger because it contains PyTorch and the machine-learning runtime, but
  release images contain no Rust toolchain, `target/` tree, or compiler cache.
  Full source builds remain intentionally developer-only.
- **Rust privacy wheel**: vector masking, sr25519 VRF and threshold unmasking need the `flchain_privacy` PyO3 wheel. Release CI builds it and runs the Rust-backend test suites (`privacy/python/tests/` plus the `importorskip`-guarded `fl/tests/` cases), so the production path is exercised before publication.
- **DH dropout recovery** is wired through the protocol-6 gRPC control plane.
  Each dealer signs Shamir shares of both its X25519 masking secret and an
  independent self-mask seed (GF(2^8), at most 255 holders), and encrypts them
  end to end to dedicated holder relay keys. The coordinator verifies context,
  dealer/holder attribution, signatures, duplicates, threshold, finalized plan
  and recovered DH public key. It may reconstruct the pairwise secret only for
  a dropped dealer; a survivor releases only its self-mask seed directly or by
  threshold fallback, never both classes. The historical value and vector
  reveal RPCs remain separately decodable but are not v6 fallbacks. Worker
  replay, atomic dealer batches, aggregator active-round journaling and
  two-phase model application preserve the admitted round across process
  restart. Real multi-machine holder-independence, partition and restart
  acceptance remain deployment gates (see ADR 0038).
- **Manual sealing** is still available as an escape hatch by exporting `CHAIN_AUTO_SEAL=1`, but the default local path now waits for DPoS/Aura-authored blocks instead.

## Layout

```
privacy/                       Rust + PyO3: Bonawitz SecAgg, Shamir/X25519 recovery, DP, SR25519 VRF
chain/
  runtime/                     WASM runtime, consensus and pallet composition
  node/                        Substrate node binary (Aura + GRANDPA service, chain specs)
  pallets/
    dpos/                      DPoS validator election; SessionManager for Aura/GRANDPA keys
    task-registry/             Training task lifecycle, worker/aggregator/verifier bonds, dataset commitments
    fl-pow/                    Commitment verification, VRF audit selection, PoTT, committee votes
    rewards/                   Contribution scoring, reward ledger, slashing, EMA reputation
    aggregation/               Per-shard round state machine, openings, proposal, attestation
    compute-*/                 Compute settlement, economics and governance
fl/                            Python: FL worker, aggregator, verifier, chain client, DP, quantizer
proto/                         Protobuf / gRPC message definitions
docker/                        Multi-arch Dockerfiles and Compose stacks
protocol/                      Generated protocol capability manifest (checked in)
docs/                          Architecture, security, threat model, and deployment docs
scripts/                       Setup, release verification, and operational scripts
```

## Developer Source Build (Explicit Opt-In)

From the repository root, choose **one** of the following paths. Native
builds run on Linux, macOS or WSL2. Windows users can also use Docker Desktop
with Linux containers. Allow several gigabytes for build output. On restricted networks
(Docker Hub, crates.io or PyPI blocked) see
[docs/DEPLOYMENT.md, "Restricted-network image builds"](docs/DEPLOYMENT.md#restricted-network-image-builds).

```bash
export FLCHAIN_BUILD_FROM_SOURCE=1
bash scripts/setup.sh --role worker   # installs toolchain and builds the wheel
bash scripts/local_testnet.sh up      # builds the node into target/
bash scripts/local_testnet.sh status
bash scripts/local_testnet.sh down    # stop when finished
```

For a local Docker build, use Bash with Docker Compose v2.

```bash
# Build one image at a time on small Docker VMs, then start without pulling.
for service in node aggregator worker; do
  docker compose --env-file docker/compose.env.example \
    -f docker/docker-compose.yml -f docker/docker-compose.build.yml \
    build "$service"
done
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.build.yml up -d --no-build node aggregator worker
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml -f docker/docker-compose.build.yml ps
# Stop when finished.
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml -f docker/docker-compose.build.yml down
```

The example env runs the single node on the `dev` spec: a lone node on the
three-authority `local` spec never authors with 0 peers. Use `local` only for
the multi-validator profile. See
[docs/DEPLOYMENT.md, "Building from source"](docs/DEPLOYMENT.md#building-from-source-current-deployment-path)
for ports, Compose project names (`-p`) and memory notes.

## Prebuilt Installation

Use this path only after **v0.5.0** is published. It verifies the
release manifest, runtime/protocol compatibility, and SHA-256 before using any
node or Python artifact. It never invokes Cargo or `maturin`, never installs an
editable package from the checkout, never uses a mutable latest-release
endpoint, and never writes a repository `target/` directory. (If you are
developing locally or before the `v0.5.0` release artifacts are published, use
[Developer Source Build](#developer-source-build-explicit-opt-in).)

Setup is role-specific so a node operator never downloads the machine-learning
stack:

| Command | Installs | PyTorch |
|---|---|---|
| `bash scripts/setup.sh` | Verified node binary only | No |
| `bash scripts/setup.sh --role aggregator` | Node + release FL/aggregator wheels | No |
| `bash scripts/setup.sh --role worker` | Node + release FL/worker wheels | Yes |

The native GNU/Linux node is intentionally ABI-qualified. The x86_64 asset
requires glibc 2.35 or newer (Ubuntu 22.04 baseline); the aarch64 asset requires
glibc 2.39 or newer (Ubuntu 24.04 baseline). Setup detects libc before asset
selection and rejects musl, an unknown libc, or an older glibc instead of
downloading an incompatible Ubuntu binary. Use the digest-pinned node image on
those systems. macOS and native Windows paths are unaffected.

### macOS, Linux, and Windows via WSL2

```bash
git clone https://github.com/PatrickEleeve/Syngrad.git
cd Syngrad

# Pin the release used by both setup and the local node helper.
export FLCHAIN_VERSION=v0.5.0

# Lightweight default: download and verify only the node binary.
bash scripts/setup.sh
bash scripts/local_testnet.sh node

# Choose aggregator for a control-plane-only host (still no PyTorch).
# Production uses the aggregator image by manifest digest.
FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1 bash scripts/setup.sh --role aggregator
bash scripts/local_testnet.sh up
```

For an all-in-one local training test, choose the worker role on a checkout
without an existing `.venv`. Its environment is a strict superset and can run
the local aggregator too, so do not install the aggregator role first:

```bash
export FLCHAIN_VERSION=v0.5.0
FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1 bash scripts/setup.sh --role worker
bash scripts/local_testnet.sh smoke

# Multi-epoch experiment + live dashboard (use a second terminal for dashboard).
bash scripts/local_testnet.sh experiment --rounds 5
bash scripts/local_testnet.sh dashboard        # → http://127.0.0.1:8090/

# Tear down.
bash scripts/local_testnet.sh down
```

The default node role creates no Python environment. Its Python-free resolver
accepts only the release fixed by this checkout and verifies the exact node
entry in that Release's `SHA256SUMS`; use a matching checkout or a
manifest-digest-pinned image for another version.

The explicitly acknowledged native aggregator and worker convenience roles
create `.venv`; `local_testnet.sh` uses it automatically. Their `flchain-fl`,
privacy-wheel, and dependency-lock assets are manifest-selected and hashed.
Third-party PyPI dependencies are installed at the exact versions and wheel
hashes recorded in the release lock. The worker alone installs Torch 2.13.0
from a CPU-only channel and verifies CUDA is absent, but that Torch wheel is
version-pinned rather than release-manifest/hash-pinned. Each successful
install writes a role/version/asset-hash receipt into `.venv`; switching roles
requires a clean environment. The native path is therefore for local
convenience, while production reproducibility is the role OCI image pinned by
manifest digest. In prebuilt mode the runtime rejects `FLCHAIN_PYTHON`
overrides, editable packages, stale package versions, and already-running
daemons from a different runtime; custom interpreters remain available only in
the explicit developer source mode. A bare
`local_testnet.sh up` after node-only setup fails before starting anything and
prints the required aggregator setup command.

When using WSL2, `http://127.0.0.1:8090/` is directly reachable from the
Windows browser. A checkout under `/mnt/c/...` is acceptable for the prebuilt
path; the WSL-filesystem recommendation applies only to developer source builds.

### Native Windows (Docker Desktop)

Native Windows uses an existing Docker installation for the node. The default
PowerShell setup validates the same v0.5.0 manifest and pulls only the node
image by its immutable SHA-256 digest; it does not create a virtualenv or pull
the much larger worker image:

```powershell
$env:FLCHAIN_VERSION = "v0.5.0"
.\scripts\setup.ps1
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --no-build node

# Optional native Python convenience roles use verified release assets.
# Choose one role for a given .venv; worker is the all-in-one superset.
$env:FLCHAIN_NATIVE_PYTHON_CONVENIENCE = "1"
.\scripts\setup.ps1 --role aggregator   # no PyTorch
# Or, instead: .\scripts\setup.ps1 --role worker  # CPU-only Torch 2.13.0
```

`setup.ps1` does not install Docker. If Docker is not already present, use the
WSL2 node-binary path above. It supports Windows PowerShell 5.1 and PowerShell
7, enforces TLS 1.2 with bounded downloads, and never silently uses a local
wheel, compiler, or mutable release.

## Deployment

Training modes have separate admission: ordinary synchronous FL has no gigabit
requirement; the local experimental engine supports durable synchronous and
buffered asynchronous weights; Gloo/DDP uses reviewed gang placement plus either
a legacy performance profile or a workload/deadline communication budget.
Production secure aggregation remains chain-round synchronous. See
[mode support, limits and runnable local commands](docs/FEDERATED_MODES.md).

For a local macOS, Linux, or WSL2 deployment, the host helper uses the verified
v0.5.0 release by default:

```bash
# Full single-host test: install the worker superset once, then reuse it for
# the aggregator and worker processes (no role switching in the same .venv).
export FLCHAIN_VERSION=v0.5.0
FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1 bash scripts/setup.sh --role worker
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

`scripts/local_testnet.sh` also accepts
`FLCHAIN_NODE_BIN=/abs/path/to/flchain-node` as an explicit, user-trusted binary
override. Without that override it downloads and verifies the fixed release; it
does not fall back to a compiler.
`scripts/run_worker.sh` and `scripts/deploy_task.py` now default to
`CHAIN_AUTO_SEAL=0`, which means they wait for the dev node's DPoS-authored
blocks; export `CHAIN_AUTO_SEAL=1` only if you want to force legacy
`engine_createBlock` behavior.

The single-node Docker Compose path pulls the release images. Until `v0.5.0`
is published, add `-f docker/docker-compose.build.yml` and `--build` instead
of `pull` (see [Developer Source Build](#developer-source-build-explicit-opt-in)):

```bash
# Pull and start the hardened single-node stack from v0.5.0 images.
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml pull node aggregator worker
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --no-build

# Inspect service health / logs
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml ps
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml logs --tail=100 node aggregator worker

# Tear it down when done
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml down -v
```

The Docker deployment now externalizes the main hardening knobs through env
interpolation. Start from [docker/compose.env.example](docker/compose.env.example),
copy it to a private env file, and replace the dev identities before using the
stack outside local testing. The validated single-node Compose path still keeps
`rpc-cors=all` inside the Docker network so the worker can reach the node by
service name, while published RPC and P2P ports remain bound to localhost.
The example env file is intentionally local-only; production env files should
pass `python3 scripts/validate_deployment_env.py --mode production <env-file>`
before launch. See [DEPLOYMENT_SECURITY.md](docs/DEPLOYMENT_SECURITY.md)
for the local-only defaults and production checklist.

```bash
# Example override file
cp docker/compose.env.example docker/compose.env

# Then pull and launch with your private env file.
docker compose --env-file docker/compose.env -f docker/docker-compose.yml pull
docker compose --env-file docker/compose.env -f docker/docker-compose.yml up -d --no-build
```

### Low-Memory Multi-Node Validation

For a single 16GB developer machine, use the low-memory wrapper instead of the
full multi-validator profile. The wrapper calculates the selected container
memory limits before starting anything and refuses to run if the sum exceeds the
configured budget.

Default low-memory topology:

| Service class | Count | Limit each | Total |
|---|---:|---:|---:|
| Validator nodes | 3 | 1536 MiB | 4608 MiB |
| Aggregator | 1 | 512 MiB | 512 MiB |
| Workers | 2 | 1024 MiB | 2048 MiB |
| **Default budget** |  |  | **7168 MiB** |

```bash
# Show the selected services and memory budget; starts nothing
scripts/local_multinode_lowmem.sh plan

# Start 3 validators + aggregator + 2 workers under the low-memory limits
scripts/local_multinode_lowmem.sh up

# Start only validators + aggregator if available RAM is very tight
FLCHAIN_LOWMEM_WORKERS=0 scripts/local_multinode_lowmem.sh up-control

# Inspect / stop
scripts/local_multinode_lowmem.sh ps
scripts/local_multinode_lowmem.sh logs node
scripts/local_multinode_lowmem.sh down -v
```

The default refusal threshold is `FLCHAIN_LOWMEM_MAX_TOTAL_MB=12288`, with a hard
cap of `15360` MiB. These limits constrain Docker containers, not other desktop
applications; on Docker Desktop, set Docker's own memory limit below your
available RAM before running the stack.

You can also start the monitoring stack on top of the same deployment:

```bash
# Start monitor exporter + Prometheus + Grafana
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile monitoring pull monitor prometheus grafana
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile monitoring up -d --no-build monitor prometheus grafana

# Multi-worker + monitoring together
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile multiworker --profile monitoring pull
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile multiworker --profile monitoring up -d --no-build
```

With the monitoring profile enabled, the default local endpoints are:

- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3000`
- monitor exporter: `http://127.0.0.1:9108/metrics`

The standalone node binary is in the tens-of-megabytes class. Its container also
includes a minimal operating-system layer, but a node-only operator can pull
only `flchain-node:v0.5.0` and avoid the worker image entirely. The worker image
is substantially larger because it carries PyTorch and the machine-learning
runtime; its final runtime layer still contains no Rust toolchain, Cargo cache,
or `target/` build tree. This remains a hardened single-node dev deployment,
not a full production validator topology, but it adds restart policies,
graceful stop windows, PID limits, read-only Python root filesystems, and a
worker health probe on top of the earlier non-root and localhost-bind changes.

## Releases

- Track version history in `CHANGELOG.md`.
- Follow the release checklist in `docs/RELEASE.md`.
- Create and push a version tag with `scripts/release.sh vX.Y.Z`.

## Tech Stack

| Layer | Technology |
|---|---|
| Blockchain | Substrate (Polkadot SDK), FRAME pallets |
| Consensus | Aura slot authoring + GRANDPA finality over DPoS-elected session authorities; FL-PoW is a separate contribution-verification path |
| Cryptography | Salted Merkle vector commitments, sr25519 VRF, X25519 pairwise masking, Shamir threshold recovery |
| FL Engine | Python: worker/aggregator with full-width modular secure aggregation (Bonawitz), optional Opacus DP-SGD |
| Privacy | Differential privacy (RDP accountant + on-chain declared-policy budget), reproducible DP noise attestation, semi-honest secure aggregation |

## References

1. K. Bonawitz et al. *"Practical Secure Aggregation for Privacy-Preserving Machine Learning."* CCS '17.

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [PRIVACY.md](docs/PRIVACY.md), [API.md](docs/API.md),
[DEPLOYMENT_SECURITY.md](docs/DEPLOYMENT_SECURITY.md), and [BENCHMARKING.md](docs/BENCHMARKING.md)
for the current protocol, interface, deployment, and weights documentation.

## General compute development

The confirmed long-term goals are project fundraising and compute-provider
incentives through FLChain's own token. The next priority is a small test-token
market with real tasks, measured costs, verifiable results and failure recovery.
The [compute market validation plan](docs/COMPUTE_MARKET_VALIDATION_PLAN.md)
separates customer demand, provider economics and token utility, and records
outstanding experiment decisions. It does not approve issuance or allocations.

The [general compute foundation](docs/GENERAL_COMPUTE.md) includes local
byte-level language-model pretraining and extensible model registration.
The development runtime also includes native compute escrow, signed receipts,
disputes, collateral and funded incentive pools, backed by a PostgreSQL control
plane and an isolated OCI executor. See the [compute API](docs/COMPUTE_API.md),
[worker service](docs/COMPUTE_SERVICE.md) and
[design coverage](docs/COMPUTE_DESIGN_COVERAGE.md). Reproduction commands and
recorded results are in [compute validation](docs/COMPUTE_VALIDATION.md).

The native settlement integration uses a deterministic CPU batch fixture on a
local development chain. The [remote compute extension](docs/COMPUTE_REMOTE.md)
adds HTTPS worker/artifact transport, pinned workload adapters, language-model
training/resume/inference and explicit GPU device leases. Actual GPU and
multi-host acceptance, distributed training, arbitrary-model verification and
production economics still require work. Production compute admission and
incentive spending remain disabled by default.

## Security

Please report security vulnerabilities privately as described in
[`SECURITY.md`](SECURITY.md).

## License

- Unless otherwise noted, this repository is licensed under the
  [Apache License, Version 2.0](LICENSE).
- The Substrate node binary crate under [`chain/node/`](chain/node/) is
  licensed under the [GNU General Public License v3.0 or later](chain/node/LICENSE)
  for compatibility with upstream Substrate client (`sc-*`) crates.
