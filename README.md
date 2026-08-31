# FLChain

Decentralized compute network for Federated Learning training tasks. Aura and
GRANDPA provide consensus over DPoS-elected session authorities; the separate
FL-PoW path verifies and rewards worker contributions without participating in
fork choice or block finality.

**Cryptographic foundation**: Verifiable Secret Sharing over rings with Integer Commitments in RSA groups (QR_N), adapted from *"A Proof System for Rings"* (Chen, Guo, Liu — NYU Shanghai, 2025).

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
| Capability | Value |
|---|---:|
| Runtime `spec_version` | `38` |
| FL protocol version | `6` |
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
| Python min supported runtime spec | `38` |
| PoTT required in production | `True` |
| Payload root required in production | `True` |
| Default audit policy configured in production | `True` |
| Unattested finalize allowed in production | `False` |
| Per-shard aggregation rounds | `True` |
| Production insecure demo RSA params | `False` |
| Production unpriced tasks | `False` |

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->

## Project Status

Python FL services are runnable end-to-end: the worker executes a real local
training loop, the aggregator exposes a gRPC server, PyO3 bindings build via
`maturin`, and the Rust VSS backend submits commitments over gRPC. The
Substrate client is validated end-to-end against a live dev node: worker
registration, sudo task/bootstrap calls, task deployment, multi-round worker
execution, and Rust VSS commitment submission all work against the running
chain. The dev chain now seeds DPoS delegates at genesis and auto-produces
blocks from delegate slots, while the Python client waits for inclusion on new
heads instead of forcing `engine_createBlock` in the default script path. A
first deployable single-node stack is available through the local deployment
scripts, and repeated local smoke runs can reuse an existing node binary to
avoid paying the full Cargo/Substrate rebuild cost each time. The single-node
Docker Compose path is also validated end-to-end, with non-root Python
containers, privilege dropping for the node, localhost-bound published ports,
read-only root filesystems for the Python services, bounded container logs, and
safer RPC defaults.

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
> V1Norm profile is a research prototype — its NIZKs prove range/consistency of
> the committed scalar *norm* only, not the gradient vector and not training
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
| `privacy/` — VSS, NIZK, modular secure aggregation, DP | Implemented; production ceremony and policy gates still apply |
| `chain/pallets/fl-pow/` — commitment verification and probabilistic audits | Implemented; fleet calibration and independent verifier capacity remain launch gates |
| `chain/pallets/task-registry/` — task lifecycle and shard scheduler | Implemented |
| `chain/pallets/rewards/` — contribution scoring, slashing and reputation | Implemented with bounded settlement |
| `chain/pallets/dpos/` + runtime/node | Aura/GRANDPA session rotation implemented; real multi-host soak remains a launch gate |
| `fl/` — Python worker, trainer, aggregator and verifier | Implemented for the admitted profiles; protocol-6 threshold-unmask and protocol-5 remote-reveal multi-host acceptance evidence remain launch gates |

### Protocol Hardening Now Enforced

- VSS Fiat-Shamir transcripts are bound to `(task_id, epoch, shard_index, worker account bytes, model_hash)`.
- gRPC submissions carry `proof_worker` so aggregator verification uses the same worker identity as chain verification.
- The aggregator rejects missing `proof_worker`, context replay, unregistered workers, unassigned shards, missing DH key shares, and invalid DP noise commitments.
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
- **DP policy and budget are enforced on-chain; DP-SGD execution is not**: commitments bind sigma, sample rate, clip norm and accountant id, while `MinDpSigmaQuantized` plus the per-worker/task budget reject under-declared or exhausted policies. Selected audits verify the delayed chain beacon, immutable-key VRF and reproducible noise attestation. This protects the committed scalar-norm path; Opacus per-sample DP-SGD is available but is not automatically proven by the chain.
- **Consensus safety**: length-safe parent-hash handling (no `on_initialize` panic), fresh workers without a calibrated baseline are forced into the audit set, and DPoS weights are declared via a benchmark-ready `WeightInfo` trait.
- **Compose security defaults fail closed**: production mode keeps insecure
  gRPC and dev keys off, and the aggregator refuses plaintext public binds.
  These defaults are not a production-readiness claim; the remaining launch
  gates are tracked in `docs/PRODUCTION_READINESS.md`.

### Development Phases

```
Phase 1  Foundation          [##########] complete
Phase 2  Privacy / VSS       [##########] complete
Phase 3  Incentives & Scale  [##########] ~95% (rewards/slashing on real staked bond, VRF audit w/ hardened entropy, adaptive difficulty, model sharding, low-mem multi-node; large-scale multi-machine validation pending)
Phase 4  Hardening           [#########-] ~90% (security-audit rounds + a project-status remediation pass: ZK-hiding blinding fix, Mironov RDP bound in Rust, real stake slashing, fl-pow weights, verified block authoring + local multi-validator networking; V2 vector-aggregation closed loop foundations in place, Aura + GRANDPA finality wired with DPoS-rotated session keys)
```

> The single-host 3-validator chain builds and runs. See **Known Gaps** for the
> production multi-machine topology, remote audit-reveal acceptance and
> large-model/vector-dropout work that remain in progress. Repository tests do
> not substitute for fleet calibration or WAN/failure-soak evidence.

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
- **RSA setup ceremony** still assumes trusted safe-prime generation; public parameter validation and a demo/production admission gate are now in code, but distributed or transparent setup remains future operational work.
- **Pallet weights** are conservative `DbWeight`-scaled bounds behind a `WeightInfo` trait; the DPoS benchmarks run on-hardware in CI, but generating tuned production weight constants on representative validator hardware remains an ops step (see [docs/BENCHMARKING.md](docs/BENCHMARKING.md)).
- **Transaction validity** now uses standard `CheckNonce` plus balances and transaction payment in the runtime. Remaining production work is operational funding/key management for non-dev accounts, not a custom nonce bypass.
- **Node / runtime builds** are still heavy because of the Substrate dependency graph; use `FLCHAIN_SKIP_NODE_BUILD=1` once `target/debug/flchain-node` already exists to speed up repeat smoke runs.
- **Pure-Python VSS fallback** uses a simplified proof. The Rust/PyO3 backend (`USE_RUST_VSS=1`) carries the full Boudot-style range proof and is the production path. The `privacy-wheel` CI job now builds the `flchain_privacy` wheel and runs the Rust-backend test suites (`privacy/python/tests/` plus the previously `importorskip`-guarded `fl/tests/` cases), so the production path is exercised on every push.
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
privacy/                       Rust: integer commitments, VSS, Σ-protocol NIZKs, DP, secure agg
chain/
  runtime/                     WASM runtime (construct_runtime! with 4 pallets)
  node/                        Substrate node binary (DPoS-gated dev consensus)
  pallets/
    fl-pow/                    On-chain gradient commitment verification
    task-registry/             Training task lifecycle & shard assignment
    rewards/                   ContributionWeight rewards (Shapley-style), escalating slashing, EMA reputation
    dpos/                      Delegate election & slot rotation pallet
fl/                            Python: FL worker, VSS prover, aggregator, DP, quantizer
proto/                         Protobuf message definitions
docs/                          Architecture, privacy, and API documentation
scripts/                       Helper scripts (smoke tests)
```

## Quick Start

Supported platforms: **macOS** and **Linux**, including **Windows via WSL2**.
On **native Windows (PowerShell)** the Substrate node cannot be built
(upstream limitation) — the node runs in Docker Desktop and the experiment
layer runs natively; see the PowerShell section below.

```bash
# 0. One-command environment setup (idempotent; installs system deps, Rust,
#    a .venv with all Python deps, and the flchain_privacy wheel)
bash scripts/setup.sh          # or: bash scripts/setup.sh doctor  (check only)

# 1. Start the local stack (node + aggregator; first run cargo-builds the node)
bash scripts/local_testnet.sh up

# 2. One-round end-to-end smoke test
bash scripts/local_testnet.sh smoke

# 3. Multi-epoch experiment + live dashboard (second terminal for the dashboard)
bash scripts/local_testnet.sh experiment --rounds 5
bash scripts/local_testnet.sh dashboard        # → http://127.0.0.1:8090/

# Tear down
bash scripts/local_testnet.sh down
```

All helper scripts automatically use the `.venv` created by `setup.sh`
(override with `FLCHAIN_PYTHON=/path/to/python`).

> **Windows/WSL note**: clone the repo into the WSL filesystem (e.g. `~/FLChain`),
> not a `/mnt/c/...` Windows mount — Rust builds on Windows mounts are ~10x
> slower. `http://127.0.0.1:8090/` served inside WSL is directly reachable from
> the Windows browser.

### Native Windows (PowerShell + Docker Desktop)

The chain node runs in Docker Desktop; the experiment scripts run natively:

```powershell
.\scripts\setup.ps1            # venv + deps + flchain_privacy wheel (or: setup.ps1 doctor)
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d node
python scripts\run_experiment.py --rounds 5 --allow-dev-keys
python scripts\dashboard.py    # → http://127.0.0.1:8090/
```

`setup.ps1` resolves the `flchain_privacy` wheel in order: a matching wheel in
`dist\`, a local maturin build (if a Rust toolchain is installed), or the
latest GitHub release — release wheels for Linux/macOS/Windows are built by
`.github/workflows/wheels.yml` on every version tag.

Developer one-liners:

```bash
cd fl && uv run pytest                                    # Python tests
maturin build -m privacy/python/Cargo.toml --release     # PyO3 bindings
cargo check --workspace                                   # Rust crates
FLCHAIN_SKIP_NODE_BUILD=1 scripts/local_testnet.sh smoke  # reuse built node
```

## Deployment

For the first deployable version, use the host-based deployment scripts:

```bash
# Start the node + aggregator control plane
scripts/local_testnet.sh up

# Reuse a prebuilt node binary when you only want to re-run the stack
FLCHAIN_SKIP_NODE_BUILD=1 scripts/local_testnet.sh up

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

`scripts/local_testnet.sh` also accepts `FLCHAIN_NODE_BIN=/abs/path/to/flchain-node`
if you want to launch a non-default node binary. `FLCHAIN_SKIP_NODE_BUILD=1`
then tells the script to trust that binary instead of rebuilding `flchain-node`.
`scripts/run_worker.sh` and `scripts/deploy_task.py` now default to
`CHAIN_AUTO_SEAL=0`, which means they wait for the dev node's DPoS-authored
blocks; export `CHAIN_AUTO_SEAL=1` only if you want to force legacy
`engine_createBlock` behavior.

The single-node Docker Compose path is also validated in this environment:

```bash
# Build and start the hardened single-node stack
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --build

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

# Then launch with your private env file
DEBIAN_MIRROR=https://mirrors.aliyun.com/debian \
DEBIAN_SECURITY_MIRROR=https://mirrors.aliyun.com/debian-security \
PYTORCH_EXTRA_INDEX_URL=https://download.pytorch.org/whl/cpu \
docker compose --env-file docker/compose.env -f docker/docker-compose.yml up -d --build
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
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile monitoring up -d monitor prometheus grafana

# Multi-worker + monitoring together
docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml --profile multiworker --profile monitoring up -d --build
```

With the monitoring profile enabled, the default local endpoints are:

- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3000`
- monitor exporter: `http://127.0.0.1:9108/metrics`

The first `node` image build is intentionally heavy because it compiles the full
Substrate runtime in release mode; subsequent Compose runs reuse Docker layer
cache and are much faster. This remains a hardened single-node dev deployment,
not a full production validator topology, but it now adds restart policies,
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
| Cryptography | Integer Commitments over QR_N, Σ-protocol NIZKs (Fiat-Shamir) |
| FL Engine | Python: worker/aggregator with full-width modular secure aggregation (Bonawitz), optional Opacus DP-SGD |
| Privacy | VSS input validation, differential privacy (RDP accountant + on-chain minimum-sigma), reproducible DP noise attestation |

## References

1. Z. Chen, K. Guo, P. Liu. *"A Proof System for Rings."* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *"Efficient proofs that a committed number lies in an interval."* EUROCRYPT '00.
3. K. Bonawitz et al. *"Practical Secure Aggregation for Privacy-Preserving Machine Learning."* CCS '17.

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [PRIVACY.md](docs/PRIVACY.md), [API.md](docs/API.md),
[DEPLOYMENT_SECURITY.md](docs/DEPLOYMENT_SECURITY.md), and [BENCHMARKING.md](docs/BENCHMARKING.md)
for the current protocol, interface, deployment, and weights documentation.
