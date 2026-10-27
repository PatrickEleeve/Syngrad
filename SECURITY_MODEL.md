# FLChain Security Model

Builds on the repository's own security documents, which remain authoritative:
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (actors, defence layers, ranked open risks),
[`docs/DEPLOYMENT_SECURITY.md`](docs/DEPLOYMENT_SECURITY.md) (local-only defaults, production gate),
[`docs/FLPOW_SECURITY.md`](docs/FLPOW_SECURITY.md), [`docs/PRIVACY.md`](docs/PRIVACY.md) and `AGENTS.md` (hard invariants).
Infrastructure considered: the in-repo `docker/` Compose stacks and the S3/KMS CloudFormation templates in `scripts/`. No separate infrastructure repository.

## System overview and trust boundaries

FLChain is a Substrate chain (Aura + GRANDPA over a DPoS-elected validator set) plus a Python federated-learning plane.
Chain safety comes only from DPoS/Aura/GRANDPA; FL-PoW is a contribution-admission and sampled-audit layer that governs rewards and slashing, never block ordering.
Trust boundaries:

1. **Extrinsic boundary** – any signed account can call the custom pallets; Root is a single sudo key on the bootstrap testnet (`pallet_sudo` in `chain/runtime/src/lib.rs`).
2. **Node RPC / p2p boundary** – standard Substrate RPC only (`chain/node/src/rpc.rs` exposes no custom methods); Compose binds RPC/p2p to 127.0.0.1 by default.
3. **Aggregator gRPC boundary** – workers stream masked payloads, threshold-unmask envelopes and openings to the round leader (`fl/flchain_fl/aggregator.py`); bearer token required for non-loopback binds, TLS in production overlays.
4. **Worker ↔ worker (via relay)** – X25519/HKDF/ChaCha20-Poly1305 share envelopes; the aggregator must never see plaintext shares (`threshold_unmask.py`, `privacy/src/secure_agg/`).
5. **Audit-reveal object store** – S3 + SSE-KMS with separate writer/reader/janitor roles (`audit_object_store.py`, `scripts/audit-reveal-s3-*.json`); a trusted control plane, not a verifier.
6. **Off-chain chain reads** – Python roles must trust only GRANDPA-finalized state (`chain_client.py`).

## Components

| Component | Code | Notes |
|---|---|---|
| **chain-runtime-consensus** | `chain/runtime/`, `chain/node/`, `chain/pallets/dpos/` | Runtime composition, sudo, Aura/GRANDPA service, DPoS election and session keys |
| **fl-pow-pallets** | `chain/pallets/fl-pow/`, `chain/pallets/task-registry/` | Commitment admission, VRF audit selection, PoTT committees, task lifecycle, bonds |
| **rewards-aggregation-pallets** | `chain/pallets/rewards/`, `chain/pallets/aggregation/` | Reward pot, slashing, reputation, per-shard round state machine, attestation, challenges |
| **fl-aggregator** | `fl/flchain_fl/aggregator*.py`, `leader.py`, `threshold_unmask_relay_state.py`, `da_*.py`, `proto/` | Public gRPC surface, round leader, unmask relay, DA publication |
| **fl-worker-verifier** | `fl/flchain_fl/` (worker, verifier, chain_client, pott, transcript_audit, audit_*, dp, secure_agg, threshold_unmask, …) | Training, commitments, audits, reveal handling, finalized chain reads |
| **privacy-crypto** | `privacy/` | Rust pairwise masking, Shamir/threshold recovery, DP noise/accountant |
| **ops-infra** | `docker/`, `scripts/` (faucet, dashboard, monitor, deploy/validation scripts, CloudFormation) | Deployment topology, production gates, testnet faucet, monitoring |

Research code (`experiments/`, `simulation/`, `reports/`, `docs/whitepaper/`) is not deployed.

## Entry points and who can reach them

- Signed extrinsics to the five custom pallets (77 call indices): any account with funds; some calls Root-only.
- Node JSON-RPC (9944) and p2p (30333): operators by default (loopback); public if an operator re-binds.
- Aggregator gRPC (8080): registered workers with the bearer token; outsiders if exposed.
- Faucet / dashboard / monitor HTTP servers in `scripts/`: testnet operators and the public if exposed.
- S3 audit-reveal bucket: IAM principals per role.

## Assets and sensitivity

From `docs/THREAT_MODEL.md`: worker private training data and unmask secrets; global model integrity; reward-pool solvency (named reserves, `fl/rewar` pot); chain safety and liveness.
**User-confirmed:** all four weigh equally; none is ranked above the others.
Also: validator/session keys, aggregator receipt-signing key, worker VRF seed and DP state files.

## Attacker profiles

**User-confirmed: every actor below is in scope**, including malicious validators, aggregators, verifiers and task creators; no operator role is assumed trusted.
As listed in `docs/THREAT_MODEL.md`: malicious worker, malicious aggregator (round leader), validator/delegate, bonded verifier, task creator, outsider with network access. Collusion thresholds are those documented there (threshold unmask, attestation quorum ceil(2c/3), verifier committee).

## Existing controls (summary)

Payload-root Merkle binding to finalized commitments; V2.1 sketch openings and on-chain aggregate recomputation; attestation quorum; signed receipts and omission challenges; PoTT re-execution with commit–reveal verifier votes and challengeable verdicts; named-reserve slashing with `UnbondingDelay`; backed reward pot with guarded completion; production genesis gate `scripts/check_prod_spec.py`; deployment gate `scripts/validate_deployment_env.py`; node container fails closed on dev flags in production; gRPC input caps and fuzzing; DPoS/Aura/GRANDPA with equivocation slashing.

## Out of scope / accepted risk (user-confirmed)

1. **Documented residuals** in `docs/THREAT_MODEL.md` "Top open risks": T1 audit reveal of raw records (bounded by `MAX_AUDIT_RECORDS_PER_ROUND`), volumetric DoS of public endpoints, unmeasured audit tolerance ε, Root as a single sudo key on the bootstrap testnet, data authenticity. A finding that only restates one of these is accepted risk; a bypass of the documented bound or control is not.
2. **Local-dev-only defaults** listed in `docs/DEPLOYMENT_SECURITY.md` (dev authorities/keys such as `//Alice`, `CHAIN_ALLOW_DEV_KEYS`, `FLCHAIN_ALLOW_INSECURE_GRPC`, `FLCHAIN_RPC_CORS=all`, `--unsafe-force-node-key-generation`, the local `docker/docker-compose*.yml` stacks that are not `*-production.yml`). A dev default that reaches or is accepted by the production path (production overlays, `FLCHAIN_DEPLOYMENT_MODE=production`, `check_prod_spec.py`/`validate_deployment_env.py` gates) stays in scope.
3. **Research code** in `experiments/`, `simulation/`, `reports/` (not deployed).
4. **Testnet faucet abuse** (`scripts/faucet.py` drain/Sybil/spam); testnet tokens have no value.

Everything else is in scope.

## Open questions

- None outstanding; corrections welcome on the profile page.
