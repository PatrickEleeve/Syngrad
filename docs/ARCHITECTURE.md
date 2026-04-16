# FLChain Architecture Status

The repository has shipped its first deployable single-node stack (`v0.1.0`).
The protocol still targets a hybrid FL-PoW + DPoS consensus; the current
dev-node uses manual-seal block production while the FL-PoW and DPoS pallets
are already wired into the runtime.

## Implemented

- `privacy/`
  - integer commitments in QR_N (RSA group),
  - Boudot-style range proof and shifted-base modular consistency proof,
  - generic Σ-protocol + Fiat-Shamir transform,
  - CRT share derivation and VSS reconstruction,
  - DP noise helpers and pairwise-masking secure aggregation primitives,
  - PyO3 bindings exposed via `maturin` under `privacy/python/`.
- `chain/pallets/`
  - `task-registry`: task creation, shard assignment, lifecycle transitions,
  - `dpos`: stake-weighted delegate election and round-robin rotation (pallet
    only — not yet wired into block authoring),
  - `rewards`: Shapley-style contribution weighting, escalating slashing, EMA
    reputation updates,
  - `fl-pow`: on-chain NIZK verification (R_range + R_mod), statistical
    anomaly check, adaptive difficulty, VRF-based audit sampling.
- `chain/runtime/`
  - `construct_runtime!` composing System + Timestamp + the four custom
    pallets with a dev-friendly `CheckNonce` variant.
- `chain/node/`
  - Substrate node binary with `WasmExecutor`, `litep2p` networking, and
    manual-seal consensus for the dev chain.
- `fl/`
  - gradient quantizer, DP wrapper (Opacus-style interface), RDP accountant,
  - VSS prover that can dispatch to the Rust/PyO3 backend,
  - Substrate RPC chain client with `ExtrinsicSuccess`-aware submission,
  - worker runtime that performs real local training and multi-round loops,
  - gRPC aggregator with secure-aggregation and FedAvg-style strategy.
- Deployable local stack via `scripts/local_testnet.sh`,
  `scripts/run_worker.sh`, and `scripts/deploy_task.py`.

## In Progress

- Replacing manual-seal with DPoS-driven block authoring inside
  `chain/node/src/service.rs`.
- Validating the Docker Compose multi-node testnet in an environment where
  `docker` is available.
- Strengthening the pure-Python VSS fallback to match the Rust-backed proof
  system.

## Deferred

- Distributed / class-group setup to remove the RSA trusted-setup assumption.
- Malicious-secure multi-party aggregation; today's protocol relies on
  VSS-validated inputs and assumes semi-honest aggregators.
- Production transaction-fee / balances pallet; the dev runtime currently uses
  a lenient nonce check and skips fee payment.
- Commitments to full gradient vectors (we commit to the scalar L2 norm).

## Recommended Next Milestones

1. Swap manual-seal for a DPoS slot provider driven by the existing pallet.
2. Validate Docker Compose deployment and publish CI coverage for it.
3. Stand up an end-to-end multi-worker scenario (≥3 workers, shard rotation)
   and benchmark on-chain verification and aggregation latency.
4. Extend the RDP accountant to track cumulative epsilon across epochs on
   chain, so rewards / slashing can key off the live privacy budget.
