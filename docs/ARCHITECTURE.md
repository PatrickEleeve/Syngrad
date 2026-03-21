# FLChain Architecture Status

This repository is currently in the protocol-foundation stage.

## Implemented

- `privacy/`
  - prototype integer commitments,
  - proof-of-opening based range checks,
  - modular consistency proofs,
  - CRT share derivation and reconstruction,
  - basic DP and secure-aggregation helpers.
- `chain/pallets/`
  - `task-registry`: task and shard scheduling domain logic,
  - `dpos`: delegate election and rotation,
  - `rewards`: approximate contribution weighting, slashing, reputation,
  - `fl-pow`: commitment verification, anomaly checks, adaptive difficulty, audit sampling.
- `fl/`
  - gradient quantization,
  - DP wrapper,
  - VSS commitment/proof generation,
  - in-memory chain client,
  - worker submission flow,
  - aggregator and FedAvg-style strategy.

## Deferred

- Substrate FRAME pallet integration,
- node service construction and RPC,
- PyO3 bindings from Python into the Rust privacy crate,
- real gRPC transport and protobuf-generated clients,
- secure multi-party aggregation over networked workers.

## Recommended Next Milestones

1. Replace the in-memory chain client with a typed RPC adapter.
2. Move the FL-PoW and task-registry logic into FRAME pallets.
3. Expose the Rust privacy crate to Python with PyO3 or maturin.
4. Add end-to-end simulation covering task creation, worker rounds, verification, and reward settlement.

