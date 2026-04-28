# FLChain API

This document summarizes the externally visible interfaces used by the local
FLChain stack.

## Worker ↔ Aggregator gRPC

Defined in [worker.proto](/Users/patrick/Documents/FLChain/proto/worker.proto).

- `Register(WorkerRegisterRequest) -> WorkerRegisterResponse`
  Registers a worker for an epoch and returns shard assignment, peer worker IDs,
  and the task's public VSS parameters.
- `Heartbeat(WorkerHeartbeat) -> HeartbeatAck`
  Allows the aggregator to observe training progress and update the minimum step
  target for the current epoch.
- `ShareKey(KeyShareRequest) -> KeyShareResponse`
  Exchanges X25519 public keys for pairwise masking.
- `SubmitMaskedGradient(MaskedGradientRequest) -> MaskedGradientResponse`
  Sends the masked scalar plus the full on-chain commitment bundle.
- `RevealUnmaskShares(UnmaskRequest) -> UnmaskResponse`
  Reveals dropout recovery shares for peers that failed to finish the round.

## Chain Bridge gRPC

Defined in [chain.proto](/Users/patrick/Documents/FLChain/proto/chain.proto).

- `SubmitCommitment`
  Submits a `GradientCommitment` to the `fl-pow` pallet verification pipeline.
- `GetVerifiedCommitments`
  Returns commitments already accepted on chain for a task / epoch.
- `GetWorkerRecord`
  Returns the worker's historical norm statistics used by anomaly checks.
- `RegisterWorker`
  Registers worker capability metadata and initial stake context.
- `GetRewardBalance`
  Returns the worker's reward balance, reputation, and slash count.
- `GetReputation`
  Returns the latest reputation score only.
- `GetDelegates`
  Returns the active DPoS delegate set.
- `SubscribeEvents`
  Streams commitment, reward, slash, task, and election events.

## Task Lifecycle gRPC

Defined in [task.proto](/Users/patrick/Documents/FLChain/proto/task.proto).

- `CreateTask`
  Creates a training task with shard count, CRT primes, and minimum step count.
- `GetTask`
  Returns task status, shard assignments, and verified commitment totals.
- `ListTasks`
  Lists tasks with optional status filtering.
- `AssignTask`
  Triggers shard assignment.
- `CompleteTask`
  Marks a task complete and returns the aggregated result.
- `GetEpochInfo`
  Returns the current epoch, remaining blocks, active delegates, and worker/task counts.

## Python Entry Points

- `python -m flchain_fl.worker`
  Starts a worker daemon.
- `python -m flchain_fl.aggregator`
  Starts the aggregator gRPC server.
- `python scripts/monitor.py`
  Prints a current status snapshot.
- `python scripts/monitor.py --serve-metrics`
  Exposes a Prometheus scrape endpoint.
- `python scripts/benchmark.py`
  Runs focused benchmark scenarios for VSS, aggregation, and e2e flow.

## Runtime / Node Notes

- The local node exposes Substrate RPC on `ws://127.0.0.1:9944` by default.
- The local monitoring stack exposes:
  - Prometheus on `http://127.0.0.1:9090`
  - Grafana on `http://127.0.0.1:3000`
  - monitor exporter on `http://127.0.0.1:9108/metrics`
