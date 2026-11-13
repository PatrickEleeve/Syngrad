# Federated aggregation and distributed training admission

For household/NAT reachability, bounded disconnect recovery, payment boundaries
and the distinction between measured and emulated evidence, see
[WAN network acceptance](WAN_NETWORK_ACCEPTANCE.md).

## Implementation audit (2026-11-02)

| Path | Implementation | Network / correctness boundary |
|---|---|---|
| `aggregator.AggregatorWorkerService` | Authenticated chain-bound V2 secure rounds; survivor/dropout handling; per-shard epoch barrier | No `IslandTrainingPolicy` and no 1000 Mbps gate. Preserve commit/mask/open/propose/attest/settle. Delayed uploads inside a round are not asynchronous stale-model aggregation. |
| `strategy.FedAvgChain` | Strict Flower synchronous adapter | Deprecated simulation-only; no production rewards or secure V2 proof claim. |
| `federated_local.LocalFederatedAggregator`, sync | Full-roster same-version mean; optional server alpha | Local operator API/CLI; complete model update once per local training interval. No gang/RTT threshold. |
| `federated_local.LocalFederatedAggregator`, async | Distinct-worker buffer; immediate apply at buffer size 1; bounded stale-base interpolation | Explicit local experiment, no chain settlement, secure aggregation, DP or authentication. Full updates are visible to operator. |
| `compute_distributed` / `compute_gang_transport` | Every-step Gloo/DDP or CUDA NCCL; supervised gang | Reviewed topology, fixed runtime, funded identity, strict checkpoints. Legacy performance profile or workload-bound DDP communication budget. FSDP still requires existing profile. |

`FLCHAIN_AGGREGATION_MODE=federated-sync` is the secure gRPC server default.
`federated-async`, `ddp`, unknown spellings fail explicitly there, even in a local
secure-server run: they are different executors, not aliases for synchronous
secure rounds. Use the local engine below for asynchronous experiments.

## Admission: job budget, not a universal speed limit

`CommunicationBudget` is trusted **operator/scheduler** configuration. It is not
accepted from untrusted workers as proof of bandwidth or compute performance.
For each FL participant, account for full model download, update upload, control
round trips, local training duration, reserve time and the actual round deadline.
The synchronous scheduler needs feasible budgets for all admitted participants;
asynchronous buffers need only their configured number of distinct workers.

The estimate is:

```
transfer = 8*upload_bytes/(upload_mbps*1e6)
         + 8*download_bytes/(download_mbps*1e6) + exchanges*rtt_ms/1000
required = compute_seconds + safety_factor*transfer + reserve_seconds
required < min(deadline, lease_until) - now
```

Default safety factor is 2 and reserve is 5 seconds. Measurements must be finite,
positive throughput, fresh and not future-dated. Communication-dominated jobs get
an advisory warning; jobs that cannot fit the deadline are refused. This is an
estimate, not guaranteed performance or independently verified training.

For an installed DDP operator policy, supply `communication_budget` with fields
`mode="ddp"`, `upload_bytes`, `download_bytes`, `exchanges`, `compute_seconds`,
`deadline`, `reserve_seconds`, `safety_factor`, `workload_sha256`. The workload hash
is `training_admission.workload_digest(validated_params)`. The worker and controller
both enforce the exact hash, derive a conservative FP32 ByteLM communication floor
from its parameters/world size/steps, and check the existing execution timeout.
Budget bandwidth uses the measured **slower direction** in `bandwidth_mbps`.
All network isolation, chain authorization, leases, mTLS, receipts, checkpoint
limits and numerical tolerances remain enforced. A budget for FL cannot authorize
DDP; changing steps/model/resume requires a new reviewed budget.

The optional budget replaces the legacy gang **performance** threshold for that
specific admitted task. Without a budget, existing `max_rtt_ms=5` and
`min_bandwidth_mbps=1000` behavior remains for existing DDP/FSDP deployments.
There is no such threshold on ordinary FL. FSDP budget modeling is deliberately
rejected, not silently treated as DDP. Do not label nominal household speed as a
measurement. Keep the original measurement evidence and its timestamp.

## Usable local synchronous / asynchronous engine

Use an existing Python environment with NumPy; no Rust compilation is needed.
The trusted operator owns a private local directory and the SQLite journal. Do
not expose this file CLI as a remotely writable service or put SQLite on NFS.
Remote worker files can be transported through an independently authenticated
channel (the acceptance harness uses pinned SSH). The roster is authorization
inside the local API, **not remote identity authentication**.

Create `initial.npz` using `numpy.savez` with named float32/float64 tensors. Example
operator `config.json` (paths should be absolute):

```json
{
  "journal": "/private/experiment/async.sqlite",
  "initial_model": "/private/experiment/initial.npz",
  "workers": ["mini", "wsl"],
  "mode": "federated-async",
  "deployment_mode": "local",
  "buffer_size": 1,
  "max_staleness": 2,
  "alpha": 1.0,
  "max_model_bytes": 67108864,
  "max_updates": 10000
}
```

From `fl/`:

```sh
python -m flchain_fl.federated_local --config /private/experiment/config.json snapshot --output /private/experiment/base.npz
python -m flchain_fl.federated_local --config /private/experiment/config.json submit --update /private/experiment/update.json --weights /private/experiment/worker.npz --network /private/experiment/network.json
```

The snapshot prints the version and model root. The worker must train from that
snapshot. `update.json` contains exactly `update_id`, `worker`, `base_version`,
`base_root`; weights go in the separate NPZ. `network.json` contains `budget`
(the fields above, with the FL mode and total full-update bytes) and `measurement`
(`upload_mbps`, `download_mbps`, `rtt_ms`, `measured_at`, `measurement_ttl`, optional
`lease_until`). CLI adds current time. Do not copy expired example timestamps.
Both initial and updated full tensors must fit the declared communication budget.
The CLI reads a bounded immutable byte snapshot, checks ZIP and NPY shape/dtype
metadata before allocation, and decodes without pickle.

Sync mode waits for one current-version update from every roster member. Async
mode flushes at `buffer_size` distinct workers, allowing base staleness up to
`max_staleness`. For buffer entries i, weights are
`alpha / ((1 + current_version - base_version_i) * buffer_size)`; the remaining
weight stays on the current model. No client-supplied sample counts determine
weights. This is an explicit experimental interpolation rule, **not a claim of
FedBuff implementation, convergence guarantees or Byzantine robustness**.

A SQLite transaction atomically commits model version and applied update IDs.
Exact retries return their existing result; conflicting IDs, duplicate worker/base,
future/unknown/wrong base roots, excessive staleness, bad shapes/dtypes and NaN/Inf
are rejected without changing model state. A worker may have only one pending
update. Restart preserves the partial buffer. Configuration and initial model are
pinned on journal creation; changes require an explicitly new session. History
keeps all model roots and dedup records up to `max_updates`, but only latest full
weights and pending updates. Capacity exhaustion fails closed; no silent pruning
of replay protection. A partial buffer has no automatic timeout/partial flush;
operators must choose a suitable buffer size. Production deployment mode is
rejected before journal creation.

## ADR: why asynchronous secure settlement is not enabled

The current invariant is a chain-bound per-shard epoch barrier with committed
masked cohorts and selected-step reexecution. Per-client stale updates cannot
simply be mixed into a global model while retaining those receipts and masks.
Doing so would silently change the proof's model/version and privacy meaning.

Chosen design: preserve the current paid secure profile, expose separate explicit
local async functionality, reject attempts to enable it on the secure gRPC server,
and separate operator network estimates from correctness verification. No Rust,
SCALE, protobuf, receipt/signature domain or protocol-version change is made.

Rejected alternatives: lower CUDA tolerances; accept unbound stale updates in V2;
call arrival-asynchronous uploads asynchronous aggregation; treat one raw update
as a secure cohort; or use a new unpaid engine while claiming paid verification.
A production async profile still needs reviewed version-bound commitments,
secure buffering/cohort dropout semantics, stale-update auditing, chain transitions
and Rust/cross-language tests on Linux. This change does **not** certify that work.

Relevant primary research: [Nguyen et al., buffered asynchronous aggregation](https://proceedings.mlr.press/v151/nguyen22b.html)
explains why per-update asynchronous aggregation cannot just inherit synchronous
secure aggregation. The local engine is not that paper's secure protocol.

## Optional lossless weight transfer

Install the `weights` Python extra (NumPy and Zstd; binary wheels are sufficient).
Both snapshot download and update upload can use XOR+Zstd when the receiver
advertises an exact cached model root. Missing/mismatched roots or insufficient
byte savings select a full packet automatically. See [ADR0072](adr/0072-local-weight-delta-transport.md).

```sh
# Coordinator: --peer-root is a root authenticated from the receiver's cache.
python -m flchain_fl.federated_local --config config.json snapshot --transport --transport-base cached.npz --peer-root "$receiver_root" --output snapshot.wgt
# The printed context and packet_sha256 must travel on the authenticated channel.
python -m flchain_fl.weight_transport decode --input snapshot.wgt --output base.npz --context snapshot-context.json --base cached.npz --sha256 "$snapshot_digest"
# Worker: update-context.json is update.json plus "kind": "update".
python -m flchain_fl.weight_transport encode --input trained.npz --base base.npz --peer-root "$coordinator_cached_root" --context update-context.json --output update.wgt
python -m flchain_fl.federated_local --config config.json submit --update update.json --weights update.wgt --transport-sha256 "$update_digest" --transport-base base.npz --network network.json
```

Omit encoding `--base` and `--peer-root` for first sync/full fallback; omit decoding
`--base` / submit `--transport-base` for self-contained full packets. If a receiver
lost a previously advertised cache, the API returns `MissingTransportBase` without
journal changes. The high-level `transfer_weights` API retries full exactly once;
file CLI operators re-encode full under a new output filename with the same update
context. Never retry integrity or authorization errors as if they were cache misses.

Async updates retain their original **training** `base_version/base_root` even if
transport uses another shared cached version or full weights. Keep older cached
files explicitly when advertising them; the SQLite journal keeps old roots, not
old tensor data. Full fallback does not waive the maximum training staleness.
Budget the full fallback and any failed delta attempt (API `attempted_wire_bytes`),
plus framing/channel overhead and compute time; compression does not remove the
existing conservative full-tensor budget check. The trust/settlement limits of the
local engine above continue to apply.
