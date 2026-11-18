# Fixed byteLM CUDA v2 acceptance on WSL2

The original RTX 3070 checkpoint passes the separately funded
`byte-lm-13m-cuda-replay-v2` policy. Its original CUDA config, dataset, interpreter
and checkpoint were preserved. `byte-lm-13m-replay-v1` still returns INCONCLUSIVE;
its historical CPU/CUDA optimizer discrepancy is retained in the
[v1 evidence](../fixed-13m-cuda-replay-2026-11-01/README.md).

The implementation is pinned by `provenance.json`; the containing documentation
commit only records evidence. See [ADR0071](../../adr/0071-cuda-reference-replay.md)
and the [repeatable runbook](../../COMPUTE_TRAINING_REPLAY_ACCEPTANCE.md).

## Acceptance contract and observations

The reference constructs the fixed 12,938,240-parameter model from seed 42 and
freshly executes all 50 SGD/FP32 CUDA steps on the operator-selected sm86 GPU.
SGD momentum stays 0.9 and dropout 0. The complete preserved config in
`provenance.json` has context=128, width=512, heads=8, layers=4, batch_size=1,
learning_rate=0.001 and max_grad_norm=1.0; the dataset is the 149-byte
`fl/examples/compute-workloads/train.txt` with its recorded SHA256.
Submitted checkpoints never initialize the reference. A bounded CPU child then
checks all model and optimizer tensors, exact scalar/settings/bindings and loss.
The tolerances remain **rtol=1e-5, atol=1e-6**, unchanged from v1.

| Original or adversarial input | Result |
| --- | --- |
| Original CUDA checkpoint, legacy CPU-reference v1 | INCONCLUSIVE |
| Original CUDA checkpoint, independent CUDA-reference v2 | PASS |
| Actually trained 49 CUDA steps; forged checkpoint/result steps=50, original 50-step loss, config and recomputed checkpoint hash | INCONCLUSIVE |
| Original checkpoint SHA256 before/after | Unchanged: `aaf1f9622f98c94af2c0c76afc130dff0f5b014189e27ed88a2b43bbbe001953` |

`cuda-acceptance.json` is emitted by the opt-in live regression, not a manually
substituted verdict or hash allowlist. The original baseline is read only; all
new outputs and the forged sample are in new experiment directories. This checks
result equivalence for the reviewed profile, not hardware attestation, provider
identity, fresh/useful work, or arbitrary-model/GPU numerical calibration.

## Resources and regression boundary

Native fixed-code references use the shared GPU ownership journal, pidfd
termination, parent-thread death fencing, bounded time/file/CPU limits, a sampled
4 GiB RSS guard and a 2 GiB Torch allocator cap. These last two are not hard
whole-process/whole-device kernel quotas. Unknown termination retains ownership;
Docker reaping cannot release native-process ownership based on container absence.
Untrusted checkpoint decoding remains in the address-space-limited CPU child.

The exact implementation commit passed **2250 tests, with 29 skips and zero
failures/errors**, in about 416 seconds. `regression-summary.json` records the
pinned full-suite results and optional
coverage gaps. PostgreSQL control-plane and native sr25519/signing-journal tests
run against real dependencies. Explicit unit fixtures additionally cover dispatch
of the funded policy/operator reference, corrupted momentum, malformed local
reference, CPU-installation rejection, GPU contention, telemetry races, timeout,
RSS termination and recovery. Such fixtures are not hardware/chain evidence.
Protocol manifest, generated docs, F-class lint and production-spec structure
pass; the seed policy allowance is not production calibration provenance.

No receipt, transaction or payment was issued by this acceptance run. Real CPU
chain settlement, multi-host mTLS and experiments A–D remain **NOT_RUN**. PR CI
is recorded separately in the PR checks; it does not complete those gates.
