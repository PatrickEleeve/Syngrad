# ADR 0070: fixed 13M byteLM result replay

## Invariant and threat model

Readable checkpoints, falling loss, worker ACKs and matching file hashes do not
establish correct training. Unknown evidence and verifier infrastructure failures
must abstain. A provider can forge all result metadata and checkpoint tensors;
only independent recomputation from funded inputs can authorize acceptance.

## Decision

Add the exact pair `byte-lm-train-v1` / `byte-lm-13m-replay-v1`. It supports only
the 149-byte checked-in `fl/examples/compute-workloads/train.txt` (SHA256
`7629e8146dde773a12c2a5d0d59dcecaf594bbee8da2ed1ae74a998e29758b70`), named
`train.txt`, context 128, width 512, heads 8, layers 4, seed 42, 50 steps,
batch 1, learning rate 0.001, gradient clipping 1.0. CPU and CUDA execution
contracts are supported; no resume, distributed execution, alternate dataset,
extra parameters or inference. SGD momentum 0.9, FP32, dropout 0 are the existing
installed workload implementation. This is a small repeated functional fixture,
not a model-quality claim.

The original verifier required PyTorch 2.10.0. The [dependency update](../COMPAT.md) pins the CPU verifier to 2.13.0. It starts a fresh CPU process. It initializes
the model from the seed and reexecutes all 50 steps from bound data using installed
`run_builtin`; no submitted state initializes the reference. Reusing reviewed
model/training code provides independent execution, not implementation diversity.
The funded config digest retains the original device, including CUDA.

The result binds config, model, dataset, final steps and checkpoint SHA256.
The checkpoint must contain the full model and optimizer states, identity, version,
steps and cursor. All model and optimizer tensors must match reference shapes,
dtypes, finite values and elementwise `abs(actual-reference) <= 1e-6 +
1e-5*abs(reference)`. Final loss uses `math.isclose` with the same tolerances.
All other state, including optimizer settings, is compared exactly with types.
Neither tolerance is caller-configurable. Checkpoint serialization bytes need not
match independent replay bytes: tensor state is the comparison contract.

The tolerance is a narrowly specified result-equivalence rule, **not a calibrated
heterogeneous-hardware error bound**. An out-of-tolerance state/loss returns
INCONCLUSIVE, never worker FAIL. Binding/step-count contradictions and invalid
tensor structures/nonfinite values return FAIL. Missing, undecodable, oversized,
unsupported evidence, wrong Torch version, resource exhaustion and timeouts return
INCONCLUSIVE. No partial comparison may PASS. The operator cannot widen this rule
under the same policy ID; a different tolerance requires a new reviewed policy.

Checkpoint decoding is `weights_only=True`, CPU-only, in a child with 8 GiB
address-space, 120 CPU-second and 128 MiB file-size limits, and a 120-second parent
timeout. Archives are bounded to 128 MiB and 256 uncompressed members. Resource
limits must be available; unsupported hosts abstain. This is not a replacement for
the operator's service/container quotas or a general hostile-code sandbox.

## Integration and replay boundary

The existing v2 funded delivery must allow at least the ~103.5 MB checkpoint plus
result/execution evidence; use 128 MiB total and 8 MiB shards. V1's single-artifact
limit is insufficient. The existing remote verifier publishes an observation
binding job, unit, output hash and funded policy. Output CAS, finalized reservation
and generation checks and the durable signing journal remain authoritative.
Signing acceptance independently rechecks the verifier and evidence digest;
identical retries replay the signed receipt without a second signature. Do not
add wall-clock measurements or temporary paths to this deterministic report.
The coordinator lease must cover both replay calls plus transfers; the 60-second
default is not a worst-case budget. Provision an adequate controlled-experiment
lease (e.g. 600 seconds) and funded deadlines, retaining existing expiry fences.

Result replay does not prove provider identity, physical GPU use, exclusive work,
training duration, useful data, or that a provider personally ran every step.
An identical result can be computed or reused by another party. Cross-job reuse
of deterministic outputs is not cryptographically prevented by this policy;
cross-reservation/generation **receipt** reuse is fenced by the existing protocol.
Tasks requiring fresh/proven computation need a different protocol and evidence.

## Alternatives and compatibility

Rejected: accepting loss decrease or checkpoint shape alone; seeding replay from
the submitted final model; trusting submitted step counts; failing workers on
uncalibrated CPU/CUDA differences; widening tolerances to pass one observed run;
silently enabling all training policies.

This is a new opt-in value of an existing funded policy ID, not a change to
JobSpec, workload descriptors, output formats, receipt SCALE bytes, signature
domains, pallet calls/storage, or FL proof rules. Retain runtime spec51/FL12;
no migration or new golden vectors are needed. Older daemons abstain on the new
policy. Upgrade verifiers and explicitly fund the new policy for new experiments.
Existing `byte-lm-designated-v1` contracts are not upgraded in place.

## Validation boundary

Tests cover actual 13M CPU training/replay, fewer executed steps with forged
metadata, altered bindings, missing evidence, tensor/optimizer corruption,
timeout abstention, v2 sharded remote delivery, accepted observation, signing and
receipt retry. Chain authorization, transport and signer in the composition test
are explicit fixtures. Historical CUDA comparison has been run and remains
INCONCLUSIVE, as recorded below. Cross-host mTLS, real chain settlement and experiments A–D still require
hardware acceptance; the diagnostic CUDA replay is not an acceptance verdict.
The [hardware acceptance runbook](../COMPUTE_TRAINING_REPLAY_ACCEPTANCE.md)
and `scripts/verify_13m_cuda_baseline.sh` reproduce this candidate against the
preserved WSL2 checkpoint using an isolated CPU environment and offline Git bundle.

## Historical CUDA observation

WSL2 execution of candidate e62946d returned INCONCLUSIVE for the preserved
CUDA checkpoint. All 53 model tensors and final loss were within policy, while
six optimizer momentum buffers exceeded it. A separate fresh same-GPU replay
reproduced the entire checkpoint byte-for-byte. The tolerance and CPU-only
acceptance backend remain unchanged; that diagnostic does not authorize a
receipt. See [hardware evidence](../evidence/fixed-13m-cuda-replay-2026-11-01/README.md).
The policy has not met the CUDA acceptance gate; do not deploy it as accepted
GPU training verification.

## CUDA follow-up

The preserved RTX 3070 output remains INCONCLUSIVE under this unchanged CPU
policy because optimizer momentum differs. [ADR0071](0071-cuda-reference-replay.md)
adds a separately funded CUDA reference policy with the original tolerances and
full-state checks. It does not retroactively change this v1 verdict.
