# ADR 0076: Offline general causal-model execution

Status: experimental implementation; tiny GPT2/Llama two-GPU acceptance passed
on 2026-11-12. Large-model capacity and funded general-model settlement NOT_RUN.
See [evidence](../evidence/dual-gpu-2026-11-12/README.md) and [next gates](0077-general-model-capacity-and-paid-gates.md).

## Invariant and threat model

The fixed 13M CUDA replay policy and bounded CPU DDP policy stay unchanged.
Execution of a new architecture cannot confer verification, signature or payment
eligibility. Model bundles are operator-provisioned, immutable local files;
submitted metadata must not download or import Python. Hostile local mutation
during loading is outside this experimental CLI's isolation boundary.

## Decision

Add `python -m flchain_fl.general_lm` as an explicitly separate, offline
experimental entry point. It accepts native Transformers causal architectures
from hash-pinned JSON/safetensors bundles and pretokenized int64 NPY data.
Remote code, pickle weights, implicit network downloads, implicit CUDA fallback,
and undeclared precision are rejected. Tokenization is external; the exact token
file is bound by SHA256. No claim that all HF architectures work is made.

The initial profile is FP32 eager attention, deterministic algorithms, AdamW
(zero weight decay, foreach disabled), clipped gradients, fixed packed batches.
The explicit topology selects single process, DDP/Gloo CPU, DDP/NCCL CUDA or
FSDP/NCCL CUDA. FSDP wraps parameter-size units rather than deliberately gathering
the whole model every forward pass. Each rank writes device and step evidence.
Rank zero publishes result.json only after checkpoint creation and a barrier.
The result always records verification=NOT_RUN and paid_eligible=false.

Full checkpoints now save model/AdamW state, completed step (the deterministic
batch cursor), per-rank loss and Python/NumPy/CPU/CUDA RNG. Files are fsynced,
hashed and published by directory rename after all ranks finish. Resume requires
an explicit committed directory with the identical contract/runtime; partial,
missing, tampered, or incompatible snapshots are rejected. A new output directory
keeps interrupted evidence intact. Periodic checkpoints survive a killed process.

`general_lm_launch` bounds wall time and tracks descendant processes (torchrun
ranks create separate sessions), terminating remaining descendants on timeout,
failure or cancellation. It retains diagnostics and writes a launcher status.
Snapshot writes can fail without destroying the last published snapshot.

`general_lm_verifier` performs independent **process** replay from the operator's
initial model and token file. It never uses a candidate-supplied resume point.
CPU single/DDP results compare all model and optimizer state, steps, loss and RNG
against a fresh same-runtime replay with RTOL=1e-5 and ATOL=1e-6. Metadata and
integer state are exact. A mismatch, missing evidence, timeout, incompatible
runtime or unsupported CUDA/FSDP returns INCONCLUSIVE, never a worker penalty.
The replay uses the installed training implementation; it is not a second
independent mathematical implementation and does not prove physical FLOPs.
Even a diagnostic PASS is explicitly paid_eligible=false.

## Boundaries and alternatives

This is not registered in the funded workload registry, and changes no wire,
receipt, SCALE, protocol or original training policy. Extending fixed policies
with a wildcard or relaxing their tolerances was rejected.

Current saves gather full model and optimizer state onto rank-zero host RAM.
Initial model loading also requires host RAM for the full model. Tensor/pipeline
parallelism, LoRA, BF16/FP16, sharded checkpoint storage and paid settlement
are not implemented here. Full-state checkpoint resume is implemented, including
the FSDP load branch (tiny dual-GPU validation passed; large-model validation remains NOT_RUN). DDP needs the entire
model/training state on each GPU. FSDP architecture-specific wrapping and tied
weight behavior still need real hardware acceptance. Multiple hosts require a
shared output filesystem in this harness; checkpoint-v2 transport is not yet
integrated. Failed runs leave diagnostic files but no completed result marker;
operators must use a fresh output directory for retries.

This is an operator-controlled offline diagnostic tool, not a hardened hostile
tenant sandbox. Candidate file bytes and subprocess wall time are bounded;
torch weights_only/mmap loading is used in the verifier. A production deployment
still needs container/cgroup memory/storage isolation and authenticated immutable
inputs. No macOS resource-limit workaround is applied to the original verifier.

## Validation and next gates

Two distinct native architectures (tiny GPT-2 and Llama, vocabulary 32) perform
real local CPU optimization and exact repeatability checks. Tampered datasets,
tampered weights/config, executable/pickle artifacts, wrong topology and implicit
precision changes are negative cases. These are small-model tests, not LLM-scale
or GPU evidence.

2026-11-11 live GCP inspection: project flchain-calib-114444 has global
GPUS_ALL_REGIONS limit 1, usage 0; us-central1 L4 and T4 standard quotas are each
1. The global quota prevents a two-GPU experiment regardless of regional limits.
No GPU resources were created. Existing unrelated lol-replays VM is untouched.
The quota API has an existing preference requesting 2 GPUs, denied on
2026-10-12 (granted 1). A new request on 2026-11-11 was rejected as a duplicate;
no increase is pending from this attempt. Do not infer approval from
quotaIncreaseEligibility=true.

Validation uses prebuilt CPU wheels, with no Mac Rust compilation. The original
bounded 13M replay cannot pass natively on this Mac because RLIMIT_AS is rejected;
its limits were not relaxed. Its Linux regression suite is run in a local Linux
container instead. Final counts and source hashes are recorded in
[the CPU acceptance report](../evidence/general-lm-cpu-2026-11-11/README.md).

The CI CPU-calibration job installs the optional general-model dependencies and
runs the full test module, including real two-rank Gloo and peer-crash cases.
This adds a CI gate; local acceptance does not imply a remote CI run has finished.

Next, only after the free CPU gates: obtain at least two actual GPU slots, run
DDP then FSDP on pinned models, qualify CUDA replay without loosening tolerance,
add scalable sharded checkpoint storage, then bind that reviewed profile into
mTLS/receipts/settlement. Do not promote CPU tests into those acceptance gates.

References: [PyTorch FSDP](https://docs.pytorch.org/docs/stable/fsdp.html),
[Transformers loading](https://huggingface.co/docs/transformers/models).
