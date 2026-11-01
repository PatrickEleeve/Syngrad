# ADR 0071 CUDA reference replay for the fixed byteLM fixture

## Problem and decision

The historical RTX 3070 checkpoint is reproduced byte-for-byte by a fresh CUDA
run, but the CPU reference disagrees on six SGD momentum buffers. Model weights
and loss agree within the original tolerance. Ignoring optimizer state or
widening tolerance to accept one observation would change the contract without
justifying its protection against under-execution and corrupted continuation.

Keep `byte-lm-13m-replay-v1` and its CPU reference unchanged. Add the separately
funded policy `byte-lm-13m-cuda-replay-v2`, requiring the same exact CUDA config,
149-byte dataset, 13M model, seed, SGD settings and 50 steps. The reference runs
fresh on an operator-selected physical CUDA GPU. All model and optimizer tensors
still use rtol=1e-5 and atol=1e-6; final loss uses the same comparison as v1.
Identity, groups, cursor and step counts are exact. No CPU fallback, state
projection, learned tolerance or historical-checkpoint hash allowlist is used.

The initial supported reference profile is Linux with pidfd support, installed
PyTorch 2.10.0+cu128, CUDA 12.8, and one explicitly selected sm86 GPU with at least
4 GiB VRAM. This is result equivalence for that profile, not a calibrated bound
for arbitrary GPUs or proof of where a provider computed the result.

## Separate trusted computation from untrusted decoding

The coordinator creates the CUDA reference itself; workers cannot provide a
reference directory, interpreter, GPU selector, comparison policy or tolerance.
`CUDAReference` is constructed from static operator service configuration. Its
Python executable is an explicitly reviewed installation. Isolated Python
startup prepends only the installed FLChain package path and receives a minimal
environment without ambient API/wallet/proxy credentials.

The GPU process receives only a private copy of the fixed, hash-checked 149-byte
input. It constructs the fixed config internally and reexecutes all 50 steps
from the seed. It never receives, loads or initializes from submitted model or
optimizer state. It requires the reviewed CUDA profile and aborts when absent.

After the GPU process exits successfully, the coordinator passes its private
reference directory by inherited file descriptor to the CPU comparison stage.
The existing weights-only decoder, 8 GiB address-space limit, 128 MiB checkpoint
limit, archive checks and CPU/file/core limits remain in force. The CPU stage
also validates the locally generated reference's result bindings, full tensor
schema, optimizer configuration and finite values; a broken reference is
INCONCLUSIVE, not worker FAIL. Only the public `verify_training_output` API
creates references; the descriptor-based comparison stage is internal and must
not be used as an independent acceptance authority.

## Supervision and resource ownership

CUDA virtual address reservations are not host resident memory. The GPU training
process therefore does not inherit the decoder's 8 GiB address-space cap. It is
a trusted fixed computation, not a general submitted-program sandbox. It has a
120-second wall deadline, CPU/file/core limits, a 4 GiB supervised RSS guard and
a 2 GiB PyTorch allocator cap. The RSS guard is sampled, not a kernel cgroup
quota; CUDA context/library allocations are outside the allocator cap. These
guards must not be advertised as hard whole-device VRAM or hostile-code bounds.
No untrusted checkpoint decoding moves into this process.

Native references and Docker workers share the canonical host executor root
and `.execution-journal.sqlite` GPU allocation table. The operator MUST configure
the same root for all managed GPU users. Device ownership is never expired by
time alone. A reference holds the whole physical UUID and releases only after
confirmed process exit. Contention or unsupported supervision abstains. Other
host applications are not excluded; no hardware isolation/attestation is implied.

The child installs a parent-death SIGKILL before importing Torch and closes the
startup race by checking its parent process and spawning thread. The supervisor uses pidfds to terminate its
identified child and waits for exit before releasing the allocation. Recovery
checks boot/PID/start identity and cannot delete a new owner's allocation.
Docker cancellation/reaping refuses the reserved native owner namespace: Docker
container absence cannot release a native process allocation.
An unidentified launch intent or unconfirmed termination stays fenced for
operator investigation; do not delete the journal to make progress.

Verification and signing acceptance each recompute independently. Configure
coordinator/resource leases of at least 600 seconds, with funded deadlines and
additional transfer headroom. The controlled remote composition rejects shorter
configured leases when CUDA reference support is enabled. Measured average run
time is not a substitute for this deadline budget or service GPU capacity.

## Receipt and compatibility boundary

Only the exact funded workload/policy pair selects v2. The resulting observation
still binds job, unit, output and funded policy; CAS, generation/finalized chain
authorization, verifier identity, journal and signing rules remain authoritative.
No timestamp, temporary path or GPU UUID enters the deterministic verdict/report
used for signing. Unsupported legacy policies do not upgrade in place.

This adds a policy ID and static operator configuration, not JobSpec fields,
receipt SCALE bytes, signature domains, on-chain storage or runtime interfaces.
Retain spec51/FL12. The local executor journal gains an additive native-reference
table; existing execution and GPU-allocation columns are unchanged.

## Validation requirements

Preserve the original CUDA checkpoint/config/data. Run it through the complete
new API with the reviewed reference interpreter. Independently train 49 CUDA
steps, forge both the completed-step declaration and final loss as 50, recompute
file bindings, and require non-PASS after a fresh full 50-step reference.
Retain the original CPU regression. Exercise missing GPU/profile, telemetry,
timeout, resource contention, recovery and malformed-reference abstention.
Receipt/chain fixtures and policy tests do not establish GPU end-to-end
settlement or experiments A–D; those remain separate acceptance gates.
