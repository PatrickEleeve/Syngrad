# ADR0082: two-host general GPU service candidate

Status: experimental local-dev only; physical tiny GPT-2 GPU service acceptance PASS.

The user requires two physical hosts, one training rank per host, plus a fresh
independent two-rank replay. A trainer and a verifier on separate machines is
not that topology. Implement a separate opt-in general GPU descriptor and policy
`general-lm-two-host-cuda-replay-v1`; do not expand the fixed ByteLM CUDA policy.

Each host has private checkpoint storage. Bounded, hashed tensor-byte broadcasts
replicate rank files before publishing a complete v2 snapshot. The development
executor first saves a midpoint snapshot and restores model, optimizer and RNG
before completing training. This is checkpoint restoration, not a demonstrated
process-crash recovery. Existing source/runtime identity restrictions apply.

The coordinator runs fresh replay first using distinct pinned mTLS endpoint
credentials, API journals and workspaces, then resumed training. Replay receives
only immutable funded initial inputs. Both use the same installed implementation
on the same hosts sequentially: this is independent execution, not independent
implementation or hardware attestation. Reference hashes bind reservation,
input manifest and descriptor; missing, altered or incomplete evidence abstains.
No numerical tolerance is changed. Existing checkpoint delivery, signing journal
and settlement paths are reused; their tiny GPT-2 Development-chain composition
passed physical two-host acceptance, including one signature/payment and refunds.

New controlled-network GPU admission remains rejected: the small development
profile does not qualify public deployment, arbitrary models or crash recovery.
The generic offline verifier still abstains on CUDA. Development profiles must
explicitly install this policy and sufficient training-plus-replay leases.

Evidence and remaining acceptance are in
[GENERAL_TWO_HOST_GPU_CANDIDATE.md](../GENERAL_TWO_HOST_GPU_CANDIDATE.md).
No runtime, receipt domain or gang wire version changes.
