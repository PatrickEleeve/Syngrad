# ADR 0062: Local compute extensions before generic on-chain jobs

Status: local development foundation; no protocol change.

The target is a general compute cluster with workload-specific verification.
Existing FL rewards require the current contribution loop and valid audit
outcomes. Merely accepting a Python model cannot establish correct computation.

We add explicit trusted-code trainer registration, a from-scratch byte-level LM
reference and an offline all-or-nothing placement planner. Extensions are local
only. The chain, runtime-profile validation, calibration whitelist and audit
verdict rules remain unchanged. Checkpoint identity detects accidental corpus
or configuration changes; it is not a cryptographic training proof.

Threats include remote-code execution through task metadata, conflicting model
registrations, partial admission of tightly coupled workers, treating unknown
network topology as a fast fabric, and misrepresenting unaudited training as
reward-eligible. Registration imports no remote code; names cannot override
built-ins; placement requires full capacity and known cross-host fabric for
tight jobs. Operator inventory still needs authentication and attestation in a
future live scheduler. Production/devnet extensions fail before construction.

Rejected: enabling arbitrary models in the production calibration whitelist,
using the chain to transport tensor updates, and assuming WAN GPUs can perform
synchronous large-model training with datacenter-like communication cost.

Tests cover causal masking, next-byte labels, decreasing training loss, exact
CPU checkpoint continuation, parameter-vector aggregation compatibility,
local-only gates, resource limits and gang/topology admission. These tests do
not establish GPU, multi-host execution or production readiness.
