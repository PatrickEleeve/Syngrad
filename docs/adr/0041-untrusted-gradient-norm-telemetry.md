# ADR 0041: Treat the public gradient norm as untrusted telemetry

## Status

Accepted for runtime spec 39. FL protocol remains version 6.

## Context and threat model

An honest worker currently publishes the DP-noised, fixed-point arithmetic
mean of its per-optimizer-step post-clipping gradient L2 norms as
`gradient_norm_quantized`. The VSS range and modular-consistency proofs bind
that scalar to its commitment and prove that the worker-selected value lies in
the configured integer range. They do not prove that training produced it.

The verifier previously compared the scalar with the worker's historical
average and standard deviation, rejected large deviations, and scheduled
additional audits from a same-round cohort comparison. A malicious worker can
choose any in-range scalar, generate valid proofs and a valid DP attestation,
and therefore steer those decisions independently of its submitted model
update.

The existing PoTT audit does not close that gap. It re-executes a bounded sample
of parameter transitions. Its leaf norm is supplied by the worker, and three
sampled steps cannot prove the exact sum or mean across a 50–500-step round.
The worker-side field historically named `reexecuted_clipped_norm` is likewise
locally copied from the worker's claim, not independently re-executed evidence.

## Decision

1. Keep `gradient_norm_quantized`, its integer commitment, and its range/mod
   proofs in the existing SCALE/protobuf representation for compatibility.
2. Define the scalar as **untrusted telemetry**. Runtime code must not use its
   numeric value as training/statistical evidence for rejection, audit
   selection, rewards, reputation, or slashing. The scalar's encoding and
   range/mod proofs remain mandatory; those proofs mean only “this chosen
   scalar is bounded and commitment-consistent.”
3. Stop writing and scoring `CohortState`. Keep its storage declaration and
   event/error discriminants so existing state and metadata remain decodable;
   task-epoch maintenance drains any pre-upgrade entries without acting on
   them.
4. Retain `NO_BASELINE_STD_SENTINEL` only as a decodable legacy value. It is not
   a verified onboarding state and no longer overrides audit selection. Audit
   selection uses delayed chain entropy and the verified worker VRF.
5. An honest worker continues to report a per-step arithmetic mean for
   operational observability. It must not be described as sample-weighted or
   as proof of full-round training.
6. Training, DP, VSS quantization, vector quantization, and submission
   boundaries reject non-finite loss, gradients, model parameters, norms,
   sigma, and update values before privacy spend or publication. The RDP
   accountant rejects invalid sigma/order/state inputs rather than persisting a
   poisoned budget.
7. CI installs Torch and Opacus on an explicit job, runs the complete trainer
   tests, and executes the Opacus-conservatism comparison without allowing an
   optional-import skip to masquerade as coverage.

## Compatibility and versioning

This changes runtime admission and audit-selection semantics, so
`spec_version` advances from 38 to 39 and the Python client supports exactly
`MIN_SUPPORTED_SPEC_VERSION = MAX_SUPPORTED_SPEC_VERSION = 39` by default.
`FL_PROTOCOL_VERSION` remains 6 because no SCALE field, protobuf field,
receipt, proof/signature preimage, or domain separator changes. Old stored
commitments remain decodable, and no storage migration is required.

Before a persistent testnet upgrade, stop new commitment admission and let any
already-selected audit/challenge windows settle. Deploy the spec-39 runtime and
spec-39 worker/verifier fleet together. Pre-upgrade `CohortState` entries are
discarded by normal task-epoch maintenance and are never converted into audit
evidence. A spec-39 sidecar refuses an older runtime by default.

A 39→38 rollback is not safe while work is live because spec 38 would resume
using worker-selected telemetry for rejection and audit selection. Pause and
drain first, verify legacy cohort state is empty, and restart runtime and
sidecars together; reset a testnet if that condition cannot be established.

## Rejected alternatives

- **Pass the worker's three saved norm fields into the auditor.** They all come
  from the same worker and would only relabel a claim as re-execution.
- **Treat a three-step PoTT sample as proof of the round mean.** Spot checks can
  estimate behavior but cannot authenticate an exact aggregate over every
  step.
- **Remove the field immediately.** That would change SCALE/protobuf encodings
  and proof domains without providing a replacement, forcing an unnecessary
  wire-protocol rollover.
- **Keep the self/cohort checks as “defense in depth.”** An attacker-controlled
  signal is not defense in depth; it creates manipulable rejection and
  selection behavior.

## Follow-up

Any future security-bearing round statistic needs a separate protocol design,
for example authenticated per-step leaves plus a sound sum/aggregation proof,
or complete deterministic re-execution. Such a change requires a new FL
protocol version, proof-domain/golden-vector updates, privacy-leakage analysis,
and an explicit migration/reset plan. Until then, dashboards may display the
scalar only with an “untrusted worker telemetry” label.
