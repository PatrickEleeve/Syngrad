# ADR 0033: Fleet calibration evidence and fail-closed numerical replay

Status: Accepted as operational/security hardening. This ADR's calibration
artifact decision did not change runtime spec 32 or FL protocol 2; the later
authenticated reveal lifecycle supersedes that compatibility baseline in ADR
0034 (runtime spec 33 / FL protocol 3).

## Context and invariant

PoTT ε separates honest floating-point variation from fabricated training. A
production policy therefore needs evidence from the worker/verifier execution
profiles it permits. Choosing ε as `max × margin` and then measuring false
positives on those same observations is circular: every finite calibration
sample passes the value selected from itself. Counting correlated steps as
independent samples further overstates confidence.

The existing reveal bundle also contained raw records and full
model/optimizer states, followed `MNIST_DATA_DIR` implicitly, accepted JSON
`NaN`, and inferred physical separation by comparing environment dictionaries.
Those properties could leak private data or turn malformed evidence into a
false production claim. At runtime, a non-finite re-executed state could also
exploit IEEE comparison semantics (`NaN > ε` is false) and reach PASS.

The invariant is unchanged: PASS requires every selected step to be
successfully and finitely re-executed under the chain-snapshotted policy.
Unverifiable local numerical execution is INCONCLUSIVE and causes abstention,
never worker FAIL and never PASS.

## Decision

- Calibration and held-out validation use separate seed domains. Calibration
  alone selects and upward-quantizes ε; a canonical hashed candidate freezes
  it, the full validation round range, `k`, `m`, statistical targets and every
  directed environment stratum before validation.
- One production-equivalent audit round is one false-positive trial. Any
  selected step above ε rejects that honest round; steps within a round are
  not treated as independent samples.
- Every directed environment stratum must put a one-sided exact
  Clopper–Pearson upper bound below the configured target. Multiple strata use
  Bonferroni-adjusted confidence. Duplicate trial identities and every
  INCONCLUSIVE round block readiness. Duplicate identity is based on
  environment fingerprints plus campaign round, not editable host labels.
- Finalization deep-validates each report: it re-hashes the host/runtime
  profiles, re-derives sampled step identities and round outcomes from the
  step observations, and recomputes false positives and summaries. The strict
  production checker independently reconstructs the exact trial corpus and
  confidence bounds; an editable derived boolean is never evidence.
- The operator pre-commits an ε ceiling derived from detection sensitivity.
  Finalization emits no chain policy when the measured/quantized value exceeds
  it.
- Physical-host identity is an anonymous operator-assigned campaign label,
  separate from the canonical runtime fingerprint. The latter binds source,
  model, optimizer, dtype, architecture, Python/PyTorch build and numerical
  settings, policy/transport source and installed dependency versions, but not
  hostname or cloud identity. Production verifiers derive this fingerprint
  from their actual process; no operator-provided digest is trusted.
- The generated policy and manifest bind the exact replay hyperparameters and
  production preflight re-derives the runtime fingerprint from the enabled
  worker/verifier configuration. A self-consistent transcript outside that
  profile is incompatible evidence and yields verifier abstention
  (`INCONCLUSIVE`), not a worker-fault vote.
- A production-eligible profile must use the runtime quantization scale and
  satisfy `audited_steps * batch_size <= MAX_AUDIT_RECORDS_PER_ROUND`. This
  makes an accepted calibration profile deployable without exceeding the
  worker-side audit disclosure guard when a real audit is selected.
- The first eligible profile is CPU-only `demo`/`demo-v2`/`mnist-cnn` on the repository
  synthetic fixture. `MNIST_DATA_DIR` is ignored by the harness. LoRA,
  accelerators, mixed architectures and private datasets are outside this
  evidence profile. The chain does not enforce dataset classification at task
  admission, so deployment governance must restrict tasks to the attested
  profile; this remains a launch assumption, not a protocol guarantee.
- The chain also does not yet bind batch/optimizer/learning-rate/dtype profile
  admission. A self-consistent off-profile transcript makes honest verifiers
  abstain (the only safe verdict), which an unpermissioned worker could use to
  evade a determinate audit while retaining its contribution. The first launch
  must therefore permission worker/task admission to the calibrated profile;
  open admission requires a future chain-enforced profile binding.
- Reveal artifacts use canonical finite JSON, SHA-256, schema validation,
  gzip sharding, atomic writes and mode 0600. They remain private raw-data
  artifacts and are not Git/CI evidence. Reports, the manifest and policy are
  the publishable provenance layer.
- `FLCHAIN_AUDIT_POLICY_PATH` injects an eligible generated candidate into the
  live testnet builder before one raw spec is frozen. Strict production-spec
  checking requires the complete archived report corpus, deep-validates its
  primary step observations, re-derives the manifest statistics, re-hashes the
  provenance artifacts and matches the encoded policy.
- Production compose overlays set every worker/verifier and the leader/operator
  control daemons to the same digest-qualified runtime image and are run with
  pulling forced and local builds disabled. Separate node, aggregator, worker
  and leader overlays require the enabled role's node identity, bonded signer,
  authentication token, TLS material and public parameters without copying the
  aggregator private key to worker-only hosts.
- The one-validator single-host rehearsal includes leader and permissionless
  settlement loops, but requires explicit on-chain task/worker/aggregator/
  verifier bootstrap and makes no decentralization or Byzantine-fault claim.
  The generated multi-host bundle is devnet-only; a production authority and
  control-plane bundle plus WAN/failure soak remain launch blockers. Compose
  rendering is not fleet acceptance evidence.
- The selected-only mailbox preserves the complete DP + PoTT envelope with a
  finite JSON tensor codec. Verifier committee members read it
  non-destructively. ADR 0034 subsequently adds worker authentication and a
  durable operator cleanup queue: the operator retains live/challenge evidence
  and deletes only terminal entries. An absent remote reveal remains
  INCONCLUSIVE because a content signature is not a publication/availability
  receipt and cannot distinguish worker withholding from shared-storage failure.
- A non-finite or length-incompatible verifier re-execution is explicitly
  INCONCLUSIVE. It cannot exploit a floating-point comparison to pass.
- Policy emission requires explicit operator attestations for independent,
  complete cross-host trials and for restricting launch to the calibrated
  model/data pipeline, checkpoint lifecycle, difficulty range and permissioned
  host inventory. Hashes cannot prove those physical/operational facts.

## Rejected alternatives

- Reusing calibration observations for acceptance was rejected because the
  measured in-sample false-positive rate is structurally biased toward zero.
- Treating every re-executed step as an independent trial was rejected because
  a protocol audit verdict is per round and steps share state/data/backend.
- Using only an observed rate was rejected because zero observed failures in a
  small sample does not bound the deployment rate.
- Automatically increasing ε until validation passes was rejected because it
  weakens detection and leaks held-out evidence into policy selection.
- Hashing hostname, IP, MAC or cloud instance ID as machine proof was rejected
  for privacy and because a hash still does not prove independent hardware.
- Allowing arbitrary local datasets was rejected: exact replay requires raw
  records, and post-hoc redaction would invalidate the evidence.
- Treating a single `k` or fresh-initialization trajectory as proof for every
  adaptive difficulty and later global checkpoint was rejected. The current
  harness records one `k` and starts a fresh trainer per trial; production must
  be restricted to that lifecycle or the campaign must be extended with
  representative checkpoint/range evidence before attestation.
- Automatically overwriting the checked-in production patch was rejected.
  Until a real campaign runs, its public-testnet seed must remain visibly not
  production-calibrated.

## Compatibility and rollout

The audit-policy SCALE type, storage, calls, vote/evidence preimages,
`spec_version`, `FL_PROTOCOL_VERSION`, protobuf and Python minimum chain spec
do not change *as a consequence of the calibration-artifact decision in this
ADR*. Calibration bundles/reports/candidates/manifests have their own versioned
off-chain schemas. `FLCHAIN_AUDIT_POLICY_PATH` affects only genesis construction
for a new/frozen chain; it is not a runtime migration or an existing-chain
policy update. ADR 0034 subsequently changes the current baseline to runtime
spec 33 / FL protocol 3 for authenticated audit reveals and terminal cleanup.

Real cross-machine results are intentionally absent from this ADR. Tooling and
unit tests establish the evidence pipeline, not fleet acceptance. Production
readiness remains blocked until operators complete `docs/FLEET_CALIBRATION.md`,
resolve the adaptive-`k`/checkpoint/data/host-inventory scope, and archive an
eligible public manifest for the deployed profile.
