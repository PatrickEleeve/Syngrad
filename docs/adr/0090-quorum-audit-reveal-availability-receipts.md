# ADR 0090: Quorum audit-reveal availability receipts

Status: accepted for runtime spec 55 / FL protocol 13.

## Invariant and threat model

An unavailable audit envelope is `INCONCLUSIVE`, never `PASS` or worker
`FAIL`. At the same time, an audited worker must not recover the
per-commitment collateral merely by putting arbitrary non-zero digest bytes on
chain and withholding the named envelope. The attacker controls the worker and
may collude with fewer than one third of the frozen base committee. Object
storage, network and verifier execution can fail independently.

The existing base vote reveal is already an accountable signed statement by a
frozen committee member. Its call arguments identify the worker, task, epoch
and shard; the audit key binds that context to the immutable
`AuditRevealDigests` value; the pallet accepts it only inside the reveal
deadline; and determinate votes remain in `SettledAuditVotes` with their
challenge deadline while the digest and replay context are retained. Honest
sidecars reveal only after fetching, digest-checking, authenticating and
re-executing the exact envelope.

## Decision

Treat each base `reveal_audit_vote` as an availability receipt and require the
same `ceil(2c/3)` threshold used by the verdict before disclosure is considered
backed.

- A missing digest remains an attributable worker miss: the audit is
  `INCONCLUSIVE`, its commitment collateral is forfeited, and the existing
  missing-reveal bond and reliability sanctions apply.
- A present digest with fewer than threshold vote reveals is still
  `INCONCLUSIVE`, but now forfeits only that commitment's collateral. It does
  not create a worker `FAIL`, touch the worker bond or lower reliability.
- Threshold vote reveals with no same-sign quorum (for example, split votes)
  prove accountable availability without proving correctness. The audit stays
  `INCONCLUSIVE` and releases collateral without worker sanctions. Their full
  vote tuples, immutable digest and replay context remain retained under a
  challenge-length deadline before permissionless pruning.
- A determinate verdict necessarily carries threshold receipts. The existing
  settled-vote and digest lifecycle retains the accountable signers and exact
  envelope binding through pruning or challenge adjudication.

This closes the worker-only digest-withholding path. Recovering collateral
without an available envelope now requires threshold committee collusion, the
same trust boundary that can manufacture a determinate verdict. Committee
independence and participation remain deployment requirements.

## Rejected alternatives

- Digest presence is not a receipt; it is entirely worker-controlled.
- A single verifier receipt lets one colluding committee member restore the
  bypass, below the protocol's existing fault threshold.
- Treating missing bytes as `FAIL` would misclassify storage or network failure
  as fraudulent training.
- S3/GCS response metadata is not a chain-verifiable provider signature and
  cannot safely authorize collateral release.

## Compatibility and rollout

Runtime spec 55 is required because collateral settlement semantics change.
`FL_PROTOCOL_VERSION` stays 13: no call arguments, existing SCALE value
layouts, envelope bytes, receipt bytes, signature domains or proof domains
change. The additive `SettledAuditAvailabilityReceipts` map starts empty and
requires no storage rewrite. The Python client accepts spec 55 only, and its
cleanup janitor retains remote split-vote envelopes through the recorded
deadline. Rebuild workers/verifiers and regenerate source-bound fingerprints
and calibration evidence. Drain pending, provisional and challenged audits
before upgrade, or reset a development/test chain; no migration can
retroactively establish which pre-upgrade vote reveals fetched retained bytes.

The pallet regression source covers a bare digest, one minority receipt,
threshold split receipts, missing-digest sanctions and ordinary PASS/FAIL
settlement. The verifier source continues to abstain on missing material, so
infrastructure uncertainty remains non-faulting.
