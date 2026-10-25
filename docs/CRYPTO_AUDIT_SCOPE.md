# Independent Cryptography Review Scope (M7)

This document is the hand-off boundary for the external review required by
Phase 7. Repository tests establish implementation consistency; they do not
replace independent cryptanalysis. A production launch must attach the
reviewer's report, findings, remediation commits and accepted residual risks.

FL protocol 9 / runtime spec 44 removed the VSS integer commitment, its NIZKs
and the RSA setup ceremony (ADR 0055). Those modules
(`privacy/src/{commitment,nizk,vss}`, `fl/flchain_fl/{vss_prover,ceremony}.py`)
are no longer in the tree and are out of scope.

## In scope

- `privacy/src/secure_agg/`: pairwise masking, threshold dropout recovery,
  signed/precommitted unmask shares and replay separation.
- `privacy/python/src/lib.rs`: Python boundary checks and sr25519 VRF
  sign/verify parity.
- `chain/pallets/fl-pow/src/verification.rs`: structural/context binding,
  params-id binding and DP policy admission.
- `fl/flchain_fl/{round_commitment,dp,dp_audit,audit_transport}.py`: commitment
  preimages, delayed-beacon VRF seed derivation and selected-only disclosure.

## Required questions

1. Do Python, native Rust and on-chain WASM hash exactly the same unambiguous
   preimage for every accepted commitment, receipt and opening?
2. Can malformed encodings or oversized inputs bypass validation or cause a
   runtime trap?
3. Does dropout recovery reveal a surviving worker's mask/key, permit replay
   across `(task, epoch, peer set)`, or fail below the declared threshold?
4. Does the immutable-key/future-beacon VRF construction prevent worker-side
   beacon/key choice, subject to the documented validator-collusion boundary?
5. Does any audit/retry/log path disclose an unselected DP seed or accept a
   worker-self-reported value where chain storage should be authoritative?

## Supplied verification artifacts

- Commitment/context and negative tests: `chain/pallets/fl-pow/src/tests.rs`,
  `privacy/tests/` and `privacy/python/tests/test_bindings.py`.
- Secure-aggregation/dropout suites: `privacy/src/secure_agg/` tests and
  `fl/tests/test_secure_agg.py`.
- DP policy, persistence and selected audit suites: `fl/tests/test_dp_policy.py`,
  `test_dp_accountant_persistence.py`, `test_settlement.py`, and
  `test_audit_transport.py`.

## Explicitly outside the current proof claim

- No proof of full-gradient or SGD correctness: V2 adds probabilistic vector
  openings and sampled PoTT re-execution, not a full ZK training proof.
- The deployed DP audit verifies policy/seed evidence. It does not independently
  replay training on private data, and selected auditors learn that round's
  scalar-noise seed.
- Transparent class-group commitments and post-quantum replacements remain
  future work.
