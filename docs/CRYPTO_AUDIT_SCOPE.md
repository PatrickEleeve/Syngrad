# Independent Cryptography Review Scope (M7)

This document is the hand-off boundary for the external review required by
Phase 7. Repository tests establish implementation consistency; they do not
replace independent cryptanalysis. A production launch must attach the
reviewer's report, findings, remediation commits and accepted residual risks.

## In scope

- `privacy/src/commitment/`: RSA unknown-order group setup and integer
  commitment binding/hiding assumptions.
- `privacy/src/nizk/`: Fiat-Shamir transcript domains, range proof, modular
  consistency proof, witness bounds and malformed-input handling.
- `privacy/src/vss/`: CRT sharing, reconstruction uniqueness and parameter
  validation.
- `privacy/src/secure_agg/`: pairwise masking, threshold dropout recovery,
  signed/precommitted unmask shares and replay separation.
- `privacy/python/src/lib.rs`: Python boundary checks, canonical integer
  encoding and sr25519 VRF sign/verify parity.
- `chain/pallets/fl-pow/src/verification.rs`: WASM verifier parity, ceremony
  binding, DP policy admission and contextual proof binding.
- `fl/flchain_fl/{vss_prover,dp,dp_audit,audit_transport}.py`: commitment
  preimages, delayed-beacon VRF seed derivation and selected-only disclosure.

## Required questions

1. Are commitment randomness and all response bounds sufficient for the
   stated statistical hiding and special-soundness claims?
2. Do Python, native Rust and on-chain WASM hash exactly the same unambiguous
   transcript for every accepted input?
3. Can malformed big integers, non-units, composite CRT metadata, leading-zero
   encodings or oversized responses bypass validation or cause a runtime trap?
4. Does dropout recovery reveal a surviving worker's mask/key, permit replay
   across `(task, epoch, peer set)`, or fail below the declared threshold?
5. Does the immutable-key/future-beacon VRF construction prevent worker-side
   beacon/key choice, subject to the documented validator-collusion boundary?
6. Does any audit/retry/log path disclose an unselected DP seed or accept a
   worker-self-reported value where chain storage should be authoritative?

## Supplied verification artifacts

- Cross-language ceremony vectors: `fl/tests/test_ceremony.py` and
  `chain/pallets/fl-pow/src/tests.rs`.
- Proof/context and negative tests: `privacy/tests/`,
  `privacy/python/tests/test_bindings.py`, and `fl/tests/test_vss_prover.py`.
- Secure-aggregation/dropout suites: `privacy/src/secure_agg/` tests and
  `fl/tests/test_secure_agg.py`.
- DP policy, persistence and selected audit suites: `fl/tests/test_dp_policy.py`,
  `test_dp_accountant_persistence.py`, `test_settlement.py`, and
  `test_audit_transport.py`.

## Explicitly outside the current proof claim

- The repository does not implement distributed RSA key generation; it
  consumes and validates an external multi-party ceremony transcript.
- V1 proves a scalar norm range/modular relation, not full-gradient or SGD
  correctness. V2 adds probabilistic vector openings, not a full ZK training
  proof.
- The deployed DP audit verifies policy/seed evidence. It does not independently
  replay training on private data, and selected auditors learn that round's
  scalar-noise seed.
- Transparent class-group commitments and post-quantum replacements remain
  future work.
