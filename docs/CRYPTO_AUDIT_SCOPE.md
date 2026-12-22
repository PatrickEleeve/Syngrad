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
- `chain/pallets/fl-pow/src/{lib,verification,vrf}.rs`: structural/context
  binding, params-id binding, DP policy admission, delayed VRF audit selection
  (`AuditEntropyDelayBlocks = 5`), and PoTT committee commit-reveal voting.
- `chain/pallets/aggregation/src/{lib,binding,alignment,robust}.rs`: V2.1
  coordinate-opening Merkle binding, per-shard epoch barrier, leader election,
  and S6a/S6b whole-cohort evidence gating.
- `chain/pallets/compute-{settlement,economics,governance}/src/`: general-compute
  job lease/receipt verification, claim/refund state machine, and the ADR 0088
  `RewardsHalted` governance kill-switch.
- `fl/flchain_fl/{pott,pott_session,transcript_audit,step_reexec,update_binding}.py`:
  PoTT Merkle transcript construction, quantized state/optimizer hashing,
  3-step continuous rollout replay, ADR 0045 update coordinate binding, and
  verifier fail-closed `INCONCLUSIVE` vs `FAIL` boundaries.
- `fl/flchain_fl/{threshold_unmask,threshold_unmask_relay_state,secure_agg}.py`:
  protocol-6 dual-secret (`PAIRWISE_MASK_KEY` + `SELF_MASK_SEED`) X25519 +
  domain-separated HKDF + ChaCha20-Poly1305 share envelopes, immutable reveal-class
  locks, and GRANDPA-finalized unmask plan enforcement.
- `fl/flchain_fl/{round_commitment,dp,dp_audit,audit_transport,audit_reveal_store}.py`:
  commitment preimages, delayed-beacon VRF seed derivation, and S3/GCS
  selected-only disclosure controls.

## Required questions

1. Do Python, native Rust and on-chain WASM hash exactly the same unambiguous
   preimage for every accepted commitment, receipt, PoTT transcript leaf, and
   coordinate opening?
2. Can malformed encodings or oversized inputs bypass validation or cause a
   runtime trap or verifier OOM/crash instead of `INCONCLUSIVE`?
3. Does dual-secret threshold dropout recovery reveal a surviving worker's
   mask/key, allow both secret classes to be revealed for one dealer/plan,
   permit replay across `(task, epoch, peer set)`, or fail below the declared
   threshold?
4. Does the immutable-key/future-beacon VRF construction (`AuditEntropyDelayBlocks = 5`)
   prevent worker-side beacon/key choice, subject to the documented
   validator-collusion boundary?
5. Can a worker splice trajectories, forge initial/intermediate optimizer state,
   or submit a dense update unbound to its PoTT trajectory without failing
   ADR 0042/0045/0049/Protocol-13 continuous-rollout checks?
6. Does any audit/retry/log path disclose an unselected DP seed or accept a
   worker-self-reported value where chain storage should be authoritative?
7. Can `compute-settlement` double-pay a claimed unit, refund a claimed unit,
   or bypass `computeGovernance.rewardsHalted`?

## Supplied verification artifacts

- Commitment/context, VRF, PoTT committee, and negative tests:
  `chain/pallets/fl-pow/src/tests.rs`, `chain/pallets/aggregation/src/tests.rs`,
  `chain/pallets/compute-*/src/tests.rs`, `privacy/tests/`, and
  `privacy/python/tests/test_bindings.py`.
- PoTT transcript, update-binding, and continuous-rollout suites:
  `fl/tests/test_pott.py`, `fl/tests/test_transcript_audit.py`, and
  `experiments/audit_campaign/test_campaign.py`.
- Secure-aggregation and protocol-6 threshold-unmask suites:
  `privacy/src/secure_agg/` tests, `fl/tests/test_secure_agg.py`, and
  `fl/tests/test_threshold_unmask*.py`.
- DP policy, persistence and selected audit suites: `fl/tests/test_dp_policy.py`,
  `test_dp_accountant_persistence.py`, `test_settlement.py`, and
  `test_audit_transport.py`.

## Explicitly outside the current proof claim

- No proof of full-gradient or SGD correctness: V2 adds probabilistic vector
  openings and sampled PoTT re-execution (`m = 5` steps per round), not a full
  ZK training proof.
- The deployed DP audit verifies policy/seed evidence. It does not independently
  replay training on private data, and selected auditors learn that round's
  scalar-noise seed.
- Transparent class-group commitments and post-quantum replacements remain
  future work.
