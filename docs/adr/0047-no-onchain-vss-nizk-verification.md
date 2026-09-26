# ADR 0047: Stop verifying the VSS NIZKs on chain

## Status

Accepted. Runtime `spec_version` 39 → **40**. `FL_PROTOCOL_VERSION` stays 6.
SCALE layouts, call indices, error variants, the protobuf schema and every
signature/proof domain are unchanged. Python clients accept exactly spec 40.

## Problem

`submit_commitment` verified one Boudot range proof and two shifted-base mod
proofs (the public lift-prime residue and the shard residue) inside the
runtime. Measured at the production 2048-bit modulus width
(`privacy/examples/verify_cost.rs`, docs/BENCHMARKING.md):

| Environment | range | 2 × mod | total |
|---|---|---|---|
| native x86-64 | 207 ms | 36 ms | **243 ms** |
| wasm32 (V8, the runtime's execution model) | 1066 ms | 179 ms | **1245 ms** |

The weight charged 120 ms. Substrate's default normal-class budget is 750 ms
of a 3 s Aura slot. So one honest commitment took more real execution time
than a whole block may use, while being billed at a tenth of it. Charging the
honest cost would make every commitment unincludable, and keeping the charge
lets any worker stall block production. This is a launch blocker, whichever
way the constant is set.

## Why removing it loses no security

Since spec 39 (ADR 0041) the scalar these proofs bind,
`gradient_norm_quantized`, is untrusted worker telemetry. The proofs show that
a worker-*selected* number is in range and consistent with its commitment.
Nothing binds that number to training, and no admission, audit-selection,
reward, reputation or slashing decision reads it. A verified proof therefore
guaranteed a property no consumer used.

What secures a contribution is unchanged: the payload root binding, the DP
policy attestation, the PoTT transcript commitment with sampled re-execution
(ADR 0042–0046), the committee verdicts and slashing, and robust aggregation.
Block safety still comes only from DPoS + Aura + GRANDPA.

## Decision

1. `verify_commitment` no longer calls `verify_range_proof_with_context` or
   `verify_mod_proof_with_context`. It still decodes the parameters, the
   commitment and every proof field, so malformed big-integer encodings fail
   with `InvalidBigUintEncoding`. It still enforces the cheap
   claim-consistency checks (`PublicValueOutOfRange`, `RangeProofMismatch`,
   `ModProofMismatch`). `RangeProofInvalid` and `ModProofInvalid` keep their
   metadata indices and are never returned.
2. The `submit_commitment` non-storage `ref_time` drops from 120 ms to 20 ms.
   The residual decode and structure validation measures about 1.1 ms in
   wasm32. The rest of the 20 ms covers two sr25519 VRF evaluations, the
   transcript/DP checks and margin, pending on-hardware benchmarks. A test
   asserts that at least ten submissions fit the normal-class budget.
3. The protocol manifest records `vss_nizk_onchain_verification: false`, and
   `scripts/check_protocol_manifest.py` fails if `verify_commitment` calls a
   NIZK verifier again. Reintroducing on-chain verification needs a new ADR
   and a benchmarked weight that fits the block.
4. Workers keep generating the proofs, because the SCALE layout requires the
   fields. Anyone can verify them off chain with the unchanged `flchain-privacy`
   verifier, but nothing on chain depends on the result.

## Alternatives rejected

* **Raise the weight to the measured cost.** At ~1.25 s it exceeds the block
  budget, so no commitment could be included.
* **Verify off chain in the audit committee, with slashing.** This is correct
  but buys nothing: the property is unused, and it would add committee work
  and a new slashing path for a telemetry field.
* **Smaller modulus or a native host function.** A smaller modulus weakens the
  Strong-RSA assumption. A host function (native ~243 ms) is still a third of
  the block for one commitment, and adds a node-client upgrade dependency.

If a future protocol makes the committed scalar security-relevant (for
example, a vector commitment that binds it to the update), its verification
must be designed with a measured weight from the start.

## Rollout

Same drain-and-upgrade rule as spec 39 (docs/COMPAT.md): stop admission, let
selected audits settle, and deploy the runtime and all sidecars together. No
storage migration or reset is needed. `fl/flchain_fl/chain_client.py` is a
fingerprinted runtime source (ADR 0044), so the fleet ε calibration must be
regenerated on the spec-40 image. Calibration artifacts produced from earlier
commits cannot be used for production.

## Tests

* `chain/pallets/fl-pow/src/tests.rs`:
  `spec40_skips_onchain_nizk_verification_but_keeps_encoding_and_claim_checks`
  covers three cases: a commitment with tampered (well-formed) proof bytes is
  admitted, an empty encoding is rejected, and claim mismatches are rejected.
  `spec40_submit_commitment_weight_fits_many_times_per_block` checks the
  weight.
* `fl/tests/test_chain_client.py`: the client accepts exactly spec 40.
* `fl/tests/test_protocol_manifest.py`: the manifest records spec 40 and
  `vss_nizk_onchain_verification: false`.
