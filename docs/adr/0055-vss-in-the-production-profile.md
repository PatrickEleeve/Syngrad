# ADR 0055: Remove VSS from the production profile

## Status

**Implemented (2026-10-25) in runtime spec 44 / `FL_PROTOCOL_VERSION` 9,
before B4 calibration, so spec 44 / protocol 9 is the new freeze line.** The
commitment layout change has no migration: a spec-43 chain is drained and
reset (docs/COMPAT.md). The DP budget and `gradient_quantizer.quantize_vector`
stay; the DP helpers moved from `vss_prover.py` to `dp.py`.

**Accepted (2026-10-25): remove.** The project owner decided to drop the VSS
integer-commitment layer because nothing uses it. Implementation is a separate
change: it alters the `submit_commitment` SCALE layout, the protobuf schema and
fingerprinted worker sources, so it needs an `FL_PROTOCOL_VERSION` bump. It
must land either **before B4 calibration**, which moves the freeze line to that
protocol version, or together with a later protocol change that already forces
recalibration. It must never land alone after B4.

## Problem

ADR 0041 (spec 39) reduced the VSS-committed scalar `gradient_norm_quantized`
to untrusted telemetry. ADR 0047 (spec 40) stopped verifying its NIZKs on
chain, because they cost ~1.25 s in wasm32 against a 750 ms block budget.
Nothing reads the result of that verification: no admission, audit-selection,
reward, reputation or slashing path. Yet every production participant still
pays for the machinery:

| Cost | Where |
|---|---|
| **Bandwidth and state**: an integer commitment plus a range proof and two mod proofs, ~2–4 KB per commitment, carried in every `submit_commitment` | `GradientCommitment` SCALE layout (`types.rs`: `gradient_commitment`, `range_proof`, `public_mod_proof`, `mod_proof`) |
| **Worker CPU**: ~200 ms of modular exponentiation per round | `vss_prover.py` via `flchain_privacy` |
| **Launch dependency**: a multi-party RSA ceremony (A3), because `AllowDemoParams = false` makes `set_public_params` require a ceremony-bound modulus | `docs/PRODUCTION_READINESS.md` A3; `scripts/verify_ceremony.py` |
| **Audit surface**: number-theory code in `privacy/` (Boudot, shifted-base Σ-protocols, CRT), the decode/claim-check path in `verification.rs`, and the aggregator's legacy bundle verification | external security audit scope |
| **Misleading claims**: CLAUDE.md, the whitepaper and the README still present VSS as a security layer, and readers take it as one | docs |

So the feature costs bandwidth, a trusted-setup ceremony and audit budget,
and it buys no property that any consumer uses. Keeping it "neither used nor
removed" is the worst option.

## Options

- **(a) Remove it from the production profile.** Commitments no longer carry
  the integer commitment and the proofs. Tasks no longer need RSA public
  parameters. The `privacy/` VSS code stays in the repository as a research
  artefact, outside every production path.
- **(b) Keep it as an optional extension.** Make the four fields `Option<…>`
  so they can be left out. It saves bandwidth for workers that leave them
  out, but the ceremony, the code and the audit surface remain, and the
  "optional security layer" framing stays misleading.
- **(c) Redesign it so it binds something real.** For example, commit to a
  round statistic that the PoTT transcript or the payload root also binds,
  and verify that relation in the audit committee. This is research work
  with no concrete design yet. ADR 0047 already notes that any such design
  must come with a measured weight.

## Decision

Adopt **(a)**. Revisit **(c)** only through a new ADR that names the property
it secures and the consumer that reads it.

Scope of the change, in one protocol bump:

1. **Runtime.** A new commitment layout without the VSS fields. Admission
   checks of those fields go away; the `RangeProofInvalid`/`ModProofInvalid`
   error indices are kept but stay unused. `set_public_params` and
   `TaskPublicParams` become unnecessary for new tasks: keep the call for one
   release so old tasks drain, then deprecate it. `check_prod_spec.py`
   stops requiring a ceremony-bound modulus. `allowInsecureDemoParams`
   disappears from the production checklist.
2. **Protocol manifest.** `vss_nizk_onchain_verification` is replaced by
   `vss_in_commitment: false`, and `check_protocol_manifest.py` fails if the
   commitment layout carries VSS fields again.
3. **Python.** `worker.py` stops calling `VSSProver`, and the aggregator
   removes its legacy bundle verification. Two pieces of the old modules are
   still in use and must move instead of being deleted. The DP policy and the
   DP noise commitment (`DpPolicy`, `quantize_dp_sigma`,
   `verify_dp_noise_commitment` in `vss_prover.py`) are used by `dp_audit.py`
   and `settlement.py`; they move to their own DP module. PoTT's state hashing
   needs `gradient_quantizer.quantize_vector`, so that function stays.
   `vss_prover.py` then leaves `RUNTIME_SOURCE_FILES`.
4. **What stays.** The `flchain_privacy` PyO3 extension is still required,
   because the sr25519 VRF, the masking backend (`mask_vector`) and the
   threshold-unmask identity backend all live in it. Removing VSS does
   **not** remove the Rust wheel dependency. It removes only the RSA group,
   the ceremony and the proof generation.
5. **Docs.** CLAUDE.md, the README, the whitepaper and `docs/PRIVACY.md`
   describe VSS as historical/research. The "four-layer defence" becomes
   three layers plus PoTT audits, which matches what is actually enforced.

## Consequences

- **Launch checklist.** A3 (the multi-party RSA ceremony) drops out of the
  launch blockers. This is the largest operational saving.
- **Bandwidth.** Each commitment shrinks by roughly 2–4 KB, and
  `submit_commitment` weight drops a little because the big-integer decode
  disappears.
- **Security.** No security property is lost, because none depended on these
  fields (ADR 0041, ADR 0047). The threat model does not change.
- **Compatibility.** Peers with different protocol versions refuse each other
  as usual. Old tasks keep their public parameters until they drain.
- **Timing.** Pair this with the next protocol change that already forces
  recalibration (for example, the ADR 0054 attestation change if its daemon
  touches `verifier_loop.py`, or the next PoTT format). It must not land
  alone after B4, or it would cost a calibration cycle just to delete code.
