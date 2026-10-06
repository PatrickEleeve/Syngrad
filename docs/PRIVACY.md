# Privacy Architecture

FLChain's privacy stack has four defence layers, each targeting a distinct threat model.
The layers are independent and composable: removing one layer degrades a specific privacy
guarantee without breaking the others.

## Layers

```
Layer 4 — Probabilistic Audit          (computation integrity)
Layer 3 — Verifiable Secret Sharing    (scalar binding and range validity)
Layer 2 — Secure Aggregation           (individual gradient confidentiality)
Layer 1 — Optional DP-SGD profile      (conditional data-point confidentiality)
```

### Layer 1: Differential Privacy

Implemented in `fl/flchain_fl/dp.py` as two distinct paths whose guarantees
must not be conflated:

- The default `FLWorker` path clips and noises only a worker-selected public
  scalar telemetry value before committing it. It also advances a
  declared-policy RDP budget projection. This does **not** add noise to the
  model-update vector, perform per-sample clipping, or establish example-level
  DP for training.
- `attach_dp_to_model` + `DPConfig` provides an optional Opacus DP-SGD path
  (defaults `max_grad_norm = 1.0`, `noise_multiplier = 1.1`,
  `target_epsilon = 8.0`). Only a deployment that explicitly wraps the actual
  model, optimizer, and loader and executes that mechanism may interpret its
  accountant as an `(ε, δ)` example-level DP guarantee. The chain does not
  attest that execution.
- `dp_target_epsilon = 100.0`, `dp_delta = 1e-5`, `dp_sigma = 0.8` are the
  default declared scalar-policy settings. The RDP implementation uses the
  full Mironov subsampled-Gaussian binomial bound rather than the leading-order
  approximation.
- Aggregator and FL-PoW both reject missing or all-zero `dp_noise_commitment`.
  The on-chain verifier additionally enforces a minimum quantized sigma
  (`dp_sigma_quantized >= MinDpSigmaQuantized`, else `DpSigmaTooLow`). The DP
  seed is a genuine reproducible 256-bit value, so an auditor can re-execute the
  attestation off-chain (`dp_audit.audit_dp_attestation` +
  `dp.reproduce_privatized_norm`).

#### M7 (spec 16): policy-bound attestation, chain-mixed seed, on-chain budget

**Policy-bound attestation preimage.** With the optional committed
`dp_policy` (`GradientCommitment.dp_policy = Some(DpPolicyData { sample_rate_milli,
clip_norm_quantized, accountant_id })`, verified non-degenerate on-chain:
`1 <= sample_rate_milli <= 1000`, `clip_norm_quantized > 0`,
`accountant_id == 1` (the supported RDP accountant)), the attestation binds
the FULL DP policy. Chains with an enabled on-chain DP budget require this
policy-bound form; the legacy `None` form is accepted only when the budget is
disabled for dev/local compatibility. Python encodes the sampling rate as
`ceil(q × 1000)`, never rounding the declared rate below the locally accounted
rate. Byte-level
preimage (SHA-256; Python `flchain_fl.vss_prover._dp_noise_commitment`):

```text
legacy  (dp_policy = None):
    H( seed(32B) ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma) )
policy-bound (M7):
    H( seed(32B) ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma)
         ‖ sample_rate_milli(4B BE) ‖ clip_norm_quantized(8B BE)
         ‖ accountant_id(1B) )
```

The hash detects a reveal whose sampling rate, clipping bound, sigma, or
accountant differs from the on-chain declaration. It cannot detect a worker
that reveals the committed declaration but actually trained under another
policy (or did not run DP-SGD at all).

**Delayed-beacon + registered-VRF noise seed.** Aggregation's opening seed is
created only after commitments close, so it cannot honestly seed the DP value
inside those same commitments. M7 instead anchors each worker to an immutable
VRF key and a future chain beacon:

```text
registration_block = FlPow::VrfKeyRegisteredAt[worker]
beacon_block = registration_block + AuditEntropyDelayBlocks
beacon = canonical GRANDPA-finalized block_hash(beacon_block)
local_entropy = sr25519_VRF(registered_key, task_id, epoch, shard, beacon)
seed = SHA-256("flchain-dp-seed-v1" ‖ local_entropy(32B) ‖ beacon(32B) ‖
              task_id(8B BE) ‖ epoch(4B BE) ‖ shard(2B BE))
```

The key is fixed before the future beacon exists; registering another key is
rejected. The auditor requires that exact canonical finalized block and
verifies the VRF proof under the key stored in `WorkerRecords`, so the worker
cannot substitute arbitrary entropy or choose among a window of recent
beacons. Validator collusion over the delayed beacon remains the same
chain-randomness trust boundary as probabilistic audit selection.

The worker keeps reveal material private until its exact
`(worker, task, epoch, shard)` appears in `PendingAudits`. Protocol 5 then
constructs and fsyncs one finite `flchain-dp-audit-reveal-v3` envelope, signed
by the worker over a canonical context containing chain genesis, raw worker
account, frozen beacon/policy/selected steps and all commitment roots. It
commits `SHA256(exact signed bytes)` through FlPow call 19, waits until that
digest is visible in one GRANDPA-finalized context, and only then publishes the
same bytes. Verifiers fetch non-destructively and require chain digest, context
and signature equality before replay. Missing, unreadable, malformed,
digest-conflicting or authentication-invalid material is `INCONCLUSIVE`, so a
verifier abstains; it never auto-passes and is not evidence for worker FAIL.
The operator retains the object through any fraud-challenge window. After
terminal chain state the janitor requests deletion of the observed version;
COMPLIANCE retention can defer that request with 403, so cleanup stays queued
and retries after expiry. An unversioned delete marker is not early erasure of
the locked version. Unselected rounds never publish their seed.

Production uses the role-scoped S3-compatible store. Its names are scoped by
genesis and an opaque worker prefix; the client requires HTTPS verification,
the expected bucket owner, conditional create, provider checksum plus exact
digest metadata, bounded reads and one configured SSE-KMS key. The worker,
verifier and janitor use distinct writer/reader/delete roles, which bucket and
IAM policies must independently enforce. This is selected-round disclosure,
not zero knowledge or end-to-end encryption: SSE-KMS protects provider storage
but every authorized reader and the trusted storage/KMS control plane can see
the raw records. Nor does S3 prove which party caused an object to be missing.
Local POSIX is a trusted single-host rehearsal only; production acceptance
still requires reviewed IAM/KMS/retention controls and multi-host failure
evidence.

**On-chain declared-policy budget (conservative ceiling).** Each verified commitment
charges the `(worker, task)` pair `FlPow::DpBudgetSpentMilli` with a
conservative per-round epsilon estimate; when the accumulated spend would
exceed the active limit (`FlPow::DpBudgetLimit`, genesis-overridable from
`Config::MaxDpBudgetMilli` = 100000 milli = ε 100.0 in the checked-in runtime;
`0` disables — dev/local chain specs set 0), the submission is rejected with
`DpBudgetExhausted`. The bound (all integer math, every rounding upward,
δ fixed at 1e-5):

```text
rho_milli = ceil( 1000 · num_steps · S² / (2 · dp_sigma_quantized²) )   S = 1e6
eps_round_milli = rho_milli + 2·ceil( sqrt(rho_milli · 11513) )         11513 ≥ 1000·ln(1e5)
```

This is the zCDP composition bound `eps ≤ ρ + 2√(ρ·ln(1/δ))` projected for
`num_steps` declared Gaussian-mechanism steps at noise multiplier σ, deliberately
**ignoring Poisson subsampling amplification** — amplification only ever
reduces the projected epsilon. The Python `RDPAccountant` is the tighter
declared-policy tracker (full Mironov subsampled-Gaussian bound); the chain
enforces the coarse ceiling. Neither counter proves the mechanism executed.

The checked-in defaults are cross-layer consistent: sigma `0.8` and the
minimum `50` steps cost about `81.5` epsilon under the conservative chain
formula (and about `88.9` in the tight full-sampling Python RDP accountant), so
the first default production commitment fits the epsilon-100 ceiling. A later
round is rejected once cumulative spend would exceed it.

**Accountant/key persistence.** The worker charges the Python accountant by
the actual submitted `num_steps`. `RDPAccountant.save_state`/`load_state`
persist via `FLCHAIN_DP_STATE_FILE`, which is required in production; normal
reloads merge via elementwise max. `FLCHAIN_VRF_SEED_FILE` is also required so
the immutable registered VRF identity survives restarts. A host rollback can
still replace either local file, so the local state is not claimed to be
rollback-proof; the on-chain `DpBudgetSpentMilli` map is the authoritative
monotone budget gate. Docker workers mount a dedicated persistent volume for
both files.

**Conditional threat claim**: when the actual training path is wrapped by the
supported Opacus profile and its assumptions hold, an adversary observing the
released update is bounded by that profile's `(ε, δ)` accounting. The shipped
default scalar-attestation path alone makes no example-level DP claim.

### Layer 2: Secure Aggregation

Implemented in `fl/flchain_fl/secure_agg.py`, following
[Bonawitz et al., CCS 2017](https://dl.acm.org/doi/10.1145/3133956.3133982).

Protocol-6 phases per chain-bound `(task_id, epoch, shard, round, attempt)`:

1. **Advertise and freeze** — workers bind their chain identity, masking X25519
   key, Ed25519 share-signing key, a separate relay X25519 key, and the
   domain-separated SHA-256 commitment to their independent self-mask seed.
   The setup signature, full roster and cohort hash all bind that commitment.
   Runtime spec 39 schedules at least three distinct chain identities per
   shard, matching protocol 6's minimum viable threshold cohort; legacy
   singleton assignments fail before commitment admission. The same-shard
   cohort, threshold, canonical `1..255` holder IDs, and context
   hash then become immutable. A byte-different valid sr25519 retry is accepted
   only when those semantic bundle fields are unchanged; the first
   accepted-and-persisted signature remains frozen. Production refuses setup
   with gRPC `UNAVAILABLE` until the current chain-refreshed finalized receipt
   round/attempt exists.
2. **Distribute** — each dealer Shamir-splits both its pairwise masking secret
   and an independent self-mask seed. Every dealer-signed share is encrypted
   end to end for its intended holder with the separate relay key, X25519 +
   domain-separated HKDF, and ChaCha20-Poly1305. The holder must decrypt and
   fsync the envelope before acknowledging its hash; masked input waits for the
   frozen cohort's complete durable ACK barrier. Every upload, inbox fetch and
   ACK request is separately signed by the caller's frozen `AccountId32` over
   both the exact request and full frozen cohort hash. The derived 64-bit
   `context_id` is not the only cross-cohort replay boundary, and a shared
   bearer token cannot act as another participant.
3. **Masked input** — each worker sends
   `(g_i + self_i + Σ_j ±PRG(DH(sk_i, pk_j))) mod 2^k`. Pairwise masks and
   self masks are full-width values in `Z_{2^k}` (default `k = 64`, configurable
   via `SecureAggConfig.mask_modulus_bits`).
4. **Authorize** — one chain-backed GRANDPA-finalized decision freezes the
   survivor and dropped sets. Its immutable plan hash authorizes exactly one
   secret class per dealer.
5. **Unmask** — the pairwise-DH secret may be threshold-reconstructed only for
   a plan-authorized dropped dealer. A survivor releases only its independent
   self-mask seed, directly when available or by threshold fallback if it
   becomes unavailable after plan finalization. The coordinator rejects any
   attempt to release both secret classes for one dealer/plan. Either form of
   the self seed must open the commitment frozen during setup.
6. **Aggregate** — after signatures, attribution, duplicates, threshold and
   recovered-public-key checks pass, the aggregator removes only the
   plan-authorized masks, sums modulo `2^k`, and center-lifts `Σ g_i`.

Plan admission requires
`max(⌈2n/3⌉, reconstruction_threshold + 1)` survivors. This preserves a
full reconstruction threshold after any one authorized survivor becomes
unavailable post-plan. Every proposed survivor must first durably submit its
exact seed-bound sketch opening; both worker ordering and aggregator admission
enforce this boundary so a pre-opening outage remains excludable. Missing
current finalized receipt context,
plan finality, durable state, holder ACKs, or sufficient valid shares refuses
the round. It is an availability failure, not permission to downgrade to value
reveals and not worker `FAIL`.
Durable threshold state is contribution-scoped rather than keyed by a global
epoch high-water mark. Each worker records `(task, epoch, shard)` for its
mask/relay keys, self seed, encrypted/decrypted shares and ACK/reveal journal;
the long-lived identity key remains. The worker and aggregator each prune one
exact contribution only after a GRANDPA-finalized
`is_task_epoch_settled(task, epoch)` result is exactly true. False, malformed,
unavailable or exceptional reads preserve it. `SESSION_RETENTION_EPOCHS` and a
different task's higher epoch are not deletion authority for protocol-6
material.

The public scalar-norm path and private vector path never reuse the same
self-mask coordinate. Scalar masks are derived with
`FLCHAIN-SELF-MASK-SCALAR-V1`, while vector masks use the random-access
`FLCHAIN-SELF-MASK-PRG-V1` stream. Otherwise a legitimately reconstructed
dropped-worker pairwise key plus its public raw norm and masked scalar could
reveal vector coordinate zero.

Restart also preserves the committed data plane. Before chain submission the
worker atomically seals its exact masked payload and replay envelope, and a
dealer stores the complete two-secret envelope batch before uploading any
member so a crash cannot mix random Shamir polynomials. The aggregator journals
validated scalar submissions, chunks, openings, seed and plan phase before
acknowledgement, then uses an applied-round checkpoint marker before retiring
inputs. Its relay journal and active-round database are fsynced before the
corresponding memory/secrets disappear; any persistence error puts threshold
RPCs into their fail-closed fault state. Raw quantized prepared payloads,
chunks, salts and replay metadata are retired only after exact finalized
settlement, using a rename/fsync tombstone so restart completes an interrupted
deletion instead of resurrecting ambiguous state. The aggregator keeps a
compact integrity-checked settled-round tombstone after retiring the large
records, preventing the same contribution from being re-admitted or folded
again after restart.

**V1 limitation**: the current VSS layer proves that the submitted scalar norm is
committed, bounded, and CRT-consistent. It does not prove that the masked vector
payload equals a genuine trained gradient. Semi-honest aggregation is therefore a
privacy assumption for the aggregator, not a complete malicious-worker defense.
The V2 design in `docs/V2_DESIGN.md` adds vector payload roots and delayed random
sketch openings to bind aggregated payloads to committed updates.

**Threat**: the aggregator and fewer than the reconstruction threshold of
colluding holders learn nothing about individual gradient vectors beyond what
follows from the aggregate. A malicious threshold of holders remains outside
this guarantee; real multi-host availability and holder independence require
deployment evidence.

### Layer 3: Verifiable Secret Sharing (VSS)

Implemented in `privacy/` (Rust), with Python bindings in `privacy/python/` (PyO3/maturin).

Based on *"A Proof System for Rings"* (Chen, Guo, Liu — NYU Shanghai, Fall 2025).

The worker commits to the quantized integer representation of the gradient L2 norm
and generates two NIZK proofs:

| Proof | Relation | What it proves |
|---|---|---|
| `R_range` | Boudot square decomposition | `0 ≤ S < P_min` (norm is bounded) |
| `R_mod` | Shifted-base Σ-protocol | `S ≡ sᵢ (mod pᵢ)` (shard is consistent) |

Both proofs use the Fiat-Shamir transform to produce non-interactive transcripts that
are verified on-chain by the `fl-pow` pallet.

**The scalar `S` is public, worker-selected telemetry — these are commitment
correctness proofs, not training-correctness or norm-hiding proofs.** An honest
worker reports the DP-noised, fixed-point arithmetic mean of its
per-optimizer-step post-clipping gradient L2 norms in
`gradient_norm_quantized`. The deployed protocol has no proof that training
produced that mean. Since runtime spec 39 it is excluded from
training/statistical admission, audit-selection, reward, reputation and
slashing decisions; its own encoding and proofs must still be valid. `R_range`
and `R_mod` prove only that the chosen scalar is *bounded* and
*commitment/shard-consistent*.

Consequently the intentionally unblinded square-root commitment
`A = g^w` in the Boudot sub-proof (`privacy/src/nizk/range_proof.rs`) and the
collapse of the CRT lift for small parameter sets are **not** confidentiality
defects: recovering `S` from the proof reveals only what is already published on
chain. Confidentiality of the individual gradient *vector* is provided by Layer 2
(secure aggregation / pairwise masking) and Layer 1 (DP), never by hiding `S`.
Do not "fix" the range proof to blind `A` without first changing the design so
that `S` is no longer published — doing so would break the cross-language golden
vectors and the on-chain verifier for no confidentiality gain.

The Fiat-Shamir transcript is bound to `(task_id, epoch, shard_index, worker identity
bytes, model_hash)`.  Off-chain gRPC commitments carry `proof_worker` so the
aggregator verifies the same transcript as the chain. This prevents replaying a
valid proof across epochs, workers, shards, tasks, or model versions.

**Integer Commitment**: `C_S = g^S · h^r mod N` in the RSA group `QR_N` (quadratic
residues mod safe-prime RSA modulus).  The Strong RSA assumption makes it computationally
binding; statistical hiding follows from the size of the randomness space.

**Key architectural property**: VSS establishes validity of the committed
scalar representation, not provenance of that scalar or validity of the full
gradient vector. V2 separately binds the submitted update through Merkle roots
and random sketch openings before rewards are finalized.

**Threat boundary**: a worker cannot make an out-of-range or shard-inconsistent
*scalar commitment* verify without forging a NIZK proof. It can choose any
in-range scalar independently of its training or update vector; downstream
security logic must therefore ignore that telemetry. See ADR 0041.

### Layer 4: Probabilistic Audit

Implemented in `chain/pallets/fl-pow/src/vrf.rs` + `verification.rs`.

- VRF output from each commitment is compared against a block-hash-derived threshold
- 25% of submissions are selected for committee audit under the current
  production manifest (off-chain evidence)
- Selected submissions are written to the pallet's pending-audit queue
- The worker publishes only that selected round's authenticated DP + PoTT
  envelope; auditors read the authoritative commitment, beacon and policy from chain
- Before seven eligible bonded verifiers remain after excluding the audited
  worker, active DPoS delegates are the audit bootstrap fallback. The latch
  then closes permanently and exact 7/7 eligible non-worker base committees
  are sampled from the verifier pool. Base and larger
  challenge committees vote in separate commit–reveal domains (calls 8/9 and
  16/17); call 18 retries a missing base draw without re-rolling an open
  window. Role separation does not prove operator independence.
- A PoTT `PASS` requires re-execution of every chain-selected step under the
  snapshotted execution policy. Missing, unavailable, or incompatible evidence
  is `INCONCLUSIVE` and causes verifier abstention; only determined invalid
  evidence is `FAIL` and enters the slashing workflow.

**Honest limit**: a PoTT `PASS` independently re-executes every selected step,
not all training steps and not a cryptographic proof of SGD. The selected
committee receives the raw batches and optimizer/model state needed for that
replay; this is a bounded but real privacy disclosure. A colluding committee can
still lie, subject to the larger second-opinion challenge and slashing path.

**Training-correctness claim (final wording, M7).** FLChain does NOT prove
training correctness cryptographically (there is no ZK proof of SGD). The
guarantee is *probabilistic audit + economic security*: every commitment is
audit-eligible with the probability recorded in the protocol capability
manifest (currently 25%); a detected fabrication burns
reserved stake (15% `AuditFailure` tier) and destroys the offender's future
reward stream, so sustained cheating has negative expected value whenever
`audit_probability × slash ≥ per-round cheating gain`. Parties that need
stronger guarantees must treat model quality as attested by the attestation
committee + loss reporting (spec 14), not as a cryptographic fact.

---

## Trust Model

| Party | Sees | Trust assumption |
|---|---|---|
| Worker | Own data, own gradient | Untrusted; scalar VSS/policy checks + probabilistic/economic audit |
| Aggregator | Sum of masked gradients; encrypted share envelopes and authorized reveal material | May be malicious for relay/unmask scheduling; confidentiality relies on AEAD, immutable finalized plans, one-secret-class enforcement and fewer than threshold colluding holders. V2 openings/committee attest aggregate consistency |
| Blockchain | Commitments + NIZK transcripts | Trustless for what it checks; the Σ-protocol NIZKs are carried but verified only off chain since spec 40 (ADR 0047) |
| Other workers | Their encrypted dealer-to-holder shares; plan-authorized plaintext only at reveal | Fewer than the reconstruction threshold may collude with the aggregator; holder state must be private and durable |

---

## Implementation Status

### What Is Implemented and Verified

- Integer commitments in `QR_N`: `C_S = g^S · h^r mod N`
- Boudot square decomposition for `R_range` (four-square theorem, auxiliary commitments
  `E_1..E_8`, linked Σ-protocol sub-proofs for square knowledge)
- Shifted-base Σ-protocol for `R_mod` (quotient knowledge proof, Fiat-Shamir),
  covering both the public `p_0` opening and each shard prime `p_i`
- CRT share derivation and reconstruction with uniqueness check (`S < P_min`)
- Full VSS protocol state machine (`Share → Verify → Reconst`)
- PyO3 bindings exposing context-bound proving/verification and `PublicParams` to Python
- Pairwise DH secure aggregation with strict registration/key-share/submission gates
- Protocol-6 dual-secret threshold unmasking, gated by the configured
  threshold (normally `ceil(2n/3)`): dealer/holder signatures bind the full
  chain/cohort/secret-kind context and duplicate, replayed or re-attributed
  shares are rejected
- End-to-end encrypted dealer-to-holder relay using independent X25519 relay
  keys, HKDF and ChaCha20-Poly1305, with holder fsync ACKs before masked input
- Chain-finalized immutable unmask plans: a dropped dealer authorizes only
  pairwise-DH recovery, while a survivor discloses only its independent
  self-mask seed directly or through threshold fallback; both kinds for one
  dealer/plan are forbidden
- RDP accountant and DP noise commitment admission checks
- M7 (spec 16): policy-bound DP attestation preimage, immutable-key VRF over
  a delayed finalized beacon, selected-only audit reveal, conservative on-chain
  DP budget per (worker, task), persistent local accountant/key state, and
  ceremony-transcript binding for production
  public parameters (`params_id = blake2b-256("FLCHAIN-PARAMS-V1" ‖
  transcript_hash ‖ …)`, see docs/CRYPTO_SETUP.md)
- On-chain NIZK verification in the `fl-pow` pallet (range + modular consistency)
- On-chain task epoch, shard assignment, VRF, DP attestation, and pending-audit checks
- End-to-end test: worker commits → on-chain verification → aggregation round

### Known Limitations and Future Work

1. **RSA Trusted Setup**
   The RSA modulus `N = P'Q'` requires honest generation of two large safe primes.
   The implementation now separates demo and production admission paths:
   `PublicParams::validate_structure()` accepts structurally valid demo parameters
   for tests, while `PublicParams::validate()` and the FL-PoW pallet production
   policy reject RSA moduli below 2048 bits. The current dev runtime explicitly
   enables demo parameters so local smoke tests remain fast.
   - *Near-term*: Boneh-Franklin distributed RSA key generation (MPC, no single trusted party)
   - *Long-term*: Migrate to Class Groups of imaginary quadratic fields (transparent setup, no
     trusted party at all; see Couteau et al., ePrint 2021/540)

   Production deployments must use externally ceremony-generated distributed
   RSA parameters, set `AllowInsecureDemoParams = false` in the runtime, publish
   the setup transcript/hash before accepting training tasks, and pass
   `scripts/verify_rsa_ceremony.py`. The repository still does not implement
   Boneh-Franklin DKG or class-group commitments; those remain future work.

2. **Scalar Commitment Only**
   We commit to the gradient *norm* (scalar `S`), not the full gradient vector. This
   prevents norm inflation but does not bind the masked aggregation payload to the
   committed update. V2 addresses this with `update_root`, `masked_payload_hash`,
   and delayed-randomness sketch openings; full vector commitments remain a
   longer-term strengthening.

3. **Proof Size**
   Σ-protocol proofs are ~2–4 KB vs. 128 bytes for a Groth16 proof.  This is acceptable
   for one commitment per worker per epoch but would need addressing for high-frequency
   submissions.

4. **Dynamic Range**
   If the model architecture changes mid-training, the CRT parameters (`crt_primes`,
   `P_min`) must be recomputed.  This is handled by storing them per-task on-chain.

5. **Threshold-unmask residual assumptions**
   Protocol 6 closes the coordinator-trusted value-reveal gap, but does not
   make a malicious threshold of holders safe or guarantee WAN availability.
   A cohort is limited to 255 workers by the non-zero GF(2^8) Shamir
   coordinates. Production requires private durable worker/holder and
   aggregator state; missing or inconsistent state fails closed. Holder
   independence, restart behavior, partitions and long-running availability
   still need real multi-machine acceptance evidence.

6. **Malicious Worker Inputs**
   Threshold unmasking protects confidentiality and recovery authorization; it
   does not by itself stop malicious workers from sending bounded but
   directionally wrong updates. V2 combines random sketch consistency,
   probabilistic audits, robust scoring, and stake slashing to make those
   attacks detectable and negative EV.

---

## Security Parameters

| Parameter | Value | Rationale |
|---|---|---|
| RSA modulus bits | 2048 | 112-bit classical security (NIST SP 800-131A) |
| Quantization bits | 16 (V1 norm path; 24 for V2 sketch) | Fixed-point precision (`PrivacyConfig.quantization_bits`) |
| Security slack bits | 128 | Statistical hiding slack in Σ-protocols |
| Audit probability | 25% | Raised from 5% once P2b made an audit cost ~0.6% of a round (S8) |
| DP noise multiplier | 0.8 default | Configurable; enforced through RDP accountant with default target ε = 100 and δ = 1e-5 |
| Audit reveal budget | 256 records / audited round | `pott.MAX_AUDIT_RECORDS_PER_ROUND`; see "The audit reveals raw records" below |
| Privacy tier | T1 SpotCheck | The only tier `create_task` accepts (S7); T2/T3 are declared but unenforceable |
| ~~Cosine sim threshold~~ | ~~0.95~~ | SUPERSEDED by P2b — the audit compares recomputed parameter state under an L∞ tolerance ε, not gradient cosine similarity |

---

## The audit reveals raw records — bounded, but real

This is the T1 (`PrivacyTier::SpotCheck`) bargain, and it is the one place
where FLChain's privacy story has a deliberate hole. State it plainly.

**What leaks.** When a worker is audited, its reveal opens the actual
training records of the audited steps to the sampled committee: for each of
`AuditedStepsPerRound` steps, the whole batch that produced it, with Merkle
paths into the pre-committed `data_root`. These are raw records, not
gradients and not noised statistics.

**Why it cannot be sampled down.** Check 4 re-executes an optimizer step and
compares the recomputed parameter state. Re-execution needs the WHOLE batch
that produced the step — a subsample recomputes a different gradient and the
comparison becomes meaningless. So "reveal fewer records per step" is not
available; only "audit fewer steps" is, and that directly weakens detection
(evasion probability `((k−j)/k)^m` rises with smaller `m`).

**The real bound.** `AuditedStepsPerRound × batch_size` records per audited
round. With the deployed `m = 3` and a batch of 64 that is **192 records** —
not the "≤ 64" this document and `FLPOW_SECURITY.md` previously claimed by
reusing the legacy `AUDIT_SAMPLE_SIZE` constant. The old figure was never
what the code did. The bound is now enforced rather than asserted:
`pott.MAX_AUDIT_RECORDS_PER_ROUND = 256` is checked in two places, because
they do different jobs —

* the **worker refuses to build** an over-budget reveal, which is the only
  point at which the leak can actually be prevented (after publication the
  records are out); and
* the **auditor rejects** one, which makes a worker that ignores the cap
  fail its audit instead of quietly leaking more than the tier promised.

**It is now counted — and deliberately kept out of ε.**
`dp.AuditDisclosureLedger` tracks, per worker and across restarts, how many
raw records have actually been revealed and in how many audits. Immediately
before remote publication, the worker durably journals the exact payload
count plus the ledger's baseline and target. If publication succeeds, or if a
crash/transport error leaves its outcome ambiguous, restart reconciliation
conservatively advances that keyed target exactly once. It cannot safely claim
zero disclosure after the write may have become visible. The worker counts
what the payload actually carries rather than the nominal
`AuditedStepsPerRound × batch_size` — a partial opening leaks less, and
charging the nominal figure would overstate the leak for exactly the workers
who leaked least.

`RDPAccountant.privacy_report()` returns both quantities, separately
labelled, with `audit_disclosure_covered_by_epsilon: false`.

**Why they are not summed, and will not be.** This is a design decision, not
a missing feature. When enabled, DP-SGD noise is a Gaussian mechanism and composes as one.
An audit reveal is a *full disclosure of a subsample*: the committee sees the
records themselves, in the clear, with Merkle paths proving they are the
committed ones. There is no σ to charge. Folding a count into an ε would
produce a single number that reads as an end-to-end privacy guarantee and is
not one — strictly worse than reporting the two side by side. An operator who
needs a bound on this channel should cap lifetime disclosure per worker from
the ledger, or route the silo to a tier where records never leave.

**What is still NOT done.** The ledger is per-worker and local, with the same
rollback caveat as the ε state: a fresh process cannot detect host-level
rollback of the file, and the on-chain audit record is the authoritative
history. There is no chain-enforced disclosure cap.

For silos that cannot accept this at all, the answer is not a smaller
number: it is T2 (enclave) or T3 (ZK), both declared in `PrivacyTier` and
both rejected by `create_task` today because neither has a verifier.

**The update binding discloses part of the audited worker's update**
(PoTT v2, ADR 0045). To prove that the submitted update is the audited
trajectory's result, the reveal opens 16 beacon-selected update coordinates
and the `STATE_CHUNK = 16`-coordinate chunks holding them in the start and
final model states. The committee therefore sees up to 256 coordinates of
the worker's unclipped delta, at the `2^-scale_log2` state resolution, in
every audited round. This bypasses secure aggregation for those coordinates,
toward the same authorized committee that already receives up to 256 raw
records. It is counted in neither the record ledger nor ε, for the reason
above.

---

## References

1. Z. Chen, K. Guo, P. Liu. *A Proof System for Rings.* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *Efficient proofs that a committed number lies in an interval.* EUROCRYPT 2000.
3. K. Bonawitz et al. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* CCS 2017.
4. G. Couteau, M. Klooß, H. Lin, M. Reichle. *Efficient range proofs with transparent setup from bounded integer commitments.* ePrint 2021/540.
5. I. Damgård. *On Σ-protocols.* Aarhus University Lecture Notes, 2002.
6. M. Abadi et al. *Deep Learning with Differential Privacy.* CCS 2016 (Opacus implementation).
