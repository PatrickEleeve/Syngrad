# Production Readiness Plan

Status: **accepted plan** (2026-07). This document is the authoritative
classification of remaining work against the bar of a FINAL
production-grade network — a public chain carrying real value, real
stake and real training workloads. Items are classified by necessity,
not by interest. Every future "what should we build next" discussion
starts here.

Context: the engineering program through spec 19 delivered the full
V2Sketch round pipeline (commit → seed → openings → propose → attest →
finalize → settle), the four-dimension verifier
(`da`/`participant_root`/`sketch`/`transcript_root`), DP budget
enforcement, ceremony-bound parameters, DA layer with gzip + chunking,
worker resilience (round-resume, aggregator failover, DP/VSS preflight)
and WeightInfo-backed dispatch weights — all live-verified by the
2-worker three-daemon smoke on a real local chain.

## A. Production-blocking security gaps (code, do first)

These are exploitable or trust-breaking on a value-bearing network.

### A1. GRANDPA voter set must follow the DPoS election
**Status: already implemented in code** — this item was opened against
a stale CLAUDE.md claim. Verified in `chain/runtime/src/lib.rs`:
`SessionKeys { aura, grandpa }` rotate atomically per session,
`pallet_session::Config::SessionManager =
historical::NoteHistoricalRoot<Runtime, Dpos>` sources every session's
validator set from the DPoS election, and the session handler
(`<SessionKeys as OpaqueKeys>::KeyTypeIdProviders`) feeds the GRANDPA
authority set; `Historical` + `Offences` + `ReportLongevity` back
equivocation proofs. What REMAINS for production is verification, not
development: a live multi-validator run demonstrating that an election
change rotates the GRANDPA voter set and finality continues (part of
the B2 multi-machine campaign).

### A2. Unbonding delay for workers and aggregators
**Status: landed (spec 20).** `deregister_worker` /
`unbond_aggregator` now start a pending unbond when the
genesis-configurable `UnbondingDelay` is non-zero: the account leaves
active service (and leader election) immediately, but the named
reserve stays reserved — and slashable — until
`claim_unbonded_worker` / `claim_unbonded_aggregator` after the delay.
Re-registration/re-bonding cancels a pending unbond without
double-reserving. Dev chains keep delay 0 (instant, pre-spec-20
behaviour); the production genesis patch sets 201,600 blocks (~7 days)
and `scripts/check_prod_spec.py` rejects production specs without a
positive delay. The delay must stay ≥ the audit-resolution horizon.

### A3. Multi-party RSA parameter generation
**Status: verification machinery landed; the MPC itself is external by
design.** The trust surface is now reduced to exactly ONE fact no
machine can check — that no party knows the factorization of N — and
everything else is enforced:

* Generators are trustless-by-derivation: g and h MUST equal the
  canonical nothing-up-my-sleeve hash-to-QR_N derivation from N
  (enforced in Rust `validate_with_policy` production admission, the
  Python production load path, and `scripts/verify_ceremony.py`; a
  substituted pair with a known discrete-log relation — which passed
  every legacy check — is rejected). Cross-language byte-parity is
  golden-tested on both sides.
* The modulus is structurally screened: odd, composite (MR-64), not a
  perfect power, no factor < 100,000, at least the declared bits.
* `scripts/verify_ceremony.py` is the validator's one-command check:
  binding → cryptography → policy (multi-party method required,
  ≥ 2 distinct participants, attestation evidence for MPC methods;
  `--allow-single-party` is the explicit dev-only escape).

The N-generation MPC itself (Boneh-Franklin style) is deliberately NOT
reimplemented in-repo — hand-rolled MPC crypto without external review
would weaken, not strengthen, the ceremony. Production runs a vetted
external multi-party generation and records its evidence in the
transcript's `participants` + `attestations`, which the tooling above
verifies and the chain binds via the spec-16 `params_id`. **Class
Groups remain NOT required** (research upgrade).

### A4. FL-PoW training-correctness verification (NEW — outranks B)
**Status: open; the largest remaining mainnet blocker.** The chain does not
verify that a gradient commitment corresponds to any training at all:
`num_steps` is self-reported, there is no dataset commitment, the audit
verdict is a committee boolean with no re-execution implemented, and the
committee is the validator set. Useful-work integrity therefore rests on
trusting the same 2/3 that produce blocks — not on cryptography or
economics, and the bond/slash/audit-rate inequality that the "cheating is
negative-EV" claim depends on is nowhere stated or enforced.

Full analysis and remediation design: **`docs/FLPOW_SECURITY.md`**.
Blocking phases, in order:

* **P1** — separate the verifier registry from block producers; commit–reveal
  voting (today's plaintext sequential votes are copyable, so the ceil(2c/3)
  threshold overstates its own security).
* **P2** — Proof of Training Transcript + dataset pre-commitment: commit the
  whole trajectory, prove a VRF-selected slice. Audit cost ~0.6% of a round.
* **P3** — enforce `MinWorkerBond ≥ λ · C_round / (P_audit · f_slash)` and
  raise `AuditProbability` (affordable once P2 lands).

P4–P6 (per-worker contribution signal, robust aggregation on the projection,
enclave privacy tier) are quality/robustness rather than launch blockers.

## B. Production-required measurement & validation (not new features)

### B0. Audit remediation (DONE)
A nine-dimension review of the chain, privacy crate, Python stack, scripts
and docs produced 45 findings (11 high). All actionable items are fixed and
regression-tested — see the CHANGELOG entries for spec 23. Nothing from
that audit remains open; what follows is the pre-existing B1/B2 work, which
needs target hardware and real machines rather than code.

### B1. On-hardware weight benchmarks
fl-pow and aggregation dispatch weights are hand-tuned conservative
over-estimates (safe direction, throughput-costing). Before mainnet,
run `frame-benchmarking` on target hardware and swap the generated
constants in (the `WeightInfo` traits are already pluggable; dpos is
already benchmark-generated). See `docs/BENCHMARKING.md`.

### B2. Multi-machine validation campaign
Every smoke PASS so far is single-host loopback. Production needs the
same round pipeline validated across real machines: WAN latency, NAT,
TLS on every gRPC/RPC hop, clock skew, node restarts mid-round.
This is a deployment/validation campaign, not a code slice.

### B3. Test-coverage closure
**Code side DONE**: the nightly live-smoke workflow now runs a
three-variant matrix — default, `SMOKE_STREAMING=1` (WorkerDataPlaneV2
streaming upload live-verified end-to-end: the worker's `v2_streamed`
event gates the variant and every persisted per-chunk receipt's sr25519
signature is re-verified over the locally recomputed spec-21 digest) and
`SMOKE_SHARD_RANGES=1` (concurrent per-shard rounds + epoch barrier) —
plus the in-memory 3-worker `test_e2e.py` suite (excluded from per-push
CI, wired into the nightly). Remaining: CI/nightly re-enabled once the
Actions billing block is lifted (see below) — the workflows are ready.

## C. Launch-shape dependent

### C1. Per-shard rounds (phases 2–5 of docs/PER_SHARD_ROUNDS.md)
Required ONLY for the 7B+ dense pipeline-parallel scenario (multiple
shard windows progressing concurrently). The repository's default task
profile is `HorizontalAdapterFL` (LoRA adapters, few-MB single-window
vectors) — a LoRA-first production launch does not need per-shard
rounds at all, and phase 1 (mixed-window rejection) already fails the
unsupported case loudly instead of corrupting state.

**DECIDED (operator, 2026-07): dense 7B pipeline-parallel launch.**
C1 is elevated to top priority: phases 2-5 of
docs/PER_SHARD_ROUNDS.md are the active track — phase 2 (aggregator
per-shard masking groups, LANDED), phase 3 (in-memory per-shard rounds +
daemon loops, LANDED), phase 4 (chain-keyed rounds + epoch barrier,
spec 21, LANDED), phase 5 (shard DA layout + windowed checkpoints +
cross-shard rewards aggregation + multi-shard smoke, spec 22, LANDED).
**C1 is COMPLETE** — concurrent per-shard rounds are live-verified by
the `SMOKE_SHARD_RANGES=1` three-daemon smoke (per-shard attested
finalizations + loss reports + the all-shards epoch barrier).

## D. Explicitly NOT production-required (research / alternatives exist)

* **Full-gradient-vector VSS commitments** — the architecture is
  coherent with norm-scalar VSS: vector privacy is Layer-2 secure
  aggregation, integrity is sketch openings + probabilistic audit.
  Research upside only.
* **Class Groups migration** — superseded as a requirement by A3
  (multi-party ceremony); remains the long-term transparency upgrade.
* **IPFS/Filecoin-specific integration** — the DA layer's
  S3-compatible object store (with retention + replica labels) is a
  production-viable transport; IPFS remains an optional backend, and
  what remains there is deployment configuration, not development.

## Operational prerequisites (no development)

* GitHub Actions billing/quota restored and the red run history
  re-validated (the wall of failures since 2026-07-19 is a platform
  execution block — 3-second no-runner no-log failures — not code).
* Public testnet genesis + bootnode infrastructure, external security
  review, key-management runbooks (`docs/RELEASE.md` checklist).

## Execution order

1. A2 (clearest scope: pallet-local, testable) →
2. A1 (runtime consensus wiring) →
3. A3 (ceremony path; scope decided after a capability audit of
   `flchain_fl/ceremony.py` + `docs/CRYPTO_SETUP.md`) →
4. B1/B3 as they unblock; B2 scheduled with the operator; C1 upon the
   launch-shape decision.
