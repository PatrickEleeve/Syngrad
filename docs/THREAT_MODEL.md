# FLChain Threat Model (Testnet Program Baseline)

Honest statement of what each mechanism does and does not defend against, as
implemented at runtime spec_version 17. Updated per milestone; claims here must
never be stronger than the code.

## Task profiles and privacy claims (spec 15)

Every task carries a `TaskProfile` (spec 15) that scopes ALL privacy claims
in docs/PRIVACY.md:

* **`HorizontalAdapterFL`** (default) — the only production-claimed
  profile. Workers hold the base model and their data locally; ONLY
  adapter/update vectors (LoRA weights, compressed deltas) cross node
  boundaries, protected by the masking + commitment layers below.
* **`ModelParallelExperimental`** — pipeline/tensor-parallel training where
  **ACTIVATIONS CROSS NODE BOUNDARIES**. This is a SEPARATE, materially
  weaker privacy claim: activations are rich functions of the raw inputs,
  and peer shard holders (or anyone on the activation path) can mount
  reconstruction/inversion attacks that the update-masking layers do NOT
  defend against. Tasks with this profile are flagged on-chain with the
  `ExperimentalTaskProfile` event and must not be sold as
  privacy-preserving. Devnet/experiments only until a dedicated activation
  privacy layer is designed and reviewed.

## Actors and assets

| Actor | Controls | Wants |
|---|---|---|
| Worker | Own data, own keys, own gradient submissions | Rewards without (full) work; peer data |
| Aggregator (round leader) | Round data plane, transcript, checkpoint publication | Skip work, censor workers, corrupt the model |
| Validator / delegate | Block production, audit-committee votes, (M4) attestations | Censorship, biased audits, reward capture |
| Task creator | Task definition, reward escrow | Free training; targeted model corruption |
| Outsider | Network access to public endpoints | DoS, spam, key theft |

Assets: worker private data; global model integrity; reward pool solvency;
chain safety/liveness.

## Defense layers (current status)

| Layer | Defends against | Status / honest limits |
|---|---|---|
| VSS norm commitment + NIZKs (V1) | Out-of-range gradient *norms*; commitment/shard inconsistency | **Scalar norm only** — proves nothing about the full gradient vector. Research-prototype profile; dev/local only. |
| V2 sketch profile | Aggregate ≠ committed updates | **Chain-verified since spec 12 (V2.1)**: salted-Merkle coordinate openings at chain-derived indices + on-chain aggregate-sketch recomputation; a mismatch objectively challenges the attempt and (spec 13) slashes the leader 30%. Legacy V2.0 commitments remain an accountable off-chain claim. |
| Round attestation quorum (M4, spec 13) | A lying leader finalizing a bad round | `attest_round` by the DPoS delegate committee, ceil(2c/3), votes bound to the canonical proposal binding hash (swap/rotation invalidates votes). Inherits DPoS trust; the verifier sidecar only recomputes what is on-chain (sketch, advisory participant root) — transcript_root stays unverifiable until the DA layer (Phase 6). Deadline without quorum → `Challenged` + withholding slash. `finalize_unattested` is a genesis-gated legacy dev bridge (`allow_unattested_finalize=false` in production). |
| Signed submission receipts (M4, spec 13) | Silent selective censorship by the leader | Aggregator sr25519-signs a domain-separated digest of every accepted chunk/opening; workers persist receipts locally (`FLCHAIN_RECEIPT_DIR`). A receipt for a worker absent from the frozen participant set is on-chain `SelectiveOmission` evidence (20% slash). Limits: receipts bind chain identities (workers registering without a chain pubkey get none) and the (round, attempt) context the aggregator declares; issued only when the aggregator configures a signing key. |
| Challenge extrinsic (M4, spec 13) | Conflicting proposals / provable omission | `submit_round_challenge` verifies the leader signature + mismatch (30% slash, eviction) or the receipt + participant-set absence (20%). Double-jeopardy guarded per attempt. Withholding (2%/timeout, accumulating) and wrong aggregates (30%) are chain-detected without a challenge. |
| DP attestation | Norm-level privacy leakage; sigma/policy under-reporting | **Policy attestation, not enforced DP-SGD.** Clips/noises the scalar norm; per-sample Opacus exists but is not wired into the committed pipeline. Spec 16 binds sample rate, clip norm, sigma and RDP accountant id; budget-enabled chains require it. Entropy is a verifiable VRF under an immutable pre-registered key over one exact delayed finalized beacon, preventing the old worker-selected beacon/key grind. The selected-only reveal transport reads commitment/policy from chain, verifies beacon + VRF + attestation, never auto-passes, and fails missing reveals after a grace period. Honest limit: the selected committee learns the full seed and can remove noise from that audited scalar norm; unselected seeds stay private. The chain's conservative per-(worker,task) budget is authoritative; the local tight accountant is persistent but host-file rollback is not cryptographically prevented. |
| Ceremony-bound public params (M7, spec 16) | Untraceable / operator-chosen RSA groups on production chains | `set_public_params` carries `transcript_hash`; with `AllowDemoParams=false`, `params_id` binds the transcript plus full canonical `N/g/h`, ordered CRT prime set, lift bound, threshold and randomness bound. Production tooling validates the referenced multi-party transcript and reads chain state back. Honest limit: the chain verifies the BINDING, not ceremony quality; distributed generation remains an external governance/deployment dependency validated by `scripts/verify_rsa_ceremony.py`. |
| Finality-lagged round seed (M7, spec 16) | Head-author grinding of round randomness | `finalize_seed` entropy = the block hash `SeedFinalityLagBlocks` (5) below the head, folded with the RoundContext — the author including the extrinsic cannot also choose the entropy block. Residual: a heuristic finality depth, not an on-chain finality proof; ≥lag consecutive colluding authors, or a >lag reorg during a finality stall, can still bias it. |
| Secure aggregation (pairwise masking) | Aggregator reading individual updates | Semi-honest; O(n²) DH bounds scale (~100 workers). |
| Probabilistic audit + committee vote | Fabricated training | 5% VRF selection; entropy foldable by a majority of consecutive colluding authors (documented residual). Verdict = ceil(2c/3) of DPoS delegates — inherits DPoS trust. The deployed DP audit path verifies policy/seed evidence, but it does **not** independently re-run private-data training; training correctness remains probabilistic/economic, not a full ZK proof. |
| Reward escrow + conservation | Reward inflation, Root reward injection | Enforced at spec 9: rewards mint only against burned task escrow; no Root injection path exists. |
| Slashing (named reserves) | Cheap cheating | Real reserved-currency burns for workers AND (spec 13) aggregators: `AGGREGATOR_RESERVE_ID` slashed 30/30/20/2% (wrong aggregate / conflicting proposal / proven omission / per-timeout withholding), 30%-tier slashes evict from the leader registry. Worker deregistration has **no unbonding delay yet** — a worker can front-run a pending slash by unbonding (known gap, tracked). |
| Consensus (Aura + GRANDPA) | Chain safety | Static GRANDPA set, set_id 0, **no equivocation slashing** until M1; account==key mapping hack for Aura. Clock skew is a hard liveness requirement (3s slots). |
| Aggregator leader election | Fixed-aggregator SPOF | Deterministic (hash-based) selection + timeout rotation (spec 11) + on-chain endpoint discovery (spec 13, worker opt-in `FLCHAIN_ENDPOINT_FROM_CHAIN=1`) + attestation quorum (spec 13). Still **not stake-weighted** (M5 scoring). |
| Aggregator gRPC input hardening | Malformed/oversized inputs, sequence abuse | Spec 13 bounded scope: per-worker chunk budget (`AGGREGATOR_MAX_CHUNKS_PER_WORKER`), per-chunk byte cap (`AGGREGATOR_MAX_CHUNK_BYTES`), explicit `OUT_OF_RANGE` on out-of-order sequence numbers, unknown-worker rejection, auth token for non-loopback binds. Systematic surface fuzzing: seeded descriptor-driven fuzz pass in `fl/tests/test_grpc_fuzz.py` (every RPC incl. streaming + raw wire bytes; invariant = deliberate status codes only, never UNKNOWN/INTERNAL, server keeps serving afterwards). |
| Governance emergency pause (M8, spec 17) | A live incident / bad runtime with no clean stop point; unsafe rollback | `aggregation.set_paused(true)` (Root) freezes the round cadence — `crank_round` opens no new round/attempt — while in-flight rounds still settle/prune, so the chain quiesces before a WASM rollback (`docs/RELEASE.md`). Honest limits: it does NOT halt block production, transfers, or already-live rounds' leader/committee calls (it is a cadence brake, not a chain halt); and Root is a **single sudo key** on the bootstrap testnet — the multisig+timelock with a fast emergency-pause track is a pre-mainnet governance change, not yet implemented. |
| Faucet rate limiting (M8) | Testnet-token drain / faucet-account depletion by an outsider | `scripts/faucet.py` enforces a persisted per-address cooldown + a global sliding-window cap and validates the ss58 checksum before any transfer. Honest limits: address-based limits are **Sybil-bypassable** (an attacker generates fresh addresses up to the global cap) — the global cap bounds the bleed rate but not a determined drainer; put the endpoint behind a proxy/CAPTCHA and fund conservatively. Testnet tokens have no value, so this is a spam/availability control, not a security boundary. |

## Top open risks (ranked, drive the roadmap)

1. ~~Consensus identity~~ — closed at M1 (session/Aura/GRANDPA + offences).
2. ~~Round lifecycle off-chain~~ — closed at M2 (aggregation pallet).
3. ~~Vector binding~~ — closed at M3 (V2.1 on-chain openings + sketch).
4. ~~Single-verdict aggregation / unprovable censorship~~ — closed at M4
   (attestation quorum, receipts, challenges, slashing). Residuals: the
   committee is the DPoS delegate set (collusion inherits DPoS trust);
   transcript-availability verification landed at M6/spec 15 (DA manifest
   behind `da_manifest_hash` + verifier-side independent-store checks —
   the verifier ABSTAINS when a committed manifest is unfetchable), but it
   verifies transcript/checkpoint HASHES, not full chunk-level payload
   replay (chunk spot-checking is follow-up work).
5. **Worker unbond-before-slash** → M1 pattern extended to workers.
6. ~~Demo RSA params on dev chains reaching production specs~~ — closed at M7
   (spec 16): ceremony-transcript binding enforced by
   `validate_public_params_payload` when `AllowDemoParams=false`, plus the
   `scripts/check_prod_spec.py` CI gate on chain-spec flags. Residual:
   ceremony *quality* (distributed generation) is off-chain governance.
7. **Training correctness is not verified at all** (G1/G2/G3 of
   `docs/FLPOW_SECURITY.md`) — the single largest open risk, and a mainnet
   blocker. `num_steps` is self-reported and checked only against a
   minimum; no dataset commitment exists; the audit verdict is a committee
   BOOLEAN (`vote_audit`), with no re-execution anywhere in the tree; and
   the committee is the validator set (`DposAuditCommittee` reads
   `Dpos::active_delegates()`), so the same 2/3 that produce blocks decide
   audits. Consequence: the chain cannot distinguish real training from a
   well-formed fabrication. Remediation design (Proof of Training
   Transcript + dataset pre-commitment + independent verifier committee):
   `docs/FLPOW_SECURITY.md`, phases P1–P3.
8. **Rewards carry no per-worker contribution signal** (G5) — the α = 0.6
   "performance-dominant" term is filled from the round's committee median
   loss delta, which is IDENTICAL for every worker in the task/epoch. A
   free-rider submitting a well-formed near-zero update earns the same as
   an honest worker, net of audit risk. Fix: per-worker alignment over the
   already-on-chain `RoundOpenings` (`FLPOW_SECURITY.md` S5).
9. **Byzantine-robust aggregation is foreclosed by secure aggregation**
   (G6) — the aggregator sees only the masked sum, so Krum/trimmed-mean
   over full vectors is impossible by construction; a norm-bounded targeted
   backdoor passes every current check. Mitigation: robust statistics on
   the chain-visible coordinate openings (`FLPOW_SECURITY.md` S6), which
   bounds per-round influence but not a patient campaign.
10. **Public-endpoint DoS** of the aggregator gRPC surface: spec 13 added
   bounded input guards, and the deferred systematic protocol fuzzing landed
   post-spec-17 as `fl/tests/test_grpc_fuzz.py` (seeded, reproducible).
   Residual: volumetric DoS (rate limiting / connection quotas) remains
   deployment-level (reverse proxy) rather than in-process.
