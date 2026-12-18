# Research Verification & Reproducibility Portal

This page is the single entry point for researchers, auditors, and external
reviewers who want to inspect **Syngrad's** mathematical assumptions, formal
models, adversarial tests, cross-hardware calibration evidence, and open
research limitations — and reproduce them independently.

> [!IMPORTANT]
> **Scope & Epistemic Boundary.** All results linked here represent
> bounded-environment verification, formal models of abstracted protocol logic,
> or controlled hardware campaigns. **They do not certify production economic
> security or open-fleet GPU safety.** Real on-chain rewards remain halted in
> `v0.5.0` ([ADR 0088](adr/0088-onchain-reward-kill-switch.md)), and Syngrad has
> not yet undergone an independent third-party security audit.

---

## 1. Mathematical Assumptions & Validity Boundaries

| Topic | Primary Reference | Core Assumption / Boundary |
|---|---|---|
| PoTT commit–reveal & step replay | [FLPOW_SECURITY.md](FLPOW_SECURITY.md) | Assumes deterministic single-step replay within calibrated `ε` under a pinned runtime fingerprint (`model`, Python/PyTorch build, numerical thread settings). Sampled audits detect per-step deviation above `ε`, not whole-trajectory sub-`ε` drift. |
| Threat model & trust assumptions | [THREAT_MODEL.md](THREAT_MODEL.md) | Assumes honest majority in VRF-selected audit committees and permissioned/independently controlled verifiers for initial launch. |
| Audit economics & collateral bounds | [MATH_REVIEW_2026-11-12.md](MATH_REVIEW_2026-11-12.md), [ADR 0084](adr/0084-math-review-economic-and-statistical-boundaries.md), [ADR 0087](adr/0087-audit-risk-fixes.md) | Per-commitment collateral `K = ceil(λ · max(C, (1-P)R) / P)` bounds expected profit under **full fabrication** given honest committee verdicts and declared round cost `C`. |
| Consensus & finality separation | [CONSENSUS.md](CONSENSUS.md) | DPoS + Aura + GRANDPA block production stays strictly decoupled from FL compute verification. |

### Hard Verification Semantics
- **Unknown, missing, or unverifiable is never `PASS`.**
- **Verifier infrastructure failure is never worker `FAIL`** — it produces
  `INCONCLUSIVE` and committee abstention with zero slashing.
- `PASS` requires re-executing every selected step (including Protocol 13's
  continuous 3-step rollout window when `m >= 5`).

---

## 2. Formal Proofs & Model-Checking Coverage

### Lean 4 Economic & Lifecycle Proofs ([`formal/lean/`](../formal/lean/README.md))
- **Toolchain**: Lean `4.35.0` (core only, no Mathlib, ~30s build).
- **Axiom hygiene**: zero `sorry`, zero custom `axiom`, zero `native_decide`;
  every headline theorem prints `#print axioms` showing only standard Lean
  foundations (`propext`, `Classical.choice`, `Quot.sound`).
- **Covered modules**: `Params.lean`, `Collateral.lean`, `Slashing.lean`,
  `Detection.lean`, `Rewards.lean`, `Lifecycle.lean`, `Alignment.lean`,
  `Selection.lean`, plus archived `Spec52/` counterexample proofs.
- **Explicitly outside the Lean model**: cryptographic primitives (VRF,
  Merkle/BLAKE2/SHA-256), Aura/GRANDPA consensus safety, floating-point `ε`
  calibration, real neural-network training dynamics, and mechanical
  Rust-to-Lean equivalence (constants are cross-checked by
  [`fl/tests/test_spec54_math.py`](../fl/tests/test_spec54_math.py), while logic
  correspondence requires manual review).

### TLA+ State-Machine Models ([`formal/tla/`](../formal/tla/), [`docs/evidence/2026-11-12/`](evidence/2026-11-12/))
- `formal/tla/Spec54.tla` (`Spec54.cfg`) and the Spec 52 baseline models
  verify bounded audit/collateral lifecycles, challenge histories, anomaly
  re-audits, timeout liveness under finite horizons, and the ADR 0088 reward
  halt invariant (audits continue while payout state remains frozen).
- **Boundary**: TLC checks finite state configurations without assuming a fair
  scheduler; it models abstracted state transitions rather than Rust code.

---

## 3. Attack Model & Adversarial Experiments

| Experiment / Harness | Artifact / Script | What It Tests & Verified Findings |
|---|---|---|
| 5-Outcome Verifiable Training Demo | [`scripts/demo_verifiable_training.py`](../scripts/demo_verifiable_training.py) | Real PyTorch CPU training with honest workers (`PASS`), fabricated poisoned steps with valid Merkle trees (`FAIL: reexecution_mismatch`), post-commit tampered reveals (`FAIL: transcript_path_invalid`), verifier runtime fault (`INCONCLUSIVE: not_reexecutable`, zero slash), and ADR 0088 reward halt (`DISABLED`). |
| Local Audit Campaign v1 (E0 & E2) | [`reports/audit_campaign_v1/README.md`](../reports/audit_campaign_v1/README.md), [`experiments/audit_campaign/`](../experiments/audit_campaign/README.md) | 20-round E0 cost breakdown + 16-class E2 attack/fault suite (parameter/optimizer splice, wrong context labels, epoch replay, `update_root` mismatch, skipped SGD steps, missing/faulting reveals). Exposed 7 pre-ADR-0042/0043/0045 binding flaws that were subsequently closed and converted into permanent regression tests. |
| SecAgg Dropout & Tamper Recovery | [`scripts/phase4_chaos.py`](../scripts/phase4_chaos.py) | Bonawitz masked aggregation under worker dropout and tampered opening injection (`tamper_rejected: true`, `aggregate_error: 0.0`). |
| Long-Run Byzantine Filtering | [`scripts/long_run_convergence.py`](../scripts/long_run_convergence.py) | 1,000-round synthetic convergence & outlier-filtering simulation. |
| Dual-GPU DDP/FSDP Cheat & Fault Check | [`docs/evidence/dual-gpu-2026-11-12/README.md`](evidence/dual-gpu-2026-11-12/README.md) | 20/20 functional checks on 2× RTX 3090 (GPT-2 & Llama micro models, DDP & FSDP): honest replay match, checkpoint recovery, rank-1 kill cleanup, and 49-vs-50 forged step-count rejection. |

---

## 4. Cross-Hardware CPU & GPU Calibration Results

### Statistical Calibration Model ([`docs/FLEET_CALIBRATION.md`](FLEET_CALIBRATION.md))
- One complete round is treated as **one independent Bernoulli trial** (never
  inflating sample size by correlated steps).
- False-positive upper bounds use one-sided exact **Clopper–Pearson** intervals
  with **Bonferroni family-wise adjustment** across directed environment strata:
  - **Single stratum** (identical hardware/image fingerprint): **2,995**
    zero-failure held-out rounds for `≤ 0.1%` false-positive rate at 95%
    confidence.
  - **Two directed strata** (e.g., Intel x86_64 `A → B` and AMD x86_64 `B → A`):
    **3,688 rounds per direction = 7,376 held-out rounds total** for
    family-wise `≤ 0.1%` false-positive rate at 95% confidence.
- **Controlled 7,376-Round Cross-Host CPU Synthetic Campaign — Scope & Caveats:**
  - The two-directed-strata synthetic CPU calibration protocol (`3,688 × 2 =
    7,376` held-out rounds on `mnist-cnn` synthetic fixtures across Intel and
    AMD x86_64 hosts using pinned single-threaded CPU PyTorch images) validates
    the statistical pipeline and cross-microarchitecture replay tolerance
    behavior (including ADR 0048 near-tie max-pool/ReLU branch enumeration).
  - **Important limitation**: Synthetic CPU fixture results do **not** certify
    production safety for real datasets, GPU/CUDA fleets, adaptive difficulty
    ranges not represented in the corpus, or open unpermissioned hardware. The
    checked-in `chain/specs/production-genesis-patch.json` intentionally retains
    the placeholder seed audit policy until an eligible B4 release-image corpus
    passes `scripts/check_prod_spec.py --require-calibration-provenance`.

### Published Cross-Hardware Diagnostic & GPU Evidence in This Repository
1. **AMD x86_64 Linux ↔ Apple ARM64 macOS Scale-16 Diagnostic**
   ([`docs/MATH_REVIEW_FOLLOWUP_2026-11-12.md`](MATH_REVIEW_FOLLOWUP_2026-11-12.md#L110-L125)):
   16 emitted rounds, 80 opposite-host step observations, 80 measured, 0
   `INCONCLUSIVE`, maximum absolute deviation `1.7881393432617188e-7` across
   fresh, warm, and checkpointed `k=50` / `k=500` trajectories. (Exploratory
   diagnostic only; not a probabilistic FP bound.)
2. **Dual RTX 3090 DDP/FSDP Functional Qualification**
   ([`docs/evidence/dual-gpu-2026-11-12/README.md`](evidence/dual-gpu-2026-11-12/README.md)):
   20/20 criteria passed on `2× NVIDIA RTX 3090` (`PyTorch 2.10.0+cu126`,
   FP32/eager, `rtol=1e-5`, `atol=1e-6`), including rejection of forged
   49-of-50 step transcripts. (Single-host dual-GPU functional qualification;
   not multi-host NCCL, mixed precision, or 7B+ LLM validation.)

---

## 5. False-Positive, False-Negative & Detection Bounds

| Metric | Formula / Method | Current Verified Value / Boundary |
|---|---|---|
| Honest false-positive bound (1 stratum) | Exact Clopper–Pearson, `k=0` failures in `N=2,995` rounds | Upper bound `≤ 0.10%` at `95%` confidence |
| Honest false-positive bound (2 directed strata) | Exact Clopper–Pearson + Bonferroni (`α/2 = 0.025`), `k=0` in `N=3,688` per stratum (`7,376` total) | Family-wise upper bound `≤ 0.10%` at `95%` confidence |
| Single-round fabrication detection (selected round) | Sampling `m=5` steps (3 uniform anchors + 3-step continuous window) without replacement | Full fabrication (`f = 1.0`): detected with probability `1` (assuming honest committee and deviation `> ε`). Partial cheating of `b` bad steps out of `k`: lower-bounded by anchor hit probability `1 - C(k-b, 3)/C(k, 3)`; verified exhaustively across 451 step counts in `fl/tests/test_spec54_math.py`. |
| Unaudited rounds | VRF audit probability `P = 25%` (`2500 bps`) | `75%` of rounds are not sampled; economic deterrence relies on collateral `K` exceeding expected gain under full fabrication, not 100% per-round inspection. |
| Sub-`ε` drift / false negatives | Per-step perturbation `≤ ε` | **Not detected** by single-step replay; bounded locally over the 3-step rollout window, not across arbitrary whole trajectories. |

---

## 6. Independent Third-Party Reproduction Guide

Anyone with a clean checkout can reproduce each verification tier directly:

### Tier 1 — 5-Outcome Verifiable Training Demo (~5 seconds, CPU only)
```bash
python3 -m venv .run/repro
.run/repro/bin/python -m pip install ./fl numpy==2.3.5
.run/repro/bin/python -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
.run/repro/bin/python scripts/demo_verifiable_training.py --no-color
```

### Tier 2 — Formal Verification (Lean 4 & TLA+)
```bash
# Lean 4 proofs (requires Lean 4.35.0 via elan)
cd formal/lean && lake build

# TLA+ model checking (requires Java + curl or local TLA2TOOLS_JAR)
bash scripts/check_audit_models.sh
```

### Tier 3 — Protocol, Math, Rust & Python Test Suites
```bash
python3 scripts/check_protocol_manifest.py --check
python3 scripts/update_docs_from_manifest.py --check
python3 scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json

cd fl && . ../.run/repro/bin/activate
python -m pytest tests/test_spec54_math.py tests/test_demo_verifiable_training.py -v
python -m pytest tests/ --ignore=tests/test_e2e.py --ignore=tests/test_ipfs_client.py

# Rust workspace (Linux/macOS with rust-toolchain.toml)
SKIP_WASM_BUILD=1 cargo test --locked --workspace
```

### Tier 4 — Two-Host Cross-Hardware Fleet Calibration
Follow [`docs/FLEET_CALIBRATION.md`](FLEET_CALIBRATION.md) on two independent
physical or cloud hosts running the exact digest-pinned worker OCI image, then
verify provenance with:
```bash
python3 scripts/check_prod_spec.py --require-calibration-provenance <generated-raw-spec.json>
```

---

## 7. Known Limitations & Open Research Problems

Tracked transparently in [`docs/OPEN_ISSUES_2026-11-12.md`](OPEN_ISSUES_2026-11-12.md):

1. **Digest-only withholding**: an audited worker can withhold raw reveal
   payloads to force `INCONCLUSIVE` until an availability receipt with
   attributable fault exists (mitigated at initial launch by permissioned worker
   admission).
2. **Committee collusion & replacement capacity**: detection and deterrence
   still assume independent honest operators. Spec 55 slashes present-digest
   silent members without commit rows, preserves explicit all-zero abstention,
   and retries with prior members excluded, but recovery needs a full
   fingerprint-compatible replacement committee.
3. **Challenge pool sizing**: second-vote challenges require disjoint
   fingerprint-compatible verifiers (pools below 21 verifiers can leave verdicts
   unchallengeable).
4. **Robust outlier floor vs. shard size**: `MinRobustCohort = 5` is above the
   current 3-worker shard minimum, leaving MAD anomaly detection inactive at
   minimum shard size.
5. **Within-`ε` drift & self-declared cost `C`**: no whole-trajectory proof or
   measured-cost oracle exists yet; `λ = 3` is a policy convention rather than a
   market-derived constant.
6. **Raw-record privacy in SpotCheck**: re-execution requires opening raw
   mini-batches for sampled steps; privacy-preserving replay for sensitive
   datasets remains an open research problem.
7. **Hardware & audit gaps**: production B4 GPU/CPU fleet calibration on
   immutable release images and an independent third-party security audit remain
   required before lifting the ADR 0088 reward halt.
