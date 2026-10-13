# ADR 0049: Bind optimizer-state continuity in the PoTT audit

## Status

**Proposed. Awaiting a decision by the operator.** Nothing in this ADR is
implemented, so as written it changes no runtime, SCALE, gRPC or
`FL_PROTOCOL_VERSION` surface; implementing option C would bump
`FL_PROTOCOL_VERSION` (see Compatibility). Every option below touches fingerprinted runtime sources
(`transcript_audit.py`, `pott_session.py`, `worker.py`, `model_zoo.py`), so
every option re-pins all runtime fingerprints. The decision therefore has to
be sequenced against the B4 fleet calibration campaign. Background analysis:
`docs/research/optimizer_state_continuity.md`. Open contracts:
`experiments/audit_campaign/test_campaign.py`
(`test_security_contract_rejects_forged_momentum`,
`test_security_contract_rejects_injected_initial_momentum`, strict xfail).

## Problem

A PoTT leaf commits `H(θ_{i-1}) ‖ H(o_{i-1}) ‖ H(θ_i)`. The ADR 0042 skeleton
check chains parameters (`state_before[i] == state_after[i-1]`). Nothing
chains optimizer state, and nothing pins the round's starting state `o_0`.
Check 4 loads the revealed `optimizer_before` as given and compares only the
recomputed `θ_i`.

For a stateful optimizer this lets a worker steer its committed trajectory
anywhere while every audited step re-executes exactly:

* **Per-step forgery** (SGD momentum, `mnist-cnn`, μ = 0.9). Before each step
  the worker sets the momentum buffer to `b = −δ/(lr·μ)`. The step then lands
  on the honest gradient step plus an attacker-chosen `δ`. Parameters still
  chain, and the audit returns PASS.
* **Initial-state forgery.** A free `o_0` alone shifts `θ_k` by about
  `lr·b_0/(1−μ)`. That is unbounded, because `b_0` is unbounded. Honest
  workers also carry optimizer state across rounds today, so `o_0 ≠ ∅` is
  normal and cannot be rejected without a worker change.
* **AdamW (`lora`)** has the same freedom in `m`, `v` and `step`. It also has
  a quantization gap: `v ≈ g²` falls below the `2^-16` state-hash grid.

`demo` / `demo-v2` use stateless SGD and are not affected.

**Severity.** Neither forgery saves compute: every step is still a real
forward/backward on the PRF-selected committed batch. The S8 bond inequality,
which prices attacks by saved `C_round`, therefore does not apply. What breaks
is the property that **the submitted update was produced by honest training
on the committed data**. This is a poisoning / steering channel at full
honest cost, not free-riding. ADR 0045 then binds the steered endpoint as the
worker's update.

## Options

| | A1: stateless only | A2: pin `o_0` | C: A2 + successor-preimage check (PoTT v3 in-band) |
|---|---|---|---|
| Rule | Every skeleton `optimizer_before == H([])` under a pinned policy | Skeleton step 0 `optimizer_before == H([])`; worker clears optimizer state before `begin_round` | A2, plus for each audited `i < k−1` the reveal carries the preimage of leaf `i+1`'s `optimizer_before`; the auditor checks its hash against the skeleton and compares it with the re-executed `o_i'` under `ε_opt` |
| Closes per-step forgery | Yes (by forbidding state) | **No** | Yes for every forged edge adjacent to an audited step (≈ m/k per edge) |
| Closes `o_0` forgery | Yes | Yes | Yes |
| `mnist-cnn` | Uncalibratable unless momentum is set to 0 (dynamics change) | Dynamics change (per-round reset) | Dynamics change (per-round reset) |
| `lora` / AdamW | Uncalibratable | Still open | Stays INCONCLUSIVE until optimizer-state quantization is designed |
| `demo` / `demo-v2` | Unchanged dynamics | Unchanged dynamics | Unchanged dynamics |
| Leaf / root / golden vectors | Unchanged | Unchanged | **Unchanged.** `o_i` is already committed as leaf `i+1`'s `optimizer_before`; only the reveal and check 4 grow |
| Versioning | Policy re-pin | Policy re-pin + worker change | In-band `pott_version = 3` in the hyper preimage, so that the successor preimage is mandatory, **plus an `FL_PROTOCOL_VERSION` bump** (the signed reveal grows a mandatory field: AGENTS.md invariant 9); runtime storage and `spec_version` are untouched |
| Effort | Small | Small | Medium: reveal field, re-executor returns `(θ, o)` candidates including ADR 0048 tie branches, cross-host `ε_opt` calibration |

Putting `H(o_i)` into leaf `i` (a v3 leaf format) was considered and
rejected. It does not raise detection: the attacker can make leaf `i`'s
`o_after` agree with leaf `i+1`'s `o_before` and leave the inconsistency
where only re-execution sees it. Detection stays ≈ m/k per forged edge, and
the leaf change adds Rust-twin and golden-vector cost.

**Residual risk under C.** An attacker who forges a *single* edge (one large
buffer, displacement ≈ `10·lr·b`) is caught with probability ≈ m/k per round:
6% at k = 50 and 0.6% at k = 500. Because poisoning gain is not denominated
in `C_round`, S8 does not supply a deterrence argument for this. It needs
either a separate bound or a training-side defence (the S6a/S6b robust
statistic already bounds per-round influence, not a patient campaign).

## Recommendation

1. **Immediately, with no code change:** restrict the launch / calibration
   profile to stateless optimizers. Calibrate and issue policies for `demo` /
   `demo-v2` only, and do not issue a production policy for `mnist-cnn` or
   `lora` until C lands. This is an operational restriction recorded in
   `docs/PRODUCTION_READINESS.md`. It closes both forgeries for everything
   that can actually be admitted, at zero fingerprint cost.
2. **Implement C (which subsumes A2) before the B4 fleet campaign runs**,
   not after it. Every option re-pins every fingerprint, and B4 evidence is
   bound to fingerprints. Landing C first means the expensive cross-host
   campaign is collected once, on the final auditor. Running B4 first would
   force a re-collection for `mnist-cnn` (its dynamics change under any
   option) and a re-signing for `demo` / `demo-v2`.
3. Do **not** choose A1 as an end state. It permanently removes momentum and
   AdamW from the auditable set, and C dominates it for SGD momentum.
4. Keep AdamW INCONCLUSIVE (fail-safe, never slashable) until a separate
   optimizer-state quantization design exists.
5. Do not widen any external integrity claim until the single-edge
   deterrence argument above is written down.

## Compatibility

* **On chain:** none. `spec_version` and every SCALE layout are unchanged.
* **Wire format:** A1 and A2 leave it unchanged. C makes the successor
  optimizer-state preimage a mandatory part of the signed audit reveal, which
  is a wire-format change even though leaves, roots and SCALE layouts stay
  the same. Under AGENTS.md invariant 9 it therefore requires an
  `FL_PROTOCOL_VERSION` bump (6 → 7) and a `docs/COMPAT.md` entry; the
  in-band `pott_version = 3` alone would give incompatible reveals the same
  public protocol version.
* **In-flight rounds:** a new auditor fingerprint-mismatches old policies, and
  under ADR 0044 it abstains (INCONCLUSIVE, no slash). Rounds admitted under
  an old policy are therefore effectively unaudited until the new policy is
  on chain. Roll out by draining admission, publishing the new policy, then
  reopening, exactly as for ADR 0048.
* **Workers:** under A2/C the worker must clear optimizer state at the start
  of every round. A v2 worker under a v3-pinned policy is reported as
  `execution_profile_mismatch` (FAIL), so worker and auditor upgrade
  together at a coordinated boundary.
* **Calibration (B4 / P0-4):** see Recommendation 2. Sequence C before B4.

## Decision required

The operator chooses between:

* **(i)** Recommendation 1 now plus C before B4 (recommended);
* **(ii)** A2 now (closes only `o_0`) and C later, accepting a second
  fingerprint re-pin and a second calibration pass;
* **(iii)** A1 permanently (stateless-only network).

Until the decision, the two contracts stay strict xfail and the risk is listed
in `docs/PRODUCTION_READINESS.md`.
