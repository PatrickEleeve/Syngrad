# Governance

This document defines how technical decisions, releases, disputes, and
maintainer succession work in **Syngrad**. It is intentionally lightweight for
an early research-driven project while establishing clear rules before external
contributors and independent operators join.

## Principles

1. **Verification over assertion**: protocol claims must be backed by code,
   reproducible commands, formal models, or checksummed evidence artifacts.
2. **Fail-closed safety**: unknown, missing, or unverifiable outcomes are never
   `PASS`, and verifier infrastructure faults are never worker `FAIL`
   (`INCONCLUSIVE` abstention only).
3. **No silent production relaxation**: production security flags—including the
   on-chain reward halt ([ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md))
   and calibration provenance checks—may not be weakened for convenience.
4. **Public records**: protocol semantics, breaking interface bumps, and
   rejected alternatives are documented in ADRs (`docs/adr/`) and
   [`docs/COMPAT.md`](docs/COMPAT.md).

## Roles

- **Contributors**: anyone opening issues, submitting pull requests, running
  reproduction experiments, or participating in design discussions.
- **Subsystem Maintainers**: contributors granted review and merge authority
  over a defined area (e.g., Substrate pallets, Python FL/PoTT, formal models,
  docs/reproducibility).
- **Core Maintainers**: maintainers with full repository administration,
  release signing/tagging authority, and security advisory access. Listed in
  [`MAINTAINERS.md`](MAINTAINERS.md).

## Technical Decision Process

### Routine Changes
Bug fixes, tests, documentation improvements, and non-breaking refactors use
standard pull requests merged once CI passes and a maintainer approves.

### Protocol, Consensus, Wire-Format, or Security Changes
Changes affecting runtime `spec_version`, `FL_PROTOCOL_VERSION`, SCALE storage
layouts, pallet call indices, protobuf schemas, PoTT audit semantics, or
production genesis flags require:

1. A short **ADR** in `docs/adr/` stating the invariant, threat model, chosen
   design, and rejected alternatives.
2. Updated [`docs/COMPAT.md`](docs/COMPAT.md), generated protocol manifest
   (`scripts/check_protocol_manifest.py --check`), and docs
   (`scripts/update_docs_from_manifest.py --check`).
3. Cross-language golden vectors whenever Rust and Python encode shared bytes.
4. Explicit sign-off from at least one Core Maintainer (and, once two or more
   Core Maintainers exist, at least two independent Core Maintainers for
   security-critical or consensus-affecting changes).

### Production Qualification & Reward-Halt Lift
Lifting `computeGovernance.rewardsHalted` or enabling open paid compute
admission requires documented evidence meeting every prerequisite in
[`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) and
[`docs/FLEET_CALIBRATION.md`](docs/FLEET_CALIBRATION.md), plus an independent
security audit. On-chain governance cutover follows the council + safety
multisig architecture rehearsed in [`docs/RELEASE.md`](docs/RELEASE.md).

## Dispute Resolution

1. Technical disagreements are discussed publicly in the relevant GitHub Issue,
   PR, or ADR thread, anchored on concrete threat models and reproducible tests.
2. If consensus is not reached within 7 days, Core Maintainers summarize the
   tradeoffs and record a final decision (with rationale and dissent) in an ADR.
3. Code of Conduct incidents are handled confidentially per
   [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Maintainer Onboarding & Succession

- **Adding a maintainer**: nominated by an existing Core Maintainer after
  sustained contributions; confirmed by lazy consensus (no objection within 7
  days) among existing Core Maintainers and recorded via PR to
  [`MAINTAINERS.md`](MAINTAINERS.md).
- **Stepping down**: any maintainer may step down voluntarily by PR.
- **Continuity / handoff**: if the Lead Maintainer becomes unreachable for more
  than 90 days or decides to transfer stewardship, active Core/Subsystem
  Maintainers may elect a new Lead Maintainer by simple majority vote in a
  public governance issue, or fork the repository cleanly with full protocol
  and evidence history intact under its dual-license terms (`Apache-2.0` across
  the workspace and `GPL-3.0-or-later` for `chain/node/`). Release keys and
  operator credentials remain separate from GitHub repository administration per
  [`docs/RELEASE.md`](docs/RELEASE.md).
