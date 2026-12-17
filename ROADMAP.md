# Syngrad Roadmap

This roadmap outlines Syngrad's next three development phases. Every phase is
gated by reproducible verification rather than calendar promises, and real
on-chain reward payouts remain **disabled** ([ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md))
until Phase 3 qualification gates are independently satisfied.

A Chinese engineering roadmap that adds the trillion-scale distributed MoE
track alongside the verifiable artifact cloud is in
[`docs/ROADMAP_DUAL_TRACK_2026-12.md`](docs/ROADMAP_DUAL_TRACK_2026-12.md).

## Phase 1 — Verifiable Training Release & Community Foundation (`v0.5.x`)

**Goal:** Enable any external developer to install, run, understand, and verify
Syngrad's core PoTT + secure aggregation + Substrate stack independently in
minutes.

- [x] Runtime spec 54 / FL protocol 13 with Aura + GRANDPA + DPoS session rotation
- [x] Single-command 5-outcome local PoTT demo (`PASS` / `FAIL` fabricated / `FAIL` tampered / `INCONCLUSIVE` infra fault / `DISABLED` rewards)
- [x] Branch protection, governance, maintainer, citation, and starter community issues
- [ ] Publish `v0.5.0` no-reward release (binaries, wheels, public GHCR images, canonical checksums) and validate fresh-environment installs on Linux, macOS, and Windows
- [ ] Complete initial community contributions across cross-platform validation, audit visualization, and test vectors

## Phase 2 — Independent Reproducibility, Cross-Hardware Calibration & Audit (`v0.6.x`)

**Goal:** Turn Syngrad's verification design into independently reproducible
research evidence and close the mathematical and operational gaps documented in
[`docs/OPEN_ISSUES_2026-11-12.md`](docs/OPEN_ISSUES_2026-11-12.md).

- [ ] Execute B4 cross-hardware CPU & GPU fleet calibration on immutable release images (two directed strata × 3,688 = 7,376 held-out rounds per hardware profile with exact Clopper–Pearson bounds) and replace the seed audit policy via `scripts/check_prod_spec.py --require-calibration-provenance`
- [ ] Close remaining open math-review items (availability receipts for digest-only withholding, robust cohort floor vs. shard size, benchmarked native DB/pallet weights, and stronger Rust-to-Lean correspondence checks)
- [ ] Commission and publish an independent third-party security and cryptography audit covering Substrate pallets, PoTT replay, Bonawitz SecAgg, and OCI compute isolation
- [ ] Publish an external-reproduction package and technical paper / report anchored to a tagged release

## Phase 3 — Long-Running Public Testnet, General Compute & Production Qualification (`v0.7+`)

**Goal:** Operate a multi-operator public testnet under decentralized
governance and graduate from verifiable collaborative training to general
verifiable distributed compute.

- [ ] Run a multi-operator public testnet with independent validators, bootnodes, and verifier committees; publish long-duration soak and incident-recovery evidence
- [ ] Execute governance cutover from bootstrap Sudo to the `ComputeGovernance` council + emergency safety multisig rehearsed in [`docs/RELEASE.md`](docs/RELEASE.md)
- [ ] Expand Stage 2 general verifiable compute (`ComputeSettlement`, `ComputeEconomics`, OCI worker adapters) from operator-registered workloads toward broader verifiable distributed GPU/CPU jobs ([`docs/GENERAL_COMPUTE.md`](docs/GENERAL_COMPUTE.md))
- [ ] Evaluate lifting the ADR 0088 reward halt only after calibration provenance, independent audit remediation, and multi-operator testnet soak gates all pass
