# Maintainers

This document lists the current maintainers of **Syngrad** (formerly FLChain),
their areas of responsibility, and how maintainership evolves.

## Active Maintainers

| Name | GitHub | Role | Focus Areas |
|---|---|---|---|
| Patrick Pan | [@PatrickEleeve](https://github.com/PatrickEleeve) | Lead Maintainer & Founder | Protocol architecture, Substrate runtime & pallets, PoTT verification, release & security governance |

## Responsibilities

Maintainers are responsible for:

1. **Protocol & Security Integrity**: enforcing the invariants in
   [`AGENTS.md`](AGENTS.md), [`docs/COMPAT.md`](docs/COMPAT.md), and
   [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) on every pull request.
2. **Code Review & CI Quality**: ensuring changes land via pull requests with
   required CI checks green, appropriate cross-language test vectors, and
   honest documentation updates.
3. **Release Stewardship**: executing [`docs/RELEASE.md`](docs/RELEASE.md),
   maintaining release identity custody offline, and keeping production reward
   gates halted ([ADR 0088](docs/adr/0088-onchain-reward-kill-switch.md)) until
   calibration and audit prerequisites are independently met.
4. **Vulnerability Response**: triaging private reports received through
   [`SECURITY.md`](SECURITY.md) and coordinating fixes prior to disclosure.
5. **Community Health**: upholding [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
   and keeping starter issues well-scoped with clear acceptance commands.

## Becoming a Maintainer

Contributors who demonstrate sustained, high-quality work across reviews,
protocol engineering, verification/formal methods, or reproducible experiments
may be invited to join as subsystem or core maintainers according to the
process in [`GOVERNANCE.md`](GOVERNANCE.md).

## Emeritus & Stepping Down

Maintainers may step down or move to emeritus status at any time by opening a
PR updating this file. Inactive maintainers (no repository activity for 12
months without notice) may be transitioned to emeritus status following
[`GOVERNANCE.md`](GOVERNANCE.md) so operational access remains least-privilege.
