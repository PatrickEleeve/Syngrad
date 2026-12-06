# Security Policy

## Project Status

Syngrad (formerly FLChain) is an experimental, testnet-stage decentralized
federated learning and compute network prototype. It has **not** undergone an
independent third-party security audit and must not be used to secure mainnet
or real financial value.

For the current protocol threat model, known residual risks, and security
boundaries, see [`SECURITY_MODEL.md`](SECURITY_MODEL.md),
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and
[`docs/FLPOW_SECURITY.md`](docs/FLPOW_SECURITY.md).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues,
pull requests, or discussions.

Instead, report vulnerabilities privately using **GitHub Private Vulnerability
Reporting** (the *Security* tab -> *Report a vulnerability* in this repository).

When reporting, please include:

- A clear description of the vulnerability and its potential impact.
- The affected component(s), commit SHA or release tag, and runtime
  `spec_version` / `FL_PROTOCOL_VERSION` if applicable.
- Step-by-step reproduction instructions or a minimal proof of concept.
- Any suggested mitigations or fixes, if known.

## Response Expectations

This is a research/open-source project maintained on a best-effort basis. We
aim to acknowledge vulnerability reports within 7 days and coordinate
remediation and public disclosure once a fix is ready.
