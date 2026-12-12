# Contributing to Syngrad

Thank you for your interest in contributing to **Syngrad** (formerly FLChain).

## Before You Start

Read [`AGENTS.md`](AGENTS.md) and [`docs/COMPAT.md`](docs/COMPAT.md) before
making protocol, runtime, or wire-format changes. The machine-checked source of
protocol facts is [`protocol/current-capabilities.json`](protocol/current-capabilities.json).

### Hard Invariants

- DPoS / Aura / GRANDPA block production stays decoupled from FL compute
  verification.
- The contribution loop remains `commit -> mask -> opening -> propose -> attest -> settle`.
- Unknown, missing, or unverifiable audit inputs are `INCONCLUSIVE` (verifier
  abstention), never `PASS` and never worker `FAIL`.
- Never reuse a retired or occupied pallet call index.
- Wire-format, receipt, signature, or proof-domain changes require bumping
  `FL_PROTOCOL_VERSION` (and `spec_version` when the runtime interface changes)
  and updating `docs/COMPAT.md`.

## Development Environment

### Prerequisites

- Rust toolchain pinned by [`rust-toolchain.toml`](rust-toolchain.toml)
  (including `wasm32-unknown-unknown` and `wasm32v1-none` targets)
- System packages (Linux): `clang cmake libclang-dev libssl-dev pkg-config protobuf-compiler`
- Python 3.11+ (3.11–3.13 supported)

### Local Source Setup

```bash
git clone https://github.com/PatrickEleeve/Syngrad.git
cd Syngrad

# Opt into the developer source build (builds the PyO3 privacy wheel and node)
export FLCHAIN_BUILD_FROM_SOURCE=1
bash scripts/setup.sh --role worker
```

For fast Python-only iteration without a GPU, install CPU-only PyTorch from the
PyTorch CPU index:

```bash
cd fl
python -m pip install -e ".[dev,substrate,weights]" numpy==2.3.5
python -m pip install --index-url https://download.pytorch.org/whl/cpu torch==2.10.0
```

## Verification Checks

Run these checks before opening a pull request:

```bash
cargo fmt --all -- --check
SKIP_WASM_BUILD=1 cargo clippy --workspace -- -D warnings
SKIP_WASM_BUILD=1 cargo test --workspace
python3 scripts/check_protocol_manifest.py --check
python3 scripts/update_docs_from_manifest.py --check
python3 scripts/check_prod_spec.py --allow-seed-audit-policy \
  chain/specs/production-genesis-patch.json
python3 scripts/check_distribution.py self-test
cd fl && python -m pytest tests/ \
  --ignore=tests/test_e2e.py --ignore=tests/test_ipfs_client.py
```

Note: Building a live node or raw chain spec requires a full runtime WASM build
(do not set `SKIP_WASM_BUILD=1` for `cargo build -p flchain-node` or
`cargo build -p flchain-runtime`).

## Pull Requests

- Keep PRs focused; do not bundle unrelated refactors with protocol changes.
- Complete the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
- For protocol changes, include a short ADR covering the invariant, threat
  model, chosen design, and rejected alternatives, plus cross-language golden
  vectors when Rust and Python encode the same bytes.

## Licensing

This repository is dual-licensed by component (see [`README.md`](README.md)):

- The repository root, pallets, runtime, privacy library, Python FL stack,
  protobuf definitions, scripts, and documentation are licensed under
  **Apache-2.0** ([`LICENSE`](LICENSE)).
- The Substrate node binary crate under `chain/node/` is licensed under
  **GPL-3.0-or-later** ([`chain/node/LICENSE`](chain/node/LICENSE)).

By submitting a contribution, you agree that your contribution is licensed under
the license applicable to the files you modify.

## Security & Conduct

- Report security vulnerabilities privately via GitHub Private Vulnerability
  Reporting as described in [`SECURITY.md`](SECURITY.md). Do not open public
  issues for security bugs.
- All participants are expected to follow our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
