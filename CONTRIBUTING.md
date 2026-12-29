# Contributing to Syngrad

Thank you for your interest in contributing to **Syngrad** (formerly FLChain).

## First contribution

Start with the [local dropout demo](README.md#quick-start). No node or GPU
is needed. Try `--workers 6 --dropouts 2` and check the survivor count.
For a small change, improve a reproducible example, add a regression fixture
or pick a [starter issue](https://github.com/PatrickEleeve/Syngrad/labels/good%20first%20issue).
Use the [issue forms](https://github.com/PatrickEleeve/Syngrad/issues/new/choose)
for non-sensitive reports. Include the commit, OS, interpreter and smallest
reproduction. Keep private data, training reveals, tokens and keys out of logs.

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

# Linux, macOS or WSL2. Setup builds the privacy wheel. The node builds on first start.
export FLCHAIN_BUILD_FROM_SOURCE=1
bash scripts/setup.sh --role worker
```

For fast Python-only iteration without a GPU, install CPU-only PyTorch from the
PyTorch CPU index:

```bash
python3 -m venv .run/tests
source .run/tests/bin/activate
python -m pip install -e "./fl[dev,substrate,weights]"
python -m pip install --index-url https://download.pytorch.org/whl/cpu torch==2.13.0
```

## Verification Checks

Run from the repository root. Use Linux for the full suite because some
compute tests import `fcntl`. Native Windows supports the quick start,
manifest, distribution checks and portable tests. CI tests the local demo
against the lowest compatible direct dependency wheels on both platforms.

When editing workflows, run `actionlint -shellcheck= -pyflakes=` at the root
to reproduce CI's workflow syntax and expression checks. For dependency
changes, update `fl/pyproject.toml`, run `uv lock --project fl` and review
the lock diff. Check generated gRPC imports against the declared minimum
versions. Keep the reference training stack pinned until it is revalidated.

On an existing CRLF checkout, `git ls-files --eol proto/*.proto fl/uv.lock`
should show `w/lf`. If a file still has `w/crlf`, convert its line endings
to LF in your editor before checking. Preserve the committed manifest digest.

```bash
cargo fmt --all -- --check
uv lock --project fl --check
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
- **No unattended automated drive-by PRs**: automated issue-scanning or
  batch-generated bot submissions without real human oversight and genuine
  verification (e.g. placeholder verification text, unrun formal/proof edits,
  or missing acceptance command outputs) will be closed without running CI.
  Human-directed AI-assisted contributions are welcome, provided a real
  contributor directs the work, runs the relevant acceptance commands,
  includes authentic verification results, and takes responsibility for the PR.

## Maintenance

Triage new reports by reproducibility and impact. Label a small, confirmed
task `good first issue` with the affected files, expected behavior and a test
command. Review the weekly [Dependabot batches](.github/dependabot.yml) by
ecosystem. Check the lock diff, release checks and compatibility notes before
merging. Keep calibration-sensitive upgrades separate from routine updates.
Follow the [release checklist](docs/RELEASE.md) for evidence and publication.

For Docker dependency updates, use the Python minor in `docker/.python-version`
and regenerate the matching hashed lock after changing a `.in` file.
See [CPU image dependencies](docs/COMPUTE_REMOTE.md). CI checks both input
files against their locks with pip-compile on Linux.

When upgrading Flower, revisit the routine update limits for protobuf,
cryptography, pycryptodome and grpcio-tools together. Flower 1.46 requires
protobuf 6 or earlier, while grpcio-tools 1.83 requires protobuf 7. Test the
generated stubs and the Flower contract before changing these lines. The
version-update limits leave security updates enabled.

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

## Third-party code and dependencies

Follow [the intake checklist](docs/OPEN_SOURCE_POLICY.md) before adding or
updating third-party files, generated assets, tools or lockfiles. Explain
every change to the compliance baseline in the PR.
