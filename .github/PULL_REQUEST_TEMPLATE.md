## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] Feature / enhancement
- [ ] Protocol / runtime / wire-format change
- [ ] Documentation / release / CI

## Protocol PR Checklist (required for protocol, runtime, or wire changes)

- [ ] Short ADR (current invariant, threat model, chosen design, rejected alternatives)
- [ ] Rust pallet unit / property tests
- [ ] Python unit / integration tests
- [ ] Cross-language golden vectors (when Rust and Python encode the same bytes)
- [ ] `docs/COMPAT.md`, affected security docs, and `CHANGELOG.md` updated
- [ ] Migration or testnet-reset plan documented for any storage/SCALE layout change
- [ ] No retired or occupied pallet call indices reused

## Verification

Run the applicable checks from [`CONTRIBUTING.md`](../CONTRIBUTING.md) and paste real command output below. Unattended automated issue-scanning or unverified batch drive-by PRs will be closed without running CI.

- [ ] This is a human-directed submission (not an unattended automated batch PR) with real verification results below
- [ ] `actionlint -shellcheck= -pyflakes=` for workflows
- [ ] `uv lock --project fl --check` and `python scripts/phase4_chaos.py` for Python packaging
- [ ] `cargo fmt --all -- --check`
- [ ] `SKIP_WASM_BUILD=1 cargo clippy --workspace -- -D warnings`
- [ ] `SKIP_WASM_BUILD=1 cargo test --workspace`
- [ ] `python3 scripts/check_protocol_manifest.py --check`
- [ ] `python3 scripts/update_docs_from_manifest.py --check`
- [ ] `python3 scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json`
- [ ] `python3 scripts/check_distribution.py self-test`
- [ ] `cd fl && python -m pytest tests/ --ignore=tests/test_e2e.py --ignore=tests/test_ipfs_client.py`

### Test Output / Notes

<!-- Note any checks skipped and why. -->

## Third-party intake

- [ ] No third-party changes, or sources, license terms, modified files and distribution impact are documented per [policy](../docs/OPEN_SOURCE_POLICY.md).
