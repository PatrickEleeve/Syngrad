# Local validation commands

Executed on 2026-09-10 from the independent source checkout.

```bash
uv venv --python 3.13.5 private_artifacts/verification-env
uv pip sync --python private_artifacts/verification-env/bin/python experiments/audit_campaign/requirements.lock
uv pip install --python private_artifacts/verification-env/bin/python --no-deps -e ./fl
OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
  private_artifacts/verification-env/bin/python -m pytest -c fl/pyproject.toml \
  fl/tests/ experiments/audit_campaign/test_campaign.py \
  --ignore=fl/tests/test_e2e.py --ignore=fl/tests/test_ipfs_client.py -q -ra
```

Result: 1451 passed, 22 skipped, 7 xfailed in 117.24 seconds. The seven xfails
are explicit unresolved security contracts, not passed tests. Optional paths
requiring flchain_privacy, opacus, transformers and boto3 account for skips.
The original pytest log/XML remain in ignored private_artifacts/test-output.

```bash
.venv/bin/python -m experiments.audit_campaign.run --phase e0 --output reports/audit_campaign_v1/e0-20260910
.venv/bin/python -m experiments.audit_campaign.run --phase e2 --output reports/audit_campaign_v1/e2-20260910
.venv/bin/python -m experiments.audit_campaign.summarize reports/audit_campaign_v1/e0-20260910
.venv/bin/python -m experiments.audit_campaign.summarize reports/audit_campaign_v1/e2-20260910
.venv/bin/ruff check experiments/audit_campaign
.venv/bin/ruff format --check experiments/audit_campaign
cargo fmt --all -- --check
.venv/bin/python scripts/check_protocol_manifest.py --check
.venv/bin/python scripts/update_docs_from_manifest.py --check
.venv/bin/python scripts/check_prod_spec.py chain/specs/production-genesis-patch.json
```

All above commands completed successfully. The genesis check verifies structure
only and warned about uncalibrated public-testnet placeholder provenance.

The local offline `cargo clippy --workspace -- -D warnings` and `cargo test
--workspace` attempts used SKIP_WASM_BUILD=1 and a 20-second bound each; both
were stopped while compiling, with no completed result. Full Rust tests,
clippy and the real WASM build remain CI checks rather than local claims.

Both splice artifacts were replayed through the same unchanged core auditor.
Their random samples and explicit adjacent-step controls returned PASS with
zero measured deviation, reproducing the documented open boundary.
