# Local CPU audit campaign

This is the E0/E2 local research package for the 2026-09-09 plan. It calls the
existing trainer/session/auditor and preserves the production calibration gate.
It does not start a blockchain node or create L1/L2 fleet evidence.

Start from source commit `aeb4faa48bab8352c50f8a11598d7ddbe970a779`, with the
experiment files applied on top, or the committed research branch/merged PR.
The runner rejects changes to `fl/`, `scripts/` or `protocol/` relative to that
baseline; experiment-only commits are allowed. A shallow clone must first fetch
the baseline commit. Adapter hashes and `experiment_git_sha` capture additions.
The reference environment is native macOS arm64, Python 3.13.5. Linux and other
environments produce different runtime profiles and require separate results.

```bash
uv venv --python 3.13.5 .venv
uv pip sync --python .venv/bin/python experiments/audit_campaign/requirements.lock
uv pip install --python .venv/bin/python --no-deps -e ./fl

OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
  .venv/bin/python -m pytest experiments/audit_campaign/test_campaign.py -q -ra

.venv/bin/python -m experiments.audit_campaign.run \
  --phase e0 --output reports/audit_campaign_v1/e0-new-run
.venv/bin/python -m experiments.audit_campaign.summarize \
  reports/audit_campaign_v1/e0-new-run

.venv/bin/python -m experiments.audit_campaign.run \
  --phase e2 --output reports/audit_campaign_v1/e2-new-run
.venv/bin/python -m experiments.audit_campaign.summarize \
  reports/audit_campaign_v1/e2-new-run
```

Use a new output name on every run. A normal E0 run performs 20 complete
k=50 trajectories, each with paired B0 and m=3 audit. E2 performs one fresh
trajectory per listed case; it is a counterexample smoke, not an attack-rate
estimate. The strict expected failures in adapter tests intentionally expose
open security contracts. The seven from the locked baseline are closed at the
auditor API (ADR 0042-0045); the four open today are optimizer-state
continuity (forged momentum, injected initial momentum; see
`docs/research/optimizer_state_continuity.md`). They are **not passes**.

To display the failing assertions directly, replace `-q -ra` with
`--runxfail -k security_contract -q`; a non-zero exit is expected before a
separately reviewed protocol fix. Do not change the expected outcomes just
to obtain green security assertions.

Only one child process runs at a time. Full temporary worker state is stored,
measured and then removed; selected raw reveals and transcript leaves remain
under ignored `private_artifacts/audit_campaign_v1/<output-name>/` (0700/0600).
Do not commit these files. No private dataset environment variable is followed.

Replay a preserved artifact through the same core auditor:

```bash
.venv/bin/python -m experiments.audit_campaign.replay \
  private_artifacts/audit_campaign_v1/e2-new-run/e2-2007-parameter_splice.json.gz
```

The report validates complete-round identities, config/source/policy/runtime
consistency and manifest/content hashes. It never converts unselected audits
into PASS, and does not feed any result into the production finalizer.

The first run's exact pre-commit adapter is retained in
`reports/audit_campaign_v1/first_run_adapter.tar.gz`, with a SHA-256 sidecar.
After those measurements, only the runner's Git provenance guard was updated
to allow committing the research overlay, and its regression test was added.
The measured core and attack/replay behavior are unchanged. Extract the archive
into a separate baseline checkout to reproduce the original adapter exactly.

See `docs/research/audit_campaign_v1.md` for assumptions and metric definitions,
and `docs/research/audit_binding_followup.md` for the separate repair review.
