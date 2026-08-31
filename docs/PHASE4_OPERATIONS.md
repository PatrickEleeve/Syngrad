# Phase 4 Operations

Phase 4 validates that the V2 protocol survives operational stress, not just
unit tests.

## Chaos Test

Run a local dropout and malicious-share check:

```bash
python3 scripts/phase4_chaos.py --output reports/phase4-chaos.json
```

The script starts an in-process aggregator, registers DH workers, drops one
worker, verifies that aggregation blocks until recovery shares arrive, rejects a
tampered unmask opening, then confirms the recovered aggregate matches the
expected weighted norm.

## Long-Run Convergence

Run a deterministic long-run convergence experiment:

```bash
python3 scripts/long_run_convergence.py \
  --rounds 1000 \
  --output reports/long-run-convergence.json
```

The report records final loss, loss reduction, tail variance, accepted updates,
and filtered Byzantine updates. CI or release gates should fail the run when the
summary `success` field is false.

## Grafana

The monitoring profile provisions `docker/grafana-dashboard.json`. To surface
Phase 4 reports in Grafana, expose the report files to the monitor container and
set:

```bash
FLCHAIN_CHAOS_REPORT_PATH=/reports/phase4-chaos.json
FLCHAIN_CONVERGENCE_REPORT_PATH=/reports/long-run-convergence.json
```

Then start monitoring:

```bash
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml --profile monitoring \
  pull monitor prometheus grafana
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml --profile monitoring \
  up -d --no-build monitor prometheus grafana
```

These commands consume the fixed v0.4.0 runtime images. Building image contents
locally is a developer-only workflow through
`docker/docker-compose.build.yml`.

Grafana reads the Prometheus metrics exported by `scripts/monitor.py`, including
chaos pass/fail, tamper rejection, dropout rate, final convergence loss, and
loss reduction.
