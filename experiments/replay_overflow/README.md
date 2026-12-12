# Local replay-overflow experiment

This is single-machine **experimental** numeric-path evidence, not an
Intel/AMD calibration, hardware acceptance result, or a production change.
The instrumentation does not alter replay results. Synthetic reveal bundles and raw
per-step JSON are retained in ignored `out/`; do not commit them.

## Re-run

Use Python >=3.11 and CPU Torch 2.10.0 (this run used Python 3.12.16):

```sh
python -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
python -m pip install -e './fl[dev,substrate]' numpy==2.3.5
python experiments/replay_overflow/run.py --worker mkldnn --rounds 40 --out experiments/replay_overflow/out/new-run
```

Choose a **fresh** output directory: the emitter refuses existing bundles.
`--index N` chooses a starting round, `--campaign ID` changes the deterministic
selection seed, and `--epsilon X` changes only the supplementary production
overflow classification (default `2**-16`, the default scale quantization unit;
not a fitted or approved production epsilon). Each round has a fresh worker
process and a fresh portable auditor process; process errors fail the command
rather than silently counting a round. Parent summary is printed after each
round and saved as `mkldnn-summary.json` after completion.

Profiles follow `scripts/gcp/fleet_calibration.sh`: MNIST-CNN, k=50, batch=8,
five selected steps including a contiguous three-step window, clipping=10,
SGD(lr=.05, momentum=.9), scale_log2=16, no warmup or parameter scaling.
All data are the calibration script's deterministic synthetic MNIST fixture.
The unmodified `emit()` selects steps and builds bundles; unmodified
`_audit_with_context()` validates and audits them, including continuous rollout.
Per-step caps (4 tie sites, 16 exhaustive branches, 16 guided sites, 96 guided
runs) remain unchanged. The historical baseline below used 64 rollout paths;
the current ADR 0085 implementation instead budgets 64 best-first expansions.

## Numeric variants

`--worker portable|default|mkldnn|threads4|ulp` controls the worker only.
The auditor always uses portable AVX2, strict AVX2 MKL, one thread, oneDNN off.

* `portable`: identical-path negative control.
* `default`: ATen default dispatch vs AVX2, otherwise strict AVX2 MKL, one
  thread, oneDNN off. `FLCHAIN_PORTABLE_NUMERICS=0` is necessary because the
  production profile correctly rejects default dispatch with its portable flag.
* `mkldnn`: portable environment, but an **experiment-only override** enables
  oneDNN immediately after the production numeric-profile setup. Actual
  oneDNN state is recorded in the runtime profile; this is intentionally NOT
  a compliant portable production configuration.
* `threads4`: portable environment, experiment-only Torch thread count=4.
* `ulp`: fallback only, deterministic seed-20260301 +/-1 ULP Conv/Linear
  forward-output hook, with identity backward gradient. Not host evidence.

Instrumentation wraps `_run()` and `step_candidates_with_optimizer()` without
changing their returned results or exceptions. It records near-tie sites,
theoretical branch product, actual candidate counts, guided overflows and
deviations. `pool_windows`, `pool_gates`, and `standalone_gates` distinguish
the kinds of tie sites; the histogram uses their total. A branch product of
16 can return 17 candidates because the primary is also included.

Worker pool-argmax winners are captured read-only during training, saved in
`.winners.json`, and compared with the auditor's primary winners at recorded
positive near-tied pool windows. `pool_winner_flips` therefore directly counts
different winners, not just nonzero parameter error. It excludes zero/gate
ties and continuous-rollout paths; it is a lower bound on all branch flips.

## Reading results

`*.steps.json` contains all five observations plus events for every replay
call, separating `phase=step` and `phase=rollout`. The tie/branch histograms
count only the five independent selected steps, not rollout expansion calls.
The per-round cause sets are non-exclusive:

* **a**: independent-step `TieOverflowError` without candidates, or production
  `tie_overflow_finding()` says `not_reexecutable` at the supplied epsilon.
  Guided search can miss despite calibration emitting a measured deviation;
  these production findings are preserved explicitly in events. A skipped
  rollout because one of its steps was unavailable is counted with a.
* **b**: `continuous rollout branch budget exceeded` (historical 64 paths),
  or `continuous rollout expansion budget exceeded` (current 64 expansions).
* **c**: a per-step near-tie overflow raised *inside* continuous rollout.
* **d**: another inconclusive audit reason.

Calibration measures the closest guided candidate even when it misses the
worker's branch. It does not use epsilon to label that miss INCONCLUSIVE.
Consequently `rounds_inconclusive` combines calibration infrastructure/budget
inconclusives with supplementary production **step** overflow findings; it is
not a full production auditor verdict or a fitted false-positive estimate.
Branch-independent worker mismatch findings are not mislabeled inconclusive.

Run focused reporting tests with:

```sh
python -m pytest experiments/replay_overflow/test_harness.py -q
```

## Recorded pre-0085 baseline

Tested checkout: `ce8d3ef9a510046c6c1a9d23500421a321a7eb81`.
Environment: Ubuntu x86_64, Intel Xeon model 94, 8 vCPUs, Python 3.12.16,
Torch 2.10.0+cpu, numpy 2.3.5. No source changes outside this directory.

Command used from the repository root:

```sh
/home/ubuntu/.venvs/replay-overflow/bin/python experiments/replay_overflow/run.py --worker mkldnn --rounds 40 --out experiments/replay_overflow/out/baseline
```

| Measurement | Rounds |
|---|---:|
| Total (200 selected steps) | 40 |
| Any INCONCLUSIVE selected step | 21 (52.5%) |
| a: independent-step guided miss / no guided search | 0 |
| b: rollout 64-path budget exceeded | 14 |
| c: per-step overflow inside rollout | 7 |
| d: other | 0 |

There were 21 inconclusive observations, all the final step of a rollout.
Ten independent selected steps raised `TieOverflowError`; all had guided
candidates and no production overflow finding at the stated epsilon.
Maximum total tie count was 6, not >16. The measured combined deviation,
including successful rollouts and optimizer-state weighting, peaked at
`1.1920928955078125e-7`; primary parameter-only deviation peaked at
`5.960464477539063e-8`.

Per-selected-step distributions (count out of 200):

| Tie sites (windows + gates) | Steps | Theoretical branches | Steps |
|---:|---:|---:|---:|
| 0 | 55 | 1 | 55 |
| 1 | 71 | 2 | 53 |
| 2 | 42 | 4 | 48 |
| 3 | 24 | 8 | 24 |
| 4 | 5 | 16 | 10 |
| 5 | 1 | 32 | 6 |
| 6 | 2 | 64 | 2 |
| | | 128 | 1 |
| | | 256 | 1 |

**Limitation: zero positive near-tied pool-winner flips were observed.**
Real kernels produced the requested order-of-magnitude drift and both rollout
overflow mechanisms, but this is not a reproduction of the original host
pair's tie flips, guided-search misses, or 10/40 rate. No ULP perturbation was
used. Positive-pool winner capture does not detect ReLU gate flips.

The same-path portable control (rounds 0 and 1) had exactly zero measured
deviation and zero captured flips, yet round 0 still exceeded the rollout
path budget. Thus the observed cap failure does not require cross-host drift.
Initial two-round probes also tested ATen default dispatch (max deviation
`2.98e-8`) and four Torch threads (bit-identical). Initial probe JSON predates
the winner-capture instrumentation; final baseline and control include it.

Mean emit time was 27.53 s and mean audit time 11.96 s: 39.48 s/round,
26.32 min summed emit+audit time, excluding interpreter startup. First rounds
overlapped the control and were slower; no hardware acceptance is claimed.

Evidence:

* `out/baseline/mkldnn-0000.steps.json` ... `mkldnn-0039.steps.json`:
  raw per-step and rollout events, reasons, actual profiles, and captured flips.
* `out/baseline/*.bundle.json.gz` and `*.winners.json`: synthetic reveals
  (mode 0600) and worker winner traces.
* `out/baseline/mkldnn-summary.json`, `out/baseline/analysis.json`:
  aggregate counts, timings, extra gate/candidate histograms, affected rounds.
* `out/control/portable-summary.json`, `out/baseline.log`,
  `out/control.log`, `out/environment.json`: controls, logs and provenance.

Checks run:

```text
# From fl/: python -m pytest tests/test_step_reexec_ties.py tests/test_transcript_audit.py -q
145 passed in 8.42s
# From repository root: python -m pytest experiments/replay_overflow/test_harness.py -q
10 passed in 0.93s
```

## ADR 0085 matched best-first rerun

Same machine, campaign `local-replay-overflow-v1`, round indices 0..39,
numeric settings and seeds. Final environment additionally installs the
declared substrate extra (`scalecodec=1.2.12`, `substrate-interface=1.8.1`)
needed by the full test suite; Torch and numpy are unchanged. A preliminary
rerun was stopped and restarted after installing these fingerprinted packages.
Only `final-a` and `final-b` constitute the final 40-round result.

The equivalent sequential one-command rerun is the command above with a new
output directory. The recorded final run used two disjoint parallel batches:

```sh
PY=/home/ubuntu/.venvs/replay-overflow/bin/python
$PY experiments/replay_overflow/run.py --worker mkldnn --index 0 --rounds 20 --out experiments/replay_overflow/out/final-a &
A=$!
$PY experiments/replay_overflow/run.py --worker mkldnn --index 20 --rounds 20 --out experiments/replay_overflow/out/final-b &
B=$!
wait "$A"; SA=$?
wait "$B"; SB=$?
test "$SA" -eq 0 && test "$SB" -eq 0
```

| Measurement | Before | Best-first |
|---|---:|---:|
| Rounds / selected steps | 40 / 200 | 40 / 200 |
| Any inconclusive step | 21 | **0** |
| a: independent-step unresolved overflow | 0 | 0 |
| b: rollout path/expansion budget | 14 | 0 |
| c: per-step overflow inside rollout | 7 | 0 |
| d: other | 0 | 0 |
| Mean / max expansions per window | 12.75 / 55 | **6.70 / 22** |
| Mean / max candidate replays per window | 53.975 / 116 | **34.65 / 209** |
| Windows encountering guided overflow | 7 | 6 |

Before counts are reconstructed from raw rollout events and include work
until abort, not a completed exact search for all windows. Candidate replays
count returned executions including duplicate siblings and guided candidates,
not auxiliary model-forward calls. The larger maximum after reflects completing
a formerly aborted search, not a 64-replay cap: the cap is 64 expansions.
Every final outcome counter agrees with its instrumented event count.

All 200 independent-step selections, tie counts, theoretical branch products,
and primary deviations match the old run exactly; the histograms above are
unchanged. Maximum measured deviation remains `1.1920928955078125e-7`.
There are still zero captured positive-pool winner flips. Zero observed
inconclusives in this local emulation is **not fleet acceptance**.

Final auditor fingerprint (local experimental environment):
`bf7d21a62d3c9156e15a03304a2d8ae9baef37d4c3c69d6e31833762ffad3f8a`.
All 40 final records share it. `transcript_audit.py` SHA-256:
`8d169202276d816700df289c74b540ba3626cc8f3fd6d1e87f9ad272155fe6d5`.
Production B4 must calibrate its own final image/profile fingerprint.

Mean emit+audit time was 37.86 s/round (summed CPU-process elapsed times;
the two batches overlap). Raw records are `out/final-{a,b}/*.steps.json`,
their per-batch summaries/logs, and aggregate `out/comparison.json`.

Final checks:

```text
2649 passed, 41 skipped, 2 warnings in 430.13s (0:07:10)
12 passed in 0.18s
protocol/current-capabilities.json: OK
docs current-implementation blocks: up to date
production security structure OK (calibration provenance is not verified by this check)
```

The first full-suite attempt had two missing-`scalecodec` failures, resolved
by installing the declared substrate extra before the final run. Final suite
warnings are Python 3.12 multithreaded-fork deprecations in the existing remote
output-plan tests. Production-spec validation used `--allow-seed-audit-policy`
and emitted its expected seed-provenance warning; it is not B4 verification.
Rust was untouched and cargo checks were intentionally not run.
