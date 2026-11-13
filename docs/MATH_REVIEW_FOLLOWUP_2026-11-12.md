# Mathematical remediation follow-up review — 2026-11-12

This review follows [the finding dispositions](MATH_REVIEW_2026-11-12.md) and
[ADR 0070](adr/0070-math-review-economic-and-statistical-boundaries.md).
False-positive claims remain rejected; reputation helpers, optional Shapley,
cohort admission floors and protocol capacities were not changed to satisfy them.

## Additional defects corrected

- A terminal INCONCLUSIVE audit could be requested again under the same immutable
  submission key but a different beacon. `InconclusiveAuditKeys` now prevents
  resurrection and is pruned with its owning commitment. This avoids conflicting
  disclosure journals and an unjustified missing-reveal offence.
- A leader's objectively invalid proposal after whole-cohort PASS could close the
  evidence round without marking its epoch aborted. Every terminal evidence-round
  close now withholds epoch settlement. The proven leader fault remains slashable;
  unavailable evidence or delivery timeouts do not punish workers or the leader.
- Continuous-rollout abstention retained an earlier numeric deviation, producing
  an internally invalid report. INCONCLUSIVE observations now carry no deviation.
  The simple calibration CLI also retains the exact checkpoint SHA-256 regime.
- Python 3.13 strict TLS rejected certificates missing key-identifier extensions.
  Both test fixtures and the development cluster PKI now issue valid extensions;
  certificate verification, peer pinning and mutual TLS remain enforced.
- Internally-created checkpoint verification temporary directories used macOS's
  `/var` alias, which correctly tripped the no-symlink destination guard. Internal
  scratch directories are now created below the canonical system temp directory.
  Caller-provided checkpoint destinations still undergo the same symlink checks.
- A recording-Docker cancellation fixture used the physical Mac architecture while
  its task explicitly requested amd64. The fixture now declares its simulated
  amd64 capability; production measured-architecture checks are unchanged.

## Verification scope

Evidence is retained locally in `private_artifacts/review-20261112/` (gitignored;
raw transcript records and development checkpoint data are not published).
The Rust native workspace passed 587 tests, including the concurrently-added
collateral tests; clippy, formatting, protocol manifest, generated docs and the
production-spec structural check passed. That spec check explicitly allowed the
existing seed audit policy and does not approve calibration provenance.

The first complete macOS Python run exposed 14 further failures after fixing the
initial eight TLS failures. They were traced to Linux `/proc` dependencies,
missing PKI extensions, the internal temp-path alias and the Docker fixture's
architecture. Linux-native isolation is not emulated away on macOS. The four
relevant compute modules ran on the real AMD Linux host: **51 passed, 1 skipped**.
The repaired local compute subset passed **55 tests, 1 skipped**, including real
mTLS and a checkpoint larger than 64 MiB. The final macOS run passed **2,278 tests, 19 skipped**, with precisely nine
Linux-native cases deselected and run in the Linux modules above. Existing
PostgreSQL/service-dependent skips remain skips, not acceptance claims.

A real WASM/runtime and node build (without `SKIP_WASM_BUILD`) succeeded. An
isolated temporary development node returned spec 52 and advanced its finalized
head to block 19. This is local runtime smoke evidence, not a deployed upgrade,
a production migration, or funded two-host settlement acceptance.

The first broader Python attempt from the repository root hung because fixture
subprocesses did not inherit pytest's module path, while its clock stayed frozen.
The documented invocation from `fl/` resolves package imports and completes.
No worker acceptance rule was weakened to bypass that invocation error.

## Hardware calibration and remaining prerequisites

Two real machines were used: macOS ARM64 and the existing GCP AMD x86_64 host.
Both used Python 3.13.5, Torch 2.10.0 (Linux CPU build has the `+cpu` suffix),
NumPy 2.4.3, one training thread and synthetic MNIST-shaped inputs. NumPy differs
from the project's production optional dependency pin (2.3.5). No GPU was used.
The remote work used an isolated temporary venv and low-priority processes;
no VM was created or stopped and unrelated research workloads were not changed.

Four separately-bound campaigns cover fresh initialization, 20 warmup steps,
a trained model/SGD checkpoint at k=50, and the same checkpoint at k=500.
Checkpoint SHA-256:
`c6dab648d4be67da5f92e50d3591c51fe068621b2b64627f2a5dcdd5567273f6`.
Each machine emits two rounds per campaign; each round opens five steps including
one continuously propagated three-step window. Opposite-host replay validates
report schemas and preserves every abstention.

The initial diagnostic run used scale_log2=24 and extra numerical environment
variables; it is retained as exploratory evidence only. Its 80 observations had
77 measured results (maximum absolute deviation 1.1920928955078125e-7) and three
INCONCLUSIVE results from bounded tie/rollout branch searches. A separate rerun
uses production scale_log2=16 and the supported three-variable numeric profile.
Neither run makes incompatible ARM/macOS and x86/Linux fingerprints equivalent.
No forged image digest, increased branch cap, or widened epsilon was used.

Production calibration still requires:

1. Two eligible physical hosts under one supported production runtime profile
   and immutable image, with the pinned dependencies. For CPU fleet calibration,
   use distinct Linux x86_64 CPU families; approving ARM interoperability would
   instead require an explicit protocol/profile design and its own validation.
2. The intended GPU devices if CUDA deployment is claimed. None were available
   in the inspected GCP project; CPU replay cannot certify GPU numerics.
3. Representative production model/checkpoint/data lifecycle coverage and an
   independently chosen detection-sensitivity ceiling before held-out evaluation.
   This synthetic checkpoint is not a late-stage production LLM checkpoint.
4. A valid frozen candidate followed by independent held-out validation. For a
   zero-failure 0.1% bound at 95% confidence, a single stratum needs 2,995 rounds;
   two directed strata with family-wise coverage need 3,688 rounds each. These
   small diagnostic campaigns establish no such false-positive bound.
5. An eligible bonded audit committee matching the calibrated policy and a
   production genesis replacing the seed fingerprints. Then run actual funded
   settlement, failure/recovery and upgrade/migration acceptance.

Native database weights remain conservative estimates, not measured benchmarks.
Statistical anomalies only trigger whole-cohort evidence collection; unverifiable
rounds abort. This does not solve majority-controlled audit committees,
unselected trajectory poisoning, or the raw-record privacy cost of SpotCheck.

## Final scale-16 cross-hardware result

All eight reports validated: **16 emitted rounds, 80 opposite-host step
observations, 80 measured, zero INCONCLUSIVE**. The maximum observed absolute
deviation was **1.7881393432617188e-7**. This is a measured maximum from a small
sample, not a probabilistic error bound or a production acceptance threshold.

| Campaign | AMD → ARM max deviation | ARM → AMD max deviation |
|---|---:|---:|
| fresh50 | 5.96046448e-08 | 8.94069672e-08 |
| warm50 | 1.78813934e-07 | 8.19563866e-08 |
| checkpoint50 | 8.94069672e-08 | 8.94069672e-08 |
| checkpoint500 | 5.21540642e-08 | 5.96046448e-08 |

All four fitted candidates have `selection_ready=false`. Remaining blockers
are incompatible architecture/Torch-build fingerprints, the absence of one
immutable OCI image, and no precommitted sensitivity ceiling. The scale and
numeric-environment mismatches from the exploratory run are gone. Checkpoint
state identity and production scale/profile were retained without relaxing the
compatibility gate. The source fingerprint matches across hosts; platform and
Torch build fields intentionally differ.

Additional unrun infrastructure qualifications need a configured
`COMPUTE_TEST_POSTGRES_DSN`, an approved digest-pinned Docker image and live
Docker opt-in, or exclusive allocated NVIDIA GPU(s), CUDA/NCCL and the approved
executor compatibility digest. E2E chain and IPFS suites were explicitly
excluded. Those qualifications are not implied by native CPU tests.

Concurrent edits were detected in the shared checkout. The final file hashes
and working diff are retained with the evidence; subsequent edits are outside
this result. No commit, push, production policy replacement or chain upgrade
was performed by this review.

## Late integration check: unavailable-committee collateral

The concurrently-added collateral change exposed an unbounded lock when a
selected audit could never draw a committee. This is now corrected in the
existing permissionless `retry_audit_committee` call. Before the fixed horizon,
it still retries normally; at `requested_at + entropy delay + vote window +
challenge window` (805 blocks with current production settings), it closes as
INCONCLUSIVE, releases only that commitment's collateral, withholds contribution
credit, and records a terminal key. Retrying cannot extend the horizon. Existing
committees, provisional verdicts and challenges cannot use this escape path.
The transaction is atomic and conservative weights include cleanup. A signed
caller/settlement loop must submit the crank; this is not automatic block-hook
refund processing. Regression coverage checks the exact boundary, refund,
unchanged worker reserves/miss count, no PASS, and no subsequent resurrection.

The earlier suspected flaky test was run during concurrent fixture edits. The
follow-up fixture explicitly initializes its task before constructing the
commitment and passes the full workspace suite. That evidence does not establish
an independently reproducible runtime flake.
