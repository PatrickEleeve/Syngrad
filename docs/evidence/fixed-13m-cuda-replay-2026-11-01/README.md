# Historical CUDA checkpoint replay on WSL2

This directory preserves the unchanged **v1** observation and diagnostics. For
the separately reviewed CUDA v2 policy and new acceptance, see
[CUDA v2 evidence](../fixed-13m-cuda-v2-2026-11-01/README.md).

The unchanged candidate `e62946d770ab260b81c5cf9329fda34f49e67a45` was run against the preserved RTX 3070 output. The official offline runner returned **INCONCLUSIVE**, not PASS or worker FAIL. No policy constants were changed. This is a deployment blocker for CUDA acceptance under `byte-lm-13m-replay-v1`.

The supplied archive SHA256 was `6ddeaedb3ce34d728a2bea2dbd4e0be044d0f7d63e62cc73eaa3cfd5c4a08da7`. Its internal checksums and exact Git revision were verified before running. The original CUDA config digest stayed `b84a660385b3baffd7e75ee9fe3b812878d9c605beff1706e32d6c20e2bc03e9`.

## Observations

Both diagnostic runs freshly initialized the model and ran all 50 steps with the same fixed data/model/training fields. Only the independent reference device differs. The historical files were read only; their checkpoint hash remained unchanged before and after both diagnostics.

| Quantity | Independent CPU replay | Independent CUDA replay on the original GPU |
| --- | --- | --- |
| PyTorch | 2.10.0+cpu | 2.10.0+cu128 |
| Model tensors within current tolerance | 53/53 | 53/53, bitwise equal |
| Maximum model absolute difference | 4.954636096954346e-7 | 0 |
| Optimizer tensors outside tolerance | 6/53 | 0/53, all bitwise equal |
| Optimizer elements outside tolerance | 1441/12938240 | 0 |
| Maximum optimizer absolute difference | 3.403332084417343e-5 | 0 |
| Largest element error / allowed error | 33.67948299148506 | 0 |
| Final loss | 4.046598434448242 | 4.046609401702881 |
| Final-loss difference from historical | 1.0967254638671875e-5, within policy | 0 |
| Checkpoint byte SHA256 equals historical | No | Yes |

All compared tensor structures, scalar metadata, optimizer settings, dtypes and shapes matched. All tensors were finite. CPU model weights and loss satisfy the existing tolerance; the disagreement is in six SGD momentum buffers. The largest discrepancies occur in optimizer state 30 and 42 (`blocks.2.linear1.weight` and `blocks.3.linear1.weight` in the fixed model's parameter order). This localization supports a CPU/CUDA numerical-path disagreement; it does not identify a specific kernel or establish dishonest computation.

CUDA replay produced the original entire checkpoint SHA256: `aaf1f9622f98c94af2c0c76afc130dff0f5b014189e27ed88a2b43bbbe001953`. That diagnostic is **not** an acceptance observation under the current CPU-only verifier. Do not substitute it for `verdict.json`, bypass receipt fences, weaken optimizer comparison, or widen tolerances to pass this checkpoint.

## Evidence and reproduction

- `provenance.json` and `verdict.json`: official runner output, unchanged.
- `cpu-comparison.json` and `cuda-comparison.json`: diagnostic aggregates and worst tensors, using the same fixed RTOL=1e-5 and ATOL=1e-6.
- `scripts/diagnose_13m_replay.py`: diagnostic-only runner; never creates an accepted observation, receipt or transaction.

Run the shipped official acceptance runner first. To diagnose an inconclusive result without altering the historical config or outputs, invoke the diagnostic helper with a checkout of the candidate, the original output directory, a new diagnostic output directory, and `--device cpu` or `--device cuda`. Use the isolated CPU-only 2.10.0 environment for CPU diagnostics and the original 2.10.0+cu128 environment for CUDA diagnostics. Prepend the candidate `fl` directory to PYTHONPATH. The helper verifies the original config/checkpoint hashes before running and preserves reference checkpoints only in its new output directory.

PyTorch documents that CPU/GPU results may differ even with identical inputs and controlled randomness: [numerical accuracy](https://docs.pytorch.org/docs/2.10/notes/numerical_accuracy.html) and [reproducibility](https://docs.pytorch.org/docs/2.10/notes/randomness.html). These explain a possible class of causes; the measurements above are the evidence for this particular checkpoint.

## Gate status

Historical CUDA acceptance is INCONCLUSIVE. Real CPU chain settlement, mTLS across hosts and experiments A–D remain NOT_RUN. No signature or payment was issued. CPU unit/composition passes do not override this gate. A GPU reference backend or different numeric contract would require explicit reviewed design, resource limits and its own policy semantics; this evidence does not implement or approve such a change.

## WSL2 regression run

The unchanged e62946d implementation passed **2238 tests with 29 skips**, zero failures/errors, in 295.373 seconds using the isolated CPU-only environment. All six PostgreSQL control-plane tests and all 28 receipt-signer/initialization cases ran and passed, including native sr25519 roundtrip. Skip reasons and exact cases are recorded in `regression-summary.json`; optional privacy, Transformers, Opacus, S3 and opt-in hardware/container coverage remain outside this run. Compared with the cloud run, one extra test skipped because this installed CPython prefix lacks the relocatable shared-library fixture.

Protocol manifest, generated documentation, production-spec structure with the existing seed-policy allowance, and F-class lint passed. Rust and remote CI results are tracked separately and are not implied by this local Python run.
