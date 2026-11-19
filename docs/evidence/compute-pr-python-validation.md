# Compute PR Python validation

The final development checkout was tested with the CPU PyTorch environment and
the local PostgreSQL test service:

```sh
OMP_NUM_THREADS=1 COMPUTE_TEST_POSTGRES_DSN=<local-test-dsn> \
python -m pytest fl/tests/ \
  --ignore=fl/tests/test_e2e.py --ignore=fl/tests/test_ipfs_client.py -q
```

Result: **2116 passed, 26 skipped, 5 warnings in 126.10 seconds**.
The warnings concern the existing Opacus experimental RNG/privacy-accountant
settings and PyTorch backward hooks. External end-to-end and IPFS suites were
excluded explicitly. Optional live Docker, remote-image and GPU tests are not
enabled by this command; separate local integration evidence does not turn
their skips into passes or establish physical multi-host/GPU qualification.

Ruff F checks passed for the compute implementation, tests, model registry,
pretraining and compute scripts. Protocol manifest, generated documentation,
production-spec structure and `git diff --check` passed. Production structure
validation uses the existing seed-policy allowance; calibration provenance
remains unverified. Rust/WASM evidence is recorded separately in this directory.
