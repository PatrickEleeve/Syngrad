# Fixed training replay: remaining hardware acceptance

The historical RTX 3070 checkpoint has now been checked on WSL2 with the
unchanged e62946d candidate. The official verifier returned **INCONCLUSIVE**:
model weights and loss are within tolerance, but six SGD momentum buffers are
outside it. A fresh same-GPU diagnostic reproduced the entire historical
checkpoint byte-for-byte; it is not an accepted CPU-policy observation. See
[the hardware evidence](evidence/fixed-13m-cuda-replay-2026-11-01/README.md).
CUDA acceptance is blocked, and experiments A–D remain NOT_RUN. A local replay
PASS is not chain settlement or proof of GPU execution. Numerical disagreement must remain INCONCLUSIVE; do not widen the
policy tolerance to pass a single checkpoint.

## Run against the preserved CUDA output in WSL2

Use the supplied `training-replay-wsl.tar.gz` package. It includes a complete Git
bundle, exact `REVISION`, checksums, and the runner from this repository. Transfer
and unpack it on the WSL2 machine; the large historical checkpoint stays in place.
Then run (replace the package directory with its actual location):

```bash
bash /path/to/training-replay-wsl/verify_13m_cuda_baseline.sh \
  /path/to/training-replay-wsl \
  /home/patrick/FLChain-experiments/two-host-pr133-20261031/evidence/local-gpu-baseline/output
```

The runner requires bash, Git, Python 3 with venv support and package-index
access. It creates a new `/tmp/flchain-training-verify.*` directory, checks out
the bundled revision, installs a separate CPU-only PyTorch 2.10.0 environment,
and checks the historical checkpoint SHA256 before full replay. It preserves
the original checkout, CUDA environment and outputs. The shipped configuration
has the historical CUDA digest
`b84a660385b3baffd7e75ee9fe3b812878d9c605beff1706e32d6c20e2bc03e9`;
do not change its device to CPU. Only the independent reference executes on CPU.

Keep the printed verification directory until its evidence has been collected.
Return `evidence/provenance.json` and `evidence/verdict.json`, not the 103.5 MB
checkpoint. Exit 0 means this policy returned PASS; exit 2 means FAIL or
INCONCLUSIVE; any setup failure is not a worker verdict. If it abstains, retain
the original artifacts and inspect the numerical/environment difference before
proposing another policy or calibration experiment.

## Deployment gates after replay

1. Review and merge the verifier change with CI evidence, then pin the accepted
   source/image digests on both hosts. A local commit is not a merged release.
2. Deploy PostgreSQL control, mTLS artifact/RPC services, shared provider signing
   journal, worker registration and real chain authorization.
3. Exercise a minimum CPU batch task through normal signed chain settlement and
   duplicate-receipt rejection, preserving transaction and finality evidence.
4. Fund the exact `byte-lm-13m-replay-v1` training policy with v2 delivery
   (128 MiB total, 8 MiB shards), suitable resource capacity, submission deadlines
   and coordinator lease covering replay twice plus transfer (e.g. 600 seconds).
5. Execute experiment A end to end, then scheduling B, two-host cooperation C,
   and recovery D. Record NOT_RUN/FAIL/PASS separately from environment preflight.

Current cloud access has neither VPN configuration nor private TCP grants.
GitHub API access also returned Forbidden. These access limits do not indicate
loss of either machine's source or evidence. The offline bundle avoids needing
GitHub access to reproduce this candidate locally; it does not bypass review,
CI or the outstanding hardware/settlement gates.
