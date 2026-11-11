# DDP policy candidate validation

29 focused tests passed on WSL2 Linux x86-64 using actual localhost torchrun
ranks, full independent 50-step replay, actual 49-step under-execution forged as
50 (including truthful 50-step metadata with only the 49-step weights/momentum retained; result INCONCLUSIVE), tampering/missing-state regressions, real v2 artifact materialization and
exact service policy routing. Chain admission in unit tests is an explicit
fixture; these results are not physical two-host funded settlement.

Mac checks: related existing remote-service and new policy tests 21 passed,
17 skipped (Linux physical/runtime tests and PostgreSQL); four new gang admission
checks passed. Canonical TMPDIR was used to avoid macOS /var symlink rejection;
no path guard was disabled. Protocol manifest/docs/prod structure checks passed
with the existing seed audit calibration caveat. No Rust was built on a Mac.

Candidate remote CI and new GCP paid DDP acceptance are tracked in PR #134.
New paid GCP resources have not been provisioned; budget approval is pending.
Original CUDA policies/constants and baseline checkpoint were not modified.
