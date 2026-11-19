# General causal-model CPU acceptance — 2026-11-11

No paid compute resources were created. No Rust compilation ran on the Mac.
Original CUDA replay policies, tolerances and training data are unchanged.

| Suite | Result | Environment |
| --- | --- | --- |
| General model/replay/recovery | 32 passed, 0 skipped | Local Linux aarch64 Docker, CPU, one host |
| General model/replay/recovery | 29 passed, 3 Linux-only skips | macOS arm64, CPU |
| Existing training/DDP/CUDA-reference verifier regressions | 51 passed, 0 skipped | Local Linux aarch64 Docker, CPU |

Both GPT-2 and Llama use tiny generated native architectures, vocabulary 32,
pinned safetensors and packed token data. This is not a pretrained large-model
benchmark. The Linux suite runs real two-rank Gloo training, checkpoint resume
and fresh-process full replay; it is not a two-host test.

Validated: full-run versus resumed weights/optimizer/RNG/cursor, periodic atomic
snapshots, missing/tampered/partial/runtime-mismatched evidence rejection,
injected disk-write failure followed by recovery, actual SIGKILL followed by
recovery, replay timeout, descendant cleanup including detached sessions, and
an actual torchrun peer crash with waiting-rank cleanup. A 49-step result with
forged 50-step metadata, optimizer counters and recomputed hashes never passes.
Model index traversal and unrelated credential inheritance are also rejected.

The diagnostic verifier compares full state at RTOL=1e-5 / ATOL=1e-6. It reuses
the installed training implementation in fresh processes, not a mathematically
independent implementation. Its PASS remains paid_eligible=false. CUDA/FSDP
qualification, large-model capacity, cross-host checkpoint-v2 integration,
scalable sharded storage, signed receipts and funded general-model settlement
remain NOT_RUN or pending implementation. Full resume has an 8 GiB snapshot
bound; offline verification defaults to a configurable 256 MiB byte budget.

F-class lint, diff whitespace, protocol-manifest and generated-document checks
passed. Production-spec structure passed with the repository's explicit seed
policy exception; calibration provenance is not certified. The original Mac
RLIMIT_AS incompatibility was not bypassed; original verifier tests ran on Linux.

CI now includes the general CPU suite. Remote CI was not triggered in this task.
Source hashes, unchanged-baseline checks and machine-readable counts are in
[results.json](results.json). Raw JUnit/logs and the frozen source archive are
retained locally under `FLChain-general-lm-20261111`; no raw environment dumps
are published here. Test containers exited and were removed; unrelated services
were left running.
