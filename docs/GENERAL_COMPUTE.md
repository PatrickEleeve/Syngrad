# General compute cluster: first development milestone

FLChain's target is a shared compute cluster: submit a job, place it on suitable
resources, execute it, recover failures, verify the agreed work and settle it.
The existing FL commit/aggregate/audit protocol is one workload backend, not a
universal proof for arbitrary computation.

## Architecture and current boundaries

> The table below records
> the initial milestone boundary alongside the subsequent native compute market
> (`compute-settlement`, `compute-economics`, `compute-governance`, PostgreSQL
> scheduler, fenced OCI execution, and `byte-lm-13m-replay-v1` /
> `byte-lm-13m-cuda-replay-v2` verifiers). Open production admission and live
> reward payouts remain halted under ADR 0088 (`computeGovernance.rewardsHalted`).

| Layer | Responsibility | Current milestone |
| --- | --- | --- |
| Job API | Immutable image/model/data identity, command, resource request, budget | Versioned JobSpec/manifest contracts implemented (`COMPUTE_API.md`); no arbitrary remote code execution |
| Scheduler | Inventory, gang admission, leases, topology, retries | Offline placement planner + durable PostgreSQL scheduler/inventory implemented; multi-host fleet acceptance pending |
| Executor | Isolation, GPU allocation, distributed rendezvous, checkpoints | Local PyTorch trainer + fenced OCI/GPU worker executor implemented |
| Workload adapters | Text, vision, audio, multimodal, simulation, inference | Explicit trainer registry + `byte-lm` pretraining + fixed 13M replay fixture |
| Verification | Workload-specific evidence, replay, calibration, disputes | Existing FL PoTT retained + `cpu-batch-full-v1`, `byte-lm-13m-replay-v1`, and `byte-lm-13m-cuda-replay-v2`; arbitrary workloads remain `INCONCLUSIVE` |
| Settlement | Escrow, accepted work, rewards, penalties | `compute-settlement`, `compute-economics`, `compute-governance` pallets implemented; production payouts halted (`RewardsHalted`) |

Synchronous data/tensor/pipeline parallel training needs suitable bandwidth and
latency. Treat a verified fast interconnect domain as one compute pool. WAN
resources can execute independent jobs or appropriate asynchronous/federated
workloads. They must not silently become one NCCL training group.

`flchain_fl.compute_plan.plan_placement` accepts available CPU/RAM/GPU inventory
and a `ComputeRequest`. It admits the entire replica group or raises
`InsufficientCapacity`; a replica never spans hosts. Tight groups require a
common nonempty fabric label when spanning hosts. GPU memory is per device,
and accelerator type must match. Inputs are operator claims, not attestations.
The planner has no mutable reservation state. A live scheduler must revalidate
fresh inventory and atomically lease every allocation before launching anything.

## From-scratch text pretraining

No Transformers, pretrained weights, hub downloads or tokenizer download is
needed. The built-in `byte-lm` uses UTF-8 bytes (vocabulary 256), randomly
initialized causal self-attention, shifted next-byte targets, and full-parameter
SGD with momentum. Dropout is zero. This is a small CPU reference implementation,
not a production-scale LLM trainer. Corpus bytes and token tensors are held in
memory; incomplete trailing blocks are dropped. Byte perplexity is not directly
comparable to BPE-token perplexity.

Activate the prepared Python environment, then supply separate UTF-8 text files:

```bash
source /workspace/flchain-venv/bin/activate
python -m flchain_fl.pretraining \
  --train /path/to/train.txt --validation /path/to/validation.txt \
  --checkpoint /path/to/model.pt --steps 100
# Same arguments/configuration; train 100 additional steps:
python -m flchain_fl.pretraining \
  --train /path/to/train.txt --validation /path/to/validation.txt \
  --checkpoint /path/to/model.pt --steps 100 --resume
```

Options `--context`, `--width`, `--heads`, `--layers`, `--seed` and
`--batch-size` configure the local experiment. Width must divide evenly by the
head count. The default is deliberately small; do not scale it up without
checking memory and communication budgets.

Checkpoints bind architecture, seed, training-data SHA-256, batch size, clipping
and learning rate. They save model parameters, momentum, completed steps and
data cursor. Loading uses PyTorch's weights-only loader; mismatched training
inputs are rejected. Writes replace the checkpoint after a temporary file is
complete. This supports sequential local restarts, not concurrent writers or
distributed checkpoints. Validation reports loss and byte perplexity.

For a local trainer object, set `FLCHAIN_TRAIN_TEXT` and call
`model_zoo.build_trainer('byte-lm', batch_size=4, max_grad_norm=1.0)`.
The standalone CLI runs on CPU. Model-zoo construction uses the existing device
placement path; GPU execution has not been validated for this new family.
No production/devnet model-zoo admission, audit calibration, verifier replay,
chain settlement or end-to-end FL worker-daemon claim is made for this model.

## Extending model families

Trusted application startup code can call
`model_registry.register_trainer('my-family', factory)`, then use the existing
`model_zoo.build_trainer` entry point. The factory accepts `batch_size` and
`max_grad_norm` keywords and returns `LocalTrainer` with its model, optimizer,
data loader and loss function. No plugin is fetched or imported from chain
metadata. Registration is process-local; workers and evaluators must install
and register the same trusted implementation. Existing model names cannot be
replaced. Extensions are restricted to `FLCHAIN_DEPLOYMENT_MODE=local`.

An interface accepting a model does not prove it can be aggregated or audited.
Buffer semantics, optimizer state, stochastic operators, preprocessing, model
identity and output evidence all need validation for each workload.

## Compute market implementation and remaining stages

The subsequent native compute market adds versioned job descriptors, durable
PostgreSQL scheduling and inventory, fenced execution, OCI isolation, immutable
artifacts, signed receipts, native escrow and disputes. See
[the worker service](COMPUTE_SERVICE.md), [API](COMPUTE_API.md) and
[section-by-section design coverage](COMPUTE_DESIGN_COVERAGE.md) for the tested
scope and remaining work. Its integrated CPU fixture does not connect the local
language-model trainer below to distributed GPU training or payment verification.

The broader expansion path remains:

1. Validate the durable scheduler across independent hosts: inventory freshness,
   atomic leases, idempotent dispatch, cancellation and failure recovery.
2. Extend the isolated executor to remote dataset/storage access, workload
   adapters and distributed checkpoint compatibility.
3. One multi-GPU compute pool: torchrun/DDP rendezvous, rank failure handling and
   restart from a consistent checkpoint. Then evaluate FSDP/tensor parallelism.
4. Extend workload-specific verification beyond the deterministic fixture and
   benchmark metering, disputes and escrow settlement under distributed failure.
   Protocol changes require interface versioning and migrations; do not reuse
   FL proofs indiscriminately.
5. Expand adapters and measured workloads to vision/audio/multimodal training,
   inference and other batch computation. Benchmark across real hardware and
   network domains before describing the network as a single large cluster.

The model-zoo import closure is included in the runtime source fingerprint.
This change therefore invalidates prior source fingerprints even for existing
models; fleet declarations and calibrations must be regenerated before a
production upgrade. New extension families remain local-only.
