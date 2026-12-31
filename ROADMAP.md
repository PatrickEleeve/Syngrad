# Syngrad roadmap

Syngrad aims to make it practical for people to train and improve models with
GPUs they already own. Start with one workstation. A few independent operators
should be able to pool spare capacity, run a useful job and inspect the result
without handing one operator control of everyone's machines.

A personal GPU might be free only overnight. A small lab might have fast links
between four GPUs but a slow uplink to another lab. We want both to contribute
on their own terms. An operator should be able to set limits on memory, time
and bandwidth, see what a job will disclose, and leave without losing work
that other participants can still use.

## Where things stand

[Version 0.5.0](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.5.0)
is a **no-reward release for experiments and rehearsals**. Use synthetic data
and keep real funds off the network. The [candidate configuration](chain/specs/production-genesis-patch.json)
halts rewards and disables compute settlement. Separately, the seed audit
policy cannot form an audit committee. There is no standing public network
operated as part of this release. See the [changelog](CHANGELOG.md) and
[compatibility notes](docs/COMPAT.md) for runtime 54 and FL protocol 13.

| Evidence | What it covers | What remains open |
| --- | --- | --- |
| [Local demo](README.md#quick-start) | CPU training and sampled replay, including fabricated work, altered records and verifier failure. | Independent replication on other machines. A verifier failure leaves the result inconclusive. |
| [Single host, two RTX 3090s](docs/evidence/dual-gpu-2026-11-12/README.md) | All 20 functional checks passed on small GPT-2 and Llama workloads with DDP and FSDP in FP32. | Mixed precision, larger workloads and comparisons across GPU families. |
| [Two-host recovery](docs/evidence/vast-gpu-disconnect-2026-11-17/acceptance.json) | After a 91-second link interruption, both ranks resumed from step 25 and finished step 50 on a development setup running runtime 51. | Repeat on current builds and measure recovery under household network conditions and host loss. |
| [Cross-platform diagnostics](docs/RESEARCH_REPRODUCIBILITY.md) | An exploratory x86-64 Linux and ARM64 macOS comparison measured 80 replay observations in 16 rounds. | Qualifying each supported hardware profile requires its own held-out evidence. |

These results describe specific runs. The [network acceptance matrix](docs/WAN_NETWORK_ACCEPTANCE.md)
distinguishes connectivity, successful recovery and eligibility for settlement.

## Next experiments

The first useful comparison is a job that fits on one personal GPU. Run it
locally, then offer the same work to a second machine. Count the cost of
moving data, waiting, recovering and checking results. Publish the cases
where staying local is faster or cheaper.

| Question | What to compare |
| --- | --- |
| When does another machine help? | Vary memory, link speed, latency and availability. Compare time to the same validation quality, GPU-hours and bytes transferred against a local run and a tightly connected cluster. |
| Which work should stay together? | Try frequent synchronization within a cluster and less frequent exchanges across sites. Compare [training modes](docs/FEDERATED_MODES.md) under the same workload and compute budget. Keep experimental modes outside production settlement. |
| Can a contributor stop and return? | Test planned pauses, dropped connections and permanent departures separately. Measure work lost, time to resume, duplicate work and the effect on other participants. |
| What does verification cost each participant? | Compare replay time, storage, transfer volume, false rejections and inconclusive outcomes across hardware. Record what workers disclose and to whom. [Sampled audits](docs/PRIVACY.md) can expose selected raw records even with secure aggregation. |

Start with a reproducible workload and publish its configuration, hardware,
network conditions, seeds and measurements. Label simulated limits separately
from real links. Let the results guide which training methods, scheduling
policies and network designs to pursue.

## Release milestones

These are evidence requirements for expanding support. Research can proceed
in parallel. Version ranges describe the intended sequence, not deadlines.

### v0.5.x · Make the release easy to reproduce

- [ ] Verify clean installs on Linux, macOS and Windows. Record which binaries,
  wheels and public GHCR images were tested, their checksums and any source
  builds required. Track [distribution follow-up](docs/OPEN_SOURCE_AUDIT.md)
  separately from publication of the tag.
- [ ] Collect independent demo runs, shared test vectors and audit reports
  through the [contributor workflow](CONTRIBUTING.md).

### v0.6.x · Establish which configurations others can trust

- [ ] Run [B4 calibration](docs/FLEET_CALIBRATION.md) on immutable builds for
  each proposed CPU or GPU profile. The current two-direction plan requires
  3,688 held-out rounds in each direction (7,376 total) with exact confidence
  bounds. Replace the seed policy only with qualifying evidence and check
  provenance with `scripts/check_prod_spec.py --require-calibration-provenance`.
- [ ] Resolve the [remaining review items](docs/OPEN_ISSUES_2026-11-12.md)
  on availability receipts, minimum robust cohort size, measured database
  and pallet weights, and correspondence between Rust and Lean.
- [ ] Publish an independent reproduction package and a technical report tied
  to a tagged release. Commission an independent security and cryptography audit of
  Substrate pallets, PoTT replay, secure aggregation and OCI worker isolation.
  Publish the results and track remediation.

### v0.7 and beyond · Operate across independent sites

- [ ] Run a sustained testnet with independently operated validators, bootnodes
  and verifier committees. Publish uptime, recovery drills and incident reports.
- [ ] Rehearse and complete the [governance transition](docs/RELEASE.md) from
  bootstrap Sudo to the council and emergency multisig.
- [ ] Extend [general compute](docs/GENERAL_COMPUTE.md) beyond registered
  workloads as each CPU or GPU job type gains a clear execution, recovery and verification
  procedure. A successful training replay says nothing about an unrelated job.
- [ ] Reconsider the [reward halt](docs/adr/0088-onchain-reward-kill-switch.md)
  only after calibration provenance, independent audit remediation and
  sustained multi-operator testing all pass. Enabling rewards remains a
  separate governance decision.
