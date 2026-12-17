# Signed commitment and audit measurements

The main matrix covers admission, delayed selection and **unchallenged**
audit settlement on spec 59 / FL 14. Two separate exercises cover a
contested verdict and a controlled stream of overlapping tasks.
These tests do not train a distributed expert,
establish a WAN capacity target, or settle a training reward. For the
threshold data plane and the gate between replay and aggregation, run
[the committee exercise](committee-replay.md) separately. See
[the upgrade exercise](runtime-upgrade.md) for database cutover.

## Reproduction

In **Live smoke**, enable `signed_capacity` for an optional Linux matrix.
The cases share the release binary and privacy wheel built from that
revision. Each machine runs one fresh development chain. For a local run,
use a trusted Linux release node built from the reviewed revision, the
matching privacy wheel, Python 3.11 with CPU Torch and `fl[substrate,privacy,dev]`.
Run from the repository root with no signer, sudo or client version
overrides. Use a separate process and a new output path per case.

```bash
export FLCHAIN_DEPLOYMENT_MODE=local CHAIN_ALLOW_DEV_KEYS=1
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
node=target/release/flchain-node
python -m scripts.signed_capacity --node "$node" --case handoff --workers 5 --output evidence/handoff
python -m scripts.signed_capacity --node "$node" --case scheduling --workers 320 --output evidence/queue
python -m scripts.signed_capacity --node "$node" --workers 80 --batch-size 0 --output evidence/single
python -m scripts.signed_capacity --node "$node" --workers 80 --batch-size 32 --output evidence/batch
python -m scripts.rehearse_challenge --node "$node" --output evidence/challenge
# Local process exits and recovery, separate from hosted handoff
python -m scripts.rehearse_batch_restart --node "$node" --output evidence/restart
# Longer local experiment, outside the regular smoke matrix
python -m scripts.staggered_load --node "$node" --mode both --output evidence/staggered
```

The harness has no endpoint option. It runs private development nodes,
only uses development keys and keeps the seed audit policy visible. It
binds the local implementation fingerprint at genesis. Each worker has a
separate VRF, accountant, transcript, opening and prepared update. Root
is used only to initialize development worker records. The operator uses
ordinary signed calls for assignments and finalization. Both strict flags
and the reward halt must be true. Private data stays in a temporary
directory. Each case writes an enrollment summary and public observations.
The workflow uploads only `enroll.json` and `evidence.json`.

Use one clean distribution across all runs. The fingerprint covers raw
bytes of Python sources. Line-ending conversion alone can split otherwise
compatible declarations. A fresh checkout pins these inputs to LF. Check
actual client fingerprints before starting. Changing a checkout does not
rewrite the audit policy in an existing database.

Group reports by the full `environment.profile`. Identical source hashes,
Python, Torch and intra-op settings can still yield different fingerprints.
The report records `torch_threads`, `torch_interop_threads` and
`torch_default_dtype` from the process. For example, setting
`OMP_NUM_THREADS=1` and `MKL_NUM_THREADS=1` does not pin the inter-op
pool. The harness observes those settings without changing them. A
diagnostic comparison of different profiles cannot authorize replay
across them or serve as calibration.

## What the cases establish

* **Handoff**. One worker times out and submits its own single. The same
  worker's leaf appears at the end of a five-leaf batch. Require a
  finalized duplicate dispatch and unchanged reservations, collateral and
  uniqueness bits for the other four workers. A relay posts three of the
  remaining leaves without returning a receipt to their owners. Recreate
  all five workers from private state. Recover the four finalized records,
  park the missing one, then explicitly authorize its owner to retry once.
  Match all five canonical signed digests and verify that all five local
  privacy ledgers are unchanged. The relay callback is in-process. Network
  transport, malicious relays and public-chain reorg behavior need separate
  tests.
* **Scheduling**. Start with 320 registered accounts declaring one slot
  each and no existing task. Enqueue 64 zero-budget tasks in one epoch,
  each with 16 shards. Ask for 64 attempts eight times. The bounded
  scheduler inspects eight per call. Only four tasks fit, using 320
  distinct accounts with five per shard. Check the exact rotation of the
  remaining 60 tasks, each account's reservation and the empty reward
  index and overflow flags. Request completion of the first task, crank
  again and verify all 320 positions remain occupied. Wait the actual
  1,400-block cooldown (about 70 minutes). Have a different signer
  complete the task. Require exactly 240 occupied positions and no
  changes to the three retained tasks. A final crank must admit just
  the head task, fill the 80 freed slots and leave 59 queued. Compare
  finalized rosters against the occupancy map at every checkpoint.
  Assignment alone creates no reward or penalty. Multiple accounts
  may still share a physical device.
* **Capacity**. Use 5, 80, 160 or 320 workers. Size 0 uses worker-signed
  single calls with fresh VRF proofs. Sizes 1, 5, 20 and 32 use worker-signed
  leaves and an assigned sender. The five-worker fixture accepts 0, 1 or 5.
  Batches stay inside one task and training epoch. A page of 80 with size 32
  produces 32, 32 and 16. All cohorts run the same small demo model with 50
  local steps. Hardware calibration requires its own workload. Cohorts are registered
  in groups of at most 80. Keep the same bandwidth ordering used for
  the spec 58 comparison. Check account disjointness independently of
  score. The scheduling case exercises exhaustion and slot reuse.
* Every selection requires seven signed vote commits, seven reveals, a
  close and a separate finalization after the challenge deadline. Each
  vote must have replayed every selected step. An inconclusive outcome
  fails this positive test without voting against a worker. A random
  draw of zero records zero replays and no selected latency. Never count
  it as a successful committee run.

## Reading the evidence

With three-second blocks the voting and challenge periods alone take
about 40 minutes. Allow time for enrollment, the empty first epoch,
training, delayed selection, finality, relays and real node startup.
There is no shortened deadline. A single RPC client serializes access to
a shared metadata cache. The seven identities have separate vote journals
but run in one Python process. These measurements include that bottleneck.

* Match pool hashes to locally signed bytes, finalized block bodies,
  dispatch outcomes and any development enrollment inner result. The
  signer nonce is tracked by its 32-byte public key across SS58 address
  prefixes. The experiment records transaction hash, signer, index, bytes, dispatched
  weight, block hash and chain timestamp. A failed trial exits nonzero.
* Separate enrollment, restarts and verifier declarations from measured
  stages. `inclusive_blocks` includes gaps between first and last
  inclusion. `occupied_blocks` counts only blocks with that stage. Neither
  number is a sustained service rate. `observed_upper_bound_s` includes
  time spent sending the rest of the wave and reading finalized receipts.
* Sum normal reference time over single or batch admission, digest,
  committed, revealed, close and finalize. Divide by 10^9 for charged
  milliseconds of weight. Report mandatory weight separately. It includes
  other hooks such as idle work and session rotation. On this runtime
  report the entire rotation block (every 200th height) separately when
  comparing selection windows. Neither counter is measured wall time.
  The 750 ms normal-call budget does not apply to mandatory weight.
* Reconstruct collateral in finalized event order and verify against the
  keyed stakes, named reserves, open work and committee liability counts.
  `peak_locked` is in native smallest balance units. Selected and unselected
  latency use lock-to-release chain timestamps and nearest-rank percentiles.
  A selected release must match the final verdict height. A provisional
  vote, a pool acknowledgement or a local timeout cannot release a stake.
  Completion here stops at audit closure. Issuing rewards, the full model
  checkpoint and multi-round training are outside this measurement.

## Abrupt process exits

The optional local restart trial runs the SDK in fresh Python interpreters
against two copies of one closed five-worker development chain. Each worker
exits inside its relay callback after the durable signed journal has been
checked. A different process relays four leaves. Restart those four owners
and require exact read-only recovery. The fifth must first remain parked.

* In `response-loss`, stop the fifth worker immediately after inclusion of
  its own single, before the SDK can save the result. A fresh interpreter
  must recover without submitting a second single.
* In `claim-loss`, exit after the retry marker is durable, before broadcast.
  Another restart must refuse to send. Verify the four existing records,
  relay the missing original leaf in a one-leaf batch and check recovery.
  Without a later matching commitment, the update stays parked. Preserve
  the journal and supporting state. Never clear the marker to force a send.

Each arm checks the finalized event counts and transaction hashes, all five
worker signatures, business digests, uniqueness bits, journal transitions
and unchanged accountant files. Only development identities are used.
The private trial directory is temporary. The two public JSON reports contain
no payloads, private keys or signed leaves. This covers process loss on one
host. Power loss, chain reorganization and a remote relay are separate tests.

## Receipt and challenge boundaries

A verified per-chunk or completion receipt does not establish that the
aggregation pallet would accept a selective-omission claim. See the
[version checks](../COMPAT.md). The independent challenge below concerns a
PoTT audit verdict. It exercises a different call and an independent panel.

## Independent challenge

The optional Linux matrix also runs `scripts.rehearse_challenge`. Twenty
workers submit one batch. A nonempty draw requires full initial replay.
The seven original voters retain their liabilities across the provisional
verdict. At 21 bonded identities, use one of the remaining 14 as the
challenger. The signed call must fail with `ChallengeCommitteeUnavailable`.
Check the exact transaction hash, dispatch error, retained evidence, empty
challenge queue and attempt count. A missing or unrelated rejection fails
the exercise.

Add a 22nd compatible verifier. Require 14 independent second votes with
all five selected steps replayed by each reviewer. Compare account keys
across both rosters, challenger and worker. Verify the upheld result, the
challenger's reduced named reserve, removal from the eligible fingerprint
bucket, liability and collateral cleanup and re-entry after topping up.
This fixture places the worker outside the verifier pool. A worker who
also occupied a distinct eligible seat could require 23 identities.
One operator on one host cannot establish organizational independence.

## Staggered traffic

The local `both` run creates 32 tasks with 10 workers each, verifies 320
distinct owners and forks the closed enrollment database into two private
copies. One submits ten single transactions per task and one submits one
ten-leaf batch. Both target one new task every 72 blocks. To run just one
arm, use `--mode single` or `--mode batch`. Compare the actual enrollment
hashes before calling two arms a paired trial.

The first 12 arrivals cover 864 blocks of warm-up. Record the next
1,440 blocks as a half-open interval and drain every remaining liability.
Use the timestamps at the two boundaries, the actual lock and release
heights, and the outstanding balance at each boundary. Count unselected
releases separately from final audit verdicts. Report total lock-to-release
percentiles, peak collateral, reexecuted steps and schedule lag. This is a
finite offered load of 200 updates in the measurement interval. It gives
no estimate of maximum throughput. Allow roughly three hours per arm.
The output directory contains `enroll.json` and the requested `single.json`
or `batch.json` reports. Each report records the actual admission blocks,
all seven vote journals' signed call counts, observed deadlines, terminal
blocks and the two measurement boundaries.
