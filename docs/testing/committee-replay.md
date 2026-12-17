# Five-worker committee replay

Run the **Live smoke** workflow manually with `committee_replay` selected.
It runs five additional cases. Each one starts a temporary development node,
one attester, one operator, a leader, an aggregator, and a separate process
and private vote journal for each of seven bonded replay verifiers. All
accounts belong to one host. These checks cover protocol behavior only.

For an individual case use a clean checkout, the exact node and Python
wheel from that revision, a project virtual environment with CPU Torch,
and a fresh private run directory. The node and aggregator ports must be
free. The scripts use development keys exclusively on loopback.

```bash
export FLCHAIN_NODE_BIN="$PWD/smoke-build/flchain-node"
export FLCHAIN_BUILD_FROM_SOURCE=1
export FLCHAIN_RUN_DIR="$(mktemp -d)"
export CHECKPOINT_PATH="$FLCHAIN_RUN_DIR/checkpoints"
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
trap 'bash scripts/three_daemon_smoke.sh down' EXIT
SMOKE_STRICT_POTT=1 SMOKE_STRICT_DATA=replay SMOKE_REPLAY_CASE=honest \
  bash scripts/three_daemon_smoke.sh
```

| Case | Condition | Required evidence |
|---|---|---|
| `honest` | Four sites train on one synthetic signal, a fifth on another. All use the declared learner. | A finalized MAD flag, five retained workers, seven signed votes per worker, 175 reexecuted steps, challenge expiry, five final passes, finalized checkpoint, loss and receipts. |
| `four` | All five register and exchange signed shares. The fifth exits at the share barrier. Four submit and open. | Unscored MAD, 140 reexecuted steps, four final passes, checkpoint, loss and receipts. |
| `invalid` | One local test optimizer applies a faulty post-step bias change. | Step mismatch in replay, final adverse verdict on the faulty worker, closed attempt and no checkpoint. |
| `offline` | Three bonded processes go offline before voting. | Four positive reveals per audit fall short of quorum. All five digests were anchored. No worker verdict or penalty. The evidence deadline closes the attempt. |
| `unavailable` | The readers have empty local replicas while workers publish and anchor as usual. | All seven voters explicitly abstain for each worker, five inconclusive outcomes, no worker fault, terminal timeout. |

An assignee that never registers blocks the initial key roster. This is
distinct from a dropout after all five have distributed their shares.
The four-opener test preserves the roster requirement and verifies the
fifth holder's barrier evidence before accepting four completion receipts.
It also reads a fresh ops report and requires exactly one unscored seed
fixation. A finalized replay verdict alone cannot establish that the
aggregator continued through checkpoint creation and receipt delivery.

The standard strict test still checks a clean finish. Use
`SMOKE_STRICT_DATA=diverse` for the original heterogeneous data without
this committee. A gate there stops the test. The controlled clustered
samples here are designed to exercise the gate and cannot measure its
population false-positive rate.

## Evidence and timing

The harness keeps the seed audit policy visible, requires payload roots
and transcripts, verifies reward halt, and uses normal signed calls to bond,
declare fingerprints, publish digests, vote, close and finalize. Test-only
funding is restricted to fresh development genesis. No committee member
can authorize release with a provisional judgment. Inspect the workflow
logs for the finalized trigger, the pending interval, deadlines and the
final checkpoint or abort. Retain the source revision and final block
hashes with the report. After a reveal, a poll with no pending journal
entry cannot establish that a voter missed the commit phase. A closed or
duplicate reveal response cannot establish that the signed bytes landed.
Use the finalized vote list to confirm each voter and verdict. The base
committee retires during the challenge window. A retained vote with a
valid verdict and deadline suppresses the missing-committee warning only
for that base vote. A missing challenge committee still causes abstention.
Private journals, envelopes and training records
must stay out of uploaded logs.

At a three-second block target, 200 voting blocks followed by 600
challenge blocks take about 40 minutes before the first possible
unchallenged finalization. The chain's 1,600-block evidence deadline
takes about 80 minutes. The rehearsal allows 5,400 seconds for an
explicit replay hold, keeps its development fallback outside the test
window and exercises the default 180-second Substrate worker watchdog.
The aggregator retains its ordinary 600-second abort cap if it never
observes a finalized hold. A stalled chain can exceed a finite time budget.

After uploading the vector the worker remembers the live finalized task
epoch, shard, round, attempt and leader. At the ordinary 60-second seed
timeout it reads the live authority again and queries `RoundAuditPending`
at that same finalized head. Only the original attempt in `SeedFinalized`
with an explicit true gate gets another poll interval and a watchdog
renewal. After a confirmed hold, the same live attempt in
`OpeningsVerified` with an explicit false gate can keep its upload while
waiting for the seed. The worker reads the block number at that same
finalized head. Each poll window uses the smaller of 30 seconds, one
ordinary interval and the remaining absolute budget. Another window
requires a strictly higher finalized block below the original
`phase_deadline`. A release never renews the watchdog. Before sending an
opening the worker rechecks the original authority, gate, deadline and
non-regression of the finalized height, even if the seed was the first
indication that the hold might have cleared.
The worker keeps pumping openings and audit disclosures. Its
absolute wait limit is 5,400 seconds from the start of this seed wait.
A missing read, a changed attempt or a dropped connection leaves normal
recovery in charge. A blocked RPC still has the watchdog as a backstop.
The gate alone cannot authorize an opening or mark the payload delivered.

Under the fault-free transport in the honest and four-opening cases, the
rehearsal requires one signed payload receipt per unique chunk and one
completion receipt per worker. On the earlier four-opening build, 153 seed
timeouts led to 157 signed payload receipts for four one-chunk uploads.
A [hosted honest run](https://github.com/PatrickEleeve/Syngrad/actions/runs/49909566211/job/153869864262)
at `6846e5f` completed 175 replay steps and advanced to epoch three.
Four workers logged a seed timeout and resumed. The receipt check failed
on the first worker with two receipts for one chunk. The logs do not
pin the exact phase of those timeouts.

A single 30-second grace period then proved insufficient. The
[five-worker run](https://github.com/PatrickEleeve/Syngrad/actions/runs/49934774897/job/153935464729)
and the [four-opening run](https://github.com/PatrickEleeve/Syngrad/actions/runs/49940757366/job/153942405321)
both logged release followed by timeout and duplicate payload receipts.
The elapsed time between chain phases includes more than seed delivery.
The rehearsal now reports each worker's first observed release to
accepted seed (`handoff_ms`) and the time from the aggregator's observed
release to the worker's validated seed (`after_refresh_ms`) when those
observations exist on the same host. A single hold, a validated seed and
zero seed timeouts are required for each participating worker, in addition
to the receipt checks. Virtual-clock tests cover delays of 31, 84 and 97
seconds, stalled or regressing finality, authority changes, missing reads
and a permanently missing seed. These tests do not measure WAN traffic.

Also check the aggregator's chain reader. The gRPC admission threads and
the receipt refresh thread share a mutable Substrate interface. A local
five-worker run at `f6306f6` logged four uninitialized metadata errors.
A read of block 145 eventually returned a discarded-state error. The
last audit resolved at block 970. The round timed out at block 1,018
without a checkpoint. The delay harness never saw a released verdict.
Keep this outcome separate from a worker verdict and a seed-delay test.

The aggregator now serializes complete reader calls, including metadata
initialization, query decoding and reconnects. The guard ends before the
caller updates receipt state. It cannot make an unavailable endpoint
healthy. Test both an authority read during concurrent worker admission
and a failing read followed by a successful one. A missing result still
invalidates receipt authority. Record the aggregator source digest
separately from the replay fingerprint.

The operator checks a finalized snapshot before sending an Aggregation
crank. A live phase waits until its deadline. A pending replay also wakes
the crank for rejected requests, any final failure or final passes for
the entire cohort. A provisional vote alone cannot wake it. The runtime
rechecks every transition. In a diagnostic loopback run on the spec 58
candidate, 16 no-op cranks in blocks 500–531 each consumed 201,477,138,000
units of normal reference-time weight. Replaying the same 32 heads through
the new scheduler requested zero cranks. This is a sample of charged weight,
not an elapsed-time measurement or a sustained throughput estimate.

This rehearsal uses one validator for block production and attestation.
It exercises a separate bonded seven-person PoTT committee. A second
independent fourteen-seat challenge committee, distinct operators, adverse
network conditions and calibrated production policies require separate
evidence.
