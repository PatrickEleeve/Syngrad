# Fleet PoTT ε calibration

This runbook turns two temporary physical/cloud hosts into auditable evidence
for the chain-owned PoTT execution policy. It does **not** claim that CI,
containers on one laptop, or a locally recomputed artifact is fleet evidence.

The Compose procedure in §5 is explicitly a **single-host rehearsal only**. It
does not turn the two calibration hosts into a production cluster and makes no
Byzantine-fault, independent-finality or remote-availability claim.

## Scope and remaining assumptions

The first supported campaign is intentionally narrow:

- the exact immutable worker image used by production (currently Python 3.13,
  CPU PyTorch 2.10.0), identified by registry digest;
- one CPU architecture, fixed numerical thread settings, identical source,
  model, optimizer, dtype, batch size, clipping and quantization scale;
- `demo`, `demo-v2`, or `mnist-cnn`, using the repository's deterministic synthetic
  fixture for calibration;
- a full production-length training trajectory `k`, with only the runtime's
  three beacon-selected steps `m=3` retained and re-executed.

The image computes the runtime fingerprint from the model, Python/PyTorch
build, numerical settings and actual replay source. Production verifiers
derive the same fingerprint locally; there is no trusted
`VERIFIER_MODEL_RUNTIME_FINGERPRINT` environment variable.

CPU model/OS inventory is recorded as an evidence stratum but is not an
on-chain allowlist. This first profile therefore assumes a permissioned host
inventory using the calibrated image. The harness also refuses private
calibration data, but the runtime does not yet enforce dataset classification
at task admission. Private-data tasks and an open hardware fleet need a
separate calibrated/data-governance profile.

`CurrentDifficultyK` can move between the runtime bounds (currently 50–500)
while a task's audit policy remains immutable. A campaign directly establishes
the false-positive bound only for the `k` it ran. Before a production launch,
either keep the task at that calibrated trajectory length operationally or
run/approve a campaign design covering the intended adaptive range. The
current chain has no consensus flag that freezes adaptive difficulty, so this
is a documented launch assumption rather than a hidden claim.

Each trial currently constructs a fresh trainer before its `k`-step
trajectory. It therefore does not establish the numerical spread of later
global checkpoints or rebased model states in the long-running worker daemon.
Do not use `--attest-production-profile-scope` unless the launch lifecycle is
actually restricted to that calibrated fresh-state profile. Otherwise extend
the harness/campaign with representative checkpoint inputs first; this remains
an explicit evidence gap rather than something a hash can solve.

Max-pool windows whose top two inputs are within a few float32 ulps can pick
a different winner on hosts with different SIMD kernels. Replay enumerates
those branches and accepts the closest (ADR 0048), so ε covers rounding
spread, not branch flips.

`MNIST_DATA_DIR` is ignored by the calibration harness. Every private reveal
bundle contains the exact raw batches plus full model and optimizer states;
post-hoc redaction would invalidate replay.

## Evidence model

1. The **calibration** partition selects ε from honest cross-machine
   deviations, applies a safety margin and rounds upward into the chain's
   decimal representation.
2. The candidate freezes ε, `k`, `m`, the calibration report hashes, required
   directed environment strata, statistical targets and the complete
   held-out round range before validation begins.
3. The disjoint **validation** partition evaluates that frozen value. One
   complete round is one Bernoulli trial; correlated steps are never counted
   separately.
4. Finalization re-derives every round outcome from step observations, rejects
   duplicate/missing/unplanned rounds, and evaluates each directed environment
   stratum with a one-sided exact Clopper–Pearson bound. Bonferroni adjustment
   preserves family-wise confidence across multiple strata.
5. `scripts/check_prod_spec.py --require-calibration-provenance` independently
   re-hashes the artifacts, reconstructs every planned round set, and recomputes
   the statistical bounds before matching the five on-chain policy fields.

The production gate never permits confidence below 95% or `max_fp` above
0.1%. One zero-failure stratum first passes at **2,995 held-out rounds**. Two
directed strata each need **3,688 rounds** with zero failures because of the
Bonferroni adjustment. Any exception, non-finite value, missing step or
runtime incompatibility is `INCONCLUSIVE`; it blocks evidence and is never a
worker `FAIL` or `PASS`.

The operator must choose an ε ceiling before looking at validation results.
It comes from an adversarial sensitivity test: the largest tolerance that
still catches the minimum fabricated update the deployment intends to detect.

## 0. Prepare two temporary hosts

Build the worker image once, publish it to a private registry, and use its
immutable digest on both machines and later production verifiers. Do not build
independently on each host.

```bash
export FLCHAIN_CAL_IMAGE='registry.example/flchain-worker@sha256:REPLACE_WITH_DIGEST'
export FLCHAIN_CAL_DIR="$PWD/deploy/calibration/cpu-v1"
export FLCHAIN_CAL_HOST_ID='host-a'  # use host-b on the second physical host
export FLCHAIN_CAL_TRAIN_STEPS='50' # deployed k; see adaptive-k caveat above
export FLCHAIN_VALIDATION_ROUNDS='2995'
export FLCHAIN_VALIDATION_OFFSET='100000'

mkdir -p "$FLCHAIN_CAL_DIR"
```

Replace the registry value before running it. Keep host labels anonymous; do
not use hostname, IP, cloud instance ID or MAC address.

Use this shell function on both machines so calibration runs inside the exact
deployment image:

```bash
flchain_calibrate() {
  docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
    --user "$(id -u):10001" \
    -e OMP_NUM_THREADS=1 \
    -e MKL_NUM_THREADS=1 \
    -e OPENBLAS_NUM_THREADS=1 \
    -e FLCHAIN_CAL_IMAGE="$FLCHAIN_CAL_IMAGE" \
    -v "$FLCHAIN_CAL_DIR:$FLCHAIN_CAL_DIR" \
    --entrypoint python \
    "$FLCHAIN_CAL_IMAGE" \
    /app/scripts/calibrate_audit_epsilon.py "$@"
}
```

The examples below cover worker A → verifier B. If both machines perform both
roles in production, repeat calibration in B → A before freezing the candidate.
When the two directions have **different environment fingerprints**, they are
two directed strata: set `FLCHAIN_VALIDATION_ROUNDS=3688` and run the complete
range once in each direction. When identical hosts/images produce the same
fingerprint `(E,E)`, there is only one stratum: run the complete 2,995-round
range once, or partition that one range without overlap between A→B and B→A.
Running the same complete range in both directions is correctly rejected as
duplicate evidence.

### Automated two-host run on Google Compute Engine

`scripts/gcp/fleet_calibration.sh` runs §0–§4 on two temporary GCE VMs. By
default these are Intel `n2-standard-16` and AMD `n2d-standard-16` in
different zones: both x86_64 but different microarchitectures, so the two
directions are two directed strata at 3,688 held-out rounds each. It runs
both directions (A→B and B→A), one single-threaded shard per vCPU.

Prerequisites: a billing-enabled project with the Compute Engine, Artifact
Registry, Cloud Build and IAP APIs enabled, plus an operator `gcloud` login
that can create VMs, service accounts, firewall rules and builds.

```bash
export GCP_PROJECT=<project-id>
export FLCHAIN_REF=$(git rev-parse HEAD)   # the exact commit to be deployed
bash scripts/gcp/fleet_calibration.sh plan
bash scripts/gcp/fleet_calibration.sh image      # Cloud Build -> pinned digest
bash scripts/gcp/fleet_calibration.sh up
bash scripts/gcp/fleet_calibration.sh calibrate
EPSILON_CEILING=<pre-committed decimal> bash scripts/gcp/fleet_calibration.sh fit
bash scripts/gcp/fleet_calibration.sh validate
EPSILON_CEILING=<same> ATTEST_INDEPENDENT_VALIDATION=1 \
  ATTEST_PRODUCTION_PROFILE_SCOPE=1 bash scripts/gcp/fleet_calibration.sh finalize
bash scripts/gcp/fleet_calibration.sh fetch      # public artifacts only
bash scripts/gcp/fleet_calibration.sh down       # deletes VMs, disks and bundles
```

`DRY_RUN=1` prints every cloud command without running it. The script keeps
the evidence rules of this runbook:

- The image is built once from `FLCHAIN_REF`, and every phase uses its
  `@sha256` digest; a tag is refused. The runtime fingerprint covers the
  replay/auditor source, so calibrate the commit you deploy. Evidence from an
  earlier commit does not carry over.
- VMs have no external address, are reached only by IAP SSH, and run as a
  dedicated service account that can only pull from the campaign repository.
- Private bundles (about 8 MB per round, tens of GB for validation) move
  VM→VM through a private staging bucket, `gs://<project>-flchain-cal-<campaign>`:
  uniform bucket-level access, public access prevented, and object access
  granted on that bucket only, to the VM identity only. Transfer is TLS with
  the VM's own token. The receiver verifies every file against the sender's
  SHA-256 list, then deletes the staged objects; a failed check keeps them
  for a retry. `down` deletes the bucket with the VMs, and a 3-day lifecycle
  rule removes anything left if `down` is never run. Bundles never pass
  through or land on the operator's machine. `fetch` copies only reports, the
  candidate, the manifest and the policy. (The first design relayed bundles
  through the operator's SSH session; at validation size that is tens of GB
  through one workstation and did not survive the first real campaign.)
- `fit` refuses to run without `EPSILON_CEILING`. `finalize` never supplies
  the two attestations itself: the operator sets them only when the stated
  facts hold.
- A failed shard stops the phase. Rerun it; never drop it.
- Remote phases run detached on the VM and are polled with short SSH calls,
  because an IAP SSH session does not survive a multi-hour phase. Rerunning a
  phase skips shards and reports that already exist (they are written
  atomically), so an interrupted phase resumes instead of failing on the
  tool's refusal to overwrite.

GCE VMs in different zones are separate physical hosts, but the provider is a
single operator. The manifest records that as the campaign's host scope; it
is not evidence of independently operated production nodes (B2).

## 1. Emit and audit calibration shards

On host A:

```bash
mkdir -p "$FLCHAIN_CAL_DIR/private/calibration"

for shard in $(seq 0 19); do
  flchain_calibrate \
    --phase calibration \
    --campaign-id cpu-v1 \
    --host-id "$FLCHAIN_CAL_HOST_ID" \
    --model mnist-cnn \
    --rounds 400 \
    --steps "$FLCHAIN_CAL_TRAIN_STEPS" \
    --audited-steps 5 \
    --shard-count 20 \
    --shard-index "$shard" \
    --emit-reveals "$FLCHAIN_CAL_DIR/private/calibration/a-${shard}.json.gz"
done
```

Transfer the private bundles to the same path on host B using authenticated,
encrypted transport. The files are canonical, hashed, atomic and mode `0600`;
transport security and eventual key/volume destruction remain operator duties.

On host B:

```bash
mkdir -p "$FLCHAIN_CAL_DIR/reports/calibration"

for bundle in "$FLCHAIN_CAL_DIR"/private/calibration/*.json.gz; do
  name=$(basename "$bundle" .json.gz)
  flchain_calibrate \
    --host-id "$FLCHAIN_CAL_HOST_ID" \
    --audit-reveals "$FLCHAIN_CAL_DIR/private/calibration/$(basename "$bundle")" \
    --report-out "$FLCHAIN_CAL_DIR/reports/calibration/${name}.report.json"
done
```

Exit `0` means a determinate cross-host, runtime-compatible shard was written.
Exit `1` means same-host, runtime-mismatched or inconclusive evidence; exit `2`
means malformed input or command failure.

## 2. Freeze ε and the held-out plan

Set the ceiling from the pre-run adversarial sensitivity decision. The example
string below must be replaced with a finite decimal.

```bash
export FLCHAIN_EPSILON_CEILING='REPLACE_WITH_PRECOMMITTED_DECIMAL'

flchain_calibrate \
  --fit-calibration-reports \
    "$FLCHAIN_CAL_DIR"/reports/calibration/*.report.json \
  --epsilon-scale 6 \
  --epsilon-ceiling "$FLCHAIN_EPSILON_CEILING" \
  --confidence 0.95 \
  --max-fp 0.001 \
  --validation-rounds "$FLCHAIN_VALIDATION_ROUNDS" \
  --validation-round-offset "$FLCHAIN_VALIDATION_OFFSET" \
  --candidate-out "$FLCHAIN_CAL_DIR/epsilon-candidate.json"
```

The candidate uses `ceil(ε × 10^scale)`, records the exact environment strata,
and hashes the complete validation round range. Preserve it unchanged.

## 3. Emit and audit the held-out corpus

On host A:

```bash
mkdir -p "$FLCHAIN_CAL_DIR/private/validation"

for shard in $(seq 0 99); do
  flchain_calibrate \
    --phase validation \
    --campaign-id cpu-v1 \
    --host-id "$FLCHAIN_CAL_HOST_ID" \
    --model mnist-cnn \
    --rounds "$FLCHAIN_VALIDATION_ROUNDS" \
    --round-offset "$FLCHAIN_VALIDATION_OFFSET" \
    --steps "$FLCHAIN_CAL_TRAIN_STEPS" \
    --audited-steps 5 \
    --shard-count 100 \
    --shard-index "$shard" \
    --emit-reveals "$FLCHAIN_CAL_DIR/private/validation/a-${shard}.json.gz"
done
```

Transfer all bundles to host B. On host B:

```bash
mkdir -p "$FLCHAIN_CAL_DIR/reports/validation"

for bundle in "$FLCHAIN_CAL_DIR"/private/validation/*.json.gz; do
  name=$(basename "$bundle" .json.gz)
  flchain_calibrate \
    --host-id "$FLCHAIN_CAL_HOST_ID" \
    --candidate "$FLCHAIN_CAL_DIR/epsilon-candidate.json" \
    --confidence 0.95 \
    --max-fp 0.001 \
    --audit-reveals "$FLCHAIN_CAL_DIR/private/validation/$(basename "$bundle")" \
    --report-out "$FLCHAIN_CAL_DIR/reports/validation/${name}.report.json"
done
```

A statistically underpowered but otherwise valid shard returns `0`; only the
complete corpus is judged in finalization. Do not omit, replace or cherry-pick
an inconvenient shard. The candidate-bound round plan makes omissions and
duplicates mechanically detectable.

## 4. Finalize and produce a policy candidate

On host B:

```bash
flchain_calibrate \
  --finalize-reports \
    "$FLCHAIN_CAL_DIR"/reports/calibration/*.report.json \
    "$FLCHAIN_CAL_DIR"/reports/validation/*.report.json \
  --candidate "$FLCHAIN_CAL_DIR/epsilon-candidate.json" \
  --epsilon-scale 6 \
  --epsilon-ceiling "$FLCHAIN_EPSILON_CEILING" \
  --confidence 0.95 \
  --max-fp 0.001 \
  --min-reexecuted-steps 5 \
  --attest-independent-validation \
  --attest-production-profile-scope \
  --manifest-out "$FLCHAIN_CAL_DIR/calibration-manifest.json" \
  --policy-out "$FLCHAIN_CAL_DIR/audit-policy-candidate.json"
```

The two attestations state that the complete corpus came from distinct
physical hosts, trials are independent enough for the binomial model, and the
launch is operationally restricted to the calibrated model/data pipeline,
checkpoint lifecycle, difficulty range and permissioned host inventory.
Hashes cannot prove those physical facts or restrictions. Finalization returns
`1` when blocked and writes an explicit ineligible policy tombstone, replacing
any stale eligible output when `--overwrite` is used.

## 5. Bake and verify one raw chain spec

The checked-in production patch remains a public-testnet seed. On the release
machine, point the builder at the generated candidate and provide the public
identities exported by offline key provisioning. Release CI must never receive
validator or sudo secret URIs:

```bash
export FLCHAIN_AUDIT_POLICY_PATH="$PWD/deploy/calibration/cpu-v1/audit-policy-candidate.json"
export FLCHAIN_TESTNET_SUDO_ACCOUNT_ID='0x<32-byte sudo AccountId>'
export FLCHAIN_TESTNET_VALIDATORS_JSON='[
  {"account_id":"0x<validator AccountId>","aura_public_key":"0x<Aura public key>","grandpa_public_key":"0x<GRANDPA public key>"}
]'
# The single entry above is only for a one-laptop secure-mode rehearsal (no
# Byzantine fault tolerance). A real testnet/mainnet uses at least three
# distinct validator identities operated on independent nodes.

flchain-node build-spec --chain testnet --raw \
  > deploy/calibration/cpu-v1/testnet-raw.json

python scripts/check_prod_spec.py \
  deploy/calibration/cpu-v1/testnet-raw.json \
  --require-calibration-provenance \
  --calibration-manifest \
    deploy/calibration/cpu-v1/calibration-manifest.json \
  --epsilon-candidate \
    deploy/calibration/cpu-v1/epsilon-candidate.json \
  --audit-policy-candidate \
    deploy/calibration/cpu-v1/audit-policy-candidate.json \
  --calibration-reports \
    deploy/calibration/cpu-v1/reports/calibration/*.report.json \
    deploy/calibration/cpu-v1/reports/validation/*.report.json
```

Distribute that byte-identical raw spec to every node. Run production workers
and verifiers from the same immutable image digest and keep
`OMP_NUM_THREADS=MKL_NUM_THREADS=OPENBLAS_NUM_THREADS=1`. The verifier computes
its actual fingerprint and abstains if it differs from the chain policy.

The one-validator form above is deliberately a functional rehearsal for an
operator who owns one laptop. It exercises production startup gates, Aura,
GRANDPA, PoTT and the service wiring, but it has no Byzantine fault tolerance
or independent finality quorum and is not a real production cluster. Build the
release spec with at least three distinct validators only when those nodes and
their operators actually exist.

Before starting these production-mode rehearsal roles, build an untracked private `.env` that
contains the real chain spec, signer and TLS values plus the complete
calibrated runtime profile. At minimum, the relevant values look like this
(replace every placeholder; do not copy development keys into the file):

```dotenv
FLCHAIN_DEPLOYMENT_MODE=production
# REHEARSAL ONLY: one validator on one trusted host; no production-security claim.
COMPOSE_PROFILES=aggregator,worker,verifier,leader,operator
# On native Linux only, replace FLCHAIN_UID with `id -u` when 0600 binds need
# owner parity. Keep the image group; never copy macOS `id -g` (GID 20).
FLCHAIN_UID=10001
FLCHAIN_GID=10001
FLCHAIN_CHAIN_SPEC_HOST_PATH=/absolute/host/path/testnet-raw.json
FLCHAIN_CHAIN_SPEC=/spec/chain-raw.json
FLCHAIN_NODE_KEY_HOST_PATH=/absolute/host/path/node.key
FLCHAIN_NODE_EXTRA_ARGS=--validator --node-key-file /keys/node.key
FLCHAIN_RPC_CORS=https://trusted-operator-ui.example
CHAIN_RPC_URL=ws://node:9944
FLCHAIN_CAL_IMAGE=registry.example/flchain-worker@sha256:<64-lowercase-hex>
FLCHAIN_CALIBRATION_MANIFEST=/absolute/host/path/calibration-manifest.json
CHAIN_SIGNER_URI=<worker production SURI>
# In this one-validator rehearsal this MUST be the genesis validator account,
# active in the DPoS delegate set; separately bond it as a PoTT verifier.
VERIFIER_SIGNER_URI=<active genesis-validator/delegate SURI>
AGGREGATOR_SIGNER_URI=<bonded aggregator production SURI>
OPERATOR_SIGNER_URI=<permissionless settlement operator production SURI>
AGGREGATOR_URL=aggregator:8080
AGGREGATOR_AUTH_TOKEN=<at least 32 random characters, distributed privately>
FLCHAIN_AGGREGATOR_TLS_CERT_HOST_PATH=/absolute/host/path/aggregator.crt
FLCHAIN_AGGREGATOR_TLS_KEY_HOST_PATH=/absolute/host/path/aggregator.key
FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH=/absolute/host/path/aggregator-ca.crt
# The server certificate SAN must include the Compose DNS name `aggregator`.
FLCHAIN_PARAMS_HOST_PATH=/absolute/host/path/public-params.json
FLCHAIN_OBJECT_STORE=s3
FLCHAIN_S3_BUCKET=<private production DA bucket>
FLCHAIN_S3_ENDPOINT=https://s3-compatible-endpoint.example
FLCHAIN_S3_REGION=<region>
FLCHAIN_S3_PREFIX=flchain
FLCHAIN_S3_LABEL=s3://<operator-replica-label>
AWS_ACCESS_KEY_ID=<secret-manager supplied access key>
AWS_SECRET_ACCESS_KEY=<secret-manager supplied secret key>
# This is the aggregate-checkpoint replica, not the protocol-5 audit-reveal
# store below. The verifier must read an independently operated replica.
VERIFIER_DA_URL=https://independent-da-replica.example/flchain
# ADR 0046: the worker verifies each epoch's starting model against the chain.
FLCHAIN_GLOBAL_DA_URL=https://independent-da-replica.example/flchain
CHAIN_ALLOW_DEV_KEYS=0
FLCHAIN_ALLOW_INSECURE_GRPC=0
FLCHAIN_DP_STATE_FILE=/var/lib/flchain/dp-accountant.json
FLCHAIN_VRF_SEED_FILE=/var/lib/flchain/vrf-seed.bin
FLCHAIN_PREPARED_AUDIT_REVEAL_DIR=/var/lib/flchain/audit-reveal-envelopes
FLCHAIN_AUDIT_REVEAL_STORE=s3
FLCHAIN_AUDIT_REVEAL_S3_BUCKET=<private audit-reveal bucket>
FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER=<12-digit account id>
FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID=arn:aws:kms:<region>:<account>:key/<key-id>
FLCHAIN_AUDIT_REVEAL_S3_REGION=<region>
FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS=30
FLCHAIN_AUDIT_REVEAL_S3_PREFIX=audit-reveals
OPERATOR_AUDIT_CLEANUP_STATE=/var/lib/flchain-ops/audit-reveal-cleanup.json
FLCHAIN_POTT=1
VERIFIER_POTT=1
OPERATOR_UNATTESTED_FINALIZE=0
OPERATOR_RESOLVE_AUDITS=0
WORKER_MODEL=mnist-cnn
VERIFIER_EVAL_MODEL=mnist-cnn
LOCAL_STEPS=50
BATCH_SIZE=8
VERIFIER_EVAL_BATCH_SIZE=8
MAX_GRADIENT_NORM=10.0
OMP_NUM_THREADS=1
MKL_NUM_THREADS=1
OPENBLAS_NUM_THREADS=1
# VERIFIER_POTT_EPSILON and FLCHAIN_DEV_ALLOW_LOCAL_EPSILON must be absent.
# CHAIN_SUDO_URI is also absent: keep Root/offline governance out of workers.
```

```bash
python scripts/validate_deployment_env.py --mode production .env
python scripts/check_audit_reveal_s3.py \
  --bucket "$FLCHAIN_AUDIT_REVEAL_S3_BUCKET" \
  --expected-bucket-owner "$FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER" \
  --kms-key-id "$FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID" \
  --region "$FLCHAIN_AUDIT_REVEAL_S3_REGION" \
  --prefix "$FLCHAIN_AUDIT_REVEAL_S3_PREFIX" \
  --min-retention-days "$FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS"
```

Persist those values through your secret/config system; the env block only
shows the required names. On native Linux, keep `node.key` and the aggregator
TLS key mode `0600`, owned by the numeric `FLCHAIN_UID` used when building the
node/aggregator images; keep `FLCHAIN_GID=10001` unless the image itself is
built with a deliberately provisioned service group. Do **not** pass macOS
`id -g` (normally GID 20, `staff`) into a Linux image, and do not solve a
bind-mount permission error by making a private key world-readable. Docker
Desktop users normally keep the image UID/GID defaults. A production
orchestrator may instead mount a secret with the image UID and mode 0600. The
validator additionally enforces the rest of the
production posture described in `docs/DEPLOYMENT.md`. Enabling either worker
or verifier PoTT activates this gate even if `FLCHAIN_CAL_IMAGE` was omitted;
the manifest must be eligible, blocker-free, canonically self-hashed, and its
`runtime_profile.container_image` must exactly equal the digest in
`FLCHAIN_CAL_IMAGE`.

Production-mode roles use the protocol-5 S3 path even in this one-host
functional rehearsal. The worker persists one exact signed envelope, anchors
its digest with call 19, then conditionally creates the remote object; verifiers
read non-destructively and the janitor deletes only after its durable cleanup
queue observes terminal chain state. With COMPLIANCE Object Lock, its
version-specific delete is expected to return 403 until retention expires; the
queue defers and retries instead of adding an unversioned delete marker, which
would hide GET without erasing the retained version. Missing, malformed, wrong-digest,
authentication-invalid or parser-limit-exceeding material is `INCONCLUSIVE`
and causes abstention. Signed JSON remains subject to byte/structure/tensor
resource caps before allocation.

The combined one-host `.env` above is not evidence of principal independence.
A real deployment must inject distinct writer credentials per worker prefix,
reader credentials into verifier processes and janitor credentials into cleanup
processes, with bucket and KMS policy enforcing those roles. The checked-in
base `scripts/audit-reveal-s3-cloudformation.json` stack is deployed once per
chain/region with actual reader/janitor role names; deploy the separate
`scripts/audit-reveal-s3-writer-cloudformation.json` stack once per worker with
`WriterRoleName` and a unique worker prefix. These reference imports are
same-account/same-region only. `scripts/check_audit_reveal_s3.py` is read-only;
offline validation is not cloud, IAM, KMS, retention, availability or
multi-host evidence, and it does not certify a custom endpoint's conditional-
write/current-version/policy-key semantics. Do not substitute NFS/EFS or
identically named Docker volumes. SSE-KMS is server-side encryption and
authorized readers still receive raw records.

The calibrated-image overlay makes the digest operational rather than
documentary. On a stack using `docker/docker-compose.yml`, the two
production-secret overlays are mandatory because `worker` starts its
aggregator dependency. The aggregator gets its TLS private key and non-demo
public parameters; the worker receives only the CA certificate. Build the
node/aggregator images once, insert the exact genesis validator's Aura and
GRANDPA keys into the persistent node volume, then keep worker/verifier
digest-pinned. The two `key insert` commands prompt for the same private
validator SURI used to build this one-validator rehearsal spec; prompting
avoids putting it in shell history:

```bash
docker compose \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.node-production.yml \
  -f docker/docker-compose.spec.yml \
  -f docker/docker-compose.calibrated.yml \
  -f docker/docker-compose.aggregator-production.yml \
  -f docker/docker-compose.worker-production.yml \
  -f docker/docker-compose.leader-production.yml \
  --env-file .env build node aggregator

docker compose \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.node-production.yml \
  -f docker/docker-compose.spec.yml \
  -f docker/docker-compose.calibrated.yml \
  -f docker/docker-compose.aggregator-production.yml \
  -f docker/docker-compose.worker-production.yml \
  -f docker/docker-compose.leader-production.yml \
  --env-file .env run --rm --no-deps --entrypoint flchain-node node \
  key insert --base-path /data --chain /spec/chain-raw.json \
  --scheme sr25519 --key-type aura

docker compose \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.node-production.yml \
  -f docker/docker-compose.spec.yml \
  -f docker/docker-compose.calibrated.yml \
  -f docker/docker-compose.aggregator-production.yml \
  -f docker/docker-compose.worker-production.yml \
  -f docker/docker-compose.leader-production.yml \
  --env-file .env run --rm --no-deps --entrypoint flchain-node node \
  key insert --base-path /data --chain /spec/chain-raw.json \
  --scheme ed25519 --key-type gran

docker compose \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.node-production.yml \
  -f docker/docker-compose.spec.yml \
  -f docker/docker-compose.calibrated.yml \
  -f docker/docker-compose.aggregator-production.yml \
  -f docker/docker-compose.worker-production.yml \
  -f docker/docker-compose.leader-production.yml \
  --env-file .env \
  --profile verifier --profile leader --profile operator \
  pull --policy always worker verifier leader operator

docker compose \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.node-production.yml \
  -f docker/docker-compose.spec.yml \
  -f docker/docker-compose.calibrated.yml \
  -f docker/docker-compose.aggregator-production.yml \
  -f docker/docker-compose.worker-production.yml \
  -f docker/docker-compose.leader-production.yml \
  --env-file .env \
  --profile verifier --profile leader --profile operator \
  up -d --no-build --pull always worker verifier leader operator
```

**REHEARSAL ONLY:** this starts the processes on one trusted host, but a fresh
chain still needs explicit on-chain bootstrap before an FL round can run:
create/fund the task, register and assign the worker, bond/register the aggregator and
its endpoint, keep `VERIFIER_SIGNER_URI` in the active DPoS delegate set for
aggregation attestations, and separately bond it in the PoTT verifier registry.
The production runtime's PoTT committee size is 7/7; this one-validator
rehearsal exercises only the DPoS bootstrap fallback before the one-way verifier
pool latch closes. Verify those storage entries before declaring the rehearsal live.
Those governance/onboarding calls are intentionally not hidden inside Compose.

`scripts/gen_deployment.py` and `docker/docker-compose.host.yml` currently
generate a **devnet-only** multi-host bundle (`local` spec, dev authorities,
dev signers and plaintext local transport). Do not promote that generated
`.env` by changing only `FLCHAIN_DEPLOYMENT_MODE`, and do not combine it with
the production overlays as if that made it a release manifest. A production
multi-host bundle—including fresh authority keystores, independently signed
verifier instances, leader/operator supervision, TLS secret distribution,
per-role protocol-5 S3 credentials/policy, and bootstrap/readiness checks—is
not shipped yet. Provisioning and multi-host acceptance remain an explicit
launch blocker; use the generated bundle only for the private devnet/WAN soak
in `docs/DEPLOYMENT.md`.

Archive only reports, candidate, manifest, policy and strict-check output.
Delete reveal bundles from both hosts and destroy temporary encrypted
volumes/keys. `deploy/` is ignored by Git; never force-add raw bundles.

## What one laptop can still do

One machine can run the one-validator secure-mode rehearsal above and the
three-dev-validator functional/chaos topology. Neither establishes physical
cross-host numerical evidence or production decentralization. Rent two
temporary CPU hosts only for calibration; use three small VMs only for the
final WAN/finality/failure soak. Until that campaign, the multi-host release
bundle, adaptive-`k` scope and deployment host/data assumptions are resolved
and archived, fleet calibration remains a launch gate.


## FL13 state and rollout coverage

Runtime 52 audits five distinct steps: the original three uniform anchors plus
a three-step continuous replay window. Calibrate this exact predicate using
schema-2 reports, frozen epsilon candidates and manifests. The five correlated
openings are not five uniform independent probes. The raw-record limit remains
256 per round (batch size at most 51 for this profile).

Use a separate campaign for each state regime. `--warmup-steps N` runs honest
synthetic training before measurement; `--parameter-scale S` stresses trainable
state magnitude. `--checkpoint /private/trained.pt` restores a weights-only
PyTorch mapping with exactly `model_state_dict` and `optimizer_state_dict`.
It must match the selected model and contain only authorized public/synthetic
training state. The exact file SHA-256 is bound into the candidate and all
validation reports. Repeat the SAME options and checkpoint for calibration and
held-out emit phases, on each host; changing regimes requires a new candidate.
These knobs do not certify a late-training state range without measurements.
The fleet wrapper defaults to five audited steps; checkpoint/regime campaigns
use the direct emitter commands above with those additional options.
