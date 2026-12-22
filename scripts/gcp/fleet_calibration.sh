#!/usr/bin/env bash
# Two-host PoTT ε calibration campaign on Google Compute Engine.
#
# Automates docs/FLEET_CALIBRATION.md §0–§4 on two temporary VMs of DIFFERENT
# CPU microarchitectures (default Intel n2 vs AMD n2d, both x86_64), in both
# worker→verifier directions. It does not change what counts as evidence:
# every phase still runs the repository's calibrate_audit_epsilon.py inside one
# immutable image digest, and finalization still refuses anything incomplete.
#
#   plan      print the campaign plan and a rough cost/time estimate
#   image     build the worker image for FLCHAIN_REF with Cloud Build, pin digest
#   up        create the two VMs (no external IP; IAP SSH; Private Google Access)
#   calibrate emit + cross-audit the calibration partition, both directions
#   fit       freeze ε into epsilon-candidate.json (needs EPSILON_CEILING)
#   validate  emit + cross-audit the frozen held-out partition, both directions
#   finalize  manifest + audit-policy candidate (needs the two attestations)
#   fetch     copy PUBLIC artifacts (reports/candidate/manifest/policy) locally
#   probe     quick bit-identity check: a few rounds emitted on each host and
#             replayed on the other; prints the largest deviation (0.0 = the two
#             CPU families compute bit-identically)
#   down      delete both VMs; their disks, and every private bundle, go with them
#   all       plan → image → up → calibrate → fit → validate → finalize → fetch
#
# DRY_RUN=1 prints every cloud command instead of running it.
#
# Private reveal bundles hold raw (synthetic-fixture) batches and full model
# states, about 8 MB per round (tens of GB for validation). They move VM→VM
# through a private, campaign-scoped Cloud Storage bucket over TLS that only
# the VM identity can use. They never touch the operator's machine, are
# deleted from the bucket as soon as the receiving VM has verified their
# SHA-256, and are destroyed with the VMs and the bucket by `down`; a 3-day
# lifecycle rule removes anything left behind if `down` is never run.
#
# Remote phases run for hours, longer than an IAP SSH session survives. Every
# remote command is therefore started detached on the VM and polled with short
# SSH calls; a dropped poll is retried. Rerunning a phase skips shards and
# reports that already exist (the tool writes them atomically and refuses to
# overwrite), so a phase interrupted on the operator's side resumes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

: "${GCP_PROJECT:=}"
: "${GCP_REGION:=us-central1}"
: "${GCP_ZONE_A:=${GCP_REGION}-a}"
: "${GCP_ZONE_B:=${GCP_REGION}-b}"
: "${GCP_NETWORK:=default}"
: "${GCP_SUBNET:=default}"
: "${MACHINE_A:=n2-standard-16}"
: "${MACHINE_B:=n2d-standard-16}"
# Optional explicit CPU model/platform pins for the two hosts (e.g.
# "Intel Cascade Lake" vs "Intel Ice Lake"). When unset on the same GCE
# machine family, plan warns because different zones may serve different
# cpu_model values (causing calibrate_audit_epsilon.py to form 2 strata).
: "${CPU_MODEL_A:=}"
: "${CPU_MODEL_B:=}"
: "${AR_REPO:=flchain}"
# Cloud Build worker pool machine type. Empty = the default pool; new projects
# often have no quota for the larger types (FAILED_PRECONDITION). The build
# machine affects only build speed, never the image content.
: "${BUILD_MACHINE_TYPE:=}"
# The classic builder does not set TARGETARCH, which Dockerfile.worker needs to
# pick the torch wheel. Both calibration hosts are x86_64.
: "${BUILD_TARGETARCH:=amd64}"
: "${CAMPAIGN_ID:=cpu-v1}"
: "${FLCHAIN_REF:=}"
: "${FLCHAIN_CAL_IMAGE:=}"
: "${CAL_MODEL:=mnist-cnn}"
: "${CAL_STEPS:=50}"
: "${CAL_AUDITED_STEPS:=5}"
: "${CAL_ROUNDS:=400}"
: "${CAL_SHARDS:=20}"
: "${VALIDATION_ROUNDS:=}"
: "${VALIDATION_OFFSET:=100000}"
: "${VALIDATION_SHARDS:=100}"
: "${EPSILON_SCALE:=6}"
: "${EPSILON_CEILING:=}"
: "${CONFIDENCE:=0.95}"
: "${MAX_FP:=0.001}"
: "${ATTEST_INDEPENDENT_VALIDATION:=0}"
: "${ATTEST_PRODUCTION_PROFILE_SCOPE:=0}"
: "${POLL_SECONDS:=30}"
# PORTABLE_NUMERICS=1 puts every container on the portable kernel path
# (runtime_profile.PORTABLE_NUMERICS_ENV): same values on both hosts, all of
# them recorded in the runtime fingerprint.
: "${PORTABLE_NUMERICS:=0}"
: "${PROBE_ROUNDS:=40}"
: "${PROBE_OFFSET:=900000}"
: "${TRANSFER_PARALLELISM:=8}"
# Each host keeps its own private bundles and the other host's. PoTT v3
# bundles also carry each audited step's successor optimizer state, so a
# full two-direction validation corpus no longer fits in 100 GB.
: "${BOOT_DISK_GB:=200}"
: "${DRY_RUN:=0}"
: "${STATE_DIR:=$REPO_ROOT/deploy/calibration/$CAMPAIGN_ID}"

VM_SA_NAME="flchain-cal-vm"
VM_A="flchain-cal-${CAMPAIGN_ID}-a"
VM_B="flchain-cal-${CAMPAIGN_ID}-b"
REMOTE_DIR="/home/flchain-cal/${CAMPAIGN_ID}"
IAP_RANGE="35.235.240.0/20"
# The only files `fetch` copies off the VMs. private/ is never among them.
PUBLIC_ARTIFACTS=(reports epsilon-candidate.json calibration-manifest.json audit-policy-candidate.json)

die() { echo "fleet_calibration: $*" >&2; exit 2; }

validate_identifier() {
  local label="$1" value="$2" pattern="$3"
  [[ "$value" =~ $pattern ]] || die "invalid $label: $value"
}

validate_config() {
  validate_identifier "CAMPAIGN_ID" "$CAMPAIGN_ID" '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'
  validate_identifier "GCP_REGION" "$GCP_REGION" '^[a-z][a-z0-9-]{1,30}$'
  validate_identifier "GCP_ZONE_A" "$GCP_ZONE_A" '^[a-z][a-z0-9-]{1,34}$'
  validate_identifier "GCP_ZONE_B" "$GCP_ZONE_B" '^[a-z][a-z0-9-]{1,34}$'
  validate_identifier "AR_REPO" "$AR_REPO" '^[a-z0-9][a-z0-9._-]{0,62}$'
  validate_identifier "CAL_MODEL" "$CAL_MODEL" '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
  validate_identifier "BUILD_TARGETARCH" "$BUILD_TARGETARCH" '^(amd64|arm64)$'
  if [[ -n "$BUILD_MACHINE_TYPE" ]]; then
    validate_identifier "BUILD_MACHINE_TYPE" "$BUILD_MACHINE_TYPE" '^[A-Z0-9_]{2,40}$'
  fi
  if [[ -n "$FLCHAIN_REF" ]]; then
    validate_identifier "FLCHAIN_REF" "$FLCHAIN_REF" '^[A-Za-z0-9._/-]{1,128}$'
  fi
}

validate_config

run() {
  if [[ "$DRY_RUN" == "1" ]]; then
    printf '+'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

require_project() {
  [[ -n "$GCP_PROJECT" ]] || die "set GCP_PROJECT"
  validate_identifier "GCP_PROJECT" "$GCP_PROJECT" '^[a-z][a-z0-9-]{4,28}[a-z0-9]$'
}

# Distinct CPU models (or distinct machine families when cpu_model is unset)
# give distinct runtime environments, hence two directed strata, each needing
# the Bonferroni-adjusted 3,688 held-out rounds. Identical CPU models collapse
# to one stratum at 2,995 rounds (§ Evidence model).
same_stratum() {
  if [[ -n "$CPU_MODEL_A" || -n "$CPU_MODEL_B" ]]; then
    [[ -n "$CPU_MODEL_A" && -n "$CPU_MODEL_B" && "$CPU_MODEL_A" == "$CPU_MODEL_B" ]]
    return
  fi
  [[ "${MACHINE_A%%-*}" == "${MACHINE_B%%-*}" ]]
}

validation_rounds() {
  if [[ -n "$VALIDATION_ROUNDS" ]]; then
    echo "$VALIDATION_ROUNDS"
  elif same_stratum; then
    echo 2995
  else
    echo 3688
  fi
}

image_ref() {
  if [[ -n "$FLCHAIN_CAL_IMAGE" ]]; then
    echo "$FLCHAIN_CAL_IMAGE"
  elif [[ -f "$STATE_DIR/image-digest" ]]; then
    cat "$STATE_DIR/image-digest"
  else
    die "no image: run 'image' first or set FLCHAIN_CAL_IMAGE to a registry@sha256 digest"
  fi
}

check_digest() {
  local ref
  ref="$(image_ref)"
  [[ "$ref" =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]] \
    || die "calibration image must be pinned by digest, got: $ref"
}

iap_ssh() {
  local vm="$1" zone="$2"; shift 2
  gcloud compute ssh "$vm" --project "$GCP_PROJECT" --zone "$zone" \
    --tunnel-through-iap --quiet --command "$*"
}

# Run a shell command on a VM without holding a connection open for its whole
# duration. The command is shipped base64-encoded (no re-quoting), started
# detached, and polled until it writes its exit status.
ssh_vm() {
  local vm="$1" zone="$2"; shift 2
  local cmd="$*"
  if [[ "$DRY_RUN" == "1" ]]; then
    run gcloud compute ssh "$vm" --project "$GCP_PROJECT" --zone "$zone" \
      --tunnel-through-iap --quiet --command "$cmd"
    return
  fi
  local job dir='$HOME/flchain-jobs' b64 rc="" misses=0
  job="job-$(date +%s)-$$-$RANDOM"
  b64="$(printf '%s' "$cmd" | base64 | tr -d '\n')"
  echo "+ [$vm] $job started detached (log: ~/flchain-jobs/$job.log)"
  iap_ssh "$vm" "$zone" "mkdir -p $dir && echo $b64 | base64 -d > $dir/$job.sh && \
    (setsid nohup bash -c 'bash $dir/$job.sh > $dir/$job.log 2>&1; \
      echo \$? > $dir/$job.rc.tmp && mv $dir/$job.rc.tmp $dir/$job.rc' \
      </dev/null >/dev/null 2>&1 &)" \
    || die "$vm: could not start $job"
  while :; do
    sleep "$POLL_SECONDS"
    if rc="$(iap_ssh "$vm" "$zone" "cat $dir/$job.rc 2>/dev/null || echo PENDING" 2>/dev/null)"; then
      misses=0
      rc="$(printf '%s' "$rc" | tr -d '\r' | tail -n 1)"
      [[ "$rc" == PENDING ]] || break
    else
      misses=$((misses + 1))
      (( misses < 10 )) \
        || die "$vm: lost contact while polling $job; it may still be running (~/flchain-jobs/$job.log)"
    fi
  done
  iap_ssh "$vm" "$zone" "tail -n 200 $dir/$job.log" || true
  [[ "$rc" =~ ^[0-9]+$ ]] || die "$vm: $job wrote an unreadable status: $rc"
  (( rc == 0 )) || die "$vm: $job failed with status $rc"
}

# docker -e flags for the numeric profile; empty unless PORTABLE_NUMERICS=1.
numeric_env() {
  [[ "$PORTABLE_NUMERICS" == "1" ]] || return 0
  printf '%s' "-e FLCHAIN_PORTABLE_NUMERICS=1 -e ATEN_CPU_CAPABILITY=avx2 -e MKL_CBWR=AVX2,STRICT -e MKL_ENABLE_INSTRUCTIONS=AVX2"
}

zone_of() { [[ "$1" == "$VM_A" ]] && echo "$GCP_ZONE_A" || echo "$GCP_ZONE_B"; }

# Remote helper: one shard per vCPU, each single-threaded as the profile requires.
remote_calibrate() {
  local vm="$1"; shift
  local image q_remote q_image q_region
  image="$(image_ref)"
  q_remote="$(printf '%q' "$REMOTE_DIR")"
  q_image="$(printf '%q' "$image")"
  q_region="$(printf '%q' "$GCP_REGION")"
  ssh_vm "$vm" "$(zone_of "$vm")" \
    "sudo mkdir -p $q_remote && sudo chown -R 10001:10001 $q_remote && \
     docker-credential-gcr configure-docker --registries=${q_region}-docker.pkg.dev >/dev/null 2>&1; \
     docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
       --user 10001:10001 \
       -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 -e OPENBLAS_NUM_THREADS=1 \
       -e FLCHAIN_CAL_IMAGE=$q_image \
       $(numeric_env) \
       -v $q_remote:$q_remote --entrypoint python $q_image \
       /app/scripts/calibrate_audit_epsilon.py $*"
}

# Run shards 0..N-1 of one emit phase concurrently (xargs -P nproc).
# Shard indices are passed as positional $1 (never interpolated via -I{}).
remote_emit() {
  local vm="$1" host_id="$2" phase="$3" rounds="$4" offset="$5" shards="$6" out="$7"
  validate_identifier "host_id" "$host_id" '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
  validate_identifier "phase" "$phase" '^[a-z0-9_-]{1,32}$'
  validate_identifier "out" "$out" '^[A-Za-z0-9._-]{1,64}$'
  local image q_remote q_image q_region q_host q_phase q_campaign q_model q_out
  image="$(image_ref)"
  q_remote="$(printf '%q' "$REMOTE_DIR")"
  q_image="$(printf '%q' "$image")"
  q_region="$(printf '%q' "$GCP_REGION")"
  q_host="$(printf '%q' "$host_id")"
  q_phase="$(printf '%q' "$phase")"
  q_campaign="$(printf '%q' "$CAMPAIGN_ID")"
  q_model="$(printf '%q' "$CAL_MODEL")"
  q_out="$(printf '%q' "$out")"
  ssh_vm "$vm" "$(zone_of "$vm")" \
    "sudo mkdir -p $q_remote/private/$q_out && sudo chown -R 10001:10001 $q_remote && \
     docker-credential-gcr configure-docker --registries=${q_region}-docker.pkg.dev >/dev/null 2>&1; \
     seq 0 $((shards - 1)) | xargs -P \$(nproc) -n 1 sh -c '\
       shard=\"\$1\"; \
       test -s $q_remote/private/$q_out/${q_host}-\"\$shard\".json.gz || exec \
       docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
         --user 10001:10001 \
         -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 -e OPENBLAS_NUM_THREADS=1 \
         -e FLCHAIN_CAL_IMAGE=$q_image \
         $(numeric_env) \
         -v $q_remote:$q_remote --entrypoint python $q_image \
         /app/scripts/calibrate_audit_epsilon.py \
           --phase $q_phase --campaign-id $q_campaign --host-id $q_host \
           --model $q_model --rounds $rounds --round-offset $offset \
           --steps $CAL_STEPS --audited-steps $CAL_AUDITED_STEPS \
           --shard-count $shards --shard-index \"\$shard\" \
           --emit-reveals $q_remote/private/$q_out/${q_host}-\"\$shard\".json.gz' _"
}

# Audit every bundle in a directory concurrently; extra args bind the candidate.
# Bundle paths are NUL-delimited and passed as positional $1 (never via -I{}).
remote_audit() {
  local vm="$1" host_id="$2" in="$3" out="$4"; shift 4
  validate_identifier "host_id" "$host_id" '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
  validate_identifier "in" "$in" '^[A-Za-z0-9._-]{1,64}$'
  validate_identifier "out" "$out" '^[A-Za-z0-9._-]{1,64}$'
  local image q_remote q_image q_region q_host q_in q_out
  image="$(image_ref)"
  q_remote="$(printf '%q' "$REMOTE_DIR")"
  q_image="$(printf '%q' "$image")"
  q_region="$(printf '%q' "$GCP_REGION")"
  q_host="$(printf '%q' "$host_id")"
  q_in="$(printf '%q' "$in")"
  q_out="$(printf '%q' "$out")"
  ssh_vm "$vm" "$(zone_of "$vm")" \
    "sudo mkdir -p $q_remote/reports/$q_out && sudo chown -R 10001:10001 $q_remote && \
     docker-credential-gcr configure-docker --registries=${q_region}-docker.pkg.dev >/dev/null 2>&1; \
     sudo find $q_remote/private/$q_in -maxdepth 1 -name '*.json.gz' -print0 | sort -z \
     | xargs -0 -P \$(nproc) -n 1 sh -c '\
       bundle=\"\$1\"; \
       name=\$(basename -- \"\$bundle\" .json.gz); \
       test -s $q_remote/reports/$q_out/\"\$name\".report.json || exec \
       docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
         --user 10001:10001 \
         -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 -e OPENBLAS_NUM_THREADS=1 \
         -e FLCHAIN_CAL_IMAGE=$q_image \
         $(numeric_env) \
         -v $q_remote:$q_remote --entrypoint python $q_image \
         /app/scripts/calibrate_audit_epsilon.py --host-id $q_host $* \
           --audit-reveals \"\$bundle\" \
           --report-out $q_remote/reports/$q_out/\"\$name\".report.json' _"
}

bucket() { echo "gs://${GCP_PROJECT}-flchain-cal-${CAMPAIGN_ID}"; }

# Private staging bucket for bundle transfer. Access is granted on this bucket
# only, to the VM identity only; nothing project-wide.
ensure_bucket() {
  local b sa="${VM_SA_NAME}@${GCP_PROJECT}.iam.gserviceaccount.com" lifecycle
  b="$(bucket)"
  lifecycle="$(mktemp "${TMPDIR:-/tmp}/flchain-cal-lifecycle.XXXXXX")"
  echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":3}}]}' >"$lifecycle"
  if [[ "$DRY_RUN" == "1" ]] || ! gcloud storage buckets describe "$b" --project "$GCP_PROJECT" >/dev/null 2>&1; then
    run gcloud storage buckets create "$b" --project "$GCP_PROJECT" --location "$GCP_REGION" \
      --uniform-bucket-level-access --public-access-prevention --lifecycle-file "$lifecycle"
  fi
  run gcloud storage buckets update "$b" --project "$GCP_PROJECT" --lifecycle-file "$lifecycle"
  rm -f "$lifecycle"
  run gcloud storage buckets add-iam-policy-binding "$b" --project "$GCP_PROJECT" \
    --member "serviceAccount:${sa}" --role roles/storage.objectAdmin
}

# Remote side of transfer(). COS has curl but no gcloud, so these talk to the
# Cloud Storage JSON API with the VM identity's metadata token, fetched per
# file so a multi-hour transfer outlives the one-hour token.
GCS_REMOTE_LIB="$(cat <<'EOF'
set -euo pipefail
API=https://storage.googleapis.com
tok() {
  curl -sSf -H 'Metadata-Flavor: Google' \
    http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token \
    | sed -E 's/.*"access_token":"([^"]+)".*/\1/'
}
put() {
  sudo curl -sSf --retry 5 -X POST -H "Authorization: Bearer $(tok)" \
    -H 'Content-Type: application/octet-stream' -T "$DIR/$1" \
    "$API/upload/storage/v1/b/$BUCKET/o?uploadType=media&name=$ENC_PREFIX$1" >/dev/null
}
get() {
  sudo curl -sSf --retry 5 -H "Authorization: Bearer $(tok)" -o "$DIR/$1" \
    "$API/storage/v1/b/$BUCKET/o/$ENC_PREFIX$1?alt=media"
}
del() {
  curl -sSf --retry 5 -X DELETE -H "Authorization: Bearer $(tok)" \
    "$API/storage/v1/b/$BUCKET/o/$ENC_PREFIX$1" >/dev/null
}
export -f tok put get del
export API BUCKET DIR ENC_PREFIX
EOF
)"

GCS_UPLOAD="$(cat <<'EOF'
sudo sh -c 'cd "$1" && sha256sum -- *.json.gz' _ "$DIR" > /tmp/flchain-SHA256SUMS
n=$(wc -l < /tmp/flchain-SHA256SUMS)
[ "$n" -gt 0 ] || { echo "no bundles in $DIR" >&2; exit 1; }
sudo cp /tmp/flchain-SHA256SUMS "$DIR/SHA256SUMS"
awk '{print $2}' /tmp/flchain-SHA256SUMS | xargs -P "$PAR" -n 1 bash -c 'put "$1"' _
put SHA256SUMS
echo "uploaded $n bundles"
EOF
)"

GCS_DOWNLOAD="$(cat <<'EOF'
sudo mkdir -p "$DIR"
get SHA256SUMS
awk '{print $2}' "$DIR/SHA256SUMS" | xargs -P "$PAR" -n 1 bash -c 'get "$1"' _
sudo sh -c 'cd "$1" && sha256sum --quiet -c SHA256SUMS && chmod 0600 ./*.json.gz' _ "$DIR"
awk '{print $2}' "$DIR/SHA256SUMS" | xargs -P "$PAR" -n 1 bash -c 'del "$1"' _
del SHA256SUMS
sudo touch "$DIR/.transferred"
sudo chown -R 10001:10001 "$ROOT"
echo "verified $(wc -l < "$DIR/SHA256SUMS") bundles; staging objects deleted"
EOF
)"

# Move a private bundle directory VM→VM through the staging bucket. The
# receiver checks every file against the sender's SHA-256 list, then deletes
# the staged objects. A directory already verified on the receiver is skipped.
transfer() {
  local src="$1" dst="$2" path="$3"
  local b vars
  b="$(bucket)"
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "+ transfer $src:$REMOTE_DIR/$path -> $b/$path/ -> $dst:$REMOTE_DIR/$path (sha256-verified, then deleted)"
    return
  fi
  if [[ "$(iap_ssh "$dst" "$(zone_of "$dst")" \
      "sudo test -f $REMOTE_DIR/$path/.transferred && echo yes || echo no" | tr -d '\r' | tail -n 1)" == yes ]]; then
    echo "+ transfer $path: already verified on $dst, skipping"
    return
  fi
  vars="$(printf 'BUCKET=%q\nDIR=%q\nROOT=%q\nENC_PREFIX=%q\nPAR=%q' \
    "${b#gs://}" "$REMOTE_DIR/$path" "$REMOTE_DIR" "${path//\//%2F}%2F" "$TRANSFER_PARALLELISM")"
  ssh_vm "$src" "$(zone_of "$src")" "$vars"$'\n'"$GCS_REMOTE_LIB"$'\n'"$GCS_UPLOAD"
  ssh_vm "$dst" "$(zone_of "$dst")" "$vars"$'\n'"$GCS_REMOTE_LIB"$'\n'"$GCS_DOWNLOAD"
}

# Stream a small directory or file VM→VM through two IAP SSH legs (reports and
# the candidate only; private bundles use transfer()).
relay() {
  local src="$1" dst="$2" path="$3"
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "+ relay $src:$REMOTE_DIR/$path -> $dst:$REMOTE_DIR/$path (tar over IAP ssh)"
    return
  fi
  gcloud compute ssh "$src" --project "$GCP_PROJECT" --zone "$(zone_of "$src")" \
      --tunnel-through-iap --quiet \
      --command "sudo tar -C $REMOTE_DIR -cf - $path" \
    | gcloud compute ssh "$dst" --project "$GCP_PROJECT" --zone "$(zone_of "$dst")" \
      --tunnel-through-iap --quiet \
      --command "sudo mkdir -p $REMOTE_DIR && sudo tar -C $REMOTE_DIR -xf - && sudo chown -R 10001:10001 $REMOTE_DIR"
}

# Shards run one per vCPU; the smaller host bounds the pace. Read from the
# machine-type suffix (n2-standard-16 -> 16).
vcpus() {
  local a="${MACHINE_A##*-}" b="${MACHINE_B##*-}"
  [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || { echo 16; return; }
  echo $(( a < b ? a : b ))
}

cmd_plan() {
  local vrounds directions=2 strata_desc strata_warn=""
  vrounds="$(validation_rounds)"
  if [[ -n "$CPU_MODEL_A" || -n "$CPU_MODEL_B" ]]; then
    if same_stratum; then
      strata_desc="1 (same cpu_model: $CPU_MODEL_A)"
    else
      strata_desc="2 directed (different cpu_model: ${CPU_MODEL_A:-<unset>} vs ${CPU_MODEL_B:-<unset>}; Bonferroni)"
    fi
  elif same_stratum; then
    strata_desc="1 (same machine family)"
    strata_warn="warning         same machine family (${MACHINE_A%%-*}) without CPU_MODEL_A/CPU_MODEL_B pins; GCE zones may serve different cpu_model platforms (2 strata / 3688 rounds needed if cpu_model differs)"
  else
    strata_desc="2 directed (different machine families; Bonferroni)"
  fi
  cat <<EOF
campaign        $CAMPAIGN_ID  (project=${GCP_PROJECT:-<unset>}, region=$GCP_REGION)
host a          $VM_A  $MACHINE_A  $GCP_ZONE_A${CPU_MODEL_A:+  cpu_model=$CPU_MODEL_A}
host b          $VM_B  $MACHINE_B  $GCP_ZONE_B${CPU_MODEL_B:+  cpu_model=$CPU_MODEL_B}
disk            ${BOOT_DISK_GB} GB boot disk per host
image           ${FLCHAIN_CAL_IMAGE:-build from ${FLCHAIN_REF:-<FLCHAIN_REF unset>} via Cloud Build}
profile         model=$CAL_MODEL k=$CAL_STEPS m=$CAL_AUDITED_STEPS
calibration     $CAL_ROUNDS rounds x $directions directions ($CAL_SHARDS shards each)
validation      $vrounds rounds x $directions directions, offset $VALIDATION_OFFSET ($VALIDATION_SHARDS shards each)
strata          $strata_desc
gate            confidence=$CONFIDENCE max_fp=$MAX_FP epsilon_scale=$EPSILON_SCALE ceiling=${EPSILON_CEILING:-<unset: required by fit>}
estimate        ~$(( (CAL_ROUNDS + vrounds) * directions )) emitted rounds; at ~10 CPU-s/round on
                $(vcpus) vCPUs per host that is roughly $(( (CAL_ROUNDS + vrounds) * 10 / $(vcpus) / 60 + 1 )) min of emit per direction,
                plus audit and transfer. Check current GCE pricing for your region.
EOF
  if [[ -n "$strata_warn" ]]; then
    echo "$strata_warn"
  fi
}

cmd_image() {
  require_project
  if [[ -n "$FLCHAIN_CAL_IMAGE" ]]; then
    check_digest
    echo "using pinned image $FLCHAIN_CAL_IMAGE; not rebuilding"
    return
  fi
  [[ -n "$FLCHAIN_REF" ]] || die "set FLCHAIN_REF to the exact commit being deployed"
  local tag="${GCP_REGION}-docker.pkg.dev/${GCP_PROJECT}/${AR_REPO}/flchain-worker:cal-${FLCHAIN_REF:0:12}"
  mkdir -p "$STATE_DIR"
  run gcloud artifacts repositories describe "$AR_REPO" --project "$GCP_PROJECT" \
      --location "$GCP_REGION" >/dev/null 2>&1 \
    || run gcloud artifacts repositories create "$AR_REPO" --project "$GCP_PROJECT" \
      --location "$GCP_REGION" --repository-format docker
  local src
  src="$(mktemp -d "${TMPDIR:-/tmp}/flchain-cal.XXXXXX")"
  run git -C "$REPO_ROOT" archive --format=tar.gz -o "$src/src.tar.gz" "$FLCHAIN_REF"
  local build_options=""
  if [[ -n "$BUILD_MACHINE_TYPE" ]]; then
    build_options=$'options:\n  machineType: '"$BUILD_MACHINE_TYPE"
  fi
  cat >"$src/cloudbuild.yaml" <<EOF
steps:
- name: gcr.io/cloud-builders/docker
  entrypoint: bash
  args: ['-c', 'mkdir ctx && tar -xzf src.tar.gz -C ctx && docker build ctx -f ctx/docker/Dockerfile.worker --build-arg TARGETARCH=$BUILD_TARGETARCH --build-arg DEBIAN_MIRROR=https://deb.debian.org/debian --build-arg DEBIAN_SECURITY_MIRROR=https://deb.debian.org/debian-security -t $tag && docker push $tag']
${build_options}
timeout: 7200s
EOF
  run gcloud builds submit "$src" --project "$GCP_PROJECT" --region "$GCP_REGION" \
    --config "$src/cloudbuild.yaml"
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "+ resolve digest of $tag -> $STATE_DIR/image-digest"
    return
  fi
  local digest
  digest="$(gcloud artifacts docker images describe "$tag" --project "$GCP_PROJECT" \
    --format='value(image_summary.digest)')"
  echo "${tag%%:*}@${digest}" >"$STATE_DIR/image-digest"
  echo "pinned $(cat "$STATE_DIR/image-digest")"
}

cmd_up() {
  require_project
  check_digest
  run gcloud compute networks subnets update "$GCP_SUBNET" --project "$GCP_PROJECT" \
    --region "$GCP_REGION" --enable-private-ip-google-access
  run gcloud compute firewall-rules describe flchain-cal-iap-ssh --project "$GCP_PROJECT" >/dev/null 2>&1 \
    || run gcloud compute firewall-rules create flchain-cal-iap-ssh --project "$GCP_PROJECT" \
      --network "$GCP_NETWORK" --direction INGRESS --allow tcp:22 \
      --source-ranges "$IAP_RANGE" --target-tags flchain-cal
  # Dedicated identity that can only pull from the campaign repository. The
  # default compute account usually holds project Editor, which a VM holding
  # raw training batches must not have.
  local sa="${VM_SA_NAME}@${GCP_PROJECT}.iam.gserviceaccount.com"
  run gcloud iam service-accounts describe "$sa" --project "$GCP_PROJECT" >/dev/null 2>&1 \
    || run gcloud iam service-accounts create "$VM_SA_NAME" --project "$GCP_PROJECT" \
      --display-name "FLChain calibration VM (image pull only)"
  run gcloud artifacts repositories add-iam-policy-binding "$AR_REPO" \
    --project "$GCP_PROJECT" --location "$GCP_REGION" \
    --member "serviceAccount:${sa}" --role roles/artifactregistry.reader
  local vm zone machine
  for vm in "$VM_A" "$VM_B"; do
    zone="$(zone_of "$vm")"
    [[ "$vm" == "$VM_A" ]] && machine="$MACHINE_A" || machine="$MACHINE_B"
    run gcloud compute instances create "$vm" --project "$GCP_PROJECT" --zone "$zone" \
      --machine-type "$machine" --image-family cos-stable --image-project cos-cloud \
      --boot-disk-size "${BOOT_DISK_GB}GB" --no-address --tags flchain-cal \
      --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
      --service-account "$sa" --scopes https://www.googleapis.com/auth/cloud-platform \
      --labels "flchain-campaign=${CAMPAIGN_ID}"
  done
}

# Run two remote phases, one per host, at the same time. The hosts are
# independent until the transfer, so running them one after the other only
# doubles the wall time (validation emit is ~11 h per host). Each phase is
# detached and polled on its own; both must succeed. DRY_RUN stays sequential
# so the printed plan is deterministic.
on_both_hosts() {
  local first="$1" second="$2"
  if [[ "$DRY_RUN" == "1" ]]; then
    eval "$first"
    eval "$second"
    return
  fi
  local a b status=0
  ( eval "$first" ) & a=$!
  ( eval "$second" ) & b=$!
  wait "$a" || status=1
  wait "$b" || status=1
  (( status == 0 )) || die "a per-host phase failed; rerun it (completed shards are skipped)"
}

cmd_calibrate() {
  require_project
  check_digest
  # Direction A→B, then B→A. Same round range in each: the two directions are
  # distinct (emit, audit) environment strata.
  on_both_hosts \
    'remote_emit "$VM_A" host-a calibration "$CAL_ROUNDS" 0 "$CAL_SHARDS" calibration-a' \
    'remote_emit "$VM_B" host-b calibration "$CAL_ROUNDS" 0 "$CAL_SHARDS" calibration-b'
  ensure_bucket
  transfer "$VM_A" "$VM_B" private/calibration-a
  transfer "$VM_B" "$VM_A" private/calibration-b
  on_both_hosts \
    'remote_audit "$VM_B" host-b calibration-a calibration' \
    'remote_audit "$VM_A" host-a calibration-b calibration'
  relay "$VM_A" "$VM_B" reports/calibration
}

cmd_fit() {
  require_project
  check_digest
  [[ -n "$EPSILON_CEILING" ]] \
    || die "set EPSILON_CEILING to the pre-committed adversarial ceiling BEFORE fitting"
  remote_calibrate "$VM_B" \
    --fit-calibration-reports "$REMOTE_DIR/reports/calibration/*.report.json" \
    --epsilon-scale "$EPSILON_SCALE" --epsilon-ceiling "$EPSILON_CEILING" \
    --confidence "$CONFIDENCE" --max-fp "$MAX_FP" \
    --validation-rounds "$(validation_rounds)" \
    --validation-round-offset "$VALIDATION_OFFSET" \
    --candidate-out "$REMOTE_DIR/epsilon-candidate.json"
  relay "$VM_B" "$VM_A" epsilon-candidate.json
}

cmd_validate() {
  require_project
  check_digest
  local vrounds
  vrounds="$(validation_rounds)"
  on_both_hosts \
    'remote_emit "$VM_A" host-a validation "$vrounds" "$VALIDATION_OFFSET" "$VALIDATION_SHARDS" validation-a' \
    'remote_emit "$VM_B" host-b validation "$vrounds" "$VALIDATION_OFFSET" "$VALIDATION_SHARDS" validation-b'
  ensure_bucket
  transfer "$VM_A" "$VM_B" private/validation-a
  transfer "$VM_B" "$VM_A" private/validation-b
  local bind="--candidate $REMOTE_DIR/epsilon-candidate.json --confidence $CONFIDENCE --max-fp $MAX_FP"
  on_both_hosts \
    'remote_audit "$VM_B" host-b validation-a validation $bind' \
    'remote_audit "$VM_A" host-a validation-b validation $bind'
  relay "$VM_A" "$VM_B" reports/validation
}

cmd_finalize() {
  require_project
  check_digest
  [[ -n "$EPSILON_CEILING" ]] || die "set EPSILON_CEILING (same value used by fit)"
  # These are the operator's physical/operational attestations; the script
  # never supplies them on its own.
  local attest=()
  [[ "$ATTEST_INDEPENDENT_VALIDATION" == "1" ]] && attest+=(--attest-independent-validation)
  [[ "$ATTEST_PRODUCTION_PROFILE_SCOPE" == "1" ]] && attest+=(--attest-production-profile-scope)
  remote_calibrate "$VM_B" \
    --finalize-reports "$REMOTE_DIR/reports/calibration/*.report.json" \
      "$REMOTE_DIR/reports/validation/*.report.json" \
    --candidate "$REMOTE_DIR/epsilon-candidate.json" \
    --epsilon-scale "$EPSILON_SCALE" --epsilon-ceiling "$EPSILON_CEILING" \
    --confidence "$CONFIDENCE" --max-fp "$MAX_FP" \
    --min-reexecuted-steps "$CAL_AUDITED_STEPS" "${attest[@]}" \
    --manifest-out "$REMOTE_DIR/calibration-manifest.json" \
    --policy-out "$REMOTE_DIR/audit-policy-candidate.json"
}

cmd_fetch() {
  require_project
  mkdir -p "$STATE_DIR"
  # Public artifacts only. private/ never leaves the VMs.
  if [[ "$DRY_RUN" == "1" ]]; then
    local IFS=,
    echo "+ fetch $VM_B:$REMOTE_DIR/{${PUBLIC_ARTIFACTS[*]}} -> $STATE_DIR"
    return
  fi
  gcloud compute ssh "$VM_B" --project "$GCP_PROJECT" --zone "$GCP_ZONE_B" \
      --tunnel-through-iap --quiet \
      --command "sudo tar -C $REMOTE_DIR -cf - ${PUBLIC_ARTIFACTS[*]}" \
    | tar -C "$STATE_DIR" -xf -
  echo "public artifacts in $STATE_DIR"
}

# Summarise the probe reports on host B: every step's replay deviation.
PROBE_SUMMARY_PY="$(cat <<'EOF'
import glob, json, sys
devs, incompatible, inconclusive = [], 0, 0
for path in sorted(glob.glob(sys.argv[1] + "/*.report.json")):
    report = json.load(open(path))
    incompatible += not report.get("runtime_compatible")
    for obs in report["step_observations"]:
        if obs["status"] == "measured":
            devs.append(obs["deviation"])
        else:
            inconclusive += 1
nonzero = [d for d in devs if d != 0.0]
print(f"probe: {len(devs)} replayed steps, {len(nonzero)} nonzero, "
      f"max deviation {max(devs, default=float('nan')):.3e}, "
      f"{inconclusive} inconclusive, {incompatible} runtime-incompatible reports")
print("BIT-IDENTICAL" if devs and not nonzero and not inconclusive and not incompatible
      else "NOT bit-identical")
EOF
)"

# Quick evidence for or against a numeric profile before a full campaign:
# PROBE_ROUNDS rounds per host, replayed on the other host, same image and
# numeric profile. Uses round indices far from calibration and validation.
cmd_probe() {
  require_project
  check_digest
  on_both_hosts \
    'remote_emit "$VM_A" host-a calibration "$PROBE_ROUNDS" "$PROBE_OFFSET" "$(vcpus)" probe-a' \
    'remote_emit "$VM_B" host-b calibration "$PROBE_ROUNDS" "$PROBE_OFFSET" "$(vcpus)" probe-b'
  ensure_bucket
  transfer "$VM_A" "$VM_B" private/probe-a
  transfer "$VM_B" "$VM_A" private/probe-b
  on_both_hosts \
    'remote_audit "$VM_B" host-b probe-a probe' \
    'remote_audit "$VM_A" host-a probe-b probe'
  relay "$VM_A" "$VM_B" reports/probe
  local image b64
  image="$(image_ref)"
  b64="$(printf '%s' "$PROBE_SUMMARY_PY" | base64 | tr -d '\n')"
  ssh_vm "$VM_B" "$(zone_of "$VM_B")" \
    "echo $b64 | base64 -d | sudo tee $REMOTE_DIR/probe_summary.py >/dev/null && \
     docker run --rm --read-only --user 10001:10001 -v $REMOTE_DIR:$REMOTE_DIR \
       --entrypoint python $image $REMOTE_DIR/probe_summary.py $REMOTE_DIR/reports/probe"
}

cmd_down() {
  require_project
  run gcloud compute instances delete "$VM_A" --project "$GCP_PROJECT" --zone "$GCP_ZONE_A" --quiet --delete-disks=all
  run gcloud compute instances delete "$VM_B" --project "$GCP_PROJECT" --zone "$GCP_ZONE_B" --quiet --delete-disks=all
  # The staging bucket and anything still in it (normally empty).
  run gcloud storage rm --recursive "$(bucket)" --project "$GCP_PROJECT" \
    || echo "fleet_calibration: bucket $(bucket) already gone"
}

main() {
  local cmd="${1:-plan}"
  case "$cmd" in
    plan) cmd_plan ;;
    image) cmd_image ;;
    up) cmd_up ;;
    calibrate) cmd_calibrate ;;
    fit) cmd_fit ;;
    validate) cmd_validate ;;
    finalize) cmd_finalize ;;
    fetch) cmd_fetch ;;
    probe) cmd_probe ;;
    down) cmd_down ;;
    all)
      cmd_plan; cmd_image; cmd_up; cmd_calibrate; cmd_fit
      cmd_validate; cmd_finalize; cmd_fetch ;;
    *) die "unknown command '$cmd' (plan|image|up|calibrate|fit|validate|finalize|fetch|probe|down|all)" ;;
  esac
}

main "$@"
