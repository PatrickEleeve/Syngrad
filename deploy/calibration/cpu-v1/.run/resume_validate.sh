#!/usr/bin/env bash
# Resume `validate` after the local driver was lost with the previous session.
#  1. Emit validation-b on VM B now (script's own remote_emit, identical args),
#     while VM A's original detached job keeps emitting validation-a.
#  2. Wait until VM A's original job has written its exit status.
#  3. Rerun `validate`; test -s guards skip all 200 emitted shards, so it goes
#     straight to the bucket transfers and the cross-audits.
set -uo pipefail
cd /Users/patrick/FLChain
source deploy/calibration/cpu-v1/campaign.env
source scripts/gcp/fleet_calibration.sh plan >/dev/null 2>&1
set +e
stamp(){ date -u +%H:%M:%S; }
JOB_A=job-1790453096-52871-9452
( echo "[$(stamp)] emit validation-b on VM B"
  remote_emit "$VM_B" host-b validation "$(validation_rounds)" "$VALIDATION_OFFSET" "$VALIDATION_SHARDS" validation-b
  echo "[$(stamp)] EMIT_B_DONE rc=$?" ) &
PID_B=$!
echo "[$(stamp)] waiting for VM A job $JOB_A"
while :; do
  rc=$(iap_ssh "$VM_A" "$GCP_ZONE_A" "cat ~/flchain-jobs/$JOB_A.rc 2>/dev/null || echo PENDING" 2>/dev/null | tr -d '\r' | tail -n1)
  [[ "$rc" =~ ^[0-9]+$ ]] && break
  sleep 120
done
echo "[$(stamp)] EMIT_A_DONE rc=$rc"
[ "$rc" = 0 ] || { echo "VM A emit failed rc=$rc"; exit 1; }
wait $PID_B
echo "[$(stamp)] rerunning validate"
bash scripts/gcp/fleet_calibration.sh validate
echo "[$(stamp)] VALIDATE_EXIT=$?"
