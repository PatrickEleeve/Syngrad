#!/usr/bin/env bash
# Gate-then-resume for `validate` after the local driver was lost.
# Both emit jobs already run DETACHED on the VMs:
#   VM A: job-1790453096-52871-9452 (validation-a, original validate run)
#   VM B: job-1790482964-36643-17418 (validation-b, started via remote_emit)
# Rerun `validate` ONLY when, on BOTH VMs, private/validation-<x> holds 100
# *.json.gz and `docker ps` is empty. Rerunning earlier would launch a second
# emit batch that races the live one for the same unfinished shards (4 vCPUs
# contended, and the later writer fails on the tool's refuse-to-overwrite).
set -uo pipefail
cd /Users/patrick/FLChain
source deploy/calibration/cpu-v1/campaign.env
source scripts/gcp/fleet_calibration.sh plan >/dev/null 2>&1
set +e
stamp(){ date -u +%H:%M:%S; }
want=$VALIDATION_SHARDS
job_of(){ case $1 in a) echo job-1790453096-52871-9452;; b) echo job-1790482964-36643-17418;; esac; }  # bash 3.2: no assoc arrays
while :; do
  ready=0
  for x in a b; do
    vm=$VM_A; z=$GCP_ZONE_A; [ $x = b ] && { vm=$VM_B; z=$GCP_ZONE_B; }
    s=$(iap_ssh "$vm" "$z" "echo \$(sudo ls $REMOTE_DIR/private/validation-$x 2>/dev/null | grep -c 'json.gz\$') \$(docker ps -q | wc -l) \$(cat ~/flchain-jobs/$(job_of $x).rc 2>/dev/null || echo PENDING)" 2>/dev/null | tr -d '\r' | tail -n1)
    read -r n c rc <<<"$s"
    echo "[$(stamp)] vm_$x shards=${n:-?}/$want containers=${c:-?} job_rc=${rc:-?}"
    if [ "${n:-0}" = "$want" ] && [ "${c:-1}" = 0 ]; then ready=$((ready+1))
    elif [ "${c:-1}" = 0 ] && [[ "${rc:-}" =~ ^[0-9]+$ ]]; then
      echo "[$(stamp)] GATE_FAIL vm_$x: no containers, job rc=$rc, only ${n}/$want shards"; exit 1
    fi
  done
  [ $ready = 2 ] && break
  sleep 300
done
echo "[$(stamp)] GATE_OK: both VMs ${want}/${want} shards, docker ps empty -> rerunning validate"
bash scripts/gcp/fleet_calibration.sh validate
echo "[$(stamp)] VALIDATE_EXIT=$?"
