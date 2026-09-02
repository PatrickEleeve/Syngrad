#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-flchain-lowmem}"
ENV_FILE="${FLCHAIN_LOWMEM_ENV_FILE:-$ROOT_DIR/docker/compose.lowmem.env}"
MAX_TOTAL_MB="${FLCHAIN_LOWMEM_MAX_TOTAL_MB:-12288}"
HARD_TOTAL_MB=15360

usage() {
  cat <<'EOF'
Usage:
  scripts/local_multinode_lowmem.sh plan
  scripts/local_multinode_lowmem.sh config
  scripts/local_multinode_lowmem.sh up
  scripts/local_multinode_lowmem.sh up-control
  scripts/local_multinode_lowmem.sh ps
  scripts/local_multinode_lowmem.sh logs [service]
  scripts/local_multinode_lowmem.sh down [-v]

Environment:
  FLCHAIN_LOWMEM_VALIDATORS=3       # 1..4, default 3
  FLCHAIN_LOWMEM_WORKERS=2          # 0..5, default 2
  FLCHAIN_LOWMEM_MONITORING=0       # 1 adds monitor/prometheus/grafana
  FLCHAIN_LOWMEM_MAX_TOTAL_MB=12288 # script refuses budgets above this
  FLCHAIN_LOWMEM_ENV_FILE=...       # defaults to docker/compose.lowmem.env
  FLCHAIN_BUILD_FROM_SOURCE=0       # 1 opts into the developer build overlay

Default memory budget:
  3 validators * 1536 MiB + aggregator 512 MiB + 2 workers * 1024 MiB = 7168 MiB.
EOF
}

die() {
  echo "local_multinode_lowmem: $*" >&2
  exit 1
}

if [[ ! -f "$ENV_FILE" ]]; then
  die "Missing low-memory env file: $ENV_FILE"
fi

load_env_file() {
  local line key value line_no=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line_no=$((line_no + 1))
    line="${line%$'\r'}"
    [[ -z "$line" || "${line:0:1}" == "#" ]] && continue
    [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || die "$ENV_FILE:$line_no is not KEY=value syntax"
    key="${line%%=*}"
    value="${line#*=}"
    case "$value" in
      *'$('*|*'`'*|*';'*|*'&&'*|*'||'*)
        die "$ENV_FILE:$line_no contains shell metacharacters; env files are parsed as data only"
        ;;
    esac
    export "$key=$value"
  done < "$ENV_FILE"
}

load_env_file

VALIDATORS="${FLCHAIN_LOWMEM_VALIDATORS:-3}"
WORKERS="${FLCHAIN_LOWMEM_WORKERS:-2}"
MONITORING="${FLCHAIN_LOWMEM_MONITORING:-0}"
BUILD_FROM_SOURCE="${FLCHAIN_BUILD_FROM_SOURCE:-0}"

case "$BUILD_FROM_SOURCE" in
  0|1) ;;
  *) die "FLCHAIN_BUILD_FROM_SOURCE must be 0 or 1, got $BUILD_FROM_SOURCE" ;;
esac

compose_cmd=(
  docker compose
  --env-file "$ENV_FILE"
  -p "$COMPOSE_PROJECT_NAME"
  -f "$ROOT_DIR/docker/docker-compose.yml"
  -f "$ROOT_DIR/docker/docker-compose.lowmem.yml"
)

if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
  compose_cmd+=(
    -f "$ROOT_DIR/docker/docker-compose.build.yml"
  )
fi

mem_to_mib() {
  local raw
  raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  [[ "$raw" =~ ^[0-9]+(m|mb|g|gb)?$ ]] || die "invalid memory value: $1"
  case "$raw" in
    *g)
      echo $(( ${raw%g} * 1024 ))
      ;;
    *gb)
      echo $(( ${raw%gb} * 1024 ))
      ;;
    *m)
      echo "${raw%m}"
      ;;
    *mb)
      echo "${raw%mb}"
      ;;
    *)
      echo "$raw"
      ;;
  esac
}

validate_counts() {
  case "$VALIDATORS" in
    1|2|3|4) ;;
    *) echo "FLCHAIN_LOWMEM_VALIDATORS must be 1..4, got $VALIDATORS" >&2; exit 1 ;;
  esac
  case "$WORKERS" in
    0|1|2|3|4|5) ;;
    *) echo "FLCHAIN_LOWMEM_WORKERS must be 0..5, got $WORKERS" >&2; exit 1 ;;
  esac
  if [[ "$MAX_TOTAL_MB" -gt "$HARD_TOTAL_MB" ]]; then
    echo "FLCHAIN_LOWMEM_MAX_TOTAL_MB=$MAX_TOTAL_MB exceeds hard cap ${HARD_TOTAL_MB}MiB" >&2
    exit 1
  fi
}

validator_services() {
  local services=(node)
  [[ "$VALIDATORS" -ge 2 ]] && services+=(node-bob)
  [[ "$VALIDATORS" -ge 3 ]] && services+=(node-charlie)
  [[ "$VALIDATORS" -ge 4 ]] && services+=(node-dave)
  printf '%s\n' "${services[@]}"
}

worker_services() {
  local services=()
  [[ "$WORKERS" -ge 1 ]] && services+=(worker)
  [[ "$WORKERS" -ge 2 ]] && services+=(worker-1)
  [[ "$WORKERS" -ge 3 ]] && services+=(worker-2)
  [[ "$WORKERS" -ge 4 ]] && services+=(worker-3)
  [[ "$WORKERS" -ge 5 ]] && services+=(worker-4)
  printf '%s\n' "${services[@]}"
}

monitoring_services() {
  if [[ "$MONITORING" == "1" ]]; then
    printf '%s\n' monitor prometheus grafana
  fi
}

selected_services() {
  validator_services
  printf '%s\n' aggregator
  worker_services
  monitoring_services
}

control_services() {
  validator_services
  printf '%s\n' aggregator
  monitoring_services
}

budget_mib() {
  local node_mb agg_mb worker_mb monitor_mb prometheus_mb grafana_mb total
  node_mb="$(mem_to_mib "${FLCHAIN_NODE_MEM_LIMIT:-1536m}")"
  agg_mb="$(mem_to_mib "${FLCHAIN_AGGREGATOR_MEM_LIMIT:-512m}")"
  worker_mb="$(mem_to_mib "${FLCHAIN_WORKER_MEM_LIMIT:-1024m}")"
  monitor_mb="$(mem_to_mib "${FLCHAIN_MONITOR_MEM_LIMIT:-384m}")"
  prometheus_mb="$(mem_to_mib "${FLCHAIN_PROMETHEUS_MEM_LIMIT:-384m}")"
  grafana_mb="$(mem_to_mib "${FLCHAIN_GRAFANA_MEM_LIMIT:-384m}")"

  total=$(( VALIDATORS * node_mb + agg_mb + WORKERS * worker_mb ))
  if [[ "$MONITORING" == "1" ]]; then
    total=$(( total + monitor_mb + prometheus_mb + grafana_mb ))
  fi
  echo "$total"
}

print_plan() {
  local budget
  budget="$(budget_mib)"
  cat <<EOF
Project: $COMPOSE_PROJECT_NAME
Env file: $ENV_FILE
Validators: $VALIDATORS
Workers: $WORKERS
Monitoring: $MONITORING
Source build: $BUILD_FROM_SOURCE
Selected services:
$(selected_services | sed 's/^/  - /')
Container memory limit sum: ${budget} MiB
Configured refusal threshold: ${MAX_TOTAL_MB} MiB
Hard refusal threshold: ${HARD_TOTAL_MB} MiB
EOF
}

enforce_budget() {
  validate_counts
  local budget
  budget="$(budget_mib)"
  if [[ "$budget" -gt "$MAX_TOTAL_MB" ]]; then
    print_plan >&2
    echo "Refusing to start: selected services exceed the configured memory budget." >&2
    exit 1
  fi
}

run_up() {
  enforce_budget
  services=()
  while IFS= read -r service; do
    services+=("$service")
  done < <(selected_services)
  print_plan
  if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
    "${compose_cmd[@]}" up -d --build "${services[@]}"
  else
    "${compose_cmd[@]}" up -d --no-build "${services[@]}"
  fi
}

run_up_control() {
  enforce_budget
  services=()
  while IFS= read -r service; do
    services+=("$service")
  done < <(control_services)
  print_plan
  if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
    "${compose_cmd[@]}" up -d --build "${services[@]}"
  else
    "${compose_cmd[@]}" up -d --no-build "${services[@]}"
  fi
}

cmd="${1:-}"
case "$cmd" in
  plan)
    validate_counts
    print_plan
    ;;
  config)
    enforce_budget
    "${compose_cmd[@]}" config
    ;;
  up)
    run_up
    ;;
  up-control)
    run_up_control
    ;;
  ps)
    "${compose_cmd[@]}" ps
    ;;
  logs)
    shift
    "${compose_cmd[@]}" logs --tail="${FLCHAIN_LOWMEM_LOG_TAIL:-120}" "$@"
    ;;
  down)
    shift
    "${compose_cmd[@]}" down "$@"
    ;;
  ""|-h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
