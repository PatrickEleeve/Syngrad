#!/usr/bin/env bash
# Linux-only isolated Docker NAT probe. No host qdisc/firewall changes.
set -euo pipefail
: "${FLCHAIN_NETWORK_PROBE_ROOT:?absolute scratch directory required}"
: "${FLCHAIN_NETWORK_PROBE_SOURCE:?absolute checkout required}"
root="$FLCHAIN_NETWORK_PROBE_ROOT"
source="$FLCHAIN_NETWORK_PROBE_SOURCE"
image="${FLCHAIN_NETWORK_PROBE_IMAGE:-flchain-general-operator:candidate}"
prefix=flchain-wan-probe
for item in router server client; do
  if docker inspect "$prefix-$item" >/dev/null 2>&1; then exit 2; fi
done
for item in lan; do
  if docker network inspect "$prefix-$item" >/dev/null 2>&1; then exit 2; fi
done
mkdir -p "$root"
cleanup() {
  docker exec "$prefix-router" iptables -t nat -L POSTROUTING -v -n > "$root/nat-counters.txt" 2>/dev/null || true
  docker exec "$prefix-router" iptables -L FORWARD -v -n > "$root/filter-counters.txt" 2>/dev/null || true
  for item in client server router; do docker rm -f "$prefix-$item" >/dev/null 2>&1 || true; done
  for item in lan; do docker network rm "$prefix-$item" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT HUP INT TERM
# All processes also self-expire in 10 minutes if the caller disappears.
docker network create --opt com.docker.network.bridge.enable_ip_masquerade=false --subnet 10.247.0.0/16 "$prefix-lan"
docker run -d --rm --name "$prefix-router" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.send_redirects=0 alpine:3.22 sleep 600
docker exec "$prefix-router" apk add --no-cache iproute2 iptables > "$root/router-install.log" 2>&1
docker network connect --ip 10.247.211.254 "$prefix-lan" "$prefix-router"
docker exec "$prefix-router" ip addr add 10.247.212.254/16 dev eth1
for role in server client; do
  network=lan; address=10.247.212.10
  if [[ "$role" == client ]]; then network=lan; address=10.247.211.10; fi
  docker run -d --rm --name "$prefix-$role" --network "$prefix-$network" --ip "$address" --memory 2g --cpus 1 \
    --mount "type=bind,src=$root,dst=/evidence" --mount "type=bind,src=$source,dst=/source,readonly" \
    -e PYTHONPATH=/source/fl -e FLCHAIN_NETWORK_PROBE_DROP="${FLCHAIN_NETWORK_PROBE_DROP:-0}" --entrypoint sleep "$image" 600
done
net_tool() { docker run --rm --network "container:$1" --cap-add NET_ADMIN --entrypoint sh flchain-c-linux-net:20261102 -c "$2"; }
net_tool "$prefix-client" 'ip route add 10.247.212.10/32 via 10.247.211.254'
net_tool "$prefix-server" 'ip route add 10.247.211.10/32 via 10.247.212.254'
docker exec "$prefix-router" sh -ec '
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s 10.247.211.0/24 -d 10.247.212.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.247.211.0/24 -d 10.247.212.0/24 -j SNAT --to-source 10.247.212.254
tc qdisc add dev eth1 root netem delay 75ms rate 5mbit
'
docker exec "$prefix-server" python /source/experiments/network_acceptance/nat_transfer.py prepare --root /evidence
docker exec -d "$prefix-server" python /source/experiments/network_acceptance/nat_transfer.py server --root /evidence
for i in $(seq 1 30); do [[ -f "$root/ready" ]] && break; sleep 1; done
test -f "$root/ready"
docker exec -d "$prefix-client" python -m http.server 38444 --bind 0.0.0.0
sleep 1
docker exec "$prefix-client" python -c 'import socket; socket.create_connection(("127.0.0.1",38444),timeout=2).close()'
docker exec "$prefix-server" python -c 'import socket
try: socket.create_connection(("10.247.211.10",38444),timeout=3)
except TimeoutError: print("INBOUND_BLOCKED")
else: raise RuntimeError("unsolicited inbound unexpectedly accepted")' > "$root/inbound.txt"
if [[ "${FLCHAIN_NETWORK_PROBE_DROP:-0}" == 1 ]]; then
  (
    for i in $(seq 1 300); do [[ -f "$root/first-read" ]] && break; sleep .1; done
    test -f "$root/first-read"
    docker exec "$prefix-router" iptables -I FORWARD 1 -p tcp -m multiport --ports 38443 -j REJECT --reject-with tcp-reset
    touch "$root/fault-injected"
    sleep 2
    docker exec "$prefix-router" iptables -L FORWARD -v -n > "$root/fault-counters.txt"
    docker exec "$prefix-router" iptables -D FORWARD -p tcp -m multiport --ports 38443 -j REJECT --reject-with tcp-reset
  ) &
  fault_pid=$!
fi
docker exec "$prefix-client" python /source/experiments/network_acceptance/nat_transfer.py client --root /evidence
if [[ -n "${fault_pid:-}" ]]; then
  wait "$fault_pid"
  awk '$3 == "REJECT" && $1 > 0 {hit=1} END {exit !hit}' "$root/fault-counters.txt"
fi
docker exec "$prefix-router" iptables -t nat -L POSTROUTING -v -n > "$root/nat-counters.txt"
docker exec "$prefix-router" iptables -L FORWARD -v -n > "$root/filter-counters.txt"
docker exec "$prefix-router" tc -s qdisc show > "$root/qdisc.txt"
cat "$root/nat-transfer.json"
