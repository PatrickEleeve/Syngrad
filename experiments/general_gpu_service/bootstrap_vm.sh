#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[ "$(id -u)" = 0 ]
case "$(systemd-detect-virt)" in kvm|qemu) ;; *) echo 'Full VM required; refusing nested container deployment'; exit 43;; esac
mkdir -p /srv/flchain
nvidia-smi --query-gpu=uuid,name,driver_version,memory.total --format=csv,noheader > /srv/flchain/gpu.csv
apt-get update
apt-get install -y --no-install-recommends docker.io wireguard-tools iperf3 curl ca-certificates gnupg2
if ! command -v nvidia-ctk >/dev/null; then
 curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey -o /srv/flchain/nvidia-toolkit.gpg
 gpg --dearmor --yes -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg /srv/flchain/nvidia-toolkit.gpg
 curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list -o /srv/flchain/nvidia-toolkit.list
 sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' /srv/flchain/nvidia-toolkit.list > /etc/apt/sources.list.d/nvidia-container-toolkit.list
 apt-get update
 apt-get install -y nvidia-container-toolkit
fi
nvidia-ctk runtime configure --runtime=docker
systemctl restart docker
umask 077
wg genkey > /srv/flchain/wireguard.key
wg pubkey < /srv/flchain/wireguard.key > /srv/flchain/wireguard.pub
systemctl is-active docker
cat /srv/flchain/gpu.csv
cat /srv/flchain/wireguard.pub
