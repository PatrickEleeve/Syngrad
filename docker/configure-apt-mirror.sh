#!/bin/sh
set -eu

debian_mirror="${1:-http://mirrors.aliyun.com/debian}"
debian_security_mirror="${2:-http://mirrors.aliyun.com/debian-security}"

for target in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do
    [ -f "$target" ] || continue
    sed -i \
        -e "s|http://deb.debian.org/debian|${debian_mirror}|g" \
        -e "s|https://deb.debian.org/debian|${debian_mirror}|g" \
        -e "s|http://security.debian.org/debian-security|${debian_security_mirror}|g" \
        -e "s|https://security.debian.org/debian-security|${debian_security_mirror}|g" \
        "$target"
done

apt-get update -o Acquire::Retries=3
