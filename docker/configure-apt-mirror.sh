#!/bin/sh
set -eu

debian_mirror="${1:-https://mirrors.aliyun.com/debian}"
debian_security_mirror="${2:-https://mirrors.aliyun.com/debian-security}"

validate_mirror() {
    name="$1"
    value="$2"
    case "$value" in
        https://*)
            ;;
        *)
            echo "$name must use https://, got: $value" >&2
            exit 1
            ;;
    esac
    case "$value" in
        *"|"*|*" "*|*";"*|*"\\"*|*'`'*|*'$'*)
            echo "$name contains unsafe characters" >&2
            exit 1
            ;;
    esac
}

validate_mirror "DEBIAN_MIRROR" "$debian_mirror"
validate_mirror "DEBIAN_SECURITY_MIRROR" "$debian_security_mirror"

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
