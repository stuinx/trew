#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: install.sh [--mirror HTTPS_URL | --offline-dir DIR] [--check] [--update] [--setup]
Install verified trew, Xray (pinned 26.12.22) and mosdns (pinned v5.3.4) for Debian 12/13 or Alpine OpenRC.
The release directory contains SHA256SUMS, trew-linux-ARCH, Xray-linux-TARGET.zip
and mosdns-linux-ARCH.zip for amd64 or arm64. A mirror serves this same layout.
--check verifies and stages the binaries without installing packages or files.
--setup launches the interactive trew Server setup wizard after installation.
HELP
}

die() { printf '%s\n' "$*" >&2; exit 1; }

default_base=https://github.com/stuinx/trew/releases/latest/download
state=/usr/local/lib/trew
base=$default_base
offline=
check=0
update=0
setup=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mirror) [ "$#" -gt 1 ] || die "Missing HTTPS mirror URL"; base=${2%/}; shift ;;
        --offline-dir) [ "$#" -gt 1 ] || die "Missing offline directory"; offline=$2; shift ;;
        --check) check=1 ;;
        --update) update=1 ;;
        --setup) setup=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown argument: $1" ;;
    esac
    shift
done

if [ "$update" = 1 ] && [ "$base" = "$default_base" ] && [ -z "$offline" ] && [ -r "$state/release-url" ]; then
    IFS= read -r base < "$state/release-url"
fi
case "$base" in https://*) ;; *) die "Release URL must use HTTPS" ;; esac
[ -z "$offline" ] || [ "$base" = "$default_base" ] || die "Choose a mirror or an offline directory"

. /etc/os-release
case "$ID:${VERSION_ID:-}" in
    debian:12|debian:13) command -v systemctl >/dev/null || die "systemd is required" ;;
    alpine:*) command -v rc-service >/dev/null || die "OpenRC is required" ;;
    *) die "Supported systems are Debian 12/13 and Alpine OpenRC" ;;
esac
case "$(uname -m)" in
    x86_64) arch=amd64; xray_arch=64 ;;
    aarch64) arch=arm64; xray_arch=arm64-v8a ;;
    *) die "Supported architectures are amd64 and arm64" ;;
esac

if [ "$check" = 0 ]; then
    [ "$(id -u)" = 0 ] || die "Run as root to install"
    if [ "$update" = 0 ]; then
        case "$ID" in
            debian)
                apt-get update
                DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                    ca-certificates curl unzip nginx libnginx-mod-stream unbound \
                    nftables iproute2 wireguard-tools
                ;;
            alpine)
                apk add --no-cache ca-certificates curl unzip nginx nginx-mod-stream \
                    unbound nftables iproute2 wireguard-tools
                ;;
        esac
    fi
fi

stage=$(mktemp -d)
pending=
cleanup() {
    if [ -n "$pending" ]; then rm -f "$pending"; fi
    rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

get() {
    if [ -n "$offline" ]; then
        cp "$offline/$1" "$stage/$1"
    else
        curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
            --location --retry 2 --max-time 180 "$base/$1" -o "$stage/$1"
    fi
}

verify() {
    get "$1"
    hash=$(awk -v file="$1" '$2 == file || $2 == "*" file { print $1 }' "$stage/SHA256SUMS")
    [ "${#hash}" = 64 ] || die "Expected one SHA-256 entry for $1"
    case "$hash" in *[!0-9a-fA-F]*) die "Invalid SHA-256 entry for $1" ;; esac
    printf '%s  %s\n' "$hash" "$stage/$1" | sha256sum -c -
}

trew_asset=trew-linux-$arch
xray_asset=Xray-linux-$xray_arch.zip
mosdns_asset=mosdns-linux-$arch.zip
get SHA256SUMS
verify "$trew_asset"
verify "$xray_asset"
verify "$mosdns_asset"
unzip -p "$stage/$xray_asset" xray > "$stage/xray"
unzip -p "$stage/$mosdns_asset" mosdns > "$stage/mosdns"
[ -s "$stage/xray" ] && [ -s "$stage/mosdns" ] || die "Release archive missing binary"
chmod 0755 "$stage/$trew_asset" "$stage/xray" "$stage/mosdns"
"$stage/$trew_asset" version
"$stage/xray" version | head -n 1
"$stage/mosdns" version
[ "$check" = 0 ] || exit 0

install -d -m 0755 /usr/local/bin "$state"
install_atomic() {
    pending=$(mktemp "$2.XXXXXX")
    install -m "$3" "$1" "$pending"
    mv -f "$pending" "$2"
    pending=
}
install_atomic "$stage/$trew_asset" /usr/local/bin/trew 0755
install_atomic "$stage/xray" /usr/local/bin/xray 0755
install_atomic "$stage/mosdns" /usr/local/bin/mosdns 0755
self_is_regular_file() {
    case "$0" in
        ""|-*|/dev/fd/*|/proc/self/fd/*|/dev/stdin) return 1 ;;
    esac
    [ -f "$0" ] && [ -r "$0" ]
}

stage_installer_copy() {
    if self_is_regular_file; then
        cp "$0" "$stage/install.sh"
        return 0
    fi
    # Process substitution (e.g. bash <(wget -qO- ...)) exposes $0 as /dev/fd/N, which cannot be
    # installed directly. Re-fetch the official install.sh from the selected release source and
    # verify it against SHA256SUMS when an entry is present.
    if awk '$2 == "install.sh" || $2 == "*install.sh" { found=1 } END { exit !found }' "$stage/SHA256SUMS"; then
        verify install.sh
    else
        get install.sh
    fi
    [ -s "$stage/install.sh" ] || die "Fetched install.sh is empty"
}

if [ "$update" = 0 ]; then
    stage_installer_copy
    install_atomic "$stage/install.sh" "$state/install.sh" 0755
    printf '%s\n' "$base" > "$stage/release-url"
    install_atomic "$stage/release-url" "$state/release-url" 0644
fi
printf '%s\n' "trew, Xray and mosdns installed. Use trew setup (first install) or trew apply to activate your configuration."

if [ "$setup" = 1 ] && [ "$update" = 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then
        exec /usr/local/bin/trew setup
    elif [ -r /dev/tty ] && [ -w /dev/tty ]; then
        exec /usr/local/bin/trew setup </dev/tty >/dev/tty
    else
        printf '%s\n' "trew installed, but no interactive terminal is available. Run 'trew setup' in an interactive terminal."
    fi
fi
