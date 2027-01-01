#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: install.sh [--mirror HTTPS_URL | --offline-dir DIR] [--check] [--update] [-s | -c]
Install verified trew, Xray (pinned 26.12.22) and mosdns (pinned v5.3.4) for Debian 12/13 or Alpine OpenRC.
The release directory contains SHA256SUMS, trew-linux-ARCH, Xray-linux-TARGET.zip
and mosdns-linux-ARCH.zip for amd64 or arm64. A mirror serves this same layout.
--check verifies and stages the binaries without installing packages or files.
-s, --setup  Install and open the Server setup wizard.
-c           Install and open the Client setup wizard.
HELP
}

die() { printf '%s\n' "$*" >&2; exit 1; }

default_base="ht""tps://github.com/stuinx/trew/releases/latest/download"
bin_dir=${TREW_BIN_DIR:-/usr/local/bin}
state=${TREW_STATE_DIR:-/usr/local/lib/trew}
os_release=${TREW_OS_RELEASE:-/etc/os-release}
skip_pkg=${TREW_SKIP_PKG:-0}
base=$default_base
offline=
check=0
update=0
setup=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mirror) [ "$#" -gt 1 ] || die "Missing HTTPS mirror URL"; base=${2%/}; shift ;;
        --offline-dir) [ "$#" -gt 1 ] || die "Missing offline directory"; offline=$2; shift ;;
        --check) check=1 ;;
        --update) update=1 ;;
        -s|--setup) [ "$setup" != client ] || die "Choose either -s or -c"; setup=server ;;
        -c) [ "$setup" != server ] || die "Choose either -s or -c"; setup=client ;;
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

. "$os_release"
case "$ID:${VERSION_ID:-}" in
    debian:12|debian:13) command -v systemctl >/dev/null || die "systemd is required" ;;
    alpine:*) command -v rc-service >/dev/null || die "OpenRC is required" ;;
    *) die "Supported systems are Debian 12/13 and Alpine OpenRC" ;;
esac
arch_raw=${TREW_ARCH_OVERRIDE:-$(uname -m)}
case "$arch_raw" in
    x86_64) arch=amd64; xray_arch=64 ;;
    aarch64|arm64) arch=arm64; xray_arch=arm64-v8a ;;
    *) die "Supported architectures are amd64 and arm64" ;;
esac

if [ "$check" = 0 ]; then
    if [ "${TREW_ALLOW_NONROOT:-0}" != 1 ]; then
        [ "$(id -u)" = 0 ] || die "Run as root to install"
    fi
    if [ "$update" = 0 ] && [ "$skip_pkg" = 0 ]; then
        set -- ca-certificates curl unzip nftables iproute2 wireguard-tools
        case "$ID" in
            debian)
                apt-get update
                if [ "$setup" != client ]; then set -- "$@" nginx libnginx-mod-stream unbound; fi
                DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
                ;;
            alpine)
                if [ "$setup" != client ]; then set -- "$@" nginx nginx-mod-stream unbound; fi
                apk add --no-cache "$@"
                ;;
        esac
    fi
fi

stage=$(mktemp -d)
pending=
cleanup() {
    if [ -n "$pending" ]; then rm -f "$pending"; fi
    if [ -n "$stage" ] && [ -d "$stage" ]; then rm -rf "$stage"; fi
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
    # Process substitution (/dev/fd/N) cannot be copied reliably after execution begins.
    # Require a SHA256SUMS-verified install.sh from the selected release source BEFORE
    # touching any installed binary; never accept an unverified re-fetch.
    verify install.sh
    [ -s "$stage/install.sh" ] || die "Verified install.sh is empty"
}

trew_asset=trew-linux-$arch
xray_asset=Xray-linux-$xray_arch.zip
mosdns_asset=mosdns-linux-$arch.zip
get SHA256SUMS
verify "$trew_asset"
verify "$xray_asset"
verify "$mosdns_asset"
if [ "$update" = 0 ]; then
    stage_installer_copy
fi
unzip -p "$stage/$xray_asset" xray > "$stage/xray"
unzip -p "$stage/$mosdns_asset" mosdns > "$stage/mosdns"
[ -s "$stage/xray" ] && [ -s "$stage/mosdns" ] || die "Release archive missing binary"
chmod 0755 "$stage/$trew_asset" "$stage/xray" "$stage/mosdns"
"$stage/$trew_asset" version
"$stage/xray" version | head -n 1
"$stage/mosdns" version
[ "$check" = 0 ] || exit 0

install -d -m 0755 "$bin_dir" "$state"
install_atomic() {
    pending=$(mktemp "$2.XXXXXX")
    install -m "$3" "$1" "$pending"
    mv -f "$pending" "$2"
    pending=
}
install_atomic "$stage/$trew_asset" "$bin_dir/trew" 0755
install_atomic "$stage/xray" "$bin_dir/xray" 0755
install_atomic "$stage/mosdns" "$bin_dir/mosdns" 0755
if [ "$update" = 0 ]; then
    install_atomic "$stage/install.sh" "$state/install.sh" 0755
    printf '%s\n' "$base" > "$stage/release-url"
    install_atomic "$stage/release-url" "$state/release-url" 0644
fi
# Clean staging directory eagerly before launching interactive setup; never use exec
# so EXIT cleanup still runs on any exit path.
cleanup
stage=
printf '%s\n' "trew, Xray and mosdns installed."
if [ -z "$setup" ] && [ "$update" = 0 ]; then
    printf '%s\n' "Server setup: trew setup | Client setup: trew setup --role client"
fi

if [ -n "$setup" ] && [ "$update" = 0 ]; then
    set -- setup
    if [ "$setup" = client ]; then set -- "$@" --role client; fi
    if [ -t 0 ] && [ -t 1 ]; then
        "$bin_dir/trew" "$@"
    elif ( : </dev/tty >/dev/tty ) 2>/dev/null; then
        "$bin_dir/trew" "$@" </dev/tty >/dev/tty
    else
        printf '%s\n' "trew installed, but no interactive terminal is available. Run 'trew $*' in an interactive terminal."
    fi
fi
