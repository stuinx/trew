#!/bin/sh
set -eu

# Isolated PVE Alpine (OpenRC) Phase 1 Server verification entrypoint.
# Run ONLY on a dedicated disposable test VM (never on production/business VMs).
#
# Optional env vars:
#   INSTALL_DEPS=1       Install bash/nginx/nginx-mod-stream/unbound/nftables/openssl/python3 via apk
#   TREW_BIN=/path/trew  Path to trew linux binary (default: /usr/local/bin/trew)
#   XRAY_BIN=/path/xray  Path to xray binary (default: /usr/local/bin/xray)
#   KEEP_WORKDIR=1       Preserve /tmp/trew-pve-verify after run for inspection

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root inside an isolated Alpine test VM" >&2
    exit 1
fi

if ! command -v rc-service >/dev/null 2>&1; then
    echo "error: OpenRC rc-service not found on this host" >&2
    exit 1
fi

if [ "${INSTALL_DEPS:-0}" = "1" ]; then
    apk add --no-cache bash nginx nginx-mod-stream unbound nftables openssl python3 ca-certificates iproute2
fi

if ! command -v bash >/dev/null 2>&1; then
    echo "error: bash is required (re-run with INSTALL_DEPS=1 or apk add bash)" >&2
    exit 1
fi

export INIT_SYSTEM="openrc"
exec bash "${SCRIPT_DIR}/verify-server-common.sh" "$@"
