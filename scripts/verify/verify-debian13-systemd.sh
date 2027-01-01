#!/usr/bin/env bash
set -euo pipefail

# Isolated PVE Debian 13 (systemd) Phase 1 Server verification entrypoint.
# Run ONLY on a dedicated disposable test VM (never on production/business VMs).
#
# Optional env vars:
#   INSTALL_DEPS=1       Install nginx/libnginx-mod-stream/unbound/nftables/openssl/python3 via apt-get
#   TREW_BIN=/path/trew  Path to trew linux binary (default: /usr/local/bin/trew)
#   XRAY_BIN=/path/xray  Path to xray binary (default: /usr/local/bin/xray)
#   KEEP_WORKDIR=1       Preserve /tmp/trew-pve-verify after run for inspection

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: run as root inside an isolated Debian 13 test VM" >&2
    exit 1
fi

if [[ ! -d /run/systemd/system ]]; then
    echo "error: systemd is not active on this host (/run/systemd/system missing)" >&2
    exit 1
fi

if [[ "${INSTALL_DEPS:-0}" == "1" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq nginx libnginx-mod-stream unbound nftables openssl python3 ca-certificates iproute2
fi

export INIT_SYSTEM="systemd"
exec bash "${SCRIPT_DIR}/verify-server-common.sh" "$@"
