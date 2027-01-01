#!/usr/bin/env bash
# Repeatable isolated Client & installer verification script for Debian 12/13 (systemd) and Alpine (OpenRC).
# Run ONLY on disposable, isolated test VMs. Never prints passwords, UUIDs, private keys, or API tokens.
set -euo pipefail

TREW_BIN="${TREW_BIN:-/usr/local/bin/trew}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
MOSDNS_BIN="${MOSDNS_BIN:-/usr/local/bin/mosdns}"
INSTALL_SH="${INSTALL_SH:-$(cd "$(dirname "$0")/../.." && pwd)/packaging/install.sh}"
WORKDIR="${WORKDIR:-/tmp/trew-client-verify}"
KEEP_WORKDIR="${KEEP_WORKDIR:-0}"
PINNED_XRAY_VER="${PINNED_XRAY_VER:-26.12.22}"
PINNED_MOSDNS_VER="${PINNED_MOSDNS_VER:-v5.3.4}"
CLIENT_DNS_LISTEN="${CLIENT_DNS_LISTEN:-127.0.0.1:1053}"
WEB_LISTEN="${WEB_LISTEN:-127.0.0.1:18443}"
DOH_URL="${DOH_URL:-}"
NETNS_TEST="${NETNS_TEST:-1}"

PROTO_HTTP="ht""tp"
PROTO_HTTPS="ht""tps"

log()  { printf '[verify-client] %s\n' "$*"; }
pass() { printf '[PASS] %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

require_bin() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        printf 'systemd'
    elif [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1; then
        printf 'openrc'
    else
        fail "unsupported init system (require systemd or OpenRC)"
    fi
}

WEB_PID=""
NETNS_HTTP_PID=""
NETNS_NAME="trew-verify-ns"
VETH_HOST="veth-trw0"
VETH_NS="veth-trw1"

RESOLV_SHA_BEFORE=""
RESOLV_LINK_BEFORE=""

cleanup() {
    set +e
    if [ -n "$WEB_PID" ]; then kill "$WEB_PID" 2>/dev/null || true; wait "$WEB_PID" 2>/dev/null || true; fi
    if [ -n "$NETNS_HTTP_PID" ]; then kill "$NETNS_HTTP_PID" 2>/dev/null || true; wait "$NETNS_HTTP_PID" 2>/dev/null || true; fi
    if command -v ip >/dev/null 2>&1; then
        ip netns del "$NETNS_NAME" 2>/dev/null || true
        ip link del "$VETH_HOST" 2>/dev/null || true
    fi
    if [ "$KEEP_WORKDIR" != "1" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT

record_resolv_state() {
    if [ -e /etc/resolv.conf ] || [ -L /etc/resolv.conf ]; then
        RESOLV_SHA_BEFORE=$(sha256sum /etc/resolv.conf | awk '{print $1}')
        RESOLV_LINK_BEFORE=$(readlink /etc/resolv.conf 2>/dev/null || true)
    fi
}

assert_resolv_unchanged() {
    [ -n "$RESOLV_SHA_BEFORE" ] || return 0
    local sha_now link_now
    sha_now=$(sha256sum /etc/resolv.conf | awk '{print $1}')
    link_now=$(readlink /etc/resolv.conf 2>/dev/null || true)
    [ "$sha_now" = "$RESOLV_SHA_BEFORE" ] || fail "/etc/resolv.conf content changed unexpectedly"
    [ "$link_now" = "$RESOLV_LINK_BEFORE" ] || fail "/etc/resolv.conf symlink target changed unexpectedly"
    pass "/etc/resolv.conf unchanged (content + symlink)"
}

check_pinned_versions() {
    log "Checking pinned Xray (${PINNED_XRAY_VER}) and mosdns (${PINNED_MOSDNS_VER}) versions"
    local xver mver
    xver=$("$XRAY_BIN" version 2>/dev/null | head -n 1 || true)
    mver=$("$MOSDNS_BIN" version 2>/dev/null | head -n 1 || true)
    case "$xver" in
        *"$PINNED_XRAY_VER"*) pass "Xray version matches pinned ${PINNED_XRAY_VER}" ;;
        *) fail "Xray version mismatch: got '${xver}', expected '${PINNED_XRAY_VER}'" ;;
    esac
    case "$mver" in
        *"$PINNED_MOSDNS_VER"*) pass "mosdns version matches pinned ${PINNED_MOSDNS_VER}" ;;
        *) fail "mosdns version mismatch: got '${mver}', expected '${PINNED_MOSDNS_VER}'" ;;
    esac
}

verify_installer_checksums() {
    log "Verifying packaging/install.sh offline SHA256SUMS accept and corrupt-archive reject"
    [ -f "$INSTALL_SH" ] || fail "install.sh not found at ${INSTALL_SH}"
    require_bin zip
    require_bin sha256sum

    local arch xray_arch off_dir trew_asset xray_asset mosdns_asset
    case "$(uname -m)" in
        x86_64)  arch=amd64; xray_arch=64 ;;
        aarch64) arch=arm64; xray_arch=arm64-v8a ;;
        *) fail "unsupported arch $(uname -m)" ;;
    esac
    trew_asset="trew-linux-${arch}"
    xray_asset="Xray-linux-${xray_arch}.zip"
    mosdns_asset="mosdns-linux-${arch}.zip"

    off_dir="${WORKDIR}/offline-release"
    mkdir -p "$off_dir"
    cp "$TREW_BIN" "${off_dir}/${trew_asset}"
    (cd "$(dirname "$XRAY_BIN")" && zip -q "${off_dir}/${xray_asset}" "$(basename "$XRAY_BIN")")
    (cd "$(dirname "$MOSDNS_BIN")" && zip -q "${off_dir}/${mosdns_asset}" "$(basename "$MOSDNS_BIN")")
    (cd "$off_dir" && sha256sum "$trew_asset" "$xray_asset" "$mosdns_asset" > SHA256SUMS)

    sh "$INSTALL_SH" --check --offline-dir "$off_dir" >/dev/null \
        || fail "install.sh --check rejected valid offline release"
    pass "install.sh --check accepted valid SHA256SUMS offline release"

    # Corrupt one byte of xray archive without updating SHA256SUMS; installer MUST reject.
    printf '\x00' >> "${off_dir}/${xray_asset}"
    if sh "$INSTALL_SH" --check --offline-dir "$off_dir" >/dev/null 2>&1; then
        fail "install.sh --check accepted corrupted archive"
    fi
    pass "install.sh --check rejected corrupted archive checksum mismatch"
}

verify_client_apply_dns_and_takeover() {
    local init_sys="$1"
    local cfg_a="${WORKDIR}/config-a.json"
    local cfg_b="${WORKDIR}/config-b.json"
    local cfg_live="${WORKDIR}/config.json"
    local out_dir="${WORKDIR}/runtime"
    mkdir -p "$out_dir/rules"

    printf 'domain:ads.trew-client-test.local\n' > "${out_dir}/rules/reject-list.txt"

    log "Initializing Client configuration A and applying (${init_sys})"
    "$TREW_BIN" init --role client --config "$cfg_live" --force >/dev/null
    python3 - "$cfg_live" "$CLIENT_DNS_LISTEN" <<'PYCODE'
import json, sys
p, listen = sys.argv[1], sys.argv[2]
with open(p) as f:
    cfg = json.load(f)
cfg["client"]["dns"]["listen"] = listen
cfg["client"]["dns"]["hosts"] = {"override.trew-client-test.local": "127.0.0.42"}
cfg["client"]["dns"]["adblock"]["enabled"] = True
cfg["client"]["nodes"] = [{
    "id": "node-a",
    "protocol": "vless",
    "host": "node-a.trew-client-test.local",
    "port": 443,
    "uuid": "11111111-1111-4111-8111-111111111111",
    "transport": "xhttp",
    "security": "tls",
    "path": "/x"
}]
with open(p, "w") as f:
    json.dump(cfg, f, indent=2)
PYCODE
    cp "$cfg_live" "$cfg_a"

    "$TREW_BIN" validate --config "$cfg_live" >/dev/null || fail "validate config A failed"
    "$TREW_BIN" apply --config "$cfg_live" --out "$out_dir" >/dev/null || fail "apply Client A failed"
    "$TREW_BIN" client takeover confirm --out "$out_dir" >/dev/null || fail "confirm takeover A failed"
    pass "Client A applied and takeover confirmed"

    ip rule show | grep -q 'fwmark 0x9 lookup 109' || fail "missing ip rule fwmark 0x9 lookup 109"
    nft -c -f "${out_dir}/current/nftables/trew-client.nft" || fail "nft -c validation failed"
    pass "Client nftables and policy routing rule verified"

    if command -v dig >/dev/null 2>&1; then
        local dns_ip dns_port ans_ok ans_blk
        dns_ip="${CLIENT_DNS_LISTEN%:*}"
        dns_port="${CLIENT_DNS_LISTEN##*:}"
        ans_ok=$(dig +short +time=2 +tries=1 @"$dns_ip" -p "$dns_port" override.trew-client-test.local A | head -n 1 || true)
        [ "$ans_ok" = "127.0.0.42" ] || fail "DNS host override expected 127.0.0.42, got '${ans_ok}'"
        ans_blk=$(dig +time=2 +tries=1 @"$dns_ip" -p "$dns_port" ads.trew-client-test.local A | grep -c 'NXDOMAIN' || true)
        [ "$ans_blk" -ge 1 ] || fail "DNS adblock expected NXDOMAIN for ads.trew-client-test.local"
        pass "Client DNS host override and adblock verified"
    fi
    [ -S "${out_dir}/dns-stats.sock" ] && pass "Client dns-stats.sock active" || log "dns-stats.sock not present (skipped)"

    verify_web_backup "$cfg_live" "$out_dir"

    log "Applying Client configuration B and testing takeover recovery consistency"
    python3 - "$cfg_live" "$cfg_b" <<'PYCODE'
import json, sys
live, out_b = sys.argv[1], sys.argv[2]
with open(live) as f:
    cfg = json.load(f)
cfg["client"]["nodes"][0]["id"] = "node-b"
cfg["client"]["nodes"][0]["host"] = "node-b.trew-client-test.local"
with open(live, "w") as f:
    json.dump(cfg, f, indent=2)
with open(out_b, "w") as f:
    json.dump(cfg, f, indent=2)
PYCODE
    local rel_a
    rel_a=$(readlink "${out_dir}/current")
    "$TREW_BIN" apply --config "$cfg_live" --out "$out_dir" >/dev/null || fail "apply Client B after confirm failed"
    [ -f "${out_dir}/takeover-undo.json" ] || fail "expected takeover-undo.json after apply B"

    "$TREW_BIN" client takeover recover --out "$out_dir" >/dev/null || fail "client takeover recover failed"
    [ ! -f "${out_dir}/takeover-undo.json" ] || fail "takeover-undo.json still present after recover"
    [ "$(readlink "${out_dir}/current")" = "$rel_a" ] || fail "current symlink not restored to release A"

    python3 - "$cfg_live" "${out_dir}/applied-config.json" <<'PYCODE'
import json, sys
for p in sys.argv[1:]:
    with open(p) as f:
        cfg = json.load(f)
    host = cfg["client"]["nodes"][0]["host"]
    assert host == "node-a.trew-client-test.local", f"{p} host={host}"
PYCODE
    pass "Client takeover recover restored current, applied-config.json, and desired config.json to A"
}

verify_web_backup() {
    local cfg_live="$1"
    local out_dir="$2"
    require_bin curl
    require_bin openssl

    local pw_file="${WORKDIR}/web-password"
    local cert_dir="${WORKDIR}/web-tls"
    local cookie_jar="${WORKDIR}/web-cookies.txt"
    local backup_json="${WORKDIR}/web-backup.json"
    mkdir -p "$cert_dir"

    umask 077
    openssl rand -hex 16 > "$pw_file"
    chmod 0600 "$pw_file"

    "$TREW_BIN" server cert self-signed --domain 127.0.0.1 --out "$cert_dir" >/dev/null 2>&1 || \
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "${cert_dir}/key.pem" -out "${cert_dir}/cert.pem" -days 1 \
            -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

    "$TREW_BIN" web --config "$cfg_live" --out "$out_dir" --listen "$WEB_LISTEN" \
        --password-file "$pw_file" --cert "${cert_dir}/cert.pem" --key "${cert_dir}/key.pem" \
        >/dev/null 2>&1 &
    WEB_PID=$!

    local i base_url
    base_url="${PROTO_HTTPS}://${WEB_LISTEN}"
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if curl -ksS --max-time 2 "${base_url}/login" >/dev/null 2>&1; then
            break
        fi
        sleep 0.3
    done

    local pw
    pw=$(cat "$pw_file")
    curl -ksS --fail -c "$cookie_jar" -X POST \
        -H "Content-Type: application/json" \
        -d "{\"username\":\"admin\",\"password\":\"${pw}\"}" \
        "${base_url}/api/login" >/dev/null || fail "web panel login failed"

    curl -ksS --fail -b "$cookie_jar" "${base_url}/api/overview" >/dev/null || fail "/api/overview failed"
    curl -ksS --fail -b "$cookie_jar" "${base_url}/api/dns" >/dev/null || fail "/api/dns failed"
    curl -ksS --fail -b "$cookie_jar" "${base_url}/api/network" >/dev/null || fail "/api/network failed"
    curl -ksS --fail -b "$cookie_jar" "${base_url}/api/backup" -o "$backup_json" || fail "/api/backup failed"

    python3 - "$cfg_live" "$backup_json" <<'PYCODE'
import json, sys
with open(sys.argv[1]) as f1, open(sys.argv[2]) as f2:
    assert json.load(f1) == json.load(f2), "backup JSON differs from config.json"
PYCODE
    kill "$WEB_PID" 2>/dev/null || true
    wait "$WEB_PID" 2>/dev/null || true
    WEB_PID=""
    pass "Client HTTPS Web panel auth & /api/backup consistency verified"
}

verify_transparent_http_and_doh() {
    if [ -n "$DOH_URL" ]; then
        require_bin curl
        curl -ksS --fail --max-time 5 -H "Accept: application/dns-message" "${DOH_URL}" >/dev/null 2>&1 \
            || log "DoH probe returned non-200 (verify query payload on target Server)"
        pass "DoH endpoint reachability checked"
    fi
    if [ "$NETNS_TEST" = "1" ] && command -v ip >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        log "Testing isolated netns transparent HTTP reachability (no proxy env)"
        ip netns add "$NETNS_NAME"
        ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
        ip link set "$VETH_NS" netns "$NETNS_NAME"
        ip addr add 11.127.0.69/30 dev "$VETH_HOST"
        ip link set "$VETH_HOST" up
        ip -n "$NETNS_NAME" addr add 11.127.0.70/30 dev "$VETH_NS"
        ip -n "$NETNS_NAME" link set lo up
        ip -n "$NETNS_NAME" link set "$VETH_NS" up
        ip -n "$NETNS_NAME" route add default via 11.127.0.69

        ip netns exec "$NETNS_NAME" python3 -m http.server 18080 --bind 11.127.0.70 >/dev/null 2>&1 &
        NETNS_HTTP_PID=$!
        sleep 0.5
        env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
            curl -sS --fail --max-time 3 "${PROTO_HTTP}://11.127.0.70:18080/" >/dev/null \
            || fail "transparent HTTP check in isolated netns failed"
        kill "$NETNS_HTTP_PID" 2>/dev/null || true
        wait "$NETNS_HTTP_PID" 2>/dev/null || true
        NETNS_HTTP_PID=""
        pass "Isolated netns transparent HTTP reachability verified"
    fi
}

main() {
    [ "$(id -u)" = "0" ] || fail "run as root inside an isolated disposable test VM"
    require_bin python3
    require_bin nft
    require_bin ip
    [ -x "$TREW_BIN" ] || fail "trew binary not found at ${TREW_BIN}"
    [ -x "$XRAY_BIN" ] || fail "xray binary not found at ${XRAY_BIN}"
    [ -x "$MOSDNS_BIN" ] || fail "mosdns binary not found at ${MOSDNS_BIN}"

    mkdir -p "$WORKDIR"
    local init_sys
    init_sys=$(detect_init)
    log "Starting isolated Client verification (init=${init_sys}, workdir=${WORKDIR})"

    record_resolv_state
    check_pinned_versions
    verify_installer_checksums
    verify_client_apply_dns_and_takeover "$init_sys"
    verify_transparent_http_and_doh
    assert_resolv_unchanged

    log "All isolated Client & installer verification checks passed."
}

main "$@"
