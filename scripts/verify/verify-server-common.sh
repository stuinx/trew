#!/usr/bin/env bash
set -euo pipefail

# Repeatable Phase 1 Server verification harness for isolated PVE test VMs.
# Supports Debian 13 (systemd) and Alpine (OpenRC).
# Uses local test domains and ephemeral keys only; never prints credentials.

INIT_SYSTEM="${INIT_SYSTEM:-}"
TREW_BIN="${TREW_BIN:-/usr/local/bin/trew}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
WORK_ROOT="${WORK_ROOT:-/tmp/trew-pve-verify}"
CFG_PATH="${WORK_ROOT}/config.json"
OUT_DIR="${WORK_ROOT}/var"
DOMAIN_A="trew-test-a.local"
DOMAIN_B="trew-test-b.local"
DOMAIN_C="trew-test-c.local"
REALITY_HOST="reality.trew-test.local"
REALITY_DEST_PORT="18443"
ECHO_HOST="127.0.0.1"
UPLOAD_PORT="${UPLOAD_PORT:-18080}"
VMESS_PATH="/vmess-verify"
XHTTP_PATH="/xhttp-verify"
VERIFY_PROTOCOLS="${VERIFY_PROTOCOLS:-all}"
DATAPLANE_ONLY="${DATAPLANE_ONLY:-0}"

PIDS=()
HOSTS_BACKUP=""
XRAY_TEMP_PATCH_ACTIVE=0
XRAY_TEMP_PATCH_TARGET=""
XRAY_TEMP_PATCH_BACKUP=""

usage() {
    cat <<'USAGE'
Usage: verify-server-common.sh [options]
Options:
  --protocols LIST   Comma-separated protocols to test: all, xhttp, reality, vmess (or vmess-ws), none
                     (env: VERIFY_PROTOCOLS, default: all)
  --dataplane-only   Run Apply A + DoH + selected dataplane protocols only (skip Apply B / rollback / drills)
                     (env: DATAPLANE_ONLY=1)
  -h, --help         Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --protocols)
            [[ $# -ge 2 ]] || { echo "error: --protocols requires an argument" >&2; exit 2; }
            VERIFY_PROTOCOLS="$2"
            shift 2
            ;;
        --protocols=*)
            VERIFY_PROTOCOLS="${1#*=}"
            shift
            ;;
        --dataplane-only)
            DATAPLANE_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

log()  { printf '[verify] %s\n' "$*"; }
pass() { printf '[PASS]   %s\n' "$*"; }
fail() { printf '[FAIL]   %s\n' "$*" >&2; exit 1; }

cleanup() {
    local rc=$?
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    if [[ "$XRAY_TEMP_PATCH_ACTIVE" -eq 1 && -n "$XRAY_TEMP_PATCH_BACKUP" && -f "$XRAY_TEMP_PATCH_BACKUP" && -n "$XRAY_TEMP_PATCH_TARGET" ]]; then
        cp "$XRAY_TEMP_PATCH_BACKUP" "$XRAY_TEMP_PATCH_TARGET" 2>/dev/null || true
        chmod 600 "$XRAY_TEMP_PATCH_TARGET" 2>/dev/null || true
        if [[ "$INIT_SYSTEM" == "systemd" ]]; then
            systemctl restart trew-xray >/dev/null 2>&1 || true
        else
            rc-service trew-xray restart >/dev/null 2>&1 || true
        fi
        XRAY_TEMP_PATCH_ACTIVE=0
    fi
    if [[ -n "$HOSTS_BACKUP" && -f "$HOSTS_BACKUP" ]]; then
        cp "$HOSTS_BACKUP" /etc/hosts 2>/dev/null || true
    fi
    if [[ "${KEEP_WORKDIR:-0}" != "1" ]]; then
        rm -rf "$WORK_ROOT"
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

if [[ "$(id -u)" -ne 0 ]]; then
    fail "must run as root inside an isolated test VM"
fi

if [[ "$INIT_SYSTEM" != "systemd" && "$INIT_SYSTEM" != "openrc" ]]; then
    fail "INIT_SYSTEM must be 'systemd' or 'openrc' (got '${INIT_SYSTEM}')"
fi

for bin in "$TREW_BIN" "$XRAY_BIN" nginx unbound unbound-checkconf openssl python3; do
    command -v "$bin" >/dev/null 2>&1 || fail "missing required binary: $bin"
done

normalize_protocols() {
    local raw="$1"
    local out=()
    local IFS=','
    local item
    for item in $raw; do
        item="${item,,}"
        item="${item//[[:space:]]/}"
        case "$item" in
            "") continue ;;
            all)
                echo "xhttp,reality,vmess"
                return 0
                ;;
            none)
                echo ""
                return 0
                ;;
            xhttp|xhttp-stream-up)
                out+=("xhttp")
                ;;
            reality|shared-reality)
                out+=("reality")
                ;;
            vmess|vmess-ws|same-port-vmess)
                out+=("vmess")
                ;;
            *)
                fail "unknown protocol in --protocols: '${item}' (expected: all, xhttp, reality, vmess, none)"
                ;;
        esac
    done
    local joined=""
    for item in "${out[@]:-}"; do
        if [[ -z "$joined" ]]; then
            joined="$item"
        elif [[ ",${joined}," != *",${item},"* ]]; then
            joined="${joined},${item}"
        fi
    done
    echo "$joined"
}

SELECTED_PROTOCOLS="$(normalize_protocols "$VERIFY_PROTOCOLS")"

svc_is_active() {
    local svc="$1"
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        [[ "$(systemctl is-active "$svc" 2>/dev/null || true)" == "active" ]]
    else
        rc-service "$svc" status 2>/dev/null | grep -qi "started"
    fi
}

svc_restart() {
    local svc="$1"
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        systemctl restart "$svc"
    else
        rc-service "$svc" restart
    fi
}

assert_no_prod_freedom_allow() {
    local xray_cfg="${OUT_DIR}/current/xray/config.json"
    python3 - "$xray_cfg" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
for ob in cfg.get("outbounds", []):
    settings = ob.get("settings") or {}
    if "firewall" in settings or "finalRules" in settings:
        raise SystemExit(f"production xray config unexpectedly contains freedom firewall rules: {ob.get('tag')}")
PY
    pass "production xray config verified free of temporary freedom firewall allow rules"
}

enable_temp_xray_echo_allow() {
    local xray_cfg="${OUT_DIR}/current/xray/config.json"
    assert_no_prod_freedom_allow
    XRAY_TEMP_PATCH_TARGET="$(readlink -f "$xray_cfg")"
    XRAY_TEMP_PATCH_BACKUP="${WORK_ROOT}/xray-config.prod.bak"
    cp "$XRAY_TEMP_PATCH_TARGET" "$XRAY_TEMP_PATCH_BACKUP"
    chmod 600 "$XRAY_TEMP_PATCH_BACKUP"

    # Temporarily add a single narrow official Xray freedom firewall allow rule
    # strictly for TCP 127.0.0.1/32:<UPLOAD_PORT> on this isolated test release only.
    python3 - "$XRAY_TEMP_PATCH_TARGET" "$UPLOAD_PORT" <<'PY'
import json, sys
path, port = sys.argv[1], str(sys.argv[2])
cfg = json.load(open(path))
patched = False
for ob in cfg.get("outbounds", []):
    if ob.get("protocol") == "freedom" and ob.get("tag") == "direct":
        settings = ob.setdefault("settings", {})
        settings["firewall"] = [{
            "action": "allow",
            "network": "tcp",
            "ip": ["127.0.0.1/32"],
            "port": port,
        }]
        patched = True
        break
if not patched:
    raise SystemExit("direct freedom outbound not found in xray config")
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
PY
    chmod 600 "$XRAY_TEMP_PATCH_TARGET"
    XRAY_TEMP_PATCH_ACTIVE=1
    "$XRAY_BIN" run -test -config "$XRAY_TEMP_PATCH_TARGET" >/dev/null 2>&1 || fail "temporary freedom allow xray config failed xray run -test"
    svc_restart trew-xray
    sleep 0.4
    svc_is_active trew-xray || fail "trew-xray failed to restart with temporary echo allow rule"
}

restore_xray_echo_allow() {
    if [[ "$XRAY_TEMP_PATCH_ACTIVE" -eq 1 ]]; then
        cp "$XRAY_TEMP_PATCH_BACKUP" "$XRAY_TEMP_PATCH_TARGET"
        chmod 600 "$XRAY_TEMP_PATCH_TARGET"
        rm -f "$XRAY_TEMP_PATCH_BACKUP"
        XRAY_TEMP_PATCH_ACTIVE=0
        svc_restart trew-xray
        sleep 0.4
        svc_is_active trew-xray || fail "trew-xray failed to restart after restoring production config"
        assert_no_prod_freedom_allow
    fi
}

svc_stop_all() {
    local svcs=(trew-nginx trew-rproxys trew-xray trew-doh trew-unbound trew-nft)
    for s in "${svcs[@]}"; do
        if [[ "$INIT_SYSTEM" == "systemd" ]]; then
            systemctl stop "$s" >/dev/null 2>&1 || true
        else
            rc-service "$s" stop >/dev/null 2>&1 || true
        fi
    done
}

install_units() {
    log "Installing ${INIT_SYSTEM} service units via production renderer (trew server units render) for ${OUT_DIR}/current ..."
    local svcs=(trew-unbound trew-doh trew-xray trew-rproxys trew-nginx trew-nft)
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        for s in "${svcs[@]}"; do
            "$TREW_BIN" server units render --init systemd --out "$OUT_DIR" --service "$s" > "/etc/systemd/system/${s}.service"
        done
        systemctl daemon-reload
    else
        for s in "${svcs[@]}"; do
            "$TREW_BIN" server units render --init openrc --out "$OUT_DIR" --service "$s" > "/etc/init.d/${s}"
            chmod +x "/etc/init.d/${s}"
        done
    fi
}

setup_local_helpers() {
    mkdir -p "${WORK_ROOT}/helpers"
    HOSTS_BACKUP="${WORK_ROOT}/hosts.bak"
    cp /etc/hosts "$HOSTS_BACKUP"
    printf '\n127.0.0.1 %s %s %s %s\n' "$DOMAIN_A" "$DOMAIN_B" "$DOMAIN_C" "$REALITY_HOST" >> /etc/hosts

    # 1. Local TLS camouflage target for REALITY (ephemeral self-signed cert, never printed).
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "${WORK_ROOT}/helpers/reality.key" \
        -out "${WORK_ROOT}/helpers/reality.crt" \
        -days 2 -subj "/CN=${REALITY_HOST}" \
        -addext "subjectAltName=DNS:${REALITY_HOST}" >/dev/null 2>&1

    cat > "${WORK_ROOT}/helpers/reality_dest.py" <<'PY'
import http.server, ssl, sys
port = int(sys.argv[1])
cert, key = sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok\n")
    def log_message(self, *args):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
try:
    ctx.set_alpn_protocols(["h2", "http/1.1"])
except (AttributeError, NotImplementedError):
    pass
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
    python3 "${WORK_ROOT}/helpers/reality_dest.py" "$REALITY_DEST_PORT" \
        "${WORK_ROOT}/helpers/reality.crt" "${WORK_ROOT}/helpers/reality.key" &
    local reality_pid=$!
    PIDS+=("$reality_pid")

    # 2. Local chunked upload & SHA-256 + incremental-arrival verification HTTP server.
    cat > "${WORK_ROOT}/helpers/upload_srv.py" <<'PY'
import hashlib, http.server, json, sys, time

bind_host, port_arg = sys.argv[1:3]
port = int(port_arg)

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path == "/ping":
            body = b"pong\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        h = hashlib.sha256()
        total = 0
        first_ts = None
        last_ts = None
        slots = set()
        chunks_seen = 0

        def record(data):
            nonlocal total, first_ts, last_ts
            now = time.monotonic()
            if first_ts is None:
                first_ts = now
            last_ts = now
            slots.add(int((now - first_ts) * 10))  # 100ms buckets
            h.update(data)
            total += len(data)

        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                size = int(line.strip().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks_seen += 1
                rem = size
                while rem > 0:
                    chunk = self.rfile.read(min(rem, 65536))
                    if not chunk:
                        raise EOFError("unexpected EOF in chunk")
                    record(chunk)
                    rem -= len(chunk)
                self.rfile.readline()
        else:
            cl = int(self.headers.get("Content-Length") or "0")
            rem = cl
            while rem > 0:
                chunk = self.rfile.read(min(rem, 65536))
                if not chunk:
                    break
                chunks_seen += 1
                record(chunk)
                rem -= len(chunk)

        elapsed_ms = 0 if first_ts is None else int((last_ts - first_ts) * 1000)
        resp = json.dumps({
            "bytes": total,
            "sha256": h.hexdigest(),
            "elapsed_ms": elapsed_ms,
            "chunks_seen": chunks_seen,
            "distinct_100ms_slots": len(slots),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, *args):
        pass

http.server.ThreadingHTTPServer((bind_host, port), H).serve_forever()
PY
    python3 "${WORK_ROOT}/helpers/upload_srv.py" "$ECHO_HOST" "$UPLOAD_PORT" &
    local upload_pid=$!
    PIDS+=("$upload_pid")

    # Verify both local helpers started cleanly and accept real TLS/HTTP probes.
    python3 - "$reality_pid" "$REALITY_DEST_PORT" "${WORK_ROOT}/helpers/reality.crt" "$REALITY_HOST" \
        "$upload_pid" "$ECHO_HOST" "$UPLOAD_PORT" <<'PY' || fail "local helpers failed readiness check"
import http.client, os, socket, ssl, sys, time

reality_pid = int(sys.argv[1])
reality_port = int(sys.argv[2])
reality_cert = sys.argv[3]
reality_host = sys.argv[4]
upload_pid = int(sys.argv[5])
echo_host = sys.argv[6]
upload_port = int(sys.argv[7])

def is_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

ctx = ssl.create_default_context(cafile=reality_cert)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
try:
    ctx.set_alpn_protocols(["h2", "http/1.1"])
except (AttributeError, NotImplementedError):
    pass

deadline = time.monotonic() + 5.0
reality_ok = False
last_err = ""
while time.monotonic() < deadline:
    if not is_alive(reality_pid):
        raise SystemExit("reality_dest.py exited before becoming ready")
    try:
        with socket.create_connection(("127.0.0.1", reality_port), timeout=0.5) as raw:
            with ctx.wrap_socket(raw, server_hostname=reality_host) as tls:
                if tls.version() != "TLSv1.3":
                    raise RuntimeError(f"unexpected TLS version: {tls.version()}")
                reality_ok = True
                break
    except Exception as exc:
        last_err = str(exc)
        time.sleep(0.1)
if not reality_ok:
    raise SystemExit(f"reality_dest.py not ready on 127.0.0.1:{reality_port}: {last_err}")

deadline = time.monotonic() + 5.0
upload_ok = False
last_err = ""
while time.monotonic() < deadline:
    if not is_alive(upload_pid):
        raise SystemExit("upload_srv.py exited before becoming ready")
    try:
        conn = http.client.HTTPConnection(echo_host, upload_port, timeout=0.5)
        conn.request("GET", "/ping")
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        if resp.status == 200 and b"pong" in body:
            upload_ok = True
            break
        last_err = f"HTTP {resp.status} {body!r}"
    except Exception as exc:
        last_err = str(exc)
        time.sleep(0.1)
if not upload_ok:
    raise SystemExit(f"upload_srv.py not ready on {echo_host}:{upload_port}: {last_err}")
PY
    pass "local helpers ready (reality_dest TLSv1.3 on 127.0.0.1:${REALITY_DEST_PORT}, upload_srv on ${ECHO_HOST}:${UPLOAD_PORT})"
}

update_config_domain() {
    local domain="$1"
    python3 - "$CFG_PATH" "$domain" "$XHTTP_PATH" <<'PY'
import json, sys
path, domain, xhttp_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as f:
    cfg = json.load(f)
cfg["server"]["domain"] = domain
cfg["server"]["cert"]["mode"] = "self-signed"
for inb in cfg["server"]["inbounds"]:
    if inb.get("id") == "main":
        inb["path"] = xhttp_path
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
PY
}

assert_services_running() {
    local svcs=(trew-unbound trew-doh trew-xray trew-nginx)
    for s in "${svcs[@]}"; do
        svc_is_active "$s" || fail "service ${s} is not active"
    done
    pass "all core services active simultaneously: ${svcs[*]}"
}

run_offline_validators_on_current() {
    local cur="${OUT_DIR}/current"
    nginx -t -c "${cur}/nginx/nginx.conf" >/dev/null 2>&1 || fail "nginx -t failed on current release"
    "$XRAY_BIN" run -test -config "${cur}/xray/config.json" >/dev/null 2>&1 || fail "xray run -test failed on current release"
    unbound-checkconf "${cur}/unbound/unbound.conf" >/dev/null 2>&1 || fail "unbound-checkconf failed on current release"
    pass "offline validation passed: nginx -t, xray run -test, unbound-checkconf"
}

verify_doh() {
    local domain="$1"
    local cert_path="${OUT_DIR}/certs/cert.pem"
    python3 - "$domain" "$cert_path" <<'PY'
import http.client, socket, ssl, struct, sys

domain, cert_path = sys.argv[1], sys.argv[2]
# Build minimal RFC 1035 DNS query for localhost A record (txid=0x1234).
txid = 0x1234
header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
qname = b"\x09localhost\x00"
question = qname + struct.pack("!HH", 1, 1)
query = header + question

def check_resp(data, label):
    if len(data) < 12:
        raise SystemExit(f"{label}: DNS response too short ({len(data)} bytes)")
    r_txid, flags = struct.unpack("!HH", data[:4])
    if r_txid != txid or (flags & 0x8000) == 0:
        raise SystemExit(f"{label}: invalid DNS header txid={r_txid:#x} flags={flags:#x}")

# 1. Direct built-in DoH backend (127.0.0.1:8053 /dq)
c1 = http.client.HTTPConnection("127.0.0.1", 8053, timeout=10)
c1.request("POST", "/dq", body=query, headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
r1 = c1.getresponse()
body1 = r1.read()
c1.close()
if r1.status != 200:
    raise SystemExit(f"direct DoH HTTP {r1.status}")
check_resp(body1, "direct-doh")

# 2. HTTPS DoH through Nginx on shared port 443 (/dq)
# Dial 127.0.0.1:443 explicitly to avoid .local mDNS/DNS quirks while preserving
# TLS SNI, certificate hostname verification, and HTTP Host header for domain.
class LocalHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, dial_host, port, server_hostname, context, timeout=10):
        super().__init__(dial_host, port, context=context, timeout=timeout)
        self._server_hostname = server_hostname

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)

ctx = ssl.create_default_context(cafile=cert_path)
c2 = LocalHTTPSConnection("127.0.0.1", 443, server_hostname=domain, context=ctx, timeout=10)
c2.request("POST", "/dq", body=query, headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message", "Host": domain})
r2 = c2.getresponse()
body2 = r2.read()
c2.close()
if r2.status != 200:
    raise SystemExit(f"nginx HTTPS DoH HTTP {r2.status}")
check_resp(body2, "https-doh")
PY
    pass "DoH verified (direct 127.0.0.1:8053 /dq and HTTPS :443 /dq for ${domain})"
}

verify_xray_dataplane() {
    local domain="$1"
    if [[ -z "$SELECTED_PROTOCOLS" ]]; then
        log "Skipping Xray dataplane checks (--protocols none)"
        return 0
    fi
    log "Running Xray dataplane protocols=[${SELECTED_PROTOCOLS}] against echo ${ECHO_HOST}:${UPLOAD_PORT} (with temporary narrow freedom allow tcp 127.0.0.1/32:${UPLOAD_PORT}) ..."
    enable_temp_xray_echo_allow
    # Runs real Xray 26.12.22+ clients (flat VLESS/VMess settings, pinnedPeerCertSha256,
    # REALITY password + xtls-rprx-vision flow) with client `xray run -test`, redacted diagnostics,
    # per-protocol independent selection & PASS, and incremental chunk arrival verification for xhttp.
    local py_rc=0
    python3 - "$CFG_PATH" "$XRAY_BIN" "$WORK_ROOT" "$domain" "$REALITY_HOST" "$ECHO_HOST" "$UPLOAD_PORT" "$SELECTED_PROTOCOLS" <<'PY' || py_rc=$?
import hashlib, json, os, socket, ssl, struct, subprocess, sys, time

cfg_path, xray_bin, work_root, domain, reality_host, echo_host, upload_port, selected_csv = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], int(sys.argv[7]), sys.argv[8]
)
selected = [p for p in selected_csv.split(",") if p]
with open(cfg_path) as f:
    cfg = json.load(f)

cert_path = cfg["server"]["cert"]["cert_path"]
with open(cert_path, "r") as f:
    cert_pem = f.read()
cert_der = ssl.PEM_cert_to_DER_cert(cert_pem)
pinned_sha256 = hashlib.sha256(cert_der).hexdigest()

inbounds = {i["id"]: i for i in cfg["server"]["inbounds"]}
xhttp_in = inbounds["main"]
reality_in = inbounds["reality-shared"]
vmess_in = inbounds["vmess-shared"]

secrets = [
    s for s in [
        xhttp_in.get("uuid"),
        reality_in.get("uuid"),
        reality_in.get("private_key"),
        reality_in.get("public_key"),
        reality_in.get("short_id"),
        vmess_in.get("uuid"),
        pinned_sha256,
    ] if s
]

def redact(text):
    out = text or ""
    for s in secrets:
        out = out.replace(s, "<REDACTED>")
    return out.strip()

all_clients = [
    ("xhttp", "xhttp-stream-up", 10801, {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10801, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": 443,
                "id": xhttp_in["uuid"],
                "encryption": "none",
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "pinnedPeerCertSha256": pinned_sha256,
                },
                "xhttpSettings": {
                    "host": domain,
                    "path": xhttp_in["path"],
                    "mode": "stream-up",
                },
            },
        }],
    }),
    ("reality", "shared-reality", 10802, {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10802, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": 443,
                "id": reality_in["uuid"],
                "encryption": "none",
                "flow": "xtls-rprx-vision",
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": reality_host,
                    "fingerprint": "chrome",
                    "password": reality_in["public_key"],
                    "shortId": reality_in["short_id"],
                },
            },
        }],
    }),
    ("vmess", "same-port-vmess", 10803, {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10803, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {
                "address": "127.0.0.1",
                "port": 443,
                "id": vmess_in["uuid"],
                "security": "auto",
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "pinnedPeerCertSha256": pinned_sha256,
                },
                "wsSettings": {
                    "path": vmess_in["path"],
                    "host": domain,
                },
            },
        }],
    }),
]
clients = [(name, port, ccfg) for key, name, port, ccfg in all_clients if key in selected]

def socks5_connect(socks_port, target_host, target_port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 greeting failed")
    host_b = target_host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
    s.sendall(req)
    resp = s.recv(10)
    if len(resp) < 2 or resp[1] != 0x00:
        raise RuntimeError(f"SOCKS5 connect rejected: {resp!r}")
    return s

def read_http_response(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    hdr, body = buf.split(b"\r\n\r\n", 1)
    status_line = hdr.split(b"\r\n", 1)[0].decode()
    cl = 0
    for line in hdr.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
    while len(body) < cl:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return status_line, body

procs = []
log_files = {}
try:
    # Step A: Run `xray run -test` on each client fixture before starting.
    for name, port, ccfg in clients:
        cpath = os.path.join(work_root, f"client-{name}.json")
        with open(cpath, "w") as f:
            json.dump(ccfg, f)
        os.chmod(cpath, 0o600)
        chk = subprocess.run(
            [xray_bin, "run", "-test", "-config", cpath],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if chk.returncode != 0:
            raise SystemExit(
                f"client [{name}] xray run -test failed (rc={chk.returncode}):\n{redact(chk.stdout)}"
            )
    print(f"[PASS]   client fixtures passed xray run -test ({", ".join(name for name, _, _ in clients)})", flush=True)

    # Step B: Start all 3 client instances with captured log files for redacted diagnostics.
    for name, port, _ in clients:
        cpath = os.path.join(work_root, f"client-{name}.json")
        lpath = os.path.join(work_root, f"client-{name}.log")
        lf = open(lpath, "w+")
        log_files[name] = (lpath, lf)
        p = subprocess.Popen([xray_bin, "run", "-config", cpath], stdout=lf, stderr=subprocess.STDOUT)
        procs.append((name, port, p))

    # Wait for all 3 SOCKS5 listeners to come up.
    for name, port, p in procs:
        for _ in range(50):
            if p.poll() is not None:
                lpath, lf = log_files[name]
                lf.flush()
                diag = redact(open(lpath).read())
                raise SystemExit(f"client [{name}] exited early (rc={p.returncode}):\n{diag}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            lpath, lf = log_files[name]
            lf.flush()
            diag = redact(open(lpath).read())
            raise SystemExit(f"client [{name}] SOCKS5 :{port} did not become ready:\n{diag}")

    def fail_with_diag(name, reason):
        lpath, lf = log_files[name]
        lf.flush()
        diag = redact(open(lpath).read())
        raise SystemExit(f"client [{name}] {reason}\n--- redacted client log ---\n{diag}")

    # Protocol: VLESS + XHTTP (stream-up) sustained chunked upload + SHA-256 + incremental arrival.
    if "xhttp" in selected:
        try:
            s = socks5_connect(10801, echo_host, upload_port)
            s.sendall(
                f"POST /upload HTTP/1.1\r\nHost: {echo_host}:{upload_port}\r\n"
                f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n".encode()
            )
            h = hashlib.sha256()
            total_sent = 0
            for _ in range(8):
                payload = os.urandom(256 * 1024)
                h.update(payload)
                total_sent += len(payload)
                s.sendall(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                time.sleep(0.20)
            s.sendall(b"0\r\n\r\n")
            status, body = read_http_response(s)
            s.close()
            if "200" not in status:
                fail_with_diag("xhttp-stream-up", f"upload HTTP error: {status}")
            res = json.loads(body.decode())
            if res.get("bytes") != total_sent or res.get("sha256") != h.hexdigest():
                fail_with_diag("xhttp-stream-up", f"hash/size mismatch: got={res} want_bytes={total_sent}")
            if res.get("elapsed_ms", 0) < 500 or res.get("distinct_100ms_slots", 0) < 4:
                fail_with_diag(
                    "xhttp-stream-up",
                    f"upload appears buffered instead of incremental streaming: elapsed_ms={res.get('elapsed_ms')} slots={res.get('distinct_100ms_slots')}",
                )
            print(
                f"[PASS]   protocol [xhttp]: VLESS+XHTTP (stream-up) verified "
                f"(bytes={total_sent}, sha256=match, elapsed_ms={res['elapsed_ms']}, slots={res['distinct_100ms_slots']})",
                flush=True,
            )
        except SystemExit:
            raise
        except Exception as exc:
            fail_with_diag("xhttp-stream-up", f"exception: {exc}")

    # Protocol: Shared REALITY on port 443.
    if "reality" in selected:
        try:
            s = socks5_connect(10802, echo_host, upload_port)
            s.sendall(f"GET /ping HTTP/1.1\r\nHost: {echo_host}:{upload_port}\r\nConnection: close\r\n\r\n".encode())
            status, body = read_http_response(s)
            s.close()
            if "200" not in status or b"pong" not in body:
                fail_with_diag("shared-reality", f"ping failed: {status} {body!r}")
            print("[PASS]   protocol [reality]: VLESS+REALITY (shared :443, xtls-rprx-vision) verified", flush=True)
        except SystemExit:
            raise
        except Exception as exc:
            fail_with_diag("shared-reality", f"exception: {exc}")

    # Protocol: Same-port VMess-WS on port 443.
    if "vmess" in selected:
        try:
            s = socks5_connect(10803, echo_host, upload_port)
            s.sendall(f"GET /ping HTTP/1.1\r\nHost: {echo_host}:{upload_port}\r\nConnection: close\r\n\r\n".encode())
            status, body = read_http_response(s)
            s.close()
            if "200" not in status or b"pong" not in body:
                fail_with_diag("same-port-vmess", f"ping failed: {status} {body!r}")
            print("[PASS]   protocol [vmess]: VMess+WS (same-port :443) verified", flush=True)
        except SystemExit:
            raise
        except Exception as exc:
            fail_with_diag("same-port-vmess", f"exception: {exc}")
finally:
    for _, _, p in procs:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
    for _, lf in log_files.values():
        try:
            lf.close()
        except Exception:
            pass
PY
    restore_xray_echo_allow
    return "$py_rc"
}

json_domain() {
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["server"]["domain"])' "$1"
}

log "=== Phase 1 Server Verification (${INIT_SYSTEM}) ==="
svc_stop_all
rm -rf "$WORK_ROOT"
mkdir -p "$WORK_ROOT" "$OUT_DIR"

install_units
setup_local_helpers

# Step 1: Initialize config A with XHTTP + shared REALITY + same-port VMess + self-signed cert.
"$TREW_BIN" init --role server --preset full --config "$CFG_PATH" >/dev/null
update_config_domain "$DOMAIN_A"
"$TREW_BIN" server node add --config "$CFG_PATH" --id reality-shared --protocol vless-reality \
    --share-main-port --listen-port 443 --reality-target "${REALITY_HOST}:${REALITY_DEST_PORT}" >/dev/null
"$TREW_BIN" server node add --config "$CFG_PATH" --id vmess-shared --protocol vmess-ws \
    --path "$VMESS_PATH" >/dev/null
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" --hosts "${DOMAIN_A},${DOMAIN_B},${DOMAIN_C}" >/dev/null
"$TREW_BIN" validate --config "$CFG_PATH" >/dev/null

# Step 2: Apply A (first apply: no .prev, applied-config.json == A).
"$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
[[ ! -e "${CFG_PATH}.prev" ]] || fail "first apply must not create ${CFG_PATH}.prev"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_A" ]] || fail "applied-config.json mismatch after A"
REL_A="$(readlink "${OUT_DIR}/current")"
pass "Apply A succeeded (no .prev, applied-config.json=${DOMAIN_A})"

run_offline_validators_on_current
assert_services_running
verify_doh "$DOMAIN_A"
verify_xray_dataplane "$DOMAIN_A"

if [[ "$DATAPLANE_ONLY" == "1" ]]; then
    pass "DATAPLANE-ONLY VERIFICATION PASSED (${INIT_SYSTEM}, protocols=${SELECTED_PROTOCOLS})"
    exit 0
fi

# Step 3: Apply B (.prev == A, applied-config.json == B).
update_config_domain "$DOMAIN_B"
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" --hosts "${DOMAIN_A},${DOMAIN_B},${DOMAIN_C}" >/dev/null
"$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
REL_B="$(readlink "${OUT_DIR}/current")"
[[ "$REL_B" != "$REL_A" ]] || fail "current symlink did not switch on Apply B"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_A" ]] || fail ".prev mismatch after Apply B"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_B" ]] || fail "applied-config.json mismatch after B"
assert_services_running
verify_doh "$DOMAIN_B"
assert_no_prod_freedom_allow
pass "Apply B succeeded (.prev=${DOMAIN_A}, active=${DOMAIN_B})"

# Step 4: Rollback A (desired == A, applied-config.json == A, .prev == B).
"$TREW_BIN" rollback --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
REL_RB="$(readlink "${OUT_DIR}/current")"
[[ "$REL_RB" != "$REL_B" ]] || fail "current symlink did not switch on Rollback A"
[[ "$(json_domain "$CFG_PATH")" == "$DOMAIN_A" ]] || fail "desired config not restored to A"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_A" ]] || fail "applied-config.json not restored to A"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_B" ]] || fail ".prev not updated to B after rollback"
assert_services_running
verify_doh "$DOMAIN_A"
assert_no_prod_freedom_allow
pass "Rollback A succeeded (desired=${DOMAIN_A}, active=${DOMAIN_A}, .prev=${DOMAIN_B})"

# Step 5: Fault recovery drill 1 — offline validation failure (bad cert path -> nginx -t fails).
log "Running offline validation failure drill..."
cp "$CFG_PATH" "${WORK_ROOT}/config-a.bak"
python3 - "$CFG_PATH" <<'PY'
import json, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["server"]["cert"]["cert_path"] = "/nonexistent/trew-bad-cert.pem"
json.dump(cfg, open(p, "w"), indent=2)
PY
if "$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null 2>&1; then
    fail "expected apply with nonexistent cert to fail offline nginx -t"
fi
[[ "$(readlink "${OUT_DIR}/current")" == "$REL_RB" ]] || fail "current symlink changed on offline validation failure"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_A" ]] || fail "applied-config.json mutated on offline failure"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_B" ]] || fail ".prev mutated on offline failure"
cp "${WORK_ROOT}/config-a.bak" "$CFG_PATH"
assert_services_running
pass "offline validation failure left symlink, snapshots, and live services untouched"

# Step 6: Fault recovery drill 2 — real port-conflict partial startup failure on trew-nginx must auto-rollback.
log "Running controlled partial-startup failure recovery drill (TCP port conflict)..."
CONFLICT_PORT_FILE="${WORK_ROOT}/helpers/conflict.port"
rm -f "$CONFLICT_PORT_FILE"
cat > "${WORK_ROOT}/helpers/port_blocker.py" <<'PY'
import signal, socket, sys, time

port_file = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("0.0.0.0", 0))
s.listen(5)
port = s.getsockname()[1]
with open(port_file, "w") as f:
    f.write(str(port))

stop = False
def _handle(_sig, _frame):
    global stop
    stop = True

signal.signal(signal.SIGTERM, _handle)
signal.signal(signal.SIGINT, _handle)
while not stop:
    time.sleep(0.2)
s.close()
PY
python3 "${WORK_ROOT}/helpers/port_blocker.py" "$CONFLICT_PORT_FILE" &
CONFLICT_PID=$!
PIDS+=("$CONFLICT_PID")

CONFLICT_PORT=""
for _ in $(seq 1 50); do
    if ! kill -0 "$CONFLICT_PID" 2>/dev/null; then
        fail "port_blocker.py exited before binding conflict port"
    fi
    if [[ -s "$CONFLICT_PORT_FILE" ]]; then
        CONFLICT_PORT="$(cat "$CONFLICT_PORT_FILE")"
        break
    fi
    sleep 0.1
done
[[ -n "$CONFLICT_PORT" ]] || fail "timed out waiting for temporary conflict port"

update_config_domain "$DOMAIN_C"
python3 - "$CFG_PATH" "$CONFLICT_PORT" <<'PY'
import json, sys
p, port = sys.argv[1], int(sys.argv[2])
cfg = json.load(open(p))
cfg["server"]["listen_port"] = port
cfg["server"]["public_port"] = port
for inb in cfg["server"].get("inbounds", []):
    if inb.get("share_main_port") and inb.get("listen_port"):
        inb["listen_port"] = port
with open(p, "w") as f:
    json.dump(cfg, f, indent=2)
PY
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" --hosts "${DOMAIN_A},${DOMAIN_B},${DOMAIN_C}" >/dev/null

APPLY_C_OUT=""
if APPLY_C_OUT="$("$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" 2>&1)"; then
    fail "expected apply C to fail when trew-nginx listen port ${CONFLICT_PORT} is already occupied"
fi
if [[ "$APPLY_C_OUT" != *"start/reload trew-nginx failed"* ]]; then
    fail "expected apply C failure output to contain 'start/reload trew-nginx failed', got: ${APPLY_C_OUT}"
fi

# Verify trew apply automatically rolled back release, snapshots, live services, and DoH
# without any manual unmask, chmod, or service restart.
[[ "$(readlink "${OUT_DIR}/current")" == "$REL_RB" ]] || fail "current symlink did not roll back on partial startup failure"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_A" ]] || fail "applied-config.json mutated on failed apply C"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_B" ]] || fail ".prev mutated on failed apply C"
assert_services_running
verify_doh "$DOMAIN_A"

kill "$CONFLICT_PID" 2>/dev/null || true
wait "$CONFLICT_PID" 2>/dev/null || true
cp "${WORK_ROOT}/config-a.bak" "$CFG_PATH"
pass "partial startup failure auto-rolled back symlink, snapshots, live services, and DoH cleanly (no manual recovery)"

pass "ALL PHASE 1 SERVER VERIFICATION CHECKS PASSED (${INIT_SYSTEM})"
