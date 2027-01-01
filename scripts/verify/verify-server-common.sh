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
UPLOAD_PORT="18080"
VMESS_PATH="/vmess-verify"
XHTTP_PATH="/xhttp-verify"

PIDS=()
HOSTS_BACKUP=""
MASKED_NGINX=0
CHMOD_NGINX=0

log()  { printf '[verify] %s\n' "$*"; }
pass() { printf '[PASS]   %s\n' "$*"; }
fail() { printf '[FAIL]   %s\n' "$*" >&2; exit 1; }

cleanup() {
    local rc=$?
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    if [[ "$MASKED_NGINX" -eq 1 && "$INIT_SYSTEM" == "systemd" ]]; then
        systemctl unmask trew-nginx >/dev/null 2>&1 || true
    fi
    if [[ "$CHMOD_NGINX" -eq 1 && "$INIT_SYSTEM" == "openrc" ]]; then
        chmod +x /etc/init.d/trew-nginx 2>/dev/null || true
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

svc_is_active() {
    local svc="$1"
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        [[ "$(systemctl is-active "$svc" 2>/dev/null || true)" == "active" ]]
    else
        rc-service "$svc" status 2>/dev/null | grep -qi "started"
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
    log "Installing ${INIT_SYSTEM} service units pointing to ${OUT_DIR}/current ..."
    local cur="${OUT_DIR}/current"
    local nginx_bin unbound_bin nft_bin checkconf_bin
    nginx_bin="$(command -v nginx)"
    unbound_bin="$(command -v unbound)"
    checkconf_bin="$(command -v unbound-checkconf)"
    nft_bin="$(command -v nft || echo /usr/sbin/nft)"

    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        cat > /etc/systemd/system/trew-nginx.service <<UNIT
[Unit]
Description=trew standalone Nginx
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
PIDFile=/run/trew-nginx.pid
ExecStartPre=${nginx_bin} -t -c ${cur}/nginx/nginx.conf
ExecStart=${nginx_bin} -c ${cur}/nginx/nginx.conf
ExecReload=${nginx_bin} -c ${cur}/nginx/nginx.conf -s reload
ExecStop=${nginx_bin} -c ${cur}/nginx/nginx.conf -s quit
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

        cat > /etc/systemd/system/trew-unbound.service <<UNIT
[Unit]
Description=trew standalone Unbound DNS resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=${checkconf_bin} ${cur}/unbound/unbound.conf
ExecStart=${unbound_bin} -d -c ${cur}/unbound/unbound.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

        cat > /etc/systemd/system/trew-xray.service <<UNIT
[Unit]
Description=trew Xray Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${XRAY_BIN} run -config ${cur}/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT

        cat > /etc/systemd/system/trew-rproxys.service <<UNIT
[Unit]
Description=trew isolated RproxyS Xray tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${XRAY_BIN} run -config ${cur}/rproxys/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT

        cat > /etc/systemd/system/trew-doh.service <<UNIT
[Unit]
Description=trew built-in DoH (/dq) service
After=network-online.target trew-unbound.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=${TREW_BIN} _doh --listen 127.0.0.1:8053 --upstream 127.0.0.1:5353
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

        cat > /etc/systemd/system/trew-nft.service <<UNIT
[Unit]
Description=trew nftables rules (isolated table ip trew)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${nft_bin} -f ${cur}/nftables/trew.nft
ExecReload=${nft_bin} -f ${cur}/nftables/trew.nft
ExecStop=-${nft_bin} delete table ip trew

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
    else
        cat > /etc/init.d/trew-nginx <<UNIT
#!/sbin/openrc-run
name="trew-nginx"
description="trew standalone Nginx"
command="${nginx_bin}"
command_args="-c ${cur}/nginx/nginx.conf"
pidfile="/run/trew-nginx.pid"
extra_started_commands="reload"

depend() { need net; }
start_pre() { ${nginx_bin} -t -c ${cur}/nginx/nginx.conf; }
reload() {
    ebegin "Reloading trew-nginx"
    ${nginx_bin} -c ${cur}/nginx/nginx.conf -s reload
    eend \$?
}
UNIT

        cat > /etc/init.d/trew-unbound <<UNIT
#!/sbin/openrc-run
name="trew-unbound"
description="trew standalone Unbound DNS resolver"
command="${unbound_bin}"
command_args="-d -c ${cur}/unbound/unbound.conf"
command_background=true
pidfile="/run/trew-unbound.pid"

depend() { need net; }
start_pre() { ${checkconf_bin} ${cur}/unbound/unbound.conf; }
UNIT

        cat > /etc/init.d/trew-xray <<UNIT
#!/sbin/openrc-run
name="trew-xray"
description="trew Xray Server"
command="${XRAY_BIN}"
command_args="run -config ${cur}/xray/config.json"
command_background=true
pidfile="/run/trew-xray.pid"

depend() { need net; }
UNIT

        cat > /etc/init.d/trew-rproxys <<UNIT
#!/sbin/openrc-run
name="trew-rproxys"
description="trew isolated RproxyS Xray tunnel"
command="${XRAY_BIN}"
command_args="run -config ${cur}/rproxys/config.json"
command_background=true
pidfile="/run/trew-rproxys.pid"

depend() { need net; }
UNIT

        cat > /etc/init.d/trew-doh <<UNIT
#!/sbin/openrc-run
name="trew-doh"
description="trew built-in DoH (/dq) service"
command="${TREW_BIN}"
command_args="_doh --listen 127.0.0.1:8053 --upstream 127.0.0.1:5353"
command_background=true
pidfile="/run/trew-doh.pid"

depend() { need net; }
UNIT

        cat > /etc/init.d/trew-nft <<UNIT
#!/sbin/openrc-run
name="trew-nft"
description="trew nftables rules (isolated table ip trew)"

depend() { need net; }
start() {
    ebegin "Loading trew nftables rules"
    ${nft_bin} -f ${cur}/nftables/trew.nft
    eend \$?
}
stop() {
    ebegin "Removing trew nftables table"
    ${nft_bin} delete table ip trew 2>/dev/null || true
    eend 0
}
UNIT
        chmod +x /etc/init.d/trew-nginx /etc/init.d/trew-unbound /etc/init.d/trew-xray \
            /etc/init.d/trew-rproxys /etc/init.d/trew-doh /etc/init.d/trew-nft
    fi
}

setup_local_helpers() {
    mkdir -p "${WORK_ROOT}/helpers"
    HOSTS_BACKUP="${WORK_ROOT}/hosts.bak"
    cp /etc/hosts "$HOSTS_BACKUP"
    cat >> /etc/hosts <<HOSTS
127.0.0.1 ${DOMAIN_A} ${DOMAIN_B} ${DOMAIN_C} ${REALITY_HOST}
HOSTS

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
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
    python3 "${WORK_ROOT}/helpers/reality_dest.py" "$REALITY_DEST_PORT" \
        "${WORK_ROOT}/helpers/reality.crt" "${WORK_ROOT}/helpers/reality.key" &
    PIDS+=("$!")

    # 2. Local chunked upload & SHA-256 verification HTTP server.
    cat > "${WORK_ROOT}/helpers/upload_srv.py" <<'PY'
import hashlib, http.server, json, sys

port = int(sys.argv[1])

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
                rem = size
                while rem > 0:
                    chunk = self.rfile.read(min(rem, 65536))
                    if not chunk:
                        raise EOFError("unexpected EOF in chunk")
                    h.update(chunk)
                    total += len(chunk)
                    rem -= len(chunk)
                self.rfile.readline()
        else:
            cl = int(self.headers.get("Content-Length") or "0")
            rem = cl
            while rem > 0:
                chunk = self.rfile.read(min(rem, 65536))
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
                rem -= len(chunk)
        resp = json.dumps({"bytes": total, "sha256": h.hexdigest()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, *args):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
    python3 "${WORK_ROOT}/helpers/upload_srv.py" "$UPLOAD_PORT" &
    PIDS+=("$!")
    sleep 0.5
}

update_config_domain() {
    local domain="$1"
    python3 - "$CFG_PATH" "$domain" "$XHTTP_PATH" <<'PY'
import json, sys
path, domain, xhttp_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as f:
    cfg = json.load(f)
cfg["server"]["domain"] = domain
cfg["server"]["cert"]["mode"] = "manual"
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
    python3 - "$domain" <<'PY'
import http.client, ssl, struct, sys

domain = sys.argv[1]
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
ctx = ssl._create_unverified_context()
c2 = http.client.HTTPSConnection(domain, 443, context=ctx, timeout=10)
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
    # Runs real Xray clients (xhttp stream-up, shared REALITY, same-port VMess) without printing any secrets.
    python3 - "$CFG_PATH" "$XRAY_BIN" "$WORK_ROOT" "$domain" "$REALITY_HOST" "$UPLOAD_PORT" <<'PY'
import hashlib, json, os, socket, struct, subprocess, sys, time

cfg_path, xray_bin, work_root, domain, reality_host, upload_port = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
)
with open(cfg_path) as f:
    cfg = json.load(f)

inbounds = {i["id"]: i for i in cfg["server"]["inbounds"]}
xhttp_in = inbounds["main"]
reality_in = inbounds["reality-shared"]
vmess_in = inbounds["vmess-shared"]

clients = [
    ("xhttp-stream-up", 10801, {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10801, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": xhttp_in["uuid"], "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": domain, "allowInsecure": True},
                "xhttpSettings": {"host": domain, "path": xhttp_in["path"], "mode": "stream-up"},
            },
        }],
    }),
    ("shared-reality", 10802, {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10802, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": reality_in["uuid"], "encryption": "none"}]}]},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": reality_host,
                    "fingerprint": "chrome",
                    "publicKey": reality_in["public_key"],
                    "shortId": reality_in["short_id"],
                },
            },
        }],
    }),
    ("same-port-vmess", 10803, {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10803, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": vmess_in["uuid"], "security": "auto"}]}]},
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {"serverName": domain, "allowInsecure": True},
                "wsSettings": {"path": vmess_in["path"], "headers": {"Host": domain}},
            },
        }],
    }),
]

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
try:
    for name, port, ccfg in clients:
        cpath = os.path.join(work_root, f"client-{name}.json")
        with open(cpath, "w") as f:
            json.dump(ccfg, f)
        os.chmod(cpath, 0o600)
        p = subprocess.Popen([xray_bin, "run", "-config", cpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)

    # Wait for all 3 SOCKS5 listeners to come up.
    for _, port, _ in clients:
        for _ in range(40):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit(f"xray client SOCKS5 :{port} did not become ready")

    # 1. XHTTP stream-up sustained chunked upload + SHA-256 verification (8 chunks x 256 KiB = 2 MiB).
    s = socks5_connect(10801, "127.0.0.1", upload_port)
    s.sendall(
        f"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:{upload_port}\r\n"
        f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n".encode()
    )
    h = hashlib.sha256()
    total_sent = 0
    for _ in range(8):
        payload = os.urandom(256 * 1024)
        h.update(payload)
        total_sent += len(payload)
        s.sendall(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
        time.sleep(0.15)
    s.sendall(b"0\r\n\r\n")
    status, body = read_http_response(s)
    s.close()
    if "200" not in status:
        raise SystemExit(f"xhttp stream-up upload failed: {status}")
    res = json.loads(body.decode())
    if res.get("bytes") != total_sent or res.get("sha256") != h.hexdigest():
        raise SystemExit(f"xhttp stream-up hash mismatch: got={res} want_bytes={total_sent}")

    # 2. Shared REALITY on port 443.
    s = socks5_connect(10802, "127.0.0.1", upload_port)
    s.sendall(f"GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{upload_port}\r\nConnection: close\r\n\r\n".encode())
    status, body = read_http_response(s)
    s.close()
    if "200" not in status or b"pong" not in body:
        raise SystemExit(f"shared REALITY ping failed: {status} {body!r}")

    # 3. Same-port VMess-WS on port 443.
    s = socks5_connect(10803, "127.0.0.1", upload_port)
    s.sendall(f"GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{upload_port}\r\nConnection: close\r\n\r\n".encode())
    status, body = read_http_response(s)
    s.close()
    if "200" not in status or b"pong" not in body:
        raise SystemExit(f"same-port VMess ping failed: {status} {body!r}")
finally:
    for p in procs:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
PY
    pass "real Xray clients verified: xhttp stream-up chunked upload (2 MiB SHA-256 match), shared REALITY (:443), same-port VMess (:443)"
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
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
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

# Step 3: Apply B (.prev == A, applied-config.json == B).
update_config_domain "$DOMAIN_B"
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
"$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null
REL_B="$(readlink "${OUT_DIR}/current")"
[[ "$REL_B" != "$REL_A" ]] || fail "current symlink did not switch on Apply B"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_A" ]] || fail ".prev mismatch after Apply B"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_B" ]] || fail "applied-config.json mismatch after B"
assert_services_running
verify_doh "$DOMAIN_B"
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
pass "Rollback A succeeded (desired=${DOMAIN_A}, active=${DOMAIN_A}, .prev=${DOMAIN_B})"

# Step 5: Fault recovery drill 1 — offline validation failure (bad cert path -> nginx -t fails).
log "Running offline validation failure drill..."
cp "$CFG_PATH" "${WORK_ROOT}/config-a.bak"
python3 - "$CFG_PATH" <<'PY'
import json, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["server"]["cert"]["cert_file"] = "/nonexistent/trew-bad-cert.pem"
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

# Step 6: Fault recovery drill 2 — partial startup failure on trew-nginx must auto-rollback.
log "Running controlled partial-startup failure recovery drill..."
update_config_domain "$DOMAIN_C"
"$TREW_BIN" server cert self-signed --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null

if [[ "$INIT_SYSTEM" == "systemd" ]]; then
    systemctl mask trew-nginx >/dev/null 2>&1
    MASKED_NGINX=1
else
    chmod -x /etc/init.d/trew-nginx
    CHMOD_NGINX=1
fi

if "$TREW_BIN" apply --config "$CFG_PATH" --out "$OUT_DIR" >/dev/null 2>&1; then
    fail "expected apply C to fail when trew-nginx is blocked"
fi

if [[ "$INIT_SYSTEM" == "systemd" ]]; then
    systemctl unmask trew-nginx >/dev/null 2>&1
    MASKED_NGINX=0
    systemctl restart trew-nginx >/dev/null 2>&1
else
    chmod +x /etc/init.d/trew-nginx
    CHMOD_NGINX=0
    rc-service trew-nginx restart >/dev/null 2>&1
fi

[[ "$(readlink "${OUT_DIR}/current")" == "$REL_RB" ]] || fail "current symlink did not roll back on partial startup failure"
[[ "$(json_domain "${OUT_DIR}/applied-config.json")" == "$DOMAIN_A" ]] || fail "applied-config.json mutated on failed apply C"
[[ "$(json_domain "${CFG_PATH}.prev")" == "$DOMAIN_B" ]] || fail ".prev mutated on failed apply C"
cp "${WORK_ROOT}/config-a.bak" "$CFG_PATH"
assert_services_running
pass "partial startup failure auto-rolled back symlink & snapshots cleanly"

pass "ALL PHASE 1 SERVER VERIFICATION CHECKS PASSED (${INIT_SYSTEM})"
