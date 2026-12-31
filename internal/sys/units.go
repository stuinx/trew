package sys

import (
	"fmt"
	"path/filepath"
	"strings"
)

const (
	DefaultOutDir     = "/var/lib/trew"
	DefaultBinaryPath = "/usr/local/bin/trew"

	ServiceNginx   = "trew-nginx"
	ServiceUnbound = "trew-unbound"
	ServiceXray    = "trew-xray"
	ServiceRproxyS = "trew-rproxys"
	ServiceDoH     = "trew-doh"
	ServiceNft     = "trew-nft"
)

// AllServerServices lists all managed Server services in canonical order.
var AllServerServices = []string{
	ServiceUnbound,
	ServiceDoH,
	ServiceXray,
	ServiceRproxyS,
	ServiceNginx,
	ServiceNft,
}

// RenderSystemdUnit renders a systemd unit file for the named trew service.
func RenderSystemdUnit(service, outDir string) (string, error) {
	out := normalizeOutDir(outDir)
	cur := filepath.Join(out, "current")

	switch service {
	case ServiceNginx:
		conf := filepath.Join(cur, "nginx/nginx.conf")
		return fmt.Sprintf(`[Unit]
Description=trew standalone Nginx
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
PIDFile=/run/trew-nginx.pid
ExecStartPre=/usr/sbin/nginx -t -c %s
ExecStart=/usr/sbin/nginx -c %s
ExecReload=/usr/sbin/nginx -c %s -s reload
ExecStop=/usr/sbin/nginx -c %s -s quit
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, conf, conf, conf, conf), nil

	case ServiceUnbound:
		conf := filepath.Join(cur, "unbound/unbound.conf")
		return fmt.Sprintf(`[Unit]
Description=trew standalone Unbound DNS resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/unbound-checkconf %s
ExecStart=/usr/sbin/unbound -d -c %s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, conf, conf), nil

	case ServiceXray:
		conf := filepath.Join(cur, "xray/config.json")
		return fmt.Sprintf(`[Unit]
Description=trew Xray Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config %s
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, conf), nil

	case ServiceRproxyS:
		conf := filepath.Join(cur, "rproxys/config.json")
		return fmt.Sprintf(`[Unit]
Description=trew isolated RproxyS Xray tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config %s
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, conf), nil

	case ServiceDoH:
		return fmt.Sprintf(`[Unit]
Description=trew built-in DoH (/dq) service
After=network-online.target trew-unbound.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s _doh --listen 127.0.0.1:8053 --upstream 127.0.0.1:5353
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, DefaultBinaryPath), nil

	case ServiceNft:
		conf := filepath.Join(cur, "nftables/trew.nft")
		return fmt.Sprintf(`[Unit]
Description=trew nftables rules (isolated table ip trew)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f %s
ExecReload=/usr/sbin/nft -f %s
ExecStop=-/usr/sbin/nft delete table ip trew

[Install]
WantedBy=multi-user.target
`, conf, conf), nil

	default:
		return "", fmt.Errorf("unknown service %q", service)
	}
}

// RenderOpenRCScript renders an OpenRC init script for the named trew service.
func RenderOpenRCScript(service, outDir string) (string, error) {
	out := normalizeOutDir(outDir)
	cur := filepath.Join(out, "current")

	switch service {
	case ServiceNginx:
		conf := filepath.Join(cur, "nginx/nginx.conf")
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-nginx"
description="trew standalone Nginx"
command="/usr/sbin/nginx"
command_args="-c %s"
pidfile="/run/trew-nginx.pid"
extra_started_commands="reload"

depend() {
    need net
}

start_pre() {
    /usr/sbin/nginx -t -c %s
}

reload() {
    ebegin "Reloading trew-nginx"
    /usr/sbin/nginx -c %s -s reload
    eend $?
}
`, conf, conf, conf), nil

	case ServiceUnbound:
		conf := filepath.Join(cur, "unbound/unbound.conf")
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-unbound"
description="trew standalone Unbound DNS resolver"
command="/usr/sbin/unbound"
command_args="-d -c %s"
command_background=true
pidfile="/run/trew-unbound.pid"

depend() {
    need net
}

start_pre() {
    /usr/sbin/unbound-checkconf %s
}
`, conf, conf), nil

	case ServiceXray:
		conf := filepath.Join(cur, "xray/config.json")
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-xray"
description="trew Xray Server"
command="/usr/local/bin/xray"
command_args="run -config %s"
command_background=true
pidfile="/run/trew-xray.pid"

depend() {
    need net
}
`, conf), nil

	case ServiceRproxyS:
		conf := filepath.Join(cur, "rproxys/config.json")
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-rproxys"
description="trew isolated RproxyS Xray tunnel"
command="/usr/local/bin/xray"
command_args="run -config %s"
command_background=true
pidfile="/run/trew-rproxys.pid"

depend() {
    need net
}
`, conf), nil

	case ServiceDoH:
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-doh"
description="trew built-in DoH (/dq) service"
command="%s"
command_args="_doh --listen 127.0.0.1:8053 --upstream 127.0.0.1:5353"
command_background=true
pidfile="/run/trew-doh.pid"

depend() {
    need net
}
`, DefaultBinaryPath), nil

	case ServiceNft:
		conf := filepath.Join(cur, "nftables/trew.nft")
		return fmt.Sprintf(`#!/sbin/openrc-run
name="trew-nft"
description="trew nftables rules (isolated table ip trew)"

depend() {
    need net
}

start() {
    ebegin "Loading trew nftables rules"
    /usr/sbin/nft -f %s
    eend $?
}

stop() {
    ebegin "Removing trew nftables table"
    /usr/sbin/nft delete table ip trew 2>/dev/null || true
    eend 0
}
`, conf), nil

	default:
		return "", fmt.Errorf("unknown service %q", service)
	}
}

func normalizeOutDir(outDir string) string {
	out := strings.TrimSpace(outDir)
	if out == "" {
		return DefaultOutDir
	}
	return out
}
