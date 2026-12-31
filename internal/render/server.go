// Package render compiles declarative trew configuration into service files.
package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/stuinx/trew/internal/config"
)

const (
	NginxServerPath   = "nginx/trew.conf"
	XrayServerPath    = "xray/config.json"
	UnboundServerPath = "unbound/unbound.conf"
	NftServerPath     = "nftables/trew.nft"

	internalDoHAddr     = "127.0.0.1:8053"
	internalHTTPSPort   = 10443
	internalRealityPort = 10444
	baseHTTPBackendPort = 10080
)

// FileSpec represents a rendered artifact relative to the runtime staging root.
type FileSpec struct {
	Path    string
	Content []byte
	Mode    os.FileMode
}

type httpRoute struct {
	Inbound config.Inbound
	Host    string
	SNI     string
	Port    int
	PubPort int
	Backend int
}

// RenderServer compiles a validated Server config into Nginx, Xray, Unbound, and nftables files.
func RenderServer(cfg *config.Config) ([]FileSpec, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil {
		return nil, errors.New("RenderServer requires role=server")
	}
	s := cfg.Server

	routes, realityInbounds, xrayJSON, err := buildServerXray(s)
	if err != nil {
		return nil, err
	}
	var files []FileSpec
	files = append(files, FileSpec{Path: XrayServerPath, Content: xrayJSON, Mode: 0o600})

	if s.Preset == config.PresetFull || len(routes) > 0 || hasSharedReality(realityInbounds) || hasNginxL4(s.L4Relays) {
		nginxConf := buildServerNginx(s, routes, realityInbounds)
		files = append(files, FileSpec{Path: NginxServerPath, Content: []byte(nginxConf), Mode: 0o644})
	}
	if s.Unbound.Enabled {
		files = append(files, FileSpec{Path: UnboundServerPath, Content: []byte(buildUnbound(s.Unbound)), Mode: 0o644})
	}
	files = append(files, FileSpec{Path: NftServerPath, Content: []byte(buildServerNft(s, routes, realityInbounds)), Mode: 0o600})
	return files, nil
}

func buildServerXray(s *config.ServerConfig) ([]httpRoute, []config.Inbound, []byte, error) {
	var (
		routes  []httpRoute
		reality []config.Inbound
		ins     []map[string]any
		next    = baseHTTPBackendPort
	)
	for _, in := range s.Inbounds {
		if !in.Enabled {
			continue
		}
		switch in.Protocol {
		case config.InboundVLESSXHTTP, config.InboundVMessWS:
			host := strings.TrimSpace(in.Host)
			if host == "" {
				host = s.Domain
			}
			sni := strings.TrimSpace(in.SNI)
			if sni == "" {
				sni = host
			}
			port := in.ListenPort
			if port == 0 {
				port = s.ListenPort
			}
			pub := in.PublicPort
			if pub == 0 {
				if in.ListenPort == 0 && s.PublicPort > 0 {
					pub = s.PublicPort
				} else {
					pub = port
				}
			}
			r := httpRoute{Inbound: in, Host: host, SNI: sni, Port: port, PubPort: pub, Backend: next}
			next++
			routes = append(routes, r)

			if in.Protocol == config.InboundVLESSXHTTP {
				ins = append(ins, map[string]any{
					"tag":      in.ID,
					"listen":   "127.0.0.1",
					"port":     r.Backend,
					"protocol": "vless",
					"settings": map[string]any{
						"clients":    []map[string]any{{"id": in.UUID}},
						"decryption": "none",
					},
					"streamSettings": map[string]any{
						"network":       "xhttp",
						"security":      "none",
						"xhttpSettings": map[string]any{"path": in.Path},
					},
				})
			} else {
				ins = append(ins, map[string]any{
					"tag":      in.ID,
					"listen":   "127.0.0.1",
					"port":     r.Backend,
					"protocol": "vmess",
					"settings": map[string]any{
						"clients": []map[string]any{{"id": in.UUID, "alterId": 0}},
					},
					"streamSettings": map[string]any{
						"network":    "ws",
						"security":   "none",
						"wsSettings": map[string]any{"path": in.Path},
					},
				})
			}

		case config.InboundVLESSReality:
			reality = append(reality, in)
			listenAddr := "0.0.0.0"
			listenPort := in.ListenPort
			if in.ShareMainPort {
				listenAddr = "127.0.0.1"
				listenPort = internalRealityPort + len(reality) - 1
			}
			sni := realityServerName(in.RealityTarget)
			ins = append(ins, map[string]any{
				"tag":      in.ID,
				"listen":   listenAddr,
				"port":     listenPort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []map[string]any{{"id": in.UUID, "flow": "xtls-rprx-vision"}},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network":  "tcp",
					"security": "reality",
					"realitySettings": map[string]any{
						"show":        false,
						"dest":        in.RealityTarget,
						"xver":        0,
						"serverNames": []string{sni},
						"privateKey":  in.PrivateKey,
						"shortIds":    []string{in.ShortID},
					},
				},
			})
		}
	}

	for _, r := range s.L4Relays {
		if !r.Enabled || r.Engine != "xray" {
			continue
		}
		ins = append(ins, map[string]any{
			"tag":      "relay-" + r.ID,
			"listen":   "0.0.0.0",
			"port":     r.ListenPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": r.TargetHost,
				"port":    r.TargetPort,
				"network": r.Network,
			},
		})
	}

	doc := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"dns": map[string]any{
			"queryStrategy": "UseIPv4",
			"servers":       []string{"tcp+local://127.0.0.1:5353"},
		},
		"inbounds": ins,
		"outbounds": []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "blocked", "protocol": "blackhole"},
		},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	return routes, reality, append(data, '\n'), nil
}

func buildServerNginx(s *config.ServerConfig, routes []httpRoute, reality []config.Inbound) string {
	var b strings.Builder
	sharedReality := hasSharedReality(reality)

	// Group Pipeline A routes by (host, port)
	type siteKey struct {
		host string
		port int
	}
	groups := map[siteKey][]httpRoute{}
	var keys []siteKey
	addRoute := func(k siteKey, r httpRoute) {
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], r)
	}
	mainKey := siteKey{host: s.Domain, port: s.ListenPort}
	if s.Preset == config.PresetFull {
		if _, ok := groups[mainKey]; !ok {
			keys = append(keys, mainKey)
			groups[mainKey] = nil
		}
	}
	for _, r := range routes {
		addRoute(siteKey{host: r.Host, port: r.Port}, r)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i] == mainKey {
			return true
		}
		if keys[j] == mainKey {
			return false
		}
		if keys[i].port != keys[j].port {
			return keys[i].port < keys[j].port
		}
		return keys[i].host < keys[j].host
	})

	if sharedReality || hasNginxL4(s.L4Relays) {
		b.WriteString("stream {\n")
		if sharedReality {
			b.WriteString("    map $ssl_preread_server_name $trew_tls_backend {\n")
			b.WriteString(fmt.Sprintf("        %s trew_https;\n", s.Domain))
			for i, in := range reality {
				if in.ShareMainPort {
					b.WriteString(fmt.Sprintf("        %s trew_reality_%d;\n", realityServerName(in.RealityTarget), i))
				}
			}
			b.WriteString("        default trew_https;\n")
			b.WriteString("    }\n\n")
			b.WriteString(fmt.Sprintf("    upstream trew_https {\n        server 127.0.0.1:%d;\n    }\n", internalHTTPSPort))
			for i, in := range reality {
				if in.ShareMainPort {
					b.WriteString(fmt.Sprintf("    upstream trew_reality_%d {\n        server 127.0.0.1:%d;\n    }\n", i, internalRealityPort+i))
				}
			}
			b.WriteString(fmt.Sprintf("\n    server {\n        listen %d reuseport;\n        proxy_pass $trew_tls_backend;\n        proxy_protocol on;\n        ssl_preread on;\n    }\n", s.ListenPort))
		}
		for _, r := range s.L4Relays {
			if !r.Enabled || r.Engine != "nginx" {
				continue
			}
			target := net.JoinHostPort(r.TargetHost, strconv.Itoa(r.TargetPort))
			if strings.Contains(r.Network, "tcp") {
				b.WriteString(fmt.Sprintf("    server {\n        listen %d;\n        proxy_pass %s;\n    }\n", r.ListenPort, target))
			}
			if strings.Contains(r.Network, "udp") {
				b.WriteString(fmt.Sprintf("    server {\n        listen %d udp;\n        proxy_pass %s;\n    }\n", r.ListenPort, target))
			}
		}
		b.WriteString("}\n\n")
	}

	b.WriteString("http {\n    access_log off;\n    server_tokens off;\n\n")
	certPath := "/var/lib/trew/certs/cert.pem"
	keyPath := "/var/lib/trew/certs/key.pem"
	if s.Cert.CertPath != "" {
		certPath = s.Cert.CertPath
	}
	if s.Cert.KeyPath != "" {
		keyPath = s.Cert.KeyPath
	}
	decoy := s.DecoyRoot
	if decoy == "" {
		decoy = "/var/lib/trew/decoy"
	}

	for _, k := range keys {
		rs := groups[k]
		pubPort := k.port
		if k == mainKey && s.PublicPort > 0 {
			pubPort = s.PublicPort
		} else if len(rs) > 0 && rs[0].PubPort > 0 {
			pubPort = rs[0].PubPort
		}
		b.WriteString("    server {\n")
		if k == mainKey && sharedReality {
			b.WriteString(fmt.Sprintf("        listen 127.0.0.1:%d ssl proxy_protocol;\n", internalHTTPSPort))
			b.WriteString(fmt.Sprintf("        listen %d quic reuseport;\n", k.port))
			b.WriteString("        set_real_ip_from 127.0.0.1;\n        real_ip_header proxy_protocol;\n")
		} else {
			b.WriteString(fmt.Sprintf("        listen %d ssl reuseport;\n", k.port))
			b.WriteString(fmt.Sprintf("        listen %d quic reuseport;\n", k.port))
		}
		b.WriteString("        http2 on;\n")
		b.WriteString(fmt.Sprintf("        server_name %s;\n", k.host))
		b.WriteString(fmt.Sprintf("        ssl_certificate %s;\n        ssl_certificate_key %s;\n", certPath, keyPath))
		b.WriteString(fmt.Sprintf("        add_header Alt-Svc 'h3=\":%d\"; ma=86400';\n", pubPort))
		b.WriteString(fmt.Sprintf("        root %s;\n        index index.html;\n", decoy))

		if k == mainKey && s.EnableDoH {
			b.WriteString(fmt.Sprintf("\n        location /dq {\n            proxy_pass http://%s/dq;\n            proxy_http_version 1.1;\n            proxy_set_header Host $host;\n            proxy_buffering off;\n        }\n", internalDoHAddr))
		}
		for _, r := range rs {
			if r.Inbound.Protocol == config.InboundVMessWS {
				b.WriteString(fmt.Sprintf("\n        location %s {\n            if ($http_upgrade != \"websocket\") { return 404; }\n            proxy_pass http://127.0.0.1:%d;\n            proxy_http_version 1.1;\n            proxy_set_header Upgrade $http_upgrade;\n            proxy_set_header Connection \"upgrade\";\n            proxy_set_header Host $host;\n            proxy_buffering off;\n        }\n", r.Inbound.Path, r.Backend))
			} else {
				b.WriteString(fmt.Sprintf("\n        location %s {\n            proxy_pass http://127.0.0.1:%d;\n            proxy_http_version 1.1;\n            proxy_set_header Host $host;\n            proxy_buffering off;\n        }\n", r.Inbound.Path, r.Backend))
			}
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func buildUnbound(u config.UnboundConfig) string {
	var b strings.Builder
	b.WriteString(`server:
    interface: 127.0.0.1
    port: 5353
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    edns-buffer-size: 1232
    prefetch: yes
    so-reuseport: yes
    access-control: 127.0.0.0/8 allow
    do-daemonize: no
    use-syslog: no
`)
	if len(u.ForwardUpstreams) > 0 {
		b.WriteString("\nforward-zone:\n    name: \".\"\n")
		for _, addr := range u.ForwardUpstreams {
			b.WriteString("    forward-addr: " + strings.TrimSpace(addr) + "\n")
		}
		b.WriteString("    forward-first: no\n")
	}
	return b.String()
}

func buildServerNft(s *config.ServerConfig, routes []httpRoute, reality []config.Inbound) string {
	tcpPorts := map[int]bool{}
	udpPorts := map[int]bool{}
	if s.Preset == config.PresetFull && s.ListenPort > 0 {
		tcpPorts[s.ListenPort] = true
		udpPorts[s.ListenPort] = true
	}
	for _, r := range routes {
		tcpPorts[r.Port] = true
		udpPorts[r.Port] = true
	}
	for _, in := range reality {
		if !in.ShareMainPort && in.ListenPort > 0 {
			tcpPorts[in.ListenPort] = true
		}
	}
	for _, r := range s.L4Relays {
		if !r.Enabled {
			continue
		}
		if strings.Contains(r.Network, "tcp") {
			tcpPorts[r.ListenPort] = true
		}
		if strings.Contains(r.Network, "udp") {
			udpPorts[r.ListenPort] = true
		}
	}
	if s.RproxyS.Enabled && s.RproxyS.TunnelPort > 0 {
		tcpPorts[s.RproxyS.TunnelPort] = true
		for _, m := range s.RproxyS.Mappings {
			if strings.Contains(m.Protocol, "tcp") {
				tcpPorts[m.ExtPort] = true
			}
			if strings.Contains(m.Protocol, "udp") {
				udpPorts[m.ExtPort] = true
			}
		}
	}

	var b strings.Builder
	b.WriteString("table ip trew {\n    chain input {\n        type filter hook input priority filter; policy accept;\n")
	if len(tcpPorts) > 0 {
		b.WriteString(fmt.Sprintf("        tcp dport { %s } accept\n", joinPorts(tcpPorts)))
	}
	if len(udpPorts) > 0 {
		b.WriteString(fmt.Sprintf("        udp dport { %s } accept\n", joinPorts(udpPorts)))
	}
	b.WriteString("    }\n}\n")
	return b.String()
}

func hasSharedReality(reality []config.Inbound) bool {
	for _, in := range reality {
		if in.ShareMainPort {
			return true
		}
	}
	return false
}

func hasNginxL4(relays []config.L4Relay) bool {
	for _, r := range relays {
		if r.Enabled && r.Engine == "nginx" {
			return true
		}
	}
	return false
}

func realityServerName(target string) string {
	host, _, err := net.SplitHostPort(target)
	if err == nil {
		return host
	}
	return target
}

func joinPorts(m map[int]bool) string {
	ports := make([]int, 0, len(m))
	for p := range m {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}
