// Package render compiles declarative trew configuration into service files.
package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

const (
	NginxServerPath   = "nginx/nginx.conf"
	XrayServerPath    = "xray/config.json"
	RproxySServerPath = "rproxys/config.json"
	UnboundServerPath = "unbound/unbound.conf"
	NftServerPath     = "nftables/trew.nft"
	DecoyIndexPath    = "decoy/index.html"

	internalDoHAddr     = "127.0.0.1:8053"
	internalHTTPSPort   = 10443
	internalRealityPort = 10444
	baseHTTPBackendPort = 10080
)

// ServerOptions controls platform-specific rendering details.
type ServerOptions struct {
	StreamModulePath string
	OutDir           string
	LegacyHTTP2      bool
	EnableHTTP3      *bool
}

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

// ACMEWebrootDir returns the stable HTTP-01 challenge webroot shared by
// Nginx (`/.well-known/acme-challenge/`) and `trew server cert renew`.
// When decoyRoot is explicitly configured, it is used directly; otherwise
// a release-independent directory `<outDir>/acme-webroot` is used so
// challenges survive release switches for both default and custom --out.
func ACMEWebrootDir(outDir, decoyRoot string) string {
	if d := strings.TrimSpace(decoyRoot); d != "" {
		return d
	}
	out := strings.TrimSpace(outDir)
	if out == "" {
		out = "/var/lib/trew"
	}
	return filepath.Join(out, "acme-webroot")
}

// RenderServer compiles a validated Server config with default options (HTTP/3 enabled).
func RenderServer(cfg *config.Config) ([]FileSpec, error) {
	return RenderServerWithOptions(cfg, ServerOptions{})
}

// RenderServerWithOptions compiles a validated Server config into standalone Nginx, Xray, RproxyS, Unbound, decoy, and nftables files.
func RenderServerWithOptions(cfg *config.Config, opts ServerOptions) ([]FileSpec, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil {
		return nil, errors.New("RenderServer requires role=server")
	}
	s := cfg.Server
	enableHTTP3 := true
	if opts.EnableHTTP3 != nil {
		enableHTTP3 = *opts.EnableHTTP3
	}

	routes, realityInbounds, xrayJSON, err := buildServerXray(s)
	if err != nil {
		return nil, err
	}
	var files []FileSpec
	files = append(files, FileSpec{Path: XrayServerPath, Content: xrayJSON, Mode: 0o600})

	if s.Preset == config.PresetFull || len(routes) > 0 || hasSharedReality(realityInbounds) || hasNginxL4(s.L4Relays) {
		nginxConf := buildServerNginx(s, routes, realityInbounds, opts.StreamModulePath, enableHTTP3, opts.OutDir, opts.LegacyHTTP2)
		files = append(files, FileSpec{Path: NginxServerPath, Content: []byte(nginxConf), Mode: 0o644})
		files = append(files, FileSpec{Path: DecoyIndexPath, Content: []byte(buildDecoyHTML(s)), Mode: 0o644})
	}
	if s.RproxyS.Enabled {
		rproxyJSON, err := buildServerRproxyS(s)
		if err != nil {
			return nil, err
		}
		files = append(files, FileSpec{Path: RproxySServerPath, Content: rproxyJSON, Mode: 0o600})
	}
	if s.Unbound.Enabled {
		files = append(files, FileSpec{Path: UnboundServerPath, Content: []byte(buildUnbound(s.Unbound)), Mode: 0o644})
	}
	files = append(files, FileSpec{Path: NftServerPath, Content: []byte(buildServerNft(s, routes, realityInbounds, enableHTTP3)), Mode: 0o600})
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
				xhttpSettings := map[string]any{"path": in.Path}
				if mode := strings.TrimSpace(in.Mode); mode != "" {
					xhttpSettings["mode"] = mode
				}
				if extra := strings.TrimSpace(in.Extra); extra != "" {
					extraObj, err := protocol.ParseExtraObject(extra)
					if err != nil {
						return nil, nil, nil, fmt.Errorf("inbound %q: %w", in.ID, err)
					}
					if len(extraObj) > 0 {
						xhttpSettings["extra"] = extraObj
					}
				}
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
						"xhttpSettings": xhttpSettings,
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
			streamSettings := map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        in.RealityTarget,
					"xver":        0,
					"serverNames": []string{realityServerName(in.RealityTarget)},
					"privateKey":  in.PrivateKey,
					"shortIds":    []string{in.ShortID},
				},
			}
			if in.ShareMainPort {
				listenAddr = "127.0.0.1"
				listenPort = internalRealityPort + len(reality) - 1
				streamSettings["sockopt"] = map[string]any{
					"acceptProxyProtocol": true,
				}
			}
			ins = append(ins, map[string]any{
				"tag":      in.ID,
				"listen":   listenAddr,
				"port":     listenPort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []map[string]any{{"id": in.UUID, "flow": "xtls-rprx-vision"}},
					"decryption": "none",
				},
				"streamSettings": streamSettings,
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

func buildServerNginx(s *config.ServerConfig, routes []httpRoute, reality []config.Inbound, streamModule string, enableHTTP3 bool, outDir string, legacyHTTP2 bool) string {
	var b strings.Builder
	sharedReality := hasSharedReality(reality)
	needStream := sharedReality || hasNginxL4(s.L4Relays)

	if needStream && strings.TrimSpace(streamModule) != "" {
		b.WriteString(fmt.Sprintf("load_module %s;\n", strings.TrimSpace(streamModule)))
	}
	b.WriteString(`worker_processes auto;
pid /run/trew-nginx.pid;
error_log /var/log/trew-nginx-error.log warn;

events {
    worker_connections 4096;
}

`)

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

	if needStream {
		b.WriteString("stream {\n")
		if sharedReality {
			seenSNI := map[string]bool{}
			b.WriteString("    map $ssl_preread_server_name $trew_tls_backend {\n")
			for _, k := range keys {
				if k.port == s.ListenPort && k.host != "" && !seenSNI[k.host] {
					seenSNI[k.host] = true
					b.WriteString(fmt.Sprintf("        %s trew_https;\n", k.host))
				}
			}
			for i, in := range reality {
				if in.ShareMainPort {
					sni := realityServerName(in.RealityTarget)
					b.WriteString(fmt.Sprintf("        %s trew_reality_%d;\n", sni, i))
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
		if outDir == "" {
			outDir = "/var/lib/trew"
		}
		decoy = filepath.Join(outDir, "current", "decoy")
	}

	http2Listen := ""
	if legacyHTTP2 {
		http2Listen = " http2"
	}

	seenTCPReuse := map[int]bool{}
	seenUDPReuse := map[int]bool{}

	for _, k := range keys {
		rs := groups[k]
		pubPort := k.port
		if k == mainKey && s.PublicPort > 0 {
			pubPort = s.PublicPort
		} else if len(rs) > 0 && rs[0].PubPort > 0 {
			pubPort = rs[0].PubPort
		}
		b.WriteString("    server {\n")
		if sharedReality && k.port == s.ListenPort {
			// All HTTP virtual hosts sharing the stream-muxed main port must listen on internal proxy_protocol port.
			b.WriteString(fmt.Sprintf("        listen 127.0.0.1:%d ssl proxy_protocol%s;\n", internalHTTPSPort, http2Listen))
			b.WriteString("        set_real_ip_from 127.0.0.1;\n        real_ip_header proxy_protocol;\n")
		} else {
			reuse := ""
			if !seenTCPReuse[k.port] {
				seenTCPReuse[k.port] = true
				reuse = " reuseport"
			}
			b.WriteString(fmt.Sprintf("        listen %d ssl%s%s;\n", k.port, reuse, http2Listen))
		}
		if enableHTTP3 {
			reuse := ""
			if !seenUDPReuse[k.port] {
				seenUDPReuse[k.port] = true
				reuse = " reuseport"
			}
			b.WriteString(fmt.Sprintf("        listen %d quic%s;\n", k.port, reuse))
		}
		if !legacyHTTP2 {
			b.WriteString("        http2 on;\n")
		}
		b.WriteString(fmt.Sprintf("        server_name %s;\n", k.host))
		b.WriteString(fmt.Sprintf("        ssl_certificate %s;\n        ssl_certificate_key %s;\n", certPath, keyPath))
		if enableHTTP3 {
			b.WriteString(fmt.Sprintf("        add_header Alt-Svc 'h3=\":%d\"; ma=86400';\n", pubPort))
		}
		b.WriteString(fmt.Sprintf("        root %q;\n        index index.html;\n", decoy))

		if k == mainKey && s.EnableDoH {
			b.WriteString(fmt.Sprintf("\n        location /dq {\n            proxy_pass http://%s/dq;\n            proxy_http_version 1.1;\n            proxy_set_header Host $host;\n            proxy_buffering off;\n        }\n", internalDoHAddr))
		}
		for _, r := range rs {
			if r.Inbound.Protocol == config.InboundVMessWS {
				b.WriteString(fmt.Sprintf("\n        location %s {\n            if ($http_upgrade != \"websocket\") { return 404; }\n            proxy_pass http://127.0.0.1:%d;\n            proxy_http_version 1.1;\n            proxy_set_header Upgrade $http_upgrade;\n            proxy_set_header Connection \"upgrade\";\n            proxy_set_header Host $host;\n            proxy_buffering off;\n            proxy_request_buffering off;\n            proxy_read_timeout 600s;\n            proxy_send_timeout 600s;\n        }\n", r.Inbound.Path, r.Backend))
			} else {
				b.WriteString(fmt.Sprintf("\n        location %s {\n            proxy_pass http://127.0.0.1:%d;\n            proxy_http_version 1.1;\n            proxy_set_header Host $host;\n            client_max_body_size 0;\n            proxy_buffering off;\n            proxy_request_buffering off;\n            proxy_read_timeout 600s;\n            proxy_send_timeout 600s;\n        }\n", r.Inbound.Path, r.Backend))
			}
		}
		b.WriteString("    }\n")
	}
	if s.Cert.Mode == config.CertHTTP01 {
		var acmeHosts []string
		seenHost := map[string]bool{}
		for _, k := range keys {
			h := strings.TrimSpace(k.host)
			if h != "" && !seenHost[h] {
				seenHost[h] = true
				acmeHosts = append(acmeHosts, h)
			}
		}
		serverName := "_"
		if len(acmeHosts) > 0 {
			serverName = strings.Join(acmeHosts, " ")
		}
		acmeRoot := ACMEWebrootDir(outDir, s.DecoyRoot)
		rootDirective := acmeRoot
		if strings.ContainsAny(acmeRoot, " \t;\"'") {
			rootDirective = fmt.Sprintf("%q", acmeRoot)
		}
		b.WriteString(fmt.Sprintf(`    server {
        listen 80;
        listen [::]:80;
        server_name %s;
        location ^~ /.well-known/acme-challenge/ {
            root %s;
            default_type "text/plain";
            try_files $uri =404;
        }
        location / {
            return 301 https://$host$request_uri;
        }
    }
`, serverName, rootDirective))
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

func buildServerNft(s *config.ServerConfig, routes []httpRoute, reality []config.Inbound, enableHTTP3 bool) string {
	tcpPorts := map[int]bool{}
	udpPorts := map[int]bool{}
	if s.Cert.Mode == config.CertHTTP01 {
		tcpPorts[80] = true
	}
	if s.Preset == config.PresetFull && s.ListenPort > 0 {
		tcpPorts[s.ListenPort] = true
		if enableHTTP3 {
			udpPorts[s.ListenPort] = true
		}
	}
	for _, r := range routes {
		tcpPorts[r.Port] = true
		if enableHTTP3 {
			udpPorts[r.Port] = true
		}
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
	b.WriteString("    }\n")

	var nftRelays []config.L4Relay
	for _, r := range s.L4Relays {
		if r.Enabled && r.Engine == "nftables" {
			nftRelays = append(nftRelays, r)
		}
	}
	if len(nftRelays) > 0 {
		b.WriteString("    chain prerouting {\n        type nat hook prerouting priority dstnat; policy accept;\n")
		for _, r := range nftRelays {
			netLower := strings.ToLower(r.Network)
			target := net.JoinHostPort(r.TargetHost, strconv.Itoa(r.TargetPort))
			if strings.Contains(netLower, "tcp") {
				b.WriteString(fmt.Sprintf("        tcp dport %d dnat to %s\n", r.ListenPort, target))
			}
			if strings.Contains(netLower, "udp") {
				b.WriteString(fmt.Sprintf("        udp dport %d dnat to %s\n", r.ListenPort, target))
			}
		}
		b.WriteString("    }\n")
		b.WriteString("    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n")
		for _, r := range nftRelays {
			netLower := strings.ToLower(r.Network)
			if strings.Contains(netLower, "tcp") {
				b.WriteString(fmt.Sprintf("        ip daddr %s tcp dport %d masquerade\n", r.TargetHost, r.TargetPort))
			}
			if strings.Contains(netLower, "udp") {
				b.WriteString(fmt.Sprintf("        ip daddr %s udp dport %d masquerade\n", r.TargetHost, r.TargetPort))
			}
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func buildServerRproxyS(s *config.ServerConfig) ([]byte, error) {
	rp := s.RproxyS
	certPath := "/var/lib/trew/certs/cert.pem"
	keyPath := "/var/lib/trew/certs/key.pem"
	if s.Cert.CertPath != "" {
		certPath = s.Cert.CertPath
	}
	if s.Cert.KeyPath != "" {
		keyPath = s.Cert.KeyPath
	}

	streamSettings := map[string]any{
		"network":  "tcp",
		"security": "none",
		"sockopt": map[string]any{
			"tcpUserTimeout": 15000,
		},
	}
	if rp.TLS {
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = map[string]any{
			"certificates": []map[string]any{
				{
					"certificateFile": certPath,
					"keyFile":         keyPath,
				},
			},
		}
	}

	ins := []map[string]any{
		{
			"tag":      "rproxys-tunnel",
			"listen":   "0.0.0.0",
			"port":     rp.TunnelPort,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": rp.UUID}},
				"decryption": "none",
			},
			"streamSettings": streamSettings,
		},
	}

	var mapTags []string
	for i, m := range rp.Mappings {
		tag := fmt.Sprintf("rproxys-map-%d", i)
		mapTags = append(mapTags, tag)
		network := strings.TrimSpace(m.Protocol)
		if network == "" {
			network = "tcp,udp"
		}
		ins = append(ins, map[string]any{
			"tag":      tag,
			"listen":   "0.0.0.0",
			"port":     m.ExtPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": m.IntIP,
				"port":    m.IntPort,
				"network": network,
			},
		})
	}

	rules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{"rproxys-tunnel"},
			"domain":      []string{"full:rproxy.trew.internal"},
			"outboundTag": "portal",
		},
	}
	if len(mapTags) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  mapTags,
			"outboundTag": "portal",
		})
	}

	doc := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"reverse": map[string]any{
			"portals": []map[string]any{
				{"tag": "portal", "domain": "rproxy.trew.internal"},
			},
		},
		"inbounds": ins,
		"outbounds": []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "blocked", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"rules": rules,
		},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func buildDecoyHTML(s *config.ServerConfig) string {
	title := strings.TrimSpace(s.Domain)
	if title == "" {
		title = "Service"
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 40rem; margin: 12vh auto; padding: 0 1.25rem; color: #222; line-height: 1.6; }
    h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 0.5rem; }
    p { color: #555; }
  </style>
</head>
<body>
  <h1>%s</h1>
  <p>Service online.</p>
</body>
</html>
`, title, title)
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
