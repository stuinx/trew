package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
)

func TestRenderServerFullWithLegacyVMessAndSharedReality(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "edge.example.com"
	cfg.Server.ListenPort = 20443
	cfg.Server.PublicPort = 20443
	cfg.Server.NATMode = true
	cfg.Server.Unbound.ForwardUpstreams = []string{"1.1.1.1", "8.8.8.8"}
	priv, pub, err := config.GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Inbounds = append(cfg.Server.Inbounds,
		config.Inbound{
			ID:       "legacy-same-port",
			Enabled:  true,
			Protocol: config.InboundVMessWS,
			UUID:     "33333333-3333-4333-8333-333333333333",
			Path:     "/oldws-same",
			Host:     "old-same.example.com",
		},
		config.Inbound{
			ID:         "legacy-separate-port",
			Enabled:    true,
			Protocol:   config.InboundVMessWS,
			UUID:       "55555555-5555-4555-8555-555555555555",
			Path:       "/oldws-sep",
			Host:       "old-sep.example.com",
			ListenPort: 20444,
			PublicPort: 20444,
		},
		config.Inbound{
			ID:            "reality-shared",
			Enabled:       true,
			Protocol:      config.InboundVLESSReality,
			UUID:          "44444444-4444-4444-8444-444444444444",
			ShareMainPort: true,
			RealityTarget: "www.microsoft.com:443",
			PrivateKey:    priv,
			PublicKey:     pub,
			ShortID:       "01ab",
		},
	)

	files, err := RenderServerWithOptions(cfg, ServerOptions{
		StreamModulePath: "/usr/lib/nginx/modules/ngx_stream_module.so",
	})
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}

	nginx := byPath[NginxServerPath]
	for _, want := range []string{
		"load_module /usr/lib/nginx/modules/ngx_stream_module.so;",
		"events {",
		"access_log off;",
		"stream {",
		"ssl_preread on;",
		"proxy_protocol on;",
		"old-same.example.com trew_https;",
		"www.microsoft.com trew_reality_0;",
		"listen 127.0.0.1:10443 ssl proxy_protocol;",
		"listen 20443 quic reuseport;",
		`add_header Alt-Svc 'h3=":20443"; ma=86400';`,
		"proxy_request_buffering off;",
		"client_max_body_size 0;",
		"location /dq {",
		"server_name old-sep.example.com;",
		"listen 20444 ssl reuseport;",
		"location /oldws-sep {",
	} {
		if !strings.Contains(nginx, want) {
			t.Fatalf("nginx missing %q in:\n%s", want, nginx)
		}
	}
	if strings.Contains(nginx, `h3=":443"`) {
		t.Fatal("nginx hardcoded port 443 in Alt-Svc")
	}
	if count := strings.Count(nginx, "listen 20443 quic reuseport;"); count != 1 {
		t.Fatalf("expected exactly one quic reuseport on 20443, got %d", count)
	}
	if count := strings.Count(nginx, "listen 20443 ssl"); count != 0 {
		t.Fatalf("expected no public TCP ssl listener on 20443 when stream-muxed, got %d", count)
	}

	var xrayDoc map[string]any
	if err := json.Unmarshal([]byte(byPath[XrayServerPath]), &xrayDoc); err != nil {
		t.Fatal(err)
	}
	ins := xrayDoc["inbounds"].([]any)
	if len(ins) != 4 {
		t.Fatalf("expected 4 xray inbounds, got %d", len(ins))
	}
	realityIn := ins[3].(map[string]any)
	ss := realityIn["streamSettings"].(map[string]any)
	sockopt, ok := ss["sockopt"].(map[string]any)
	if !ok || sockopt["acceptProxyProtocol"] != true {
		t.Fatalf("shared REALITY inbound missing acceptProxyProtocol: %v", ss)
	}

	unbound := byPath[UnboundServerPath]
	for _, want := range []string{"port: 5353", "prefetch: yes", "edns-buffer-size: 1232", "forward-zone:", "forward-addr: 1.1.1.1"} {
		if !strings.Contains(unbound, want) {
			t.Fatalf("unbound missing %q in:\n%s", want, unbound)
		}
	}

	nft := byPath[NftServerPath]
	if !strings.Contains(nft, "table ip trew") || strings.Contains(nft, "flush ruleset") {
		t.Fatalf("unexpected nftables output:\n%s", nft)
	}
}

func TestRenderServerHTTP3Disabled(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "h2.example.com"
	f := false
	files, err := RenderServerWithOptions(cfg, ServerOptions{EnableHTTP3: &f})
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, file := range files {
		byPath[file.Path] = string(file.Content)
	}
	nginx := byPath[NginxServerPath]
	if strings.Contains(nginx, "quic") || strings.Contains(nginx, "Alt-Svc") {
		t.Fatalf("expected no quic/Alt-Svc when HTTP/3 disabled:\n%s", nginx)
	}
}

func TestRenderServerReuseportDeduplicatedOnSamePort(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "a.example.com"
	cfg.Server.Inbounds = append(cfg.Server.Inbounds, config.Inbound{
		ID:       "b-site",
		Enabled:  true,
		Protocol: config.InboundVMessWS,
		UUID:     "33333333-3333-4333-8333-333333333333",
		Path:     "/bws",
		Host:     "b.example.com",
	})
	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}
	nginx := byPath[NginxServerPath]
	if count := strings.Count(nginx, "listen 443 ssl reuseport;"); count != 1 {
		t.Fatalf("expected 1 tcp reuseport on 443, got %d:\n%s", count, nginx)
	}
	if count := strings.Count(nginx, "listen 443 quic reuseport;"); count != 1 {
		t.Fatalf("expected 1 quic reuseport on 443, got %d:\n%s", count, nginx)
	}
	decoy, ok := byPath[DecoyIndexPath]
	if !ok || !strings.Contains(decoy, "<!DOCTYPE html>") {
		t.Fatalf("expected decoy/index.html to be rendered, got %q", decoy)
	}
}

func TestRenderServerRproxySAndNftablesL4Relay(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetRelay)
	cfg.Server.RproxyS = config.RproxySConfig{
		Enabled:    true,
		TunnelPort: 24443,
		UUID:       "77777777-7777-4777-8777-777777777777",
		TLS:        true,
		Mappings: []config.PortMapping{
			{Protocol: "tcp,udp", ExtPort: 28080, IntIP: "192.168.1.10", IntPort: 8080},
		},
	}
	cfg.Server.L4Relays = []config.L4Relay{
		{
			ID:         "hk-edge",
			Enabled:    true,
			Engine:     "nftables",
			Network:    "tcp,udp",
			ListenPort: 30443,
			TargetHost: "203.0.113.10",
			TargetPort: 443,
		},
	}

	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]FileSpec{}
	for _, f := range files {
		byPath[f.Path] = f
	}

	rpSpec, ok := byPath[RproxySServerPath]
	if !ok {
		t.Fatalf("missing %s", RproxySServerPath)
	}
	var rpDoc map[string]any
	if err := json.Unmarshal(rpSpec.Content, &rpDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := rpDoc["reverse"]; ok {
		t.Fatalf("rproxys config must not contain legacy top-level reverse block: %s", string(rpSpec.Content))
	}
	rpOuts := rpDoc["outbounds"].([]any)
	for _, ob := range rpOuts {
		if ob.(map[string]any)["protocol"] == "blackhole" {
			t.Fatalf("rproxys config must not contain deprecated blackhole outbound: %s", string(rpSpec.Content))
		}
	}
	rpIns := rpDoc["inbounds"].([]any)
	if len(rpIns) != 2 {
		t.Fatalf("expected 2 rproxys inbounds (tunnel + mapping), got %d", len(rpIns))
	}
	tunnel := rpIns[0].(map[string]any)
	clients := tunnel["settings"].(map[string]any)["clients"].([]any)
	rev, ok := clients[0].(map[string]any)["reverse"].(map[string]any)
	if !ok || rev["tag"] != "rproxy-portal" {
		t.Fatalf("rproxys tunnel client missing reverse.tag=rproxy-portal: %v", clients[0])
	}
	routingRules := rpDoc["routing"].(map[string]any)["rules"].([]any)
	if len(routingRules) != 1 || routingRules[0].(map[string]any)["outboundTag"] != "rproxy-portal" {
		t.Fatalf("unexpected rproxys routing rules: %v", routingRules)
	}
	if strings.Contains(string(rpSpec.Content), "rproxy.trew.internal") {
		t.Fatalf("rproxys config must not contain legacy domain rproxy.trew.internal: %s", string(rpSpec.Content))
	}
	ss := tunnel["streamSettings"].(map[string]any)
	if ss["security"] != "tls" {
		t.Fatalf("expected tls security on rproxys tunnel, got %v", ss["security"])
	}
	sockopt := ss["sockopt"].(map[string]any)
	if sockopt["tcpUserTimeout"] != float64(15000) {
		t.Fatalf("expected tcpUserTimeout=15000, got %v", sockopt["tcpUserTimeout"])
	}
	mapping := rpIns[1].(map[string]any)
	if mapping["protocol"] != "dokodemo-door" {
		t.Fatalf("expected dokodemo-door mapping, got %v", mapping["protocol"])
	}
	if !strings.Contains(string(rpSpec.Content), "/var/lib/trew/certs/cert.pem") {
		t.Fatalf("expected default cert path in rproxys config: %s", string(rpSpec.Content))
	}

	nft := string(byPath[NftServerPath].Content)
	for _, want := range []string{
		"table ip trew {",
		"chain prerouting {",
		"tcp dport 30443 dnat to 203.0.113.10:443",
		"udp dport 30443 dnat to 203.0.113.10:443",
		"chain postrouting {",
		"ip daddr 203.0.113.10 tcp dport 443 masquerade",
		"ip daddr 203.0.113.10 udp dport 443 masquerade",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("nftables missing %q in:\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "flush ruleset") {
		t.Fatalf("nftables must never flush ruleset:\n%s", nft)
	}
}

func TestRenderServerDecoyFileMode(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "decoy.example.com"
	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == DecoyIndexPath {
			if f.Mode != 0o644 {
				t.Fatalf("decoy/index.html mode = %o, want 0644", f.Mode)
			}
			if !strings.Contains(string(f.Content), "decoy.example.com") {
				t.Fatalf("decoy/index.html missing domain: %s", string(f.Content))
			}
			return
		}
	}
	t.Fatalf("missing %s", DecoyIndexPath)
}

func TestRenderServerXHTTPStreamingHTTP11(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "vpn.trew-test.local"
	cfg.Server.Inbounds[0].Path = "/xhttp-verify"
	cfg.Server.Inbounds = append(cfg.Server.Inbounds,
		config.Inbound{
			ID:       "vmess-same",
			Protocol: config.InboundVMessWS,
			Enabled:  true,
			UUID:     "22222222-2222-4222-8222-222222222222",
			Path:     "/vmess-ws",
		},
		config.Inbound{
			ID:            "reality-shared",
			Protocol:      config.InboundVLESSReality,
			Enabled:       true,
			ShareMainPort: true,
			ListenPort:    443,
			UUID:          "33333333-3333-4333-8333-333333333333",
			RealityTarget: "reality.trew-test.local:443",
			PrivateKey:    "privkey",
			PublicKey:     "pubkey",
			ShortID:       "0123456789abcdef",
		},
	)

	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatalf("RenderServer: %v", err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}

	nginx := byPath[NginxServerPath]
	locIdx := strings.Index(nginx, "location /xhttp-verify {")
	if locIdx < 0 {
		t.Fatalf("missing XHTTP location block:\n%s", nginx)
	}
	end := strings.Index(nginx[locIdx:], "}")
	xhttpBlock := nginx[locIdx : locIdx+end+1]
	for _, want := range []string{
		"proxy_pass http://127.0.0.1:10080;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $host;",
		"client_max_body_size 0;",
		"proxy_buffering off;",
		"proxy_request_buffering off;",
		"proxy_read_timeout 600s;",
		"proxy_send_timeout 600s;",
	} {
		if !strings.Contains(xhttpBlock, want) {
			t.Fatalf("XHTTP nginx block missing %q:\n%s", want, xhttpBlock)
		}
	}
	if strings.Contains(xhttpBlock, "grpc_pass") {
		t.Fatalf("XHTTP nginx block must use verified HTTP/1.1 streaming proxy_pass, not grpc_pass:\n%s", xhttpBlock)
	}

	// Production Xray freedom outbound must never embed a loopback allow rule.
	xray := byPath[XrayServerPath]
	if strings.Contains(xray, `"firewall"`) || strings.Contains(xray, "127.0.0.1/32") {
		t.Fatalf("production Xray config must not contain freedom firewall allow rules:\n%s", xray)
	}
	for _, want := range []string{`"acceptProxyProtocol": true`, `"flow": "xtls-rprx-vision"`, `"xver": 0`} {
		if !strings.Contains(xray, want) {
			t.Fatalf("Xray config missing REALITY setting %s:\n%s", want, xray)
		}
	}
}

func TestRenderServerHTTP01Port80ChallengeAndNft(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "acme.trew-test.local"
	cfg.Server.DecoyRoot = "/var/lib/trew/decoy"
	cfg.Server.Cert.Mode = config.CertHTTP01

	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatalf("RenderServer http-01: %v", err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}

	nginx := byPath[NginxServerPath]
	for _, want := range []string{
		"listen 80;",
		"listen [::]:80;",
		"server_name acme.trew-test.local;",
		"location ^~ /.well-known/acme-challenge/ {",
		"root /var/lib/trew/decoy;",
		"return 301 https://$host$request_uri;",
	} {
		if !strings.Contains(nginx, want) {
			t.Fatalf("http-01 nginx missing %q:\n%s", want, nginx)
		}
	}

	nft := byPath[NftServerPath]
	if !strings.Contains(nft, "80") {
		t.Fatalf("http-01 nftables should allow tcp port 80:\n%s", nft)
	}

	// Non-http-01 modes should not open port 80 challenge listener.
	cfg.Server.Cert.Mode = config.CertCFDNS01
	files2, err := RenderServer(cfg)
	if err != nil {
		t.Fatalf("RenderServer cf-dns01: %v", err)
	}
	for _, f := range files2 {
		if f.Path == NginxServerPath && strings.Contains(string(f.Content), "listen 80;") {
			t.Fatalf("cf-dns01 nginx should not open port 80:\n%s", string(f.Content))
		}
	}
}

func TestRenderServerXHTTPModeAndExtraObject(t *testing.T) {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "edge.example.com"
	cfg.Server.Inbounds = append(cfg.Server.Inbounds, config.Inbound{
		ID:       "pkt-in",
		Enabled:  true,
		Protocol: config.InboundVLESSXHTTP,
		UUID:     "22222222-2222-4222-8222-222222222222",
		Path:     "/pkt-up",
		Mode:     "packet-up",
		Extra:    `{"noGRPCHeader":true,"scMaxEachPostBytes":1000000}`,
	})

	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatalf("RenderServer: %v", err)
	}
	var xrayDoc map[string]any
	for _, f := range files {
		if f.Path == XrayServerPath {
			if err := json.Unmarshal(f.Content, &xrayDoc); err != nil {
				t.Fatal(err)
			}
		}
	}
	ins := xrayDoc["inbounds"].([]any)
	defXS := ins[0].(map[string]any)["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)
	if _, hasMode := defXS["mode"]; hasMode {
		t.Fatalf("default server xhttp inbound should omit mode: %v", defXS)
	}
	if _, hasExtra := defXS["extra"]; hasExtra {
		t.Fatalf("default server xhttp inbound should omit extra: %v", defXS)
	}

	pktXS := ins[1].(map[string]any)["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)
	if pktXS["path"] != "/pkt-up" || pktXS["mode"] != "packet-up" {
		t.Fatalf("unexpected server xhttpSettings: %v", pktXS)
	}
	extraObj, ok := pktXS["extra"].(map[string]any)
	if !ok {
		t.Fatalf("expected server xhttpSettings.extra to be JSON object, got %T", pktXS["extra"])
	}
	if extraObj["noGRPCHeader"] != true || extraObj["scMaxEachPostBytes"] != float64(1000000) {
		t.Fatalf("unexpected server xhttpSettings.extra: %v", extraObj)
	}
}
