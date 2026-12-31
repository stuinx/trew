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
}
