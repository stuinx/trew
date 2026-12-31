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
	cfg.Server.Inbounds = append(cfg.Server.Inbounds,
		config.Inbound{
			ID:         "legacy-vmess",
			Enabled:    true,
			Protocol:   config.InboundVMessWS,
			UUID:       "33333333-3333-4333-8333-333333333333",
			Path:       "/oldws",
			Host:       "old.example.com",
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
			PrivateKey:    "priv",
			ShortID:       "01ab",
		},
	)

	files, err := RenderServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}

	nginx := byPath[NginxServerPath]
	for _, want := range []string{
		"access_log off;",
		"stream {",
		"ssl_preread on;",
		"proxy_protocol on;",
		"www.microsoft.com trew_reality_0;",
		"listen 127.0.0.1:10443 ssl proxy_protocol;",
		"listen 20443 quic reuseport;",
		`add_header Alt-Svc 'h3=":20443"; ma=86400';`,
		"location /dq {",
		"server_name old.example.com;",
		"listen 20444 ssl reuseport;",
		"location /oldws {",
	} {
		if !strings.Contains(nginx, want) {
			t.Fatalf("nginx missing %q in:\n%s", want, nginx)
		}
	}
	if strings.Contains(nginx, `h3=":443"`) {
		t.Fatal("nginx hardcoded port 443 in Alt-Svc")
	}

	var xrayDoc map[string]any
	if err := json.Unmarshal([]byte(byPath[XrayServerPath]), &xrayDoc); err != nil {
		t.Fatal(err)
	}
	ins := xrayDoc["inbounds"].([]any)
	if len(ins) != 3 {
		t.Fatalf("expected 3 xray inbounds, got %d", len(ins))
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
