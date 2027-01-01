package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

func TestRenderClientFullStack(t *testing.T) {
	cfg := config.DefaultClientConfig()
	cfg.Client.LANCIDR = "192.168.50.0/24"
	cfg.Client.Nodes = []protocol.Node{
		{
			ID:        "hk1",
			Protocol:  protocol.ProtocolVLESS,
			Host:      "hk1.example.com",
			Port:      443,
			UUID:      "11111111-1111-4111-8111-111111111111",
			Transport: protocol.TransportXHTTP,
			Security:  protocol.SecurityTLS,
			Path:      "/xhttp",
			SNI:       "hk1.example.com",
		},
		{
			ID:        "jp1",
			Protocol:  protocol.ProtocolTrojan,
			Host:      "jp1.example.com",
			Port:      443,
			Password:  "secret-pass",
			Transport: protocol.TransportTCP,
			Security:  protocol.SecurityTLS,
		},
	}
	cfg.Client.MainPool = []string{"hk1", "jp1"}
	cfg.Client.NodeSM.OpenAI = config.NodeSMGroup{Mode: "node", Primary: "jp1"}
	cfg.Client.NodeCU = []config.CustomRule{{Name: "work", NodeID: "hk1", Domains: []string{"domain:corp.example.com"}}}
	cfg.Client.NodeDT = config.NodeDTConfig{
		NodeID:      "jp1",
		DirectIPs:   []string{"192.168.50.10"},
		GlobalIPs:   []string{"192.168.50.20"},
		CHNProxyIPs: []string{"192.168.50.30"},
	}
	cfg.Client.DNS.ListB = []string{"domain:blocked.example.com"}
	cfg.Client.DNS.ListW = []string{"domain:direct.example.com"}
	cfg.Client.DNS.BlockPort53 = true
	cfg.Client.DNS.BlockQUIC = true
	cfg.Client.DNS.FilterAAAA = true
	cfg.Client.FWD0 = config.FWDConfig{Enabled: true, ListenPort: 20443, UUID: "22222222-2222-4222-8222-222222222222"}
	cfg.Client.FWD1 = config.FWDConfig{Enabled: true, ListenPort: 20444, UUID: "33333333-3333-4333-8333-333333333333", TargetNode: "jp1"}
	cfg.Client.RproxyS = config.RproxySConfig{Enabled: true, TunnelPort: 24443, UUID: "44444444-4444-4444-8444-444444444444"}
	cfg.Client.RproxyC = config.RproxyCConfig{Enabled: true, Server: "relay.example.com", Port: 24443, UUID: "44444444-4444-4444-8444-444444444444", TLS: true}
	cfg.Client.WireGuard = config.WireGuardConfig{Enabled: true, Port: 51820, Subnet: "172.16.66.1/24"}

	files, err := RenderClient(cfg, "/var/lib/trew/rules")
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Content)
	}

	// Verify mosdns/config.yaml
	mos := byPath[MosdnsClientPath]
	for _, want := range []string{
		"127.0.0.1:5341",
		"lazy_cache_ttl: 86400",
		"nftset ip,trew,listB,ipv4_addr,32",
		"nftset ip,trew,listW,ipv4_addr,32",
		"threshold: 100",
		"qtype 28",
		"hk1.example.com",
		"domain:blocked.example.com",
		"domain:direct.example.com",
	} {
		if !strings.Contains(mos, want) {
			t.Fatalf("mosdns missing %q in:\n%s", want, mos)
		}
	}

	// Verify nftables/trew-client.nft
	nft := byPath[NftClientPath]
	for _, want := range []string{
		"table ip trew {",
		"set GlobalDNS",
		"set V2NODE",
		"set CHNROUTE",
		"flags interval, timeout",
		"set listBlan",
		"set listWlan",
		"udp dport { 67, 68, 123, 5353 } return",
		"tcp dport { 53, 853 } drop",
		"udp dport 443 drop",
		"tcp flags syn tcp option maxseg size set rt mtu",
		"meta mark 0xff return",
		"tproxy to 127.0.0.1:9896 meta mark set 0x9",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("nftables missing %q in:\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "flush ruleset") {
		t.Fatal("client nftables must never flush ruleset")
	}

	// Verify xray/config.json
	var xrayDoc map[string]any
	if err := json.Unmarshal([]byte(byPath[XrayClientPath]), &xrayDoc); err != nil {
		t.Fatal(err)
	}
	xrayStr := byPath[XrayClientPath]
	for _, want := range []string{
		`"port": 9896`,
		`"routeOnly": true`,
		`"fwd0-in"`,
		`"192.168.50.0/24"`,
		`"mark": 255`,
		`"domain:openai.com"`,
		`"domain:steampowered.com"`,
		`"main-pool"`,
	} {
		if !strings.Contains(xrayStr, want) {
			t.Fatalf("client xray missing %q", want)
		}
	}

	// Verify isolated instances & WireGuard
	for _, p := range []string{FWD1ClientPath, RproxySClientPath, RproxyCClientPath} {
		body, ok := byPath[p]
		if !ok {
			t.Fatalf("missing %s", p)
		}
		if !strings.Contains(body, `"mark": 255`) || !strings.Contains(body, `"tcpUserTimeout": 15000`) {
			t.Fatalf("%s missing mark:255 or tcpUserTimeout:15000:\n%s", p, body)
		}
	}
	for _, p := range []string{RproxySClientPath, RproxyCClientPath} {
		var doc map[string]any
		if err := json.Unmarshal([]byte(byPath[p]), &doc); err != nil {
			t.Fatal(err)
		}
		if _, ok := doc["reverse"]; ok {
			t.Fatalf("%s must not contain legacy top-level reverse block:\n%s", p, byPath[p])
		}
		for _, ob := range doc["outbounds"].([]any) {
			if ob.(map[string]any)["protocol"] == "blackhole" {
				t.Fatalf("%s must not contain deprecated blackhole outbound:\n%s", p, byPath[p])
			}
		}
		if strings.Contains(byPath[p], "rproxy.trew.internal") {
			t.Fatalf("%s must not contain legacy rproxy.trew.internal domain:\n%s", p, byPath[p])
		}
	}
	var rcDoc map[string]any
	_ = json.Unmarshal([]byte(byPath[RproxyCClientPath]), &rcDoc)
	rcOb0 := rcDoc["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	rcRev, ok := rcOb0["reverse"].(map[string]any)
	if !ok || rcRev["tag"] != "rproxy-bridge" {
		t.Fatalf("rproxyc-tunnel outbound missing reverse.tag=rproxy-bridge: %v", rcOb0)
	}
	rcRules := rcDoc["routing"].(map[string]any)["rules"].([]any)
	if len(rcRules) != 1 || rcRules[0].(map[string]any)["outboundTag"] != "direct" {
		t.Fatalf("unexpected rproxyc routing rules: %v", rcRules)
	}
	if !strings.Contains(byPath[WireGuardClientPath], "ListenPort = 51820") {
		t.Fatalf("unexpected wg0.conf:\n%s", byPath[WireGuardClientPath])
	}
}

func TestRenderClientXHTTPExtraObjectAndECH(t *testing.T) {
	cfg := config.DefaultClientConfig()
	cfg.Client.Nodes = []protocol.Node{
		{
			ID:        "legacy",
			Protocol:  protocol.ProtocolVLESS,
			Host:      "legacy.example.com",
			Port:      443,
			UUID:      "11111111-1111-4111-8111-111111111111",
			Transport: protocol.TransportXHTTP,
			Security:  protocol.SecurityTLS,
			Path:      "/legacy",
			SNI:       "legacy.example.com",
		},
		{
			ID:            "xhttp-full",
			Protocol:      protocol.ProtocolVLESS,
			Host:          "edge.example.com",
			Port:          443,
			UUID:          "22222222-2222-4222-8222-222222222222",
			Transport:     protocol.TransportXHTTP,
			Security:      protocol.SecurityTLS,
			Path:          "/pkt",
			HostHeader:    "edge.example.com",
			Mode:          "packet-up",
			Extra:         `{"noGRPCHeader":true,"scMaxEachPostBytes":1000000}`,
			SNI:           "edge.example.com",
			ECHConfigList: "edge.example.com+udp://1.1.1.1",
		},
	}

	files, err := RenderClient(cfg, "/var/lib/trew/rules")
	if err != nil {
		t.Fatalf("RenderClient: %v", err)
	}
	var xrayDoc map[string]any
	for _, f := range files {
		if f.Path == XrayClientPath {
			if err := json.Unmarshal(f.Content, &xrayDoc); err != nil {
				t.Fatal(err)
			}
		}
	}
	obs := xrayDoc["outbounds"].([]any)
	legacySS := obs[0].(map[string]any)["streamSettings"].(map[string]any)
	if _, hasExtra := legacySS["xhttpSettings"].(map[string]any)["extra"]; hasExtra {
		t.Fatalf("legacy node should not emit extra: %v", legacySS["xhttpSettings"])
	}
	if _, hasECH := legacySS["tlsSettings"].(map[string]any)["echConfigList"]; hasECH {
		t.Fatalf("legacy node should not emit echConfigList: %v", legacySS["tlsSettings"])
	}

	fullSS := obs[1].(map[string]any)["streamSettings"].(map[string]any)
	xs := fullSS["xhttpSettings"].(map[string]any)
	if xs["path"] != "/pkt" || xs["host"] != "edge.example.com" || xs["mode"] != "packet-up" {
		t.Fatalf("unexpected xhttpSettings top-level fields: %v", xs)
	}
	extraObj, ok := xs["extra"].(map[string]any)
	if !ok {
		t.Fatalf("expected xhttpSettings.extra to be a JSON object, got %T (%v)", xs["extra"], xs["extra"])
	}
	if extraObj["noGRPCHeader"] != true || extraObj["scMaxEachPostBytes"] != float64(1000000) {
		t.Fatalf("unexpected xhttpSettings.extra contents: %v", extraObj)
	}
	if _, hasXMUX := extraObj["xmux"]; hasXMUX {
		t.Fatalf("xmux must not be hardcoded: %v", extraObj)
	}
	ts := fullSS["tlsSettings"].(map[string]any)
	if ts["echConfigList"] != "edge.example.com+udp://1.1.1.1" {
		t.Fatalf("unexpected tlsSettings.echConfigList: %v", ts)
	}
}
