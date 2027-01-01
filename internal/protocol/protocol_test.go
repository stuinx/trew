package protocol

import (
	"strings"
	"testing"
)

func TestParseAndExportRoundTrip(t *testing.T) {
	uris := []string{
		"vless://11111111-1111-4111-8111-111111111111@edge.example.com:443?type=xhttp&security=tls&sni=edge.example.com&host=edge.example.com&path=%2Fsecretpath#primary",
		"vless://22222222-2222-4222-8222-222222222222@real.example.com:24443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=pubKeyValue&sid=abcd&fp=chrome#reality",
		"trojan://secretpass@tr.example.com:443?type=ws&security=tls&sni=tr.example.com&path=%2Fsecretws#trojan-node",
		"ss://YWVzLTI1Ni1nY206c3NwYXNz@ss.example.com:8388#ss-node",
		"socks5://user:pass@127.0.0.1:1080#local",
	}
	for _, raw := range uris {
		n, _, err := ParseURI(raw)
		if err != nil {
			t.Fatalf("ParseURI(%s) failed: %v", raw, err)
		}
		out, err := ExportURI(n)
		if err != nil {
			t.Fatalf("ExportURI(%s) failed: %v", n.Protocol, err)
		}
		reparsed, _, err := ParseURI(out)
		if err != nil {
			t.Fatalf("re-parse %s failed: %v", out, err)
		}
		if reparsed.Protocol != n.Protocol || reparsed.Host != n.Host || reparsed.Port != n.Port {
			t.Fatalf("round-trip mismatch: got %+v want %+v", reparsed, n)
		}
		summary := n.RedactedSummary()
		for _, secret := range []string{"11111111", "22222222", "secretpass", "sspass", "/secretpath", "/secretws"} {
			if strings.Contains(summary, secret) {
				t.Fatalf("RedactedSummary leaked secret %q: %q", secret, summary)
			}
		}
	}
}

func TestParseVMessAndBatch(t *testing.T) {
	vmess := &Node{
		ID:         "legacy",
		Protocol:   ProtocolVMess,
		Host:       "old.example.com",
		Port:       443,
		UUID:       "33333333-3333-4333-8333-333333333333",
		Transport:  TransportWS,
		Security:   SecurityTLS,
		SNI:        "old.example.com",
		HostHeader: "old.example.com",
		Path:       "/oldws",
	}
	uri, err := ExportURI(vmess)
	if err != nil {
		t.Fatal(err)
	}
	batch := ParseBatch("# comment line\n\n" + uri + "\nbad://nope\nsocks5://127.0.0.1:1080#s1\n")
	if len(batch.Nodes) != 2 || len(batch.Errors) != 1 {
		t.Fatalf("unexpected batch result: nodes=%d errors=%d (%v)", len(batch.Nodes), len(batch.Errors), batch.Errors)
	}
	if batch.Nodes[0].Protocol != ProtocolVMess || batch.Nodes[0].Path != "/oldws" || batch.Nodes[0].Security != SecurityTLS {
		t.Fatalf("unexpected parsed vmess: %+v", batch.Nodes[0])
	}
}

func TestRewriteRelayPreservesTLSAndReality(t *testing.T) {
	xhttpURI := "vless://11111111-1111-4111-8111-111111111111@landing.example.com:443?type=xhttp&security=tls&path=%2Fmain&mode=stream-up&extra=%7B%7D#edge"
	rewritten, err := RewriteRelay(xhttpURI, "relay.example.com:55533")
	if err != nil {
		t.Fatal(err)
	}
	n, _, err := ParseURI(rewritten)
	if err != nil {
		t.Fatal(err)
	}
	if n.Host != "relay.example.com" || n.Port != 55533 || n.SNI != "landing.example.com" || n.HostHeader != "landing.example.com" || n.Path != "/main" || n.Mode != "stream-up" || n.Extra != "{}" {
		t.Fatalf("unexpected rewritten xhttp node: %+v", n)
	}

	realityURI := "vless://22222222-2222-4222-8222-222222222222@landing.example.com:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=PK123&sid=01#r"
	rewrittenR, err := RewriteRelay(realityURI, "relay.example.com:55534")
	if err != nil {
		t.Fatal(err)
	}
	nr, _, err := ParseURI(rewrittenR)
	if err != nil {
		t.Fatal(err)
	}
	if nr.Host != "relay.example.com" || nr.Port != 55534 || nr.SNI != "www.microsoft.com" || nr.PublicKey != "PK123" || nr.ShortID != "01" {
		t.Fatalf("unexpected rewritten reality node: %+v", nr)
	}
}

func TestBatchUnicodeIDsAndRedactedParseError(t *testing.T) {
	batch := ParseBatch(strings.Join([]string{
		"socks5://127.0.0.1:1080#香港",
		"socks5://127.0.0.1:1081#香港01",
		"socks5://127.0.0.1:1082#日本01",
	}, "\n"))
	if len(batch.Errors) != 0 || len(batch.Nodes) != 3 {
		t.Fatalf("unexpected batch: nodes=%d errors=%v", len(batch.Nodes), batch.Errors)
	}
	seen := map[string]bool{}
	for _, n := range batch.Nodes {
		if n.ID == "" {
			t.Fatalf("node got empty ID: %+v", n)
		}
		if seen[n.ID] {
			t.Fatalf("duplicate node ID %q", n.ID)
		}
		seen[n.ID] = true
	}

	_, _, err := ParseURI("vless://secret-uuid-9999@bad host:443?type=tcp#demo")
	if err == nil {
		t.Fatal("expected parse error for malformed host")
	}
	if strings.Contains(err.Error(), "secret-uuid-9999") {
		t.Fatalf("parse error leaked credential: %v", err)
	}
}

func TestExtraValidationRejectsInvalidJSON(t *testing.T) {
	invalid := []string{
		`{`,
		`null`,
		`[]`,
		`"string"`,
		`123`,
		`true`,
		`{"a":1}{"b":2}`,
		`{"a":1} trailing`,
	}
	for _, raw := range invalid {
		if _, err := ParseExtraObject(raw); err == nil {
			t.Fatalf("expected ParseExtraObject(%q) to fail", raw)
		}
		n := &Node{
			Protocol:  ProtocolVLESS,
			Host:      "edge.example.com",
			Port:      443,
			UUID:      "11111111-1111-4111-8111-111111111111",
			Transport: TransportXHTTP,
			Security:  SecurityTLS,
			Path:      "/main",
			Extra:     raw,
		}
		if err := n.Validate(); err == nil {
			t.Fatalf("expected Node.Validate() to reject extra=%q", raw)
		}
	}
	for _, valid := range []string{"", "   ", "{}", `{"noGRPCHeader":true,"scMaxEachPostBytes":1000000}`} {
		if _, err := ParseExtraObject(valid); err != nil {
			t.Fatalf("unexpected error for valid extra=%q: %v", valid, err)
		}
	}
}

func TestXHTTPExtraAndClientECHRoundTripAndRelay(t *testing.T) {
	extra := `{"noGRPCHeader":true,"xPaddingBytes":"100-1000"}`
	ech := "edge.example.com+udp://1.1.1.1"
	n := &Node{
		ID:            "xhttp-ech",
		Protocol:      ProtocolVLESS,
		Host:          "landing.example.com",
		Port:          443,
		UUID:          "11111111-1111-4111-8111-111111111111",
		Transport:     TransportXHTTP,
		Security:      SecurityTLS,
		SNI:           "landing.example.com",
		HostHeader:    "landing.example.com",
		Path:          "/xhttp-ech",
		Mode:          "packet-up",
		Extra:         extra,
		ECHConfigList: ech,
	}
	exported, err := ExportURI(n)
	if err != nil {
		t.Fatalf("ExportURI: %v", err)
	}
	reparsed, _, err := ParseURI(exported)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if reparsed.Mode != "packet-up" || reparsed.Extra != extra || reparsed.ECHConfigList != ech {
		t.Fatalf("round-trip mismatch: got mode=%q extra=%q ech=%q", reparsed.Mode, reparsed.Extra, reparsed.ECHConfigList)
	}

	relayed, err := RewriteRelay(exported, "relay.example.com:55533")
	if err != nil {
		t.Fatalf("RewriteRelay: %v", err)
	}
	rn, _, err := ParseURI(relayed)
	if err != nil {
		t.Fatalf("ParseURI relayed: %v", err)
	}
	if rn.Host != "relay.example.com" || rn.Port != 55533 || rn.Extra != extra || rn.ECHConfigList != ech || rn.Mode != "packet-up" {
		t.Fatalf("relay rewrite lost fields: %+v", rn)
	}

	tr := &Node{
		Protocol:      ProtocolTrojan,
		Host:          "tr.example.com",
		Port:          443,
		Password:      "secret-tr",
		Transport:     TransportWS,
		Security:      SecurityTLS,
		Path:          "/ws",
		ECHConfigList: ech,
	}
	trURI, err := ExportURI(tr)
	if err != nil {
		t.Fatal(err)
	}
	trParsed, _, err := ParseURI(trURI)
	if err != nil || trParsed.ECHConfigList != ech {
		t.Fatalf("trojan ech round-trip failed: %+v err=%v", trParsed, err)
	}

	vm := &Node{
		Protocol:      ProtocolVMess,
		Host:          "vm.example.com",
		Port:          443,
		UUID:          "33333333-3333-4333-8333-333333333333",
		Transport:     TransportWS,
		Security:      SecurityTLS,
		Path:          "/vm",
		ECHConfigList: ech,
	}
	vmURI, err := ExportURI(vm)
	if err != nil {
		t.Fatal(err)
	}
	vmParsed, _, err := ParseURI(vmURI)
	if err != nil || vmParsed.ECHConfigList != ech {
		t.Fatalf("vmess ech round-trip failed: %+v err=%v", vmParsed, err)
	}
}
