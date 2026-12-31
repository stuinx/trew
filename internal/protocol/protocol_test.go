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
