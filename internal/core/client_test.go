package core

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
)

func TestClientNodeCRUDAndBatchAdd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultClientConfig()
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	batchInput := strings.Join([]string{
		"vless://11111111-1111-4111-8111-111111111111@a.example.com:443?type=xhttp&security=tls&path=%2Fx#HK-1",
		"trojan://secretpass@b.example.com:443?security=tls#JP-1",
	}, "\n")

	res, err := AddClientNodes(cfgPath, batchInput, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("expected 2 added nodes, got %d", len(res.Nodes))
	}

	list, err := ListClientNodes(cfgPath)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 listed nodes, got %d err=%v", len(list), err)
	}

	exported, err := ExportClientNodes(cfgPath, "")
	if err != nil || len(exported) != 2 {
		t.Fatalf("expected 2 exported URIs, got %d err=%v", len(exported), err)
	}

	if err := DeleteClientNode(cfgPath, list[0].ID); err != nil {
		t.Fatal(err)
	}
	list, _ = ListClientNodes(cfgPath)
	if len(list) != 1 {
		t.Fatalf("expected 1 node after delete, got %d", len(list))
	}

	// Verify RunClient CLI wrapper for `client node list`
	var out, errBuf bytes.Buffer
	if err := RunClient([]string{"node", "list", "--config", cfgPath}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("RunClient node list failed: %v (%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "b.example.com") {
		t.Fatalf("unexpected RunClient list output:\n%s", out.String())
	}
}
