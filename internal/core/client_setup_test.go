package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/sys"
)

func TestClientSetupAndMenu(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	outDir := filepath.Join(dir, "runtime")
	nodes := filepath.Join(dir, "nodes.txt")
	const credential = "synthetic-test-password"
	const uri = "socks5://user:" + credential + "@192.0.2.1:1080#test-node"
	if err := os.WriteFile(nodes, []byte(uri+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--role", "client", "--config", cfgPath, "--out", outDir}
	var out bytes.Buffer
	input := "eth1\n192.168.50.23/24\n" + nodes + "\n"
	if err := RunSetup(args, strings.NewReader(input), &out, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("setup without confirmation wrote configuration or could not check path: %v", err)
	}

	out.Reset()
	// The first 2 lists nodes. The second action must read the following buffered
	// pathname, then 5 followed by n declines live network takeover.
	if err := RunSetup(args, strings.NewReader(input+"y\n2\n3\n"+nodes+"\n5\nn\n0\n"), &out, &out); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Role != config.RoleClient || cfg.Client.LANCIDR != "192.168.50.0/24" || len(cfg.Client.Nodes) != 2 {
		t.Fatal("expected Client configuration with the normalized LAN and both nodes")
	}
	shown := out.String()
	if !strings.Contains(shown, "trew Client | 客户端") ||
		!strings.Contains(shown, "客户端节点（1 个）") ||
		!strings.Contains(shown, "确认接管") ||
		strings.Contains(shown, "trew-nginx") ||
		strings.Contains(shown, credential) {
		t.Fatal("Client menu did not display the expected role and redacted status")
	}
	for _, name := range []string{"current", sys.TakeoverUndoFilename} {
		if _, err := os.Stat(filepath.Join(outDir, name)); !os.IsNotExist(err) {
			t.Fatalf("setup or declined apply changed runtime state at %s: %v", name, err)
		}
	}
	if err := RunSetup([]string{"--config", cfgPath}, strings.NewReader(""), &out, &out); err == nil {
		t.Fatal("Server setup accepted an existing Client configuration")
	}
}
