package sys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

func TestRenderClientSystemdAndOpenRCUnits(t *testing.T) {
	for _, svc := range []string{ServiceMosdns, ServiceDNS, ServiceFWD1, ServiceRproxyC, ServiceWG} {
		unit, err := RenderSystemdUnit(svc, "/var/lib/trew")
		if err != nil {
			t.Fatalf("RenderSystemdUnit(%s): %v", svc, err)
		}
		if !strings.Contains(unit, "[Unit]") || !strings.Contains(unit, "[Service]") {
			t.Fatalf("invalid systemd unit for %s:\n%s", svc, unit)
		}
		rc, err := RenderOpenRCScript(svc, "/var/lib/trew")
		if err != nil {
			t.Fatalf("RenderOpenRCScript(%s): %v", svc, err)
		}
		if !strings.HasPrefix(rc, "#!/sbin/openrc-run") {
			t.Fatalf("invalid OpenRC script for %s:\n%s", svc, rc)
		}
	}

	dnsUnit, _ := RenderSystemdUnit(ServiceDNS, "/var/lib/trew")
	if !strings.Contains(dnsUnit, "/usr/local/bin/trew _dns") {
		t.Fatalf("trew-dns unit missing _dns invocation:\n%s", dnsUnit)
	}
}

func TestApplyClientOfflineFailureAndTakeoverConfirmRecover(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")

	cfg := config.DefaultClientConfig()
	cfg.Client.Nodes = []protocol.Node{{
		ID:        "n1",
		Protocol:  protocol.ProtocolVLESS,
		Host:      "a.example.com",
		Port:      443,
		UUID:      "11111111-1111-4111-8111-111111111111",
		Transport: protocol.TransportXHTTP,
		Security:  protocol.SecurityTLS,
		Path:      "/x",
	}}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldRelease := filepath.Join(outDir, "releases", "old-client")
	if err := os.MkdirAll(oldRelease, 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(outDir, "current")
	if err := os.Symlink(oldRelease, currentLink); err != nil {
		t.Fatal(err)
	}

	// 1. Offline xray test failure must not switch current symlink.
	mr := newSystemdMockRunner()
	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "env" && len(args) > 1 && args[1] == "xray" {
			return "bad config", errors.New("exit status 1")
		}
		return "", nil
	}
	if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err == nil {
		t.Fatal("expected ApplyClient to fail on xray run -test")
	}
	if got, _ := os.Readlink(currentLink); got != oldRelease {
		t.Fatalf("current symlink changed on offline failure: got %q, want %q", got, oldRelease)
	}

	// 2. Successful ApplyClient writes takeover-undo.json and switches current.
	mr.runFunc = nil
	if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err != nil {
		t.Fatalf("ApplyClient failed: %v", err)
	}
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	if _, err := os.Stat(undoPath); err != nil {
		t.Fatalf("expected takeover-undo.json to exist: %v", err)
	}
	if got, _ := os.Readlink(currentLink); got == oldRelease {
		t.Fatal("expected current symlink to advance after successful ApplyClient")
	}

	// 3. RecoverTakeover restores oldRelease and clears takeover-undo.json.
	if err := RecoverTakeover(outDir, mr); err != nil {
		t.Fatalf("RecoverTakeover failed: %v", err)
	}
	if got, _ := os.Readlink(currentLink); got != oldRelease {
		t.Fatalf("RecoverTakeover did not restore current symlink: got %q, want %q", got, oldRelease)
	}
	if _, err := os.Stat(undoPath); !os.IsNotExist(err) {
		t.Fatal("expected takeover-undo.json to be removed after RecoverTakeover")
	}

	// 4. Re-apply and ConfirmTakeover removes takeover-undo.json.
	if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err != nil {
		t.Fatalf("second ApplyClient failed: %v", err)
	}
	if err := ConfirmTakeover(outDir); err != nil {
		t.Fatalf("ConfirmTakeover failed: %v", err)
	}
	if _, err := os.Stat(undoPath); !os.IsNotExist(err) {
		t.Fatal("expected takeover-undo.json to be removed after ConfirmTakeover")
	}
}
