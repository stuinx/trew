package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
)

func TestServerNodeCRUDAndExport(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// Add vless-reality (auto generates Reality keypair)
	realNode, err := AddServerNode(cfgPath, AddNodeOptions{
		ID:       "rel1",
		Protocol: config.InboundVLESSReality,
	})
	if err != nil {
		t.Fatal(err)
	}
	if realNode.PrivateKey == "" || realNode.PublicKey == "" || realNode.ShortID == "" {
		t.Fatalf("expected auto-generated reality keys, got %+v", realNode)
	}

	// Add vmess-ws migration node
	vmNode, err := AddServerNode(cfgPath, AddNodeOptions{
		ID:         "legacy1",
		Protocol:   config.InboundVMessWS,
		Path:       "/oldws",
		Host:       "a.example.com",
		ListenPort: 20444,
	})
	if err != nil {
		t.Fatal(err)
	}
	if vmNode.Path != "/oldws" {
		t.Fatalf("unexpected vmess path: %q", vmNode.Path)
	}

	nodes, err := ListServerNodes(cfgPath)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d (err=%v)", len(nodes), err)
	}

	// Export all enabled nodes
	exported, err := ExportServerNodes(cfgPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(exported) != 3 {
		t.Fatalf("expected 3 exported URIs, got %d", len(exported))
	}
	if !strings.HasPrefix(exported[0].URI, "vless://") || !strings.HasPrefix(exported[1].URI, "vless://") || !strings.HasPrefix(exported[2].URI, "vmess://") {
		t.Fatalf("unexpected exported URIs: %+v", exported)
	}

	// Disable & enable
	disabled, err := SetServerNodeEnabled(cfgPath, "legacy1", false)
	if err != nil || disabled.Enabled {
		t.Fatalf("disable failed: %+v err=%v", disabled, err)
	}
	exported, err = ExportServerNodes(cfgPath, "", "")
	if err != nil || len(exported) != 2 {
		t.Fatalf("expected 2 enabled exported URIs after disable, got %d (err=%v)", len(exported), err)
	}
	enabled, err := SetServerNodeEnabled(cfgPath, "legacy1", true)
	if err != nil || !enabled.Enabled {
		t.Fatalf("enable failed: %+v err=%v", enabled, err)
	}

	// Delete
	if err := DeleteServerNode(cfgPath, "legacy1"); err != nil {
		t.Fatal(err)
	}
	nodes, _ = ListServerNodes(cfgPath)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes after delete, got %d", len(nodes))
	}
}

func TestServerCertSelfSignedImportAndInspect(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	outDir := filepath.Join(dir, "var")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	st, err := GenerateServerSelfSignedCert(cfgPath, outDir, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Valid || !st.SelfSigned || !st.KeyMatched {
		t.Fatalf("unexpected self-signed status: %+v", st)
	}

	inspected, err := InspectServerCert(cfgPath, outDir, now)
	if err != nil || !inspected.Valid {
		t.Fatalf("inspect failed: %+v err=%v", inspected, err)
	}

	// Import external PEM pair
	cPEM, kPEM, err := cert.GenerateSelfSigned([]string{"example.com"}, now)
	if err != nil {
		t.Fatal(err)
	}
	srcCert := filepath.Join(dir, "in.crt")
	srcKey := filepath.Join(dir, "in.key")
	if err := os.WriteFile(srcCert, cPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcKey, kPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	impSt, err := ImportServerCert(cfgPath, outDir, srcCert, srcKey)
	if err != nil || !impSt.Valid {
		t.Fatalf("import failed: %+v err=%v", impSt, err)
	}
	updatedCfg, err := config.Load(cfgPath)
	if err != nil || updatedCfg.Server.Cert.Mode != config.CertPEM {
		t.Fatalf("expected cert mode pem after import, got %+v err=%v", updatedCfg, err)
	}
}

func TestRunServerUnitsRender(t *testing.T) {
	var out, errBuf strings.Builder
	if err := RunServer([]string{"units", "render", "--init", "systemd", "--service", "trew-nginx", "--out", "/tmp/trew-out"}, &out, &errBuf); err != nil {
		t.Fatalf("systemd render failed: %v", err)
	}
	if !strings.Contains(out.String(), "ExecStart=/usr/sbin/nginx -c /tmp/trew-out/current/nginx/nginx.conf") {
		t.Fatalf("unexpected systemd unit output:\n%s", out.String())
	}

	out.Reset()
	if err := RunServer([]string{"units", "render", "--init", "openrc", "--service", "trew-doh", "--out", "/tmp/trew-out"}, &out, &errBuf); err != nil {
		t.Fatalf("openrc render failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "#!/sbin/openrc-run") || !strings.Contains(out.String(), "_doh --listen 127.0.0.1:8053") {
		t.Fatalf("unexpected openrc unit output:\n%s", out.String())
	}
}

func TestRunServerAppArmorRender(t *testing.T) {
	var out, errBuf strings.Builder
	if err := RunServer([]string{"apparmor", "render", "--out", "/var/lib/trew"}, &out, &errBuf); err != nil {
		t.Fatalf("apparmor render failed: %v", err)
	}
	if !strings.Contains(out.String(), "/var/lib/trew/releases/*/unbound/unbound.conf r,") {
		t.Fatalf("unexpected apparmor render output:\n%s", out.String())
	}
}
