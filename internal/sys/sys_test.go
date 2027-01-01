package sys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/trew/internal/config"
)

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type mockRunner struct {
	mu      sync.Mutex
	calls   []string
	files   map[string]string
	stats   map[string]bool
	bins    map[string]string
	runFunc func(name string, args ...string) (string, error)
}

func newSystemdMockRunner() *mockRunner {
	return &mockRunner{
		files: map[string]string{
			"/etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
			"/proc/1/environ": "container=lxc\x00",
		},
		stats: map[string]bool{
			"/run/systemd/system":                         true,
			"/usr/lib/nginx/modules/ngx_stream_module.so": true,
		},
		bins: map[string]string{
			"systemctl": "/usr/bin/systemctl",
		},
	}
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	m.mu.Lock()
	cmdLine := name + " " + strings.Join(args, " ")
	m.calls = append(m.calls, strings.TrimSpace(cmdLine))
	fn := m.runFunc
	m.mu.Unlock()

	if fn != nil {
		return fn(name, args...)
	}
	if name == "uname" {
		return "6.1.0-debian\n", nil
	}
	if name == "nginx" && len(args) == 1 && args[0] == "-V" {
		return "nginx version: nginx/1.26.0\nconfigure arguments: --with-http_v3_module\n", nil
	}
	return "", nil
}

func (m *mockRunner) LookPath(file string) (string, error) {
	if p, ok := m.bins[file]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (m *mockRunner) ReadFile(path string) ([]byte, error) {
	if v, ok := m.files[path]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (m *mockRunner) Stat(path string) (os.FileInfo, error) {
	if m.stats[path] {
		return fakeFileInfo{name: filepath.Base(path)}, nil
	}
	return nil, os.ErrNotExist
}

func TestPreflightWithRunner(t *testing.T) {
	mr := newSystemdMockRunner()
	rep, err := PreflightWithRunner(mr)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OS != "debian" || rep.Version != "12" || rep.Kernel != "6.1.0-debian" {
		t.Fatalf("unexpected OS/version/kernel: %+v", rep)
	}
	if rep.InitSystem != InitSystemd || !rep.IsLXC || !rep.NginxHTTP3 {
		t.Fatalf("unexpected preflight flags: %+v", rep)
	}
	if rep.StreamModulePath != "/usr/lib/nginx/modules/ngx_stream_module.so" {
		t.Fatalf("unexpected stream module path: %q", rep.StreamModulePath)
	}
}

func TestApplyServerOfflineValidationFailureDoesNotSwitchSymlink(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldRelease := filepath.Join(outDir, "releases", "old-good")
	if err := os.MkdirAll(oldRelease, 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(outDir, "current")
	if err := os.Symlink(oldRelease, currentLink); err != nil {
		t.Fatal(err)
	}

	mr := newSystemdMockRunner()
	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "nginx" && len(args) >= 1 && args[0] == "-t" {
			return "syntax error", errors.New("exit status 1")
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-V" {
			return "configure arguments: --with-http_v3_module", nil
		}
		return "", nil
	}

	if err := ApplyServer(cfg, cfgPath, outDir, mr); err == nil {
		t.Fatal("expected ApplyServer to fail on nginx -t")
	}

	target, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatal(err)
	}
	if target != oldRelease {
		t.Fatalf("current symlink changed on validation failure: got %q, want %q", target, oldRelease)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev snapshot must not be written when offline validation fails")
	}
}

func TestApplyServerStartFailureRollsBackCurrentSymlink(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldRelease := filepath.Join(outDir, "releases", "old-good")
	if err := os.MkdirAll(oldRelease, 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(outDir, "current")
	if err := os.Symlink(oldRelease, currentLink); err != nil {
		t.Fatal(err)
	}

	mr := newSystemdMockRunner()
	nginxRestarts := 0
	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
			nginxRestarts++
			if nginxRestarts == 1 {
				return "bind failed", errors.New("exit status 1")
			}
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-V" {
			return "configure arguments: --with-http_v3_module", nil
		}
		return "", nil
	}

	if err := ApplyServer(cfg, cfgPath, outDir, mr); err == nil {
		t.Fatal("expected ApplyServer to fail when trew-nginx restart fails")
	}

	target, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatal(err)
	}
	if target != oldRelease {
		t.Fatalf("current symlink was not rolled back: got %q, want %q", target, oldRelease)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev snapshot must not be written when service restart fails")
	}
}

func TestApplyServerSuccessWritesPrevSnapshotAndRollback(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "a.example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// First apply records applied-config.json; .prev is not written yet because there is no prior active config.
	mr := newSystemdMockRunner()
	if err := ApplyServer(cfg, cfgPath, outDir, mr); err != nil {
		t.Fatalf("first ApplyServer failed: %v", err)
	}
	target, err := os.Readlink(filepath.Join(outDir, "current"))
	if err != nil || !strings.Contains(target, "releases") {
		t.Fatalf("unexpected current symlink target: %q err=%v", target, err)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev should not exist after first-ever apply with no prior active config")
	}
	activeCfg, err := config.Load(filepath.Join(outDir, "applied-config.json"))
	if err != nil || activeCfg.Server.Domain != "a.example.com" {
		t.Fatalf("expected applied-config.json to hold cfg1, got %+v err=%v", activeCfg, err)
	}

	// Second apply (cfg2) promotes cfg1 from applied-config.json to cfgPath+".prev".
	cfg.Server.Domain = "b.example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyServer(cfg, cfgPath, outDir, mr); err != nil {
		t.Fatalf("second ApplyServer failed: %v", err)
	}
	prevCfg, err := config.Load(cfgPath + ".prev")
	if err != nil {
		t.Fatalf("expected .prev snapshot after second apply: %v", err)
	}
	if prevCfg.Server.Domain != "a.example.com" {
		t.Fatalf("unexpected .prev domain: got %q, want a.example.com", prevCfg.Server.Domain)
	}
	activeCfg, err = config.Load(filepath.Join(outDir, "applied-config.json"))
	if err != nil || activeCfg.Server.Domain != "b.example.com" {
		t.Fatalf("expected applied-config.json to hold cfg2, got %+v err=%v", activeCfg, err)
	}

	// Rollback restores cfg1 (a.example.com).
	if err := Rollback(cfgPath, outDir, mr); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	restored, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Server.Domain != "a.example.com" {
		t.Fatalf("rollback did not restore cfg1 domain: got %q", restored.Server.Domain)
	}

	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active\n", nil
		}
		return "", nil
	}
	st := ServiceStatuses(outDir, mr)
	if st[ServiceNginx] != "active" || st[ServiceDoH] != "active" {
		t.Fatalf("unexpected ServiceStatuses: %v", st)
	}
}

func TestRenderSystemdAndOpenRCUnits(t *testing.T) {
	for _, svc := range AllServerServices {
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

	nginxUnit, _ := RenderSystemdUnit(ServiceNginx, "/var/lib/trew")
	if !strings.Contains(nginxUnit, "nginx -c /var/lib/trew/current/nginx/nginx.conf") {
		t.Fatalf("trew-nginx unit missing explicit -c path:\n%s", nginxUnit)
	}
	dohUnit, _ := RenderSystemdUnit(ServiceDoH, "/var/lib/trew")
	if !strings.Contains(dohUnit, "/usr/local/bin/trew _doh") {
		t.Fatalf("trew-doh unit missing _doh command:\n%s", dohUnit)
	}
}
