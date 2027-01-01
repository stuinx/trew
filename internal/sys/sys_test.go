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

type recordedCall struct {
	cmd    string
	ctxErr error
}

type mockRunner struct {
	mu          sync.Mutex
	calls       []string
	detailCalls []recordedCall
	files       map[string]string
	stats       map[string]bool
	bins        map[string]string
	runFunc     func(name string, args ...string) (string, error)
	runCtxFunc  func(ctx context.Context, name string, args ...string) (string, error)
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

func (m *mockRunner) resetCalls() {
	m.mu.Lock()
	m.calls = nil
	m.detailCalls = nil
	m.mu.Unlock()
}

func (m *mockRunner) snapshotCalls() []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCall, len(m.detailCalls))
	copy(out, m.detailCalls)
	return out
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmdLine := strings.TrimSpace(name + " " + strings.Join(args, " "))
	var ctxErr error
	if ctx != nil {
		ctxErr = ctx.Err()
	}
	m.mu.Lock()
	m.calls = append(m.calls, cmdLine)
	m.detailCalls = append(m.detailCalls, recordedCall{cmd: cmdLine, ctxErr: ctxErr})
	fn := m.runFunc
	ctxFn := m.runCtxFunc
	m.mu.Unlock()

	if ctxFn != nil {
		return ctxFn(ctx, name, args...)
	}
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

func newTestServerConfig(domain string, enableRproxyS bool) *config.Config {
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = domain
	if enableRproxyS {
		cfg.Server.RproxyS.Enabled = true
		cfg.Server.RproxyS.TunnelPort = 9443
		cfg.Server.RproxyS.UUID = "11111111-2222-3333-4444-555555555555"
	} else {
		cfg.Server.RproxyS.Enabled = false
	}
	return cfg
}

func listReleases(t *testing.T, outDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(outDir, "releases"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read releases dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func assertConfigDomain(t *testing.T, path, want string) {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatalf("load config %s: %v", path, err)
	}
	if c.Server == nil || c.Server.Domain != want {
		t.Fatalf("config %s domain = %q, want %q", path, c.Server.Domain, want)
	}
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

func TestApplyServerSuccessWritesPrevSnapshotAndRollback(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	activePath := filepath.Join(outDir, AppliedConfigFilename)
	currentLink := filepath.Join(outDir, "current")

	// 1. First apply (A): no .prev should exist yet, applied-config.json == A.
	cfgA := newTestServerConfig("a.example.com", false)
	if err := config.Save(cfgPath, cfgA); err != nil {
		t.Fatal(err)
	}

	mr := newSystemdMockRunner()
	if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
		t.Fatalf("first ApplyServer(A) failed: %v", err)
	}

	relA, err := os.Readlink(currentLink)
	if err != nil || !strings.Contains(relA, "releases") {
		t.Fatalf("unexpected current symlink after A: %q err=%v", relA, err)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("first apply must not create .prev snapshot, got err=%v", err)
	}
	assertConfigDomain(t, activePath, "a.example.com")
	assertConfigDomain(t, cfgPath, "a.example.com")

	// 2. Second apply (B): .prev promoted to A, applied-config.json == B, current switched to B.
	cfgB := newTestServerConfig("b.example.com", false)
	if err := config.Save(cfgPath, cfgB); err != nil {
		t.Fatal(err)
	}
	if err := ApplyServer(cfgB, cfgPath, outDir, mr); err != nil {
		t.Fatalf("second ApplyServer(B) failed: %v", err)
	}

	relB, err := os.Readlink(currentLink)
	if err != nil || relB == relA {
		t.Fatalf("expected new release for B, got %q (same as A=%q, err=%v)", relB, relA, err)
	}
	assertConfigDomain(t, cfgPath+".prev", "a.example.com")
	assertConfigDomain(t, activePath, "b.example.com")
	assertConfigDomain(t, cfgPath, "b.example.com")

	// 3. Rollback to A: desired == A, applied-config.json == A, .prev == B, current switched to new release A.
	if err := Rollback(cfgPath, outDir, mr); err != nil {
		t.Fatalf("Rollback(A) failed: %v", err)
	}

	relRollback, err := os.Readlink(currentLink)
	if err != nil || relRollback == relB {
		t.Fatalf("expected rollback to switch current away from B, got %q (err=%v)", relRollback, err)
	}
	assertConfigDomain(t, cfgPath, "a.example.com")
	assertConfigDomain(t, activePath, "a.example.com")
	assertConfigDomain(t, cfgPath+".prev", "b.example.com")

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

func TestApplyServerOfflineValidationFailures(t *testing.T) {
	cases := []struct {
		name     string
		failCmd  func(name string, args ...string) bool
		wantText string
	}{
		{
			name: "nginx_-t",
			failCmd: func(name string, args ...string) bool {
				return name == "nginx" && len(args) >= 1 && args[0] == "-t"
			},
			wantText: "nginx offline test failed",
		},
		{
			name: "xray_run_-test",
			failCmd: func(name string, args ...string) bool {
				return name == "xray" && len(args) >= 2 && args[0] == "run" && args[1] == "-test"
			},
			wantText: "xray offline test failed",
		},
		{
			name: "unbound-checkconf",
			failCmd: func(name string, args ...string) bool {
				return name == "unbound-checkconf"
			},
			wantText: "unbound offline test failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outDir := filepath.Join(dir, "var")
			cfgPath := filepath.Join(dir, "config.json")
			activePath := filepath.Join(outDir, AppliedConfigFilename)
			currentLink := filepath.Join(outDir, "current")

			// Seed an active release A first.
			cfgA := newTestServerConfig("a.example.com", false)
			if err := config.Save(cfgPath, cfgA); err != nil {
				t.Fatal(err)
			}
			mr := newSystemdMockRunner()
			if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
				t.Fatalf("seed ApplyServer(A) failed: %v", err)
			}
			relA, err := os.Readlink(currentLink)
			if err != nil {
				t.Fatal(err)
			}

			// Attempt B with failing offline validator.
			cfgB := newTestServerConfig("b.example.com", false)
			if err := config.Save(cfgPath, cfgB); err != nil {
				t.Fatal(err)
			}
			mr.resetCalls()
			mr.runFunc = func(name string, args ...string) (string, error) {
				if tc.failCmd(name, args...) {
					return "validation syntax error", errors.New("exit status 1")
				}
				if name == "nginx" && len(args) == 1 && args[0] == "-V" {
					return "configure arguments: --with-http_v3_module", nil
				}
				return "", nil
			}

			err = ApplyServer(cfgB, cfgPath, outDir, mr)
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("expected error containing %q, got %v", tc.wantText, err)
			}

			// Symlink, snapshots, and releases must remain untouched; no service restart/stop occurred.
			gotTarget, err := os.Readlink(currentLink)
			if err != nil || gotTarget != relA {
				t.Fatalf("current symlink changed on offline failure: got %q, want %q (err=%v)", gotTarget, relA, err)
			}
			assertConfigDomain(t, activePath, "a.example.com")
			if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
				t.Fatalf(".prev must not be created on offline validation failure, err=%v", err)
			}
			if rels := listReleases(t, outDir); len(rels) != 1 {
				t.Fatalf("expected failed staging dir to be cleaned up, releases=%v", rels)
			}
			for _, c := range mr.snapshotCalls() {
				if strings.HasPrefix(c.cmd, "systemctl restart ") || strings.HasPrefix(c.cmd, "systemctl stop ") {
					t.Fatalf("service command must not run on offline validation failure: %s", c.cmd)
				}
			}
		})
	}
}

func TestApplyServerFirstApplyStartFailureCleansUp(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	activePath := filepath.Join(outDir, AppliedConfigFilename)
	currentLink := filepath.Join(outDir, "current")

	cfg := newTestServerConfig("first.example.com", false)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	mr := newSystemdMockRunner()
	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
			return "bind :443 failed", errors.New("exit status 1")
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-V" {
			return "configure arguments: --with-http_v3_module", nil
		}
		return "", nil
	}

	if err := ApplyServer(cfg, cfgPath, outDir, mr); err == nil {
		t.Fatal("expected first ApplyServer to fail on trew-nginx restart")
	}

	// current symlink must be removed on first-ever apply failure.
	if _, err := os.Readlink(currentLink); !os.IsNotExist(err) {
		t.Fatalf("expected current symlink to be removed on first-apply failure, err=%v", err)
	}
	if _, err := os.Stat(activePath); !os.IsNotExist(err) {
		t.Fatalf("applied-config.json must not exist after failed first apply, err=%v", err)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatalf(".prev must not exist after failed first apply, err=%v", err)
	}
	if rels := listReleases(t, outDir); len(rels) != 0 {
		t.Fatalf("expected staging release to be removed, got %v", rels)
	}

	// Verify started services were stopped in reverse order (xray -> doh -> unbound), plus failed nginx.
	var stops []string
	for _, c := range mr.snapshotCalls() {
		if strings.HasPrefix(c.cmd, "systemctl stop ") {
			stops = append(stops, strings.TrimPrefix(c.cmd, "systemctl stop "))
		}
	}
	wantStops := []string{ServiceXray, ServiceDoH, ServiceUnbound, ServiceNginx}
	if strings.Join(stops, ",") != strings.Join(wantStops, ",") {
		t.Fatalf("unexpected stop order on first-apply rollback: got %v, want %v", stops, wantStops)
	}
}

func TestApplyServerStartFailureStopsNewlyAddedServiceAndRestartsOld(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	activePath := filepath.Join(outDir, AppliedConfigFilename)
	currentLink := filepath.Join(outDir, "current")

	// Apply A without RproxyS.
	cfgA := newTestServerConfig("a.example.com", false)
	if err := config.Save(cfgPath, cfgA); err != nil {
		t.Fatal(err)
	}
	mr := newSystemdMockRunner()
	if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
		t.Fatalf("ApplyServer(A) failed: %v", err)
	}
	relA, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatal(err)
	}

	// Apply B with newly added RproxyS, failing when trew-nginx restarts.
	cfgB := newTestServerConfig("b.example.com", true)
	if err := config.Save(cfgPath, cfgB); err != nil {
		t.Fatal(err)
	}
	mr.resetCalls()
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

	if err := ApplyServer(cfgB, cfgPath, outDir, mr); err == nil {
		t.Fatal("expected ApplyServer(B) to fail on trew-nginx restart")
	}

	// Current symlink and snapshots must stay on A.
	gotTarget, err := os.Readlink(currentLink)
	if err != nil || gotTarget != relA {
		t.Fatalf("current symlink not rolled back to A: got %q, want %q (err=%v)", gotTarget, relA, err)
	}
	assertConfigDomain(t, activePath, "a.example.com")
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatalf(".prev must not be created when B fails, err=%v", err)
	}
	if rels := listReleases(t, outDir); len(rels) != 1 {
		t.Fatalf("failed staging release should be removed, releases=%v", rels)
	}

	// Inspect recovery calls (after the failing trew-nginx restart).
	calls := mr.snapshotCalls()
	failIdx := -1
	for i, c := range calls {
		if c.cmd == "systemctl restart "+ServiceNginx {
			failIdx = i
			break
		}
	}
	if failIdx < 0 {
		t.Fatalf("expected failing trew-nginx restart in calls: %+v", calls)
	}
	recovery := calls[failIdx+1:]
	stoppedRproxyS := false
	restartedRproxyS := false
	restartedOld := map[string]bool{}
	for _, c := range recovery {
		if c.cmd == "systemctl stop "+ServiceRproxyS {
			stoppedRproxyS = true
		}
		if c.cmd == "systemctl restart "+ServiceRproxyS {
			restartedRproxyS = true
		}
		if strings.HasPrefix(c.cmd, "systemctl restart ") {
			restartedOld[strings.TrimPrefix(c.cmd, "systemctl restart ")] = true
		}
	}
	if !stoppedRproxyS {
		t.Fatalf("expected newly added %s to be stopped during rollback; recovery calls=%+v", ServiceRproxyS, recovery)
	}
	if restartedRproxyS {
		t.Fatalf("newly added %s must NOT be restarted during rollback; recovery calls=%+v", ServiceRproxyS, recovery)
	}
	for _, svc := range []string{ServiceUnbound, ServiceDoH, ServiceXray, ServiceNginx} {
		if !restartedOld[svc] {
			t.Fatalf("expected previous service %s to be restarted during rollback; recovery calls=%+v", svc, recovery)
		}
	}
}

func TestApplyServerRecoveryUsesFreshContextWhenForwardCanceled(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	currentLink := filepath.Join(outDir, "current")

	cfgA := newTestServerConfig("a.example.com", false)
	if err := config.Save(cfgPath, cfgA); err != nil {
		t.Fatal(err)
	}
	mr := newSystemdMockRunner()
	if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
		t.Fatal(err)
	}
	relA, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatal(err)
	}

	cfgB := newTestServerConfig("b.example.com", true)
	if err := config.Save(cfgPath, cfgB); err != nil {
		t.Fatal(err)
	}

	fwdCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mr.resetCalls()
	nginxRestarts := 0
	mr.runCtxFunc = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
			nginxRestarts++
			if nginxRestarts == 1 {
				// Cancel forward context right when the failure happens.
				cancel()
				return "canceled", context.Canceled
			}
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-V" {
			return "configure arguments: --with-http_v3_module", nil
		}
		if ctx != nil && ctx.Err() != nil {
			return "context expired", ctx.Err()
		}
		return "", nil
	}

	err = ApplyServerWithContext(fwdCtx, cfgB, cfgPath, outDir, mr)
	if err == nil {
		t.Fatal("expected ApplyServerWithContext to fail")
	}
	if fwdCtx.Err() == nil {
		t.Fatal("expected forward context to be canceled")
	}

	gotTarget, err := os.Readlink(currentLink)
	if err != nil || gotTarget != relA {
		t.Fatalf("expected rollback to relA %q, got %q (err=%v)", relA, gotTarget, err)
	}

	calls := mr.snapshotCalls()
	failIdx := -1
	for i, c := range calls {
		if c.cmd == "systemctl restart "+ServiceNginx {
			failIdx = i
			break
		}
	}
	if failIdx < 0 || failIdx == len(calls)-1 {
		t.Fatalf("expected recovery calls after failing nginx restart, got %+v", calls)
	}
	for _, c := range calls[failIdx+1:] {
		if c.ctxErr != nil {
			t.Fatalf("recovery command %q received expired/canceled context: %v", c.cmd, c.ctxErr)
		}
	}
}

func TestApplyServerRecoveryErrorsAreNotSwallowed(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")

	cfgA := newTestServerConfig("a.example.com", false)
	if err := config.Save(cfgPath, cfgA); err != nil {
		t.Fatal(err)
	}
	mr := newSystemdMockRunner()
	if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
		t.Fatal(err)
	}

	cfgB := newTestServerConfig("b.example.com", true)
	if err := config.Save(cfgPath, cfgB); err != nil {
		t.Fatal(err)
	}

	mr.resetCalls()
	nginxFailed := false
	mr.runFunc = func(name string, args ...string) (string, error) {
		if name == "nginx" && len(args) == 1 && args[0] == "-V" {
			return "configure arguments: --with-http_v3_module", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx && !nginxFailed {
			nginxFailed = true
			return "nginx forward failed", errors.New("forward boom")
		}
		// Inject recovery failures: stopping newly added rproxys and restarting xray both fail.
		if nginxFailed && name == "systemctl" && len(args) == 2 && args[0] == "stop" && args[1] == ServiceRproxyS {
			return "stop denied", errors.New("stop boom")
		}
		if nginxFailed && name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceXray {
			return "xray restart denied", errors.New("xray recovery boom")
		}
		return "", nil
	}

	err := ApplyServer(cfgB, cfgPath, outDir, mr)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, want := range []string{"forward boom", "rollback recovery errors", "stop boom", "xray recovery boom"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected error to include %q (recovery errors must not be swallowed), got: %v", want, err)
		}
	}
}

func TestApplyServerRecoverySymlinkFailurePreservesStaging(t *testing.T) {
	t.Run("subsequent_apply_symlink_restore_fails", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		currentLink := filepath.Join(outDir, "current")

		cfgA := newTestServerConfig("a.example.com", false)
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		mr := newSystemdMockRunner()
		if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
			t.Fatal(err)
		}
		relA, err := os.Readlink(currentLink)
		if err != nil {
			t.Fatal(err)
		}

		origSwitch := switchSymlinkFn
		t.Cleanup(func() { switchSymlinkFn = origSwitch })
		var stageDir string
		switchSymlinkFn = func(linkPath, target string) error {
			if target == relA {
				return errors.New("injected symlink restore error")
			}
			stageDir = target
			return origSwitch(linkPath, target)
		}

		cfgB := newTestServerConfig("b.example.com", false)
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		mr.runFunc = func(name string, args ...string) (string, error) {
			if name == "nginx" && len(args) == 1 && args[0] == "-V" {
				return "configure arguments: --with-http_v3_module", nil
			}
			if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
				return "bind failed", errors.New("exit status 1")
			}
			return "", nil
		}

		err = ApplyServer(cfgB, cfgPath, outDir, mr)
		if err == nil || !strings.Contains(err.Error(), "injected symlink restore error") {
			t.Fatalf("expected symlink restore error to be surfaced, got %v", err)
		}
		if stageDir == "" {
			t.Fatal("expected stageDir to be captured")
		}
		if _, statErr := os.Stat(stageDir); statErr != nil {
			t.Fatalf("stageDir %s must NOT be deleted when restoring current symlink fails: %v", stageDir, statErr)
		}
		gotTarget, err := os.Readlink(currentLink)
		if err != nil || gotTarget != stageDir {
			t.Fatalf("expected current to still point to live stageDir %q, got %q (err=%v)", stageDir, gotTarget, err)
		}
	})

	t.Run("first_apply_symlink_remove_fails", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		currentLink := filepath.Join(outDir, "current")

		origSwitch := switchSymlinkFn
		origRemove := removeLinkFn
		t.Cleanup(func() {
			switchSymlinkFn = origSwitch
			removeLinkFn = origRemove
		})
		var stageDir string
		switchSymlinkFn = func(linkPath, target string) error {
			stageDir = target
			return origSwitch(linkPath, target)
		}
		removeLinkFn = func(path string) error {
			return errors.New("injected symlink remove error")
		}

		cfg := newTestServerConfig("first.example.com", false)
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		mr := newSystemdMockRunner()
		mr.runFunc = func(name string, args ...string) (string, error) {
			if name == "nginx" && len(args) == 1 && args[0] == "-V" {
				return "configure arguments: --with-http_v3_module", nil
			}
			if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
				return "bind failed", errors.New("exit status 1")
			}
			return "", nil
		}

		err := ApplyServer(cfg, cfgPath, outDir, mr)
		if err == nil || !strings.Contains(err.Error(), "injected symlink remove error") {
			t.Fatalf("expected symlink remove error to be surfaced, got %v", err)
		}
		if _, statErr := os.Stat(stageDir); statErr != nil {
			t.Fatalf("stageDir %s must NOT be deleted when removing current symlink fails: %v", stageDir, statErr)
		}
		gotTarget, err := os.Readlink(currentLink)
		if err != nil || gotTarget != stageDir {
			t.Fatalf("expected current to still point to stageDir %q, got %q (err=%v)", stageDir, gotTarget, err)
		}
	})
}

func TestApplyServerSnapshotPersistenceFailures(t *testing.T) {
	t.Run("prev_snapshot_write_failure_rolls_back", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		activePath := filepath.Join(outDir, AppliedConfigFilename)
		currentLink := filepath.Join(outDir, "current")

		cfgA := newTestServerConfig("a.example.com", false)
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		mr := newSystemdMockRunner()
		if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
			t.Fatal(err)
		}
		relA, err := os.Readlink(currentLink)
		if err != nil {
			t.Fatal(err)
		}

		origSavePrev := savePrevSnapshotFn
		t.Cleanup(func() { savePrevSnapshotFn = origSavePrev })
		savePrevSnapshotFn = func(path string, cfg *config.Config) error {
			return errors.New("disk full writing .prev")
		}

		cfgB := newTestServerConfig("b.example.com", false)
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		mr.resetCalls()
		err = ApplyServer(cfgB, cfgPath, outDir, mr)
		if err == nil || !strings.Contains(err.Error(), "disk full writing .prev") {
			t.Fatalf("expected .prev persistence error, got %v", err)
		}

		// Runtime current symlink, snapshots, and services must be rolled back to A.
		gotTarget, err := os.Readlink(currentLink)
		if err != nil || gotTarget != relA {
			t.Fatalf("current symlink not rolled back after snapshot failure: got %q, want %q (err=%v)", gotTarget, relA, err)
		}
		assertConfigDomain(t, activePath, "a.example.com")
		if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
			t.Fatalf(".prev must not exist after failed snapshot write, err=%v", err)
		}
		if rels := listReleases(t, outDir); len(rels) != 1 {
			t.Fatalf("staging release should be cleaned up, releases=%v", rels)
		}
		// Ensure services were restarted twice (forward + rollback).
		nginxCount := 0
		for _, c := range mr.snapshotCalls() {
			if c.cmd == "systemctl restart "+ServiceNginx {
				nginxCount++
			}
		}
		if nginxCount < 2 {
			t.Fatalf("expected rollback service restart after snapshot persistence failure, nginx restarts=%d", nginxCount)
		}
	})

	t.Run("corrupt_applied_config_rolls_back", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		activePath := filepath.Join(outDir, AppliedConfigFilename)
		currentLink := filepath.Join(outDir, "current")

		cfgA := newTestServerConfig("a.example.com", false)
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		mr := newSystemdMockRunner()
		if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
			t.Fatal(err)
		}
		relA, err := os.Readlink(currentLink)
		if err != nil {
			t.Fatal(err)
		}

		// Corrupt applied-config.json before applying B.
		corruptData := []byte("{corrupt-json")
		if err := os.WriteFile(activePath, corruptData, 0o600); err != nil {
			t.Fatal(err)
		}

		cfgB := newTestServerConfig("b.example.com", false)
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		err = ApplyServer(cfgB, cfgPath, outDir, mr)
		if err == nil || !strings.Contains(err.Error(), "load active config") {
			t.Fatalf("expected corrupt active config error, got %v", err)
		}

		gotTarget, err := os.Readlink(currentLink)
		if err != nil || gotTarget != relA {
			t.Fatalf("current symlink not rolled back on corrupt active snapshot: got %q, want %q (err=%v)", gotTarget, relA, err)
		}
		raw, err := os.ReadFile(activePath)
		if err != nil || string(raw) != string(corruptData) {
			t.Fatalf("active snapshot should be restored to exact pre-commit bytes, got %q (err=%v)", string(raw), err)
		}
		if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
			t.Fatalf(".prev must not be created when active snapshot is corrupt, err=%v", err)
		}
	})
}

func TestRollbackFailurePreservesPreRollbackState(t *testing.T) {
	setupAB := func(t *testing.T) (outDir, cfgPath, activePath, currentLink, relB string, mr *mockRunner) {
		t.Helper()
		dir := t.TempDir()
		outDir = filepath.Join(dir, "var")
		cfgPath = filepath.Join(dir, "config.json")
		activePath = filepath.Join(outDir, AppliedConfigFilename)
		currentLink = filepath.Join(outDir, "current")
		mr = newSystemdMockRunner()

		cfgA := newTestServerConfig("a.example.com", false)
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		if err := ApplyServer(cfgA, cfgPath, outDir, mr); err != nil {
			t.Fatal(err)
		}
		cfgB := newTestServerConfig("b.example.com", false)
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		if err := ApplyServer(cfgB, cfgPath, outDir, mr); err != nil {
			t.Fatal(err)
		}
		var err error
		relB, err = os.Readlink(currentLink)
		if err != nil {
			t.Fatal(err)
		}
		return outDir, cfgPath, activePath, currentLink, relB, mr
	}

	assertConsistentB := func(t *testing.T, cfgPath, activePath, currentLink, relB string) {
		t.Helper()
		gotTarget, err := os.Readlink(currentLink)
		if err != nil || gotTarget != relB {
			t.Fatalf("current symlink drifted after failed rollback: got %q, want %q (err=%v)", gotTarget, relB, err)
		}
		assertConfigDomain(t, cfgPath, "b.example.com")
		assertConfigDomain(t, activePath, "b.example.com")
		assertConfigDomain(t, cfgPath+".prev", "a.example.com")
	}

	t.Run("offline_validation_failure_during_rollback", func(t *testing.T) {
		outDir, cfgPath, activePath, currentLink, relB, mr := setupAB(t)
		mr.runFunc = func(name string, args ...string) (string, error) {
			if name == "nginx" && len(args) >= 1 && args[0] == "-t" {
				return "bad config", errors.New("exit status 1")
			}
			if name == "nginx" && len(args) == 1 && args[0] == "-V" {
				return "configure arguments: --with-http_v3_module", nil
			}
			return "", nil
		}
		if err := Rollback(cfgPath, outDir, mr); err == nil {
			t.Fatal("expected Rollback to fail on nginx -t")
		}
		assertConsistentB(t, cfgPath, activePath, currentLink, relB)
	})

	t.Run("service_restart_failure_during_rollback", func(t *testing.T) {
		outDir, cfgPath, activePath, currentLink, relB, mr := setupAB(t)
		nginxRestarts := 0
		mr.runFunc = func(name string, args ...string) (string, error) {
			if name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx {
				nginxRestarts++
				if nginxRestarts == 1 {
					return "rollback nginx start failed", errors.New("exit status 1")
				}
			}
			if name == "nginx" && len(args) == 1 && args[0] == "-V" {
				return "configure arguments: --with-http_v3_module", nil
			}
			return "", nil
		}
		if err := Rollback(cfgPath, outDir, mr); err == nil {
			t.Fatal("expected Rollback to fail on trew-nginx restart")
		}
		assertConsistentB(t, cfgPath, activePath, currentLink, relB)
	})

	t.Run("desired_config_save_failure_during_rollback", func(t *testing.T) {
		outDir, cfgPath, activePath, currentLink, relB, mr := setupAB(t)
		origSave := saveConfigFn
		t.Cleanup(func() { saveConfigFn = origSave })
		saveConfigFn = func(path string, cfg *config.Config) error {
			// Allow applied-config.json write to succeed, then fail the final desired cfgPath write.
			if path == cfgPath {
				return errors.New("injected desired save failure")
			}
			return origSave(path, cfg)
		}

		err := Rollback(cfgPath, outDir, mr)
		if err == nil || !strings.Contains(err.Error(), "injected desired save failure") {
			t.Fatalf("expected desired save failure error, got %v", err)
		}
		// All three snapshot files (.prev, applied-config.json, desired) plus current must be restored to B/A.
		assertConsistentB(t, cfgPath, activePath, currentLink, relB)
	})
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


func TestApplyServerACMERenewScheduleSystemdAndOpenRC(t *testing.T) {
	newOpenRCRunner := func() *mockRunner {
		return &mockRunner{
			files: map[string]string{
				"/etc/os-release": "ID=alpine\nVERSION_ID=\"3.21\"\n",
			},
			stats: map[string]bool{
				"/run/openrc": true,
			},
			bins: map[string]string{
				"rc-service": "/sbin/rc-service",
				"rc-update":  "/sbin/rc-update",
			},
		}
	}

	runCase := func(t *testing.T, initSys string) {
		t.Helper()
		tmp := t.TempDir()
		outDir := filepath.Join(tmp, "var")
		cfgPath := filepath.Join(tmp, "config.json")

		newRunner := func() *mockRunner {
			if initSys == InitSystemd {
				return newSystemdMockRunner()
			}
			return newOpenRCRunner()
		}

		// 1. Non-ACME (self-signed): must NOT install or enable renew timer/cron.
		cfgSelf := config.DefaultServerConfig(config.PresetFull)
		cfgSelf.Server.Domain = "renew-test.local"
		cfgSelf.Server.Cert.Mode = config.CertSelfSigned
		if err := config.Save(cfgPath, cfgSelf); err != nil {
			t.Fatal(err)
		}
		mr1 := newRunner()
		if err := ApplyServer(cfgSelf, cfgPath, outDir, mr1); err != nil {
			t.Fatalf("ApplyServer self-signed (%s): %v", initSys, err)
		}
		for _, joined := range mr1.calls {
			if strings.Contains(joined, "trew-cert-renew") {
				t.Fatalf("non-ACME self-signed (%s) should not touch trew-cert-renew, saw call: %s", initSys, joined)
			}
		}

		// 2. ACME (http-01): must install and enable renew timer (systemd) or daily cron (OpenRC).
		cfgACME := config.DefaultServerConfig(config.PresetFull)
		cfgACME.Server.Domain = "renew-test.local"
		cfgACME.Server.Cert.Mode = config.CertHTTP01
		cfgACME.Server.Cert.ACMEEmail = "ops@renew-test.local"
		if err := config.Save(cfgPath, cfgACME); err != nil {
			t.Fatal(err)
		}
		mr2 := newRunner()
		if err := ApplyServer(cfgACME, cfgPath, outDir, mr2); err != nil {
			t.Fatalf("ApplyServer http-01 (%s): %v", initSys, err)
		}
		foundInstall := false
		foundEnable := false
		for _, joined := range mr2.calls {
			if initSys == InitSystemd {
				if strings.Contains(joined, renewSystemdTimerPath) {
					foundInstall = true
				}
				if strings.Contains(joined, "systemctl enable --now trew-cert-renew.timer") {
					foundEnable = true
				}
			} else {
				if strings.Contains(joined, renewOpenRCScriptPath) {
					foundInstall = true
					foundEnable = true
				}
			}
		}
		if !foundInstall || !foundEnable {
			t.Fatalf("ACME http-01 (%s) did not install/enable renew schedule: install=%v enable=%v", initSys, foundInstall, foundEnable)
		}

		// 3. Switch back to non-ACME (pem) when renew files exist: must disable/remove them.
		cfgPEM := config.DefaultServerConfig(config.PresetFull)
		cfgPEM.Server.Domain = "renew-test.local"
		cfgPEM.Server.Cert.Mode = config.CertPEM
		cfgPEM.Server.Cert.CertPath = "/tmp/fake-cert.pem"
		cfgPEM.Server.Cert.KeyPath = "/tmp/fake-key.pem"
		if err := config.Save(cfgPath, cfgPEM); err != nil {
			t.Fatal(err)
		}
		mr3 := newRunner()
		if initSys == InitSystemd {
			mr3.stats[renewSystemdTimerPath] = true
			mr3.stats[renewSystemdServicePath] = true
		} else {
			mr3.stats[renewOpenRCScriptPath] = true
		}
		if err := ApplyServer(cfgPEM, cfgPath, outDir, mr3); err != nil {
			t.Fatalf("ApplyServer pem (%s): %v", initSys, err)
		}
		foundCleanup := false
		for _, joined := range mr3.calls {
			if initSys == InitSystemd && strings.Contains(joined, "systemctl disable --now trew-cert-renew.timer") {
				foundCleanup = true
			}
			if initSys == InitOpenRC && strings.Contains(joined, "rm -f "+renewOpenRCScriptPath) {
				foundCleanup = true
			}
		}
		if !foundCleanup {
			t.Fatalf("switching back to non-ACME (%s) did not disable/remove renew schedule", initSys)
		}
	}

	t.Run("systemd", func(t *testing.T) { runCase(t, InitSystemd) })
	t.Run("openrc", func(t *testing.T) { runCase(t, InitOpenRC) })
}


func TestApplyServerEnablesServicesOnBootSystemdAndOpenRC(t *testing.T) {
	newOpenRCRunner := func() *mockRunner {
		return &mockRunner{
			files: map[string]string{
				"/etc/os-release": "ID=alpine\nVERSION_ID=\"3.21\"\n",
			},
			stats: map[string]bool{
				"/run/openrc": true,
			},
			bins: map[string]string{
				"rc-service": "/sbin/rc-service",
				"rc-update":  "/sbin/rc-update",
			},
		}
	}

	for _, initSys := range []string{InitSystemd, InitOpenRC} {
		t.Run(initSys+"_success", func(t *testing.T) {
			tmp := t.TempDir()
			outDir := filepath.Join(tmp, "var")
			cfgPath := filepath.Join(tmp, "config.json")
			cfg := config.DefaultServerConfig(config.PresetFull)
			cfg.Server.Domain = "boot-enable.local"
			cfg.Server.Cert.Mode = config.CertSelfSigned
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}
			var mr *mockRunner
			if initSys == InitSystemd {
				mr = newSystemdMockRunner()
			} else {
				mr = newOpenRCRunner()
			}
			if err := ApplyServer(cfg, cfgPath, outDir, mr); err != nil {
				t.Fatalf("ApplyServer (%s): %v", initSys, err)
			}

			expectedSvcs := []string{ServiceUnbound, ServiceDoH, ServiceXray, ServiceNginx}
			for _, svc := range expectedSvcs {
				want := "systemctl enable " + svc
				if initSys == InitOpenRC {
					want = "rc-update add " + svc + " default"
				}
				found := false
				for _, c := range mr.calls {
					if c == want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected boot-enable call %q for %s, calls=%v", want, initSys, mr.calls)
				}
			}
		})

		t.Run(initSys+"_start_failure_does_not_enable", func(t *testing.T) {
			tmp := t.TempDir()
			outDir := filepath.Join(tmp, "var")
			cfgPath := filepath.Join(tmp, "config.json")
			cfg := config.DefaultServerConfig(config.PresetFull)
			cfg.Server.Domain = "boot-rollback.local"
			cfg.Server.Cert.Mode = config.CertSelfSigned
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}
			var mr *mockRunner
			if initSys == InitSystemd {
				mr = newSystemdMockRunner()
			} else {
				mr = newOpenRCRunner()
			}
			mr.runFunc = func(name string, args ...string) (string, error) {
				if (name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceNginx) ||
					(name == "rc-service" && len(args) == 2 && args[0] == ServiceNginx && args[1] == "restart") {
					return "nginx start failed", errors.New("exit status 1")
				}
				if name == "uname" {
					return "6.1.0-debian\n", nil
				}
				if name == "nginx" && len(args) == 1 && args[0] == "-V" {
					return "nginx version: nginx/1.26.0\nconfigure arguments: --with-http_v3_module\n", nil
				}
				return "", nil
			}
			if err := ApplyServer(cfg, cfgPath, outDir, mr); err == nil {
				t.Fatalf("expected ApplyServer (%s) to fail on nginx start failure", initSys)
			}
			for _, c := range mr.calls {
				if strings.HasPrefix(c, "systemctl enable ") || strings.HasPrefix(c, "rc-update add ") {
					t.Fatalf("failed apply rollback (%s) must not enable services on boot, saw %q", initSys, c)
				}
			}
		})

		t.Run(initSys+"_enable_failure_propagates_and_rolls_back", func(t *testing.T) {
			tmp := t.TempDir()
			outDir := filepath.Join(tmp, "var")
			cfgPath := filepath.Join(tmp, "config.json")
			cfg := config.DefaultServerConfig(config.PresetFull)
			cfg.Server.Domain = "boot-enable-err.local"
			cfg.Server.Cert.Mode = config.CertSelfSigned
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}
			var mr *mockRunner
			if initSys == InitSystemd {
				mr = newSystemdMockRunner()
			} else {
				mr = newOpenRCRunner()
			}
			mr.runFunc = func(name string, args ...string) (string, error) {
				if (name == "systemctl" && len(args) == 2 && args[0] == "enable" && args[1] == ServiceNginx) ||
					(name == "rc-update" && len(args) == 3 && args[0] == "add" && args[1] == ServiceNginx) {
					return "enable denied", errors.New("exit status 1")
				}
				if name == "uname" {
					return "6.1.0-debian\n", nil
				}
				if name == "nginx" && len(args) == 1 && args[0] == "-V" {
					return "nginx version: nginx/1.26.0\nconfigure arguments: --with-http_v3_module\n", nil
				}
				return "", nil
			}
			err := ApplyServer(cfg, cfgPath, outDir, mr)
			if err == nil || !strings.Contains(err.Error(), "enable services on boot failed") {
				t.Fatalf("expected enable failure error for %s, got %v", initSys, err)
			}
			if _, statErr := os.Stat(filepath.Join(outDir, AppliedConfigFilename)); !os.IsNotExist(statErr) {
				t.Fatalf("applied-config.json must not be committed when enable fails (%s)", initSys)
			}
		})
	}
}
