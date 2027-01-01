package sys

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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


func makeTestClientConfig(host string) *config.Config {
	cfg := config.DefaultClientConfig()
	cfg.Client.Nodes = []protocol.Node{{
		ID:        "n1",
		Protocol:  protocol.ProtocolVLESS,
		Host:      host,
		Port:      443,
		UUID:      "11111111-1111-4111-8111-111111111111",
		Transport: protocol.TransportXHTTP,
		Security:  protocol.SecurityTLS,
		Path:      "/x",
	}}
	return cfg
}

func TestClientTakeoverRecoverRestoresSnapshotsAndDesiredConsistency(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	mr := newSystemdMockRunner()

	// Apply A and confirm it.
	cfgA := makeTestClientConfig("a.trew-test.local")
	if err := config.Save(cfgPath, cfgA); err != nil {
		t.Fatal(err)
	}
	if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
		t.Fatalf("ApplyClient A: %v", err)
	}
	relA, err := os.Readlink(filepath.Join(outDir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfirmTakeover(outDir); err != nil {
		t.Fatalf("ConfirmTakeover A: %v", err)
	}

	// Confirming A must not block a subsequent safe Apply B.
	cfgB := makeTestClientConfig("b.trew-test.local")
	if err := config.Save(cfgPath, cfgB); err != nil {
		t.Fatal(err)
	}
	if err := ApplyClient(cfgB, cfgPath, outDir, "", mr); err != nil {
		t.Fatalf("ApplyClient B after confirm A: %v", err)
	}

	// RecoverTakeover must restore current symlink, applied-config.json, cfgPath+.prev, and desired cfgPath to A.
	if err := RecoverTakeover(outDir, mr); err != nil {
		t.Fatalf("RecoverTakeover B->A: %v", err)
	}
	if got, _ := os.Readlink(filepath.Join(outDir, "current")); got != relA {
		t.Fatalf("current symlink after recover = %q, want %q", got, relA)
	}
	appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
	if err != nil {
		t.Fatalf("load applied-config.json: %v", err)
	}
	if appliedCfg.Client.Nodes[0].Host != "a.trew-test.local" {
		t.Fatalf("applied-config.json host = %q, want a.trew-test.local", appliedCfg.Client.Nodes[0].Host)
	}
	desiredCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load desired config.json: %v", err)
	}
	if desiredCfg.Client.Nodes[0].Host != "a.trew-test.local" {
		t.Fatalf("desired config.json host = %q, want a.trew-test.local", desiredCfg.Client.Nodes[0].Host)
	}
	if _, err := os.Stat(cfgPath + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("expected cfgPath.prev to be restored to absent (matching pre-B state), stat err=%v", err)
	}
}

func TestClientTakeoverWatchdogTimeoutConfirmSupersedeAndCrashRecovery(t *testing.T) {
	origTimeout := takeoverTimeout
	takeoverTimeout = 40 * time.Millisecond
	t.Cleanup(func() { takeoverTimeout = origTimeout })

	// 1. Unconfirmed takeover auto-recovers after deadline via RunTakeoverWatchdog.
	t.Run("auto_recover_on_timeout", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		mr := newSystemdMockRunner()

		cfgA := makeTestClientConfig("a.trew-test.local")
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		if err := ConfirmTakeover(outDir); err != nil {
			t.Fatal(err)
		}

		cfgB := makeTestClientConfig("b.trew-test.local")
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		if err := ApplyClient(cfgB, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(outDir, TakeoverUndoFilename))
		if err != nil {
			t.Fatal(err)
		}
		var undo TakeoverUndo
		if err := json.Unmarshal(raw, &undo); err != nil {
			t.Fatal(err)
		}
		if undo.ID == "" || undo.DeadlineAt.IsZero() {
			t.Fatalf("expected takeover-undo.json to carry ID and DeadlineAt: %+v", undo)
		}

		if _, err := RunTakeoverWatchdog(context.Background(), outDir, undo.ID, mr); err != nil {
			t.Fatalf("RunTakeoverWatchdog: %v", err)
		}
		appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
		if err != nil {
			t.Fatal(err)
		}
		if appliedCfg.Client.Nodes[0].Host != "a.trew-test.local" {
			t.Fatalf("expected watchdog timeout to auto-recover to A, got %q", appliedCfg.Client.Nodes[0].Host)
		}
	})

	// 2. Confirmed takeover causes watchdog to no-op cleanly.
	t.Run("confirmed_takeover_noops", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		mr := newSystemdMockRunner()

		cfgA := makeTestClientConfig("a.trew-test.local")
		_ = config.Save(cfgPath, cfgA)
		if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(outDir, TakeoverUndoFilename))
		var undo TakeoverUndo
		_ = json.Unmarshal(raw, &undo)
		if err := ConfirmTakeover(outDir); err != nil {
			t.Fatal(err)
		}
		if _, err := RunTakeoverWatchdog(context.Background(), outDir, undo.ID, mr); err != nil {
			t.Fatalf("watchdog after confirm failed: %v", err)
		}
		appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
		if err != nil || appliedCfg.Client.Nodes[0].Host != "a.trew-test.local" {
			t.Fatalf("confirmed state should remain A, got cfg=%+v err=%v", appliedCfg, err)
		}
	})

	// 3. Stale watchdog ID from an older apply does not revert a newer apply.
	t.Run("stale_watchdog_id_noops", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		mr := newSystemdMockRunner()

		cfgA := makeTestClientConfig("a.trew-test.local")
		_ = config.Save(cfgPath, cfgA)
		if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		rawA, _ := os.ReadFile(filepath.Join(outDir, TakeoverUndoFilename))
		var undoA TakeoverUndo
		_ = json.Unmarshal(rawA, &undoA)

		cfgB := makeTestClientConfig("b.trew-test.local")
		_ = config.Save(cfgPath, cfgB)
		if err := ApplyClient(cfgB, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		if _, err := RunTakeoverWatchdog(context.Background(), outDir, undoA.ID, mr); err != nil {
			t.Fatalf("stale watchdog returned error: %v", err)
		}
		appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
		if err != nil || appliedCfg.Client.Nodes[0].Host != "b.trew-test.local" {
			t.Fatalf("stale watchdog must not revert B, got %+v err=%v", appliedCfg, err)
		}
	})

	// 4. Crash recovery: expired takeover-undo.json left on disk is recovered by CheckPendingTakeover.
	t.Run("crash_recovery_expired_journal", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		mr := newSystemdMockRunner()

		cfgA := makeTestClientConfig("a.trew-test.local")
		_ = config.Save(cfgPath, cfgA)
		if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		if err := ConfirmTakeover(outDir); err != nil {
			t.Fatal(err)
		}

		cfgB := makeTestClientConfig("b.trew-test.local")
		_ = config.Save(cfgPath, cfgB)
		if err := ApplyClient(cfgB, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)

		recovered, err := CheckPendingTakeover(outDir, time.Now().UTC(), mr)
		if err != nil {
			t.Fatalf("CheckPendingTakeover: %v", err)
		}
		if !recovered {
			t.Fatal("expected expired takeover journal to trigger recovery")
		}
		appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
		if err != nil || appliedCfg.Client.Nodes[0].Host != "a.trew-test.local" {
			t.Fatalf("expected crash recovery to restore A, got %+v err=%v", appliedCfg, err)
		}
	})
}


func TestApplyClientEnablesServicesOnBootAndSkipsOnFailure(t *testing.T) {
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
			dir := t.TempDir()
			outDir := filepath.Join(dir, "var")
			cfgPath := filepath.Join(dir, "config.json")
			cfg := makeTestClientConfig("client-boot.local")
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}
			var mr *mockRunner
			if initSys == InitSystemd {
				mr = newSystemdMockRunner()
			} else {
				mr = newOpenRCRunner()
			}
			if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err != nil {
				t.Fatalf("ApplyClient (%s): %v", initSys, err)
			}
			for _, svc := range []string{ServiceXray, ServiceMosdns, ServiceDNS} {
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
					t.Fatalf("expected client boot-enable call %q (%s), calls=%v", want, initSys, mr.calls)
				}
			}
		})

		t.Run(initSys+"_start_failure_skips_enable", func(t *testing.T) {
			dir := t.TempDir()
			outDir := filepath.Join(dir, "var")
			cfgPath := filepath.Join(dir, "config.json")
			cfg := makeTestClientConfig("client-boot-fail.local")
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
				if (name == "systemctl" && len(args) == 2 && args[0] == "restart" && args[1] == ServiceDNS) ||
					(name == "rc-service" && len(args) == 2 && args[0] == ServiceDNS && args[1] == "restart") {
					return "dns failed", errors.New("exit status 1")
				}
				return "", nil
			}
			if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err == nil {
				t.Fatalf("expected ApplyClient (%s) to fail on dns start failure", initSys)
			}
			for _, c := range mr.calls {
				if strings.HasPrefix(c, "systemctl enable ") || strings.HasPrefix(c, "rc-update add ") {
					t.Fatalf("failed client apply (%s) must not enable services on boot, saw %q", initSys, c)
				}
			}
		})
	}
}


func TestApplyClientReturnsPendingTakeoverErrorWithoutOverwritingUndo(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "var")
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Write a corrupted takeover-undo.json so CheckPendingTakeover fails.
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	origContent := []byte("{corrupted-pending-undo")
	if err := os.WriteFile(undoPath, origContent, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := makeTestClientConfig("new.trew-test.local")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	mr := newSystemdMockRunner()
	err := ApplyClient(cfg, cfgPath, outDir, "", mr)
	if err == nil || !strings.Contains(err.Error(), "pending takeover recovery failed") {
		t.Fatalf("expected pending takeover recovery error, got %v", err)
	}
	got, rerr := os.ReadFile(undoPath)
	if rerr != nil {
		t.Fatalf("original takeover-undo.json should still exist: %v", rerr)
	}
	if string(got) != string(origContent) {
		t.Fatalf("ApplyClient overwrote original takeover-undo.json: got %q, want %q", string(got), string(origContent))
	}
}

func TestApplyClientArmsWatchdogBeforeSwitchAndAbortsOnFailure(t *testing.T) {
	t.Run("arm_failure_aborts_and_reclaims_journal", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		oldRelease := filepath.Join(outDir, "releases", "old-client")
		if err := os.MkdirAll(oldRelease, 0o755); err != nil {
			t.Fatal(err)
		}
		currentLink := filepath.Join(outDir, "current")
		if err := os.Symlink(oldRelease, currentLink); err != nil {
			t.Fatal(err)
		}

		cfg := makeTestClientConfig("arm-fail.trew-test.local")
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		origArm := armTakeoverWatchdogFn
		t.Cleanup(func() { armTakeoverWatchdogFn = origArm })
		armTakeoverWatchdogFn = func(ctx context.Context, initSystem, outDir string, undo *TakeoverUndo, runner Runner) error {
			// Verify undo journal was already persisted before arming.
			if _, err := os.Stat(filepath.Join(outDir, TakeoverUndoFilename)); err != nil {
				t.Errorf("expected undo journal on disk when arming watchdog: %v", err)
			}
			return errors.New("systemd-run unavailable")
		}

		mr := newSystemdMockRunner()
		err := ApplyClient(cfg, cfgPath, outDir, "", mr)
		if err == nil || !strings.Contains(err.Error(), "arm takeover watchdog") {
			t.Fatalf("expected arm takeover watchdog error, got %v", err)
		}
		if got, _ := os.Readlink(currentLink); got != oldRelease {
			t.Fatalf("current symlink must not switch when arm fails: got %q, want %q", got, oldRelease)
		}
		if _, err := os.Stat(filepath.Join(outDir, TakeoverUndoFilename)); !os.IsNotExist(err) {
			t.Fatalf("expected this round's undo journal to be reclaimed on arm failure, stat err=%v", err)
		}
		for _, c := range mr.calls {
			if strings.HasPrefix(c, "systemctl restart ") || strings.HasPrefix(c, "systemctl enable ") {
				t.Fatalf("must not restart or enable services when watchdog arming fails, saw %q", c)
			}
		}
	})

	t.Run("arm_runs_before_symlink_switch_and_service_restart", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		oldRelease := filepath.Join(outDir, "releases", "old-client")
		if err := os.MkdirAll(oldRelease, 0o755); err != nil {
			t.Fatal(err)
		}
		currentLink := filepath.Join(outDir, "current")
		if err := os.Symlink(oldRelease, currentLink); err != nil {
			t.Fatal(err)
		}

		cfg := makeTestClientConfig("arm-order.trew-test.local")
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		mr := newSystemdMockRunner()
		armChecked := false
		origArm := armTakeoverWatchdogFn
		t.Cleanup(func() { armTakeoverWatchdogFn = origArm })
		armTakeoverWatchdogFn = func(ctx context.Context, initSystem, outDir string, undo *TakeoverUndo, runner Runner) error {
			armChecked = true
			if got, _ := os.Readlink(currentLink); got != oldRelease {
				t.Errorf("current symlink switched before watchdog was armed: got %q, want %q", got, oldRelease)
			}
			mr.mu.Lock()
			defer mr.mu.Unlock()
			for _, c := range mr.calls {
				if strings.HasPrefix(c, "systemctl restart ") {
					t.Errorf("service restarted before watchdog was armed: %q", c)
				}
			}
			return nil
		}

		if err := ApplyClient(cfg, cfgPath, outDir, "", mr); err != nil {
			t.Fatalf("ApplyClient failed: %v", err)
		}
		if !armChecked {
			t.Fatal("expected armTakeoverWatchdogFn to be invoked")
		}
	})
}

func TestClientTakeoverConfirmAndWatchdogRaceSafety(t *testing.T) {
	origTimeout := takeoverTimeout
	takeoverTimeout = 5 * time.Millisecond
	t.Cleanup(func() { takeoverTimeout = origTimeout })

	for iter := 0; iter < 15; iter++ {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "var")
		cfgPath := filepath.Join(dir, "config.json")
		mr := newSystemdMockRunner()

		cfgA := makeTestClientConfig("a.race.local")
		if err := config.Save(cfgPath, cfgA); err != nil {
			t.Fatal(err)
		}
		if err := ApplyClient(cfgA, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		if err := ConfirmTakeover(outDir); err != nil {
			t.Fatal(err)
		}

		cfgB := makeTestClientConfig("b.race.local")
		if err := config.Save(cfgPath, cfgB); err != nil {
			t.Fatal(err)
		}
		if err := ApplyClient(cfgB, cfgPath, outDir, "", mr); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(outDir, TakeoverUndoFilename))
		if err != nil {
			t.Fatal(err)
		}
		var undo TakeoverUndo
		if err := json.Unmarshal(raw, &undo); err != nil {
			t.Fatal(err)
		}

		// Race ConfirmTakeover and RunTakeoverWatchdog right at the deadline.
		time.Sleep(6 * time.Millisecond)
		var wg sync.WaitGroup
		var confirmErr error
		var watchdogRecovered bool
		var watchdogErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			confirmErr = ConfirmTakeover(outDir)
		}()
		go func() {
			defer wg.Done()
			watchdogRecovered, watchdogErr = RunTakeoverWatchdog(context.Background(), outDir, undo.ID, mr)
		}()
		wg.Wait()

		if watchdogErr != nil {
			t.Fatalf("iter %d: unexpected watchdog error: %v", iter, watchdogErr)
		}
		appliedCfg, err := config.Load(filepath.Join(outDir, AppliedConfigFilename))
		if err != nil {
			t.Fatalf("iter %d: load applied-config.json: %v", iter, err)
		}

		if confirmErr == nil && watchdogRecovered {
			t.Fatalf("iter %d: RACE VIOLATION: both ConfirmTakeover succeeded and watchdog rolled back", iter)
		}
		if confirmErr == nil {
			// Confirmed transaction MUST stay on B.
			if appliedCfg.Client.Nodes[0].Host != "b.race.local" {
				t.Fatalf("iter %d: confirmed transaction was rolled back to %q", iter, appliedCfg.Client.Nodes[0].Host)
			}
		} else if watchdogRecovered {
			// Watchdog won: state MUST be rolled back to A.
			if appliedCfg.Client.Nodes[0].Host != "a.race.local" {
				t.Fatalf("iter %d: watchdog reported recovery but applied host is %q", iter, appliedCfg.Client.Nodes[0].Host)
			}
		} else {
			t.Fatalf("iter %d: neither confirm nor watchdog succeeded: confirmErr=%v", iter, confirmErr)
		}
	}
}
