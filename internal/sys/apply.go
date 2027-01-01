package sys

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
)

const (
	AppliedConfigFilename  = "applied-config.json"
	defaultApplyTimeout    = 30 * time.Second
	defaultRecoveryTimeout = 30 * time.Second
)

var (
	conflictingDistroServices = []string{
		"nginx",
		"unbound",
		"unbound-resolvconf",
	}

	// Hooks for deterministic fault-injection in unit tests.
	switchSymlinkFn    = switchSymlinkAtomic
	removeLinkFn       = os.Remove
	saveConfigFn       = config.Save
	savePrevSnapshotFn = config.SaveAppliedSnapshot
)

// ApplyServer renders Server artifacts to a fresh staging directory, validates offline,
// disables conflicting distro services (never touching /etc/resolv.conf), atomically switches
// <outDir>/current, starts/reloads managed services with automatic rollback on failure,
// and promotes the previously active config to cfgPath+".prev" only after everything succeeds.
func ApplyServer(cfg *config.Config, cfgPath, outDir string, runner Runner) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultApplyTimeout)
	defer cancel()
	return ApplyServerWithContext(ctx, cfg, cfgPath, outDir, runner)
}

// ApplyServerWithContext is like ApplyServer but honors a caller-provided context for forward
// validation and activation while always using a fresh context for rollback recovery.
func ApplyServerWithContext(ctx context.Context, cfg *config.Config, cfgPath, outDir string, runner Runner) error {
	return applyServer(ctx, cfg, cfgPath, outDir, runner, false)
}

// Rollback restores cfgPath+".prev" and re-applies it atomically.
// If rollback fails at any stage, desired (cfgPath), current symlink, applied-config.json,
// and cfgPath+".prev" remain consistent with the pre-rollback state.
func Rollback(cfgPath, outDir string, runner Runner) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultApplyTimeout)
	defer cancel()
	return RollbackWithContext(ctx, cfgPath, outDir, runner)
}

// RollbackWithContext is like Rollback with a caller-provided context.
func RollbackWithContext(ctx context.Context, cfgPath, outDir string, runner Runner) error {
	if strings.TrimSpace(cfgPath) == "" {
		return errors.New("config path is required for rollback")
	}
	prevPath := cfgPath + ".prev"
	prevCfg, err := config.Load(prevPath)
	if err != nil {
		return fmt.Errorf("load previous snapshot %s: %w", prevPath, err)
	}
	if prevCfg.Role == config.RoleClient {
		if err := ApplyClient(prevCfg, cfgPath, outDir, "", runner); err != nil {
			return err
		}
		return saveConfigFn(cfgPath, prevCfg)
	}
	return applyServer(ctx, prevCfg, cfgPath, outDir, runner, true)
}

func applyServer(ctx context.Context, cfg *config.Config, cfgPath, outDir string, runner Runner, syncDesired bool) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil {
		return errors.New("ApplyServer requires role=server")
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), defaultApplyTimeout)
		defer cancel()
	}
	outDir = normalizeOutDir(outDir)

	rep, _ := PreflightWithRunner(runner)
	enableH3 := rep.NginxHTTP3
	files, err := render.RenderServerWithOptions(cfg, render.ServerOptions{
		StreamModulePath: rep.StreamModulePath,
		OutDir:           outDir,
		LegacyHTTP2:      rep.NginxLegacyHTTP2,
		EnableHTTP3:      &enableH3,
	})
	if err != nil {
		return err
	}

	// 1. Render to a new staging directory.
	releasesDir := filepath.Join(outDir, "releases")
	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		return fmt.Errorf("create releases dir: %w", err)
	}
	stageName := fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102T150405Z"), shortRandHex(4))
	stageDir := filepath.Join(releasesDir, stageName)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}

	rendered := map[string]bool{}
	for _, f := range files {
		full := filepath.Join(stageDir, f.Path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			_ = os.RemoveAll(stageDir)
			return err
		}
		if err := os.WriteFile(full, f.Content, f.Mode); err != nil {
			_ = os.RemoveAll(stageDir)
			return err
		}
		rendered[f.Path] = true
	}

	// 2. Offline validation before touching current symlink, live services, or snapshots.
	if rendered[render.NginxServerPath] {
		if out, err := runner.Run(ctx, "nginx", "-t", "-g", "worker_rlimit_nofile 65535;", "-c", filepath.Join(stageDir, render.NginxServerPath)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("nginx offline test failed: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	if rendered[render.XrayServerPath] {
		if out, err := runner.Run(ctx, "xray", "run", "-test", "-config", filepath.Join(stageDir, render.XrayServerPath)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("xray offline test failed: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	if rendered[render.RproxySServerPath] {
		if out, err := runner.Run(ctx, "xray", "run", "-test", "-config", filepath.Join(stageDir, render.RproxySServerPath)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("rproxys xray offline test failed: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	if rendered[render.UnboundServerPath] {
		if out, err := runner.Run(ctx, "unbound-checkconf", filepath.Join(stageDir, render.UnboundServerPath)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("unbound offline test failed: %w (%s)", err, strings.TrimSpace(out))
		}
	}

	// Capture previous release target and previous active config before mutating state.
	currentLink := filepath.Join(outDir, "current")
	prevTarget, _ := os.Readlink(currentLink)
	activePath := filepath.Join(outDir, AppliedConfigFilename)
	prevActiveCfg, _ := config.Load(activePath)
	prevServices := prevServicesInRelease(prevTarget, prevActiveCfg)

	services := activeServicesForServer(cfg.Server, rendered)
	if err := installServices(ctx, rep.InitSystem, outDir, stageDir, services, nil, runner); err != nil {
		_ = os.RemoveAll(stageDir)
		return err
	}

	// 3. Disable conflicting distro services (never touch /etc/resolv.conf).
	disableConflictingDistroServices(ctx, rep.InitSystem, runner)

	// 4. Atomically switch <outDir>/current symlink, preserving previous target for rollback.
	if err := switchSymlinkFn(currentLink, stageDir); err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("switch current symlink: %w", err)
	}

	// 5. Sync Unbound runtime config and start/reload managed services; rollback on any failure.
	if rendered[render.UnboundServerPath] {
		if err := syncUnbound(ctx, stageDir, runner); err != nil {
			recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, nil, "", prevServices, runner)
			return joinRecoveryError("sync unbound config failed", err, recErr)
		}
	}

	newServicesSet := make(map[string]bool, len(services))
	for _, s := range services {
		newServicesSet[s] = true
	}

	var started []string
	for _, svc := range services {
		if err := restartService(ctx, rep.InitSystem, svc, runner); err != nil {
			recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, started, svc, prevServices, runner)
			return joinRecoveryError(fmt.Sprintf("start/reload %s failed", svc), err, recErr)
		}
		started = append(started, svc)
	}

	// Stop services that existed in prevTarget but are no longer enabled in cfg.
	if prevTarget != "" {
		for _, prevSvc := range AllServerServices {
			if prevServices[prevSvc] && !newServicesSet[prevSvc] {
				if err := stopService(ctx, rep.InitSystem, prevSvc, runner); err != nil {
					recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, started, "", prevServices, runner)
					return joinRecoveryError(fmt.Sprintf("stop removed service %s failed", prevSvc), err, recErr)
				}
			}
		}
	}

	// Enable active services on boot only after all services started cleanly so
	// a failed apply that rolls back never leaves newly added services enabled.
	if err := enableServices(ctx, rep.InitSystem, services, runner); err != nil {
		recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, started, "", prevServices, runner)
		return joinRecoveryError("enable services on boot failed", err, recErr)
	}

	// 6. Synchronize ACME certificate renewal timer/cron (enabled only in ACME modes).
	prevACME := isACMECertMode(prevActiveCfg)
	curACME := isACMECertMode(cfg)
	if err := syncRenewSchedule(ctx, rep.InitSystem, cfgPath, outDir, stageDir, curACME, runner); err != nil {
		recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, started, "", prevServices, runner)
		if prevTarget != "" {
			recCtx, recCancel := context.WithTimeout(context.Background(), defaultRecoveryTimeout)
			_ = syncRenewSchedule(recCtx, rep.InitSystem, cfgPath, outDir, prevTarget, prevACME, runner)
			recCancel()
		}
		return joinRecoveryError("sync ACME renew schedule failed", err, recErr)
	}

	// 7. Persist snapshots atomically; on persistence failure, restore files and roll back runtime.
	if err := commitSnapshots(cfgPath, activePath, cfg, syncDesired); err != nil {
		recErr := recoverRelease(rep.InitSystem, currentLink, prevTarget, stageDir, started, "", prevServices, runner)
		if curACME != prevACME {
			recCtx, recCancel := context.WithTimeout(context.Background(), defaultRecoveryTimeout)
			if rerr := syncRenewSchedule(recCtx, rep.InitSystem, cfgPath, outDir, prevTarget, prevACME, runner); rerr != nil {
				recErr = errors.Join(recErr, rerr)
			}
			recCancel()
		}
		return joinRecoveryError("persist applied snapshot failed", err, recErr)
	}
	return nil
}

func recordAppliedConfig(cfgPath, outDir string, cfg *config.Config) error {
	return commitSnapshots(cfgPath, filepath.Join(outDir, AppliedConfigFilename), cfg, false)
}

func joinRecoveryError(op string, cause, recErr error) error {
	if recErr != nil {
		return errors.Join(
			fmt.Errorf("%s (rollback incomplete): %w", op, cause),
			fmt.Errorf("rollback recovery errors: %w", recErr),
		)
	}
	return fmt.Errorf("%s (rolled back): %w", op, cause)
}

func recoverRelease(initSys, currentLink, prevTarget, stageDir string, started []string, failedSvc string, prevServices map[string]bool, runner Runner) error {
	// Always use a fresh recovery context so expired/canceled forward contexts never abort rollback.
	recCtx, recCancel := context.WithTimeout(context.Background(), defaultRecoveryTimeout)
	defer recCancel()

	var errs []error

	if prevTarget == "" {
		// First-ever apply failed: remove current symlink and stop all started services in reverse order.
		symlinkCleaned := true
		if err := removeLinkFn(currentLink); err != nil && !errors.Is(err, os.ErrNotExist) {
			symlinkCleaned = false
			errs = append(errs, fmt.Errorf("remove current symlink %s: %w", currentLink, err))
		}
		for i := len(started) - 1; i >= 0; i-- {
			if err := stopService(recCtx, initSys, started[i], runner); err != nil {
				errs = append(errs, err)
			}
		}
		if failedSvc != "" {
			if err := stopService(recCtx, initSys, failedSvc, runner); err != nil {
				errs = append(errs, err)
			}
		}
		// Only remove stageDir when currentLink no longer points to it.
		if symlinkCleaned {
			if err := os.RemoveAll(stageDir); err != nil {
				errs = append(errs, fmt.Errorf("remove staging dir %s: %w", stageDir, err))
			}
		}
		return errors.Join(errs...)
	}

	// Switch current symlink back to previous release first so restarts read old configs.
	symlinkRestored := true
	if err := switchSymlinkFn(currentLink, prevTarget); err != nil {
		symlinkRestored = false
		errs = append(errs, fmt.Errorf("restore current symlink to %s: %w", prevTarget, err))
	}

	// Collect all services touched during the failed apply (started + failedSvc).
	touched := make([]string, 0, len(started)+1)
	touched = append(touched, started...)
	if failedSvc != "" {
		touched = append(touched, failedSvc)
	}

	// Stop any newly added services that did not exist in prevTarget (in reverse order).
	for i := len(touched) - 1; i >= 0; i-- {
		svc := touched[i]
		if !prevServices[svc] {
			if err := stopService(recCtx, initSys, svc, runner); err != nil {
				errs = append(errs, err)
			}
		}
	}

	// Only restore Unbound runtime config, restart previous services, and clean up stageDir if
	// current symlink was restored; if symlink restore failed, current still points to stageDir
	// so deleting stageDir would leave a dangling symlink and break live configs.
	if symlinkRestored {
		if _, err := os.Stat(filepath.Join(prevTarget, render.UnboundServerPath)); err == nil {
			if err := syncUnbound(recCtx, prevTarget, runner); err != nil {
				errs = append(errs, fmt.Errorf("restore unbound runtime config during rollback: %w", err))
			}
		}
		restarted := map[string]bool{}
		for _, svc := range touched {
			if prevServices[svc] && !restarted[svc] {
				if err := restartService(recCtx, initSys, svc, runner); err != nil {
					errs = append(errs, fmt.Errorf("restart %s during rollback: %w", svc, err))
				}
				restarted[svc] = true
			}
		}
		// Also restart any prevServices that had been stopped because cfg disabled them.
		for _, svc := range AllServerServices {
			if prevServices[svc] && !restarted[svc] {
				if err := restartService(recCtx, initSys, svc, runner); err != nil {
					errs = append(errs, fmt.Errorf("restart %s during rollback: %w", svc, err))
				}
				restarted[svc] = true
			}
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove staging dir %s: %w", stageDir, err))
		}
	}

	return errors.Join(errs...)
}

type fileBackup struct {
	path   string
	exists bool
	data   []byte
	mode   os.FileMode
}

func captureBackup(path string) (fileBackup, error) {
	if strings.TrimSpace(path) == "" {
		return fileBackup{}, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileBackup{path: path, exists: false}, nil
		}
		return fileBackup{}, fmt.Errorf("stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileBackup{}, fmt.Errorf("read %s: %w", path, err)
	}
	return fileBackup{path: path, exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func (b fileBackup) restore() error {
	if b.path == "" {
		return nil
	}
	if !b.exists {
		if err := os.Remove(b.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", b.path, err)
		}
		return nil
	}
	mode := b.mode
	if mode == 0 {
		mode = 0o600
	}
	if err := writeBytesAtomic(b.path, b.data, mode); err != nil {
		return fmt.Errorf("restore %s: %w", b.path, err)
	}
	return nil
}

func commitSnapshots(cfgPath, activePath string, cfg *config.Config, syncDesired bool) error {
	prevPath := ""
	if strings.TrimSpace(cfgPath) != "" {
		prevPath = cfgPath + ".prev"
	}
	prevBackup, err := captureBackup(prevPath)
	if err != nil {
		return fmt.Errorf("backup %s: %w", prevPath, err)
	}
	activeBackup, err := captureBackup(activePath)
	if err != nil {
		return fmt.Errorf("backup %s: %w", activePath, err)
	}
	var desiredBackup fileBackup
	if syncDesired {
		desiredBackup, err = captureBackup(cfgPath)
		if err != nil {
			return fmt.Errorf("backup %s: %w", cfgPath, err)
		}
	}

	restoreAll := func() error {
		var rErrs []error
		if err := prevBackup.restore(); err != nil {
			rErrs = append(rErrs, err)
		}
		if err := activeBackup.restore(); err != nil {
			rErrs = append(rErrs, err)
		}
		if syncDesired {
			if err := desiredBackup.restore(); err != nil {
				rErrs = append(rErrs, err)
			}
		}
		return errors.Join(rErrs...)
	}

	failWithRestore := func(primary error) error {
		if rErr := restoreAll(); rErr != nil {
			return errors.Join(primary, fmt.Errorf("restore snapshots: %w", rErr))
		}
		return primary
	}

	if prevPath != "" && activeBackup.exists && len(activeBackup.data) > 0 {
		prevActive, err := config.Load(activePath)
		if err != nil {
			return failWithRestore(fmt.Errorf("load active config %s: %w", activePath, err))
		}
		if err := savePrevSnapshotFn(cfgPath, prevActive); err != nil {
			return failWithRestore(fmt.Errorf("write %s: %w", prevPath, err))
		}
	}

	if err := saveConfigFn(activePath, cfg); err != nil {
		return failWithRestore(fmt.Errorf("write %s: %w", activePath, err))
	}

	if syncDesired && strings.TrimSpace(cfgPath) != "" {
		if err := saveConfigFn(cfgPath, cfg); err != nil {
			return failWithRestore(fmt.Errorf("restore desired config %s: %w", cfgPath, err))
		}
	}
	return nil
}

func prevServicesInRelease(prevTarget string, prevActiveCfg *config.Config) map[string]bool {
	res := map[string]bool{}
	if prevTarget == "" {
		return res
	}
	hasFile := func(rel string) bool {
		_, err := os.Stat(filepath.Join(prevTarget, rel))
		return err == nil
	}
	if hasFile(render.UnboundServerPath) {
		res[ServiceUnbound] = true
	}
	if prevActiveCfg != nil && prevActiveCfg.Server != nil && prevActiveCfg.Server.EnableDoH {
		res[ServiceDoH] = true
	}
	if hasFile(render.XrayServerPath) {
		res[ServiceXray] = true
	}
	if hasFile(render.RproxySServerPath) {
		res[ServiceRproxyS] = true
	}
	if hasFile(render.NginxServerPath) {
		res[ServiceNginx] = true
	}
	if hasFile(render.NftServerPath) {
		res[ServiceNft] = true
	}
	return res
}

// ServiceStatuses queries the status of all managed trew Server services.
func ServiceStatuses(outDir string, runner Runner) map[string]string {
	if runner == nil {
		runner = ExecRunner{}
	}
	_ = normalizeOutDir(outDir)
	rep, _ := PreflightWithRunner(runner)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	services := append([]string(nil), AllServerServices...)
	for _, service := range AllClientServices {
		if !slices.Contains(services, service) {
			services = append(services, service)
		}
	}
	statuses := make(map[string]string, len(services))
	for _, svc := range services {
		statuses[svc] = queryServiceStatus(ctx, rep.InitSystem, svc, runner)
	}
	return statuses
}

func activeServicesForServer(s *config.ServerConfig, rendered map[string]bool) []string {
	var svcs []string
	if rendered[render.UnboundServerPath] {
		svcs = append(svcs, ServiceUnbound)
	}
	if s.EnableDoH {
		svcs = append(svcs, ServiceDoH)
	}
	if rendered[render.XrayServerPath] {
		svcs = append(svcs, ServiceXray)
	}
	if rendered[render.RproxySServerPath] {
		svcs = append(svcs, ServiceRproxyS)
	}
	if rendered[render.NginxServerPath] {
		svcs = append(svcs, ServiceNginx)
	}
	if rendered[render.NftServerPath] {
		svcs = append(svcs, ServiceNft)
	}
	return svcs
}

func disableConflictingDistroServices(ctx context.Context, initSys string, runner Runner) {
	switch initSys {
	case InitSystemd:
		for _, svc := range conflictingDistroServices {
			_, _ = runner.Run(ctx, "systemctl", "disable", "--now", svc)
		}
	case InitOpenRC:
		for _, svc := range conflictingDistroServices {
			_, _ = runner.Run(ctx, "rc-service", svc, "stop")
			_, _ = runner.Run(ctx, "rc-update", "del", svc, "default")
		}
	}
}

func restartService(ctx context.Context, initSys, svc string, runner Runner) error {
	switch initSys {
	case InitSystemd:
		out, err := runner.Run(ctx, "systemctl", "restart", svc)
		if err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
		}
		return nil
	case InitOpenRC:
		out, err := runner.Run(ctx, "rc-service", svc, "restart")
		if err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
		}
		return nil
	default:
		return fmt.Errorf("unsupported init system %q", initSys)
	}
}

// ReloadService reloads a managed service via the detected init system
// (systemd reload-or-restart or OpenRC reload).
func ReloadService(ctx context.Context, svc string, runner Runner) error {
	if runner == nil {
		runner = ExecRunner{}
	}
	rep, err := PreflightWithRunner(runner)
	if err != nil {
		return err
	}
	switch rep.InitSystem {
	case InitSystemd:
		out, err := runner.Run(ctx, "systemctl", "reload-or-restart", svc)
		if err != nil {
			return fmt.Errorf("reload %s: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		return nil
	case InitOpenRC:
		out, err := runner.Run(ctx, "rc-service", svc, "reload")
		if err != nil {
			return fmt.Errorf("reload %s: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		return nil
	default:
		return fmt.Errorf("reload %s: unsupported init system %q", svc, rep.InitSystem)
	}
}

func stopService(ctx context.Context, initSys, svc string, runner Runner) error {
	switch initSys {
	case InitSystemd:
		out, err := runner.Run(ctx, "systemctl", "stop", svc)
		if err != nil {
			return fmt.Errorf("stop %s: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		return nil
	case InitOpenRC:
		out, err := runner.Run(ctx, "rc-service", svc, "stop")
		if err != nil {
			return fmt.Errorf("stop %s: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		return nil
	default:
		return fmt.Errorf("stop %s: unsupported init system %q", svc, initSys)
	}
}

func queryServiceStatus(ctx context.Context, initSys, svc string, runner Runner) string {
	switch initSys {
	case InitSystemd:
		out, err := runner.Run(ctx, "systemctl", "is-active", svc)
		s := strings.TrimSpace(out)
		if err == nil && s != "" {
			return s
		}
		if s != "" {
			return s
		}
		return "inactive"
	case InitOpenRC:
		out, err := runner.Run(ctx, "rc-service", svc, "status")
		if err == nil && strings.Contains(strings.ToLower(out), "started") {
			return "active"
		}
		return "inactive"
	default:
		return "unknown"
	}
}

func switchSymlinkAtomic(linkPath, target string) error {
	tmpLink := filepath.Join(filepath.Dir(linkPath), ".current-tmp-"+shortRandHex(4))
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}
	return nil
}

func writeBytesAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".trew-restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func shortRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
