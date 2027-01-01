package sys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
)

const (
	TakeoverUndoFilename   = "takeover-undo.json"
	DefaultTakeoverTimeout = 60 * time.Second
)

var (
	conflictingPort53Stubs = []string{
		"systemd-resolved",
		"dnsmasq",
		"unbound",
	}

	// Hooks for deterministic unit tests.
	takeoverTimeout       = DefaultTakeoverTimeout
	armTakeoverWatchdogFn = armTakeoverWatchdog
)

// TakeoverSnapshot stores the pre-takeover bytes and mode of a config/snapshot file
// so RecoverTakeover can restore exact on-disk consistency.
type TakeoverSnapshot struct {
	Path   string      `json:"path,omitempty"`
	Exists bool        `json:"exists"`
	Data   []byte      `json:"data,omitempty"`
	Mode   os.FileMode `json:"mode,omitempty"`
}

func captureTakeoverSnapshot(path string) (TakeoverSnapshot, error) {
	b, err := captureBackup(path)
	if err != nil {
		return TakeoverSnapshot{}, err
	}
	return TakeoverSnapshot{
		Path:   b.path,
		Exists: b.exists,
		Data:   b.data,
		Mode:   b.mode,
	}, nil
}

func (s TakeoverSnapshot) restore() error {
	return (fileBackup{
		path:   s.Path,
		exists: s.Exists,
		data:   s.Data,
		mode:   s.Mode,
	}).restore()
}

// TakeoverUndo records state needed to safely recover from an unconfirmed, timed-out,
// or crashed Client LAN takeover, including snapshot backups for applied-config.json,
// config.json.prev, and desired config.json consistency.
type TakeoverUndo struct {
	ID             string           `json:"id"`
	CreatedAt      time.Time        `json:"created_at"`
	DeadlineAt     time.Time        `json:"deadline_at"`
	ConfigPath     string           `json:"config_path,omitempty"`
	PreviousTarget string           `json:"previous_target,omitempty"`
	InitSystem     string           `json:"init_system"`
	StoppedStubs   []string         `json:"stopped_stubs,omitempty"`
	StartedSvcs    []string         `json:"started_services,omitempty"`
	AppliedBackup  TakeoverSnapshot `json:"applied_backup,omitempty"`
	PrevBackup     TakeoverSnapshot `json:"prev_backup,omitempty"`
	DesiredBackup  TakeoverSnapshot `json:"desired_backup,omitempty"`
}

// ApplyClient renders Client artifacts, validates offline via `xray run -test`, persists
// `<outDir>/takeover-undo.json`, disables conflicting `:53` stub services, atomically switches
// `<outDir>/current`, starts/reloads Client services (rolling back on failure), promotes
// the previous active config to `cfgPath+".prev"`, and arms a 60-second auto-recovery watchdog.
func ApplyClient(cfg *config.Config, cfgPath, outDir, rulesDir string, runner Runner) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Role != config.RoleClient || cfg.Client == nil {
		return errors.New("ApplyClient requires role=client")
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	outDir = normalizeOutDir(outDir)
	if strings.TrimSpace(rulesDir) == "" {
		rulesDir = filepath.Join(outDir, "rules")
	}

	// If an unconfirmed takeover journal from a crashed/timed-out run is already past
	// its deadline, clean it up before starting a new apply; confirmed takeovers have no
	// journal and never block safe retries.
	if _, err := CheckPendingTakeover(outDir, time.Now().UTC(), runner); err != nil {
		return fmt.Errorf("pending takeover recovery failed (refusing to overwrite %s): %w", TakeoverUndoFilename, err)
	}

	rep, _ := PreflightWithRunner(runner)
	files, err := render.RenderClient(cfg, rulesDir)
	if err != nil {
		return err
	}

	// 1. Render into a fresh staging directory.
	releasesDir := filepath.Join(outDir, "releases")
	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		return fmt.Errorf("create releases dir: %w", err)
	}
	stageName := fmt.Sprintf("client-%s-%s", time.Now().UTC().Format("20060102T150405Z"), shortRandHex(4))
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 2. Offline validation via `xray run -test` for main and any isolated Xray configs.
	for _, p := range []string{
		render.XrayClientPath,
		render.FWD1ClientPath,
		render.RproxySClientPath,
		render.RproxyCClientPath,
	} {
		if !rendered[p] {
			continue
		}
		if out, err := runner.Run(ctx, "env", "XRAY_LOCATION_ASSET="+rulesDir, "xray", "run", "-test", "-config", filepath.Join(stageDir, p)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("xray offline test failed for %s: %w (%s)", p, err, strings.TrimSpace(out))
		}
	}

	currentLink := filepath.Join(outDir, "current")
	prevTarget, _ := os.Readlink(currentLink)
	services := activeServicesForClient(rendered)
	if err := installServices(ctx, rep.InitSystem, outDir, stageDir, services, cfg.Client, runner); err != nil {
		_ = os.RemoveAll(stageDir)
		return err
	}

	// Capture pre-apply snapshot files so RecoverTakeover restores applied-config.json,
	// cfgPath+".prev", and desired config.json consistently.
	activePath := filepath.Join(outDir, AppliedConfigFilename)
	appliedBackup, err := captureTakeoverSnapshot(activePath)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("backup %s: %w", activePath, err)
	}
	prevPath := ""
	if strings.TrimSpace(cfgPath) != "" {
		prevPath = cfgPath + ".prev"
	}
	prevBackup, err := captureTakeoverSnapshot(prevPath)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("backup %s: %w", prevPath, err)
	}
	desiredBackup, err := captureTakeoverSnapshot(cfgPath)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("backup %s: %w", cfgPath, err)
	}

	// 3. Persist undo journal BEFORE stopping :53 stub or switching current symlink.
	now := time.Now().UTC()
	undo := TakeoverUndo{
		ID:             shortRandHex(8),
		CreatedAt:      now,
		DeadlineAt:     now.Add(takeoverTimeout),
		ConfigPath:     cfgPath,
		PreviousTarget: prevTarget,
		InitSystem:     rep.InitSystem,
		StartedSvcs:    services,
		AppliedBackup:  appliedBackup,
		PrevBackup:     prevBackup,
		DesiredBackup:  desiredBackup,
	}
	if _, port, _ := net.SplitHostPort(cfg.Client.DNS.Listen); port == "" || port == "53" {
		for _, stub := range conflictingPort53Stubs {
			if queryServiceStatus(ctx, rep.InitSystem, stub, runner) == "active" {
				undo.StoppedStubs = append(undo.StoppedStubs, stub)
			}
		}
	}
	if err := withTakeoverLock(outDir, func() error {
		return saveTakeoverUndo(outDir, &undo)
	}); err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("persist takeover undo journal: %w", err)
	}

	// Arm the 60-second automatic recovery watchdog BEFORE stopping :53 stubs, switching
	// the current symlink, or restarting services. If arming fails, refuse to proceed and
	// reclaim this round's undo journal so no unprotected takeover can run.
	if err := armTakeoverWatchdogFn(ctx, rep.InitSystem, outDir, &undo, runner); err != nil {
		_ = withTakeoverLock(outDir, func() error {
			if cur, lerr := loadTakeoverUndo(outDir); lerr == nil && cur.ID == undo.ID {
				return os.Remove(filepath.Join(outDir, TakeoverUndoFilename))
			}
			return nil
		})
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("arm takeover watchdog: %w", err)
	}

	// 4. Stop conflicting :53 stub services.
	for _, stub := range undo.StoppedStubs {
		_ = stopService(ctx, rep.InitSystem, stub, runner)
	}

	// 5. Atomically switch <outDir>/current symlink.
	if err := switchSymlinkAtomic(currentLink, stageDir); err != nil {
		return errors.Join(fmt.Errorf("switch current symlink: %w", err), RecoverTakeover(outDir, runner))
	}

	// 6. Start/reload Client services; roll back on any failure.
	for _, svc := range services {
		if err := restartService(ctx, rep.InitSystem, svc, runner); err != nil {
			return errors.Join(fmt.Errorf("start/reload %s: %w", svc, err), RecoverTakeover(outDir, runner))
		}
	}

	// Enable active Client services on boot only after all services started cleanly.
	if err := enableServices(ctx, rep.InitSystem, services, runner); err != nil {
		return errors.Join(fmt.Errorf("enable client services on boot: %w", err), RecoverTakeover(outDir, runner))
	}

	// 7. Promote prior active config to cfgPath+".prev" and record current active config.
	if err := recordAppliedConfig(cfgPath, outDir, cfg); err != nil {
		return errors.Join(fmt.Errorf("save applied snapshot: %w", err), RecoverTakeover(outDir, runner))
	}

	return nil
}

// withTakeoverLock serializes takeover journal mutations (confirm, watchdog recovery,
// pending check, and manual recovery) across threads and processes via an exclusive flock
// on `<outDir>/takeover.lock` so a confirmed transaction can never be concurrently rolled back.
func withTakeoverLock(outDir string, fn func() error) error {
	outDir = normalizeOutDir(outDir)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("prepare takeover lock dir: %w", err)
	}
	lockPath := filepath.Join(outDir, "takeover.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open takeover lock %s: %w", lockPath, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock takeover %s: %w", lockPath, err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// ConfirmTakeover finalizes a pending LAN takeover by atomically removing `<outDir>/takeover-undo.json`
// under the takeover lock, disarming any pending automatic recovery watchdog and unblocking safe retries.
func ConfirmTakeover(outDir string) error {
	outDir = normalizeOutDir(outDir)
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	return withTakeoverLock(outDir, func() error {
		if _, err := os.Stat(undoPath); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("no pending takeover undo journal at %s", undoPath)
			}
			return err
		}
		return os.Remove(undoPath)
	})
}

// CheckPendingTakeover inspects `<outDir>/takeover-undo.json` under the takeover lock and
// triggers recovery if an unconfirmed takeover journal has passed its deadline.
func CheckPendingTakeover(outDir string, now time.Time, runner Runner) (bool, error) {
	outDir = normalizeOutDir(outDir)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	recovered := false
	err := withTakeoverLock(outDir, func() error {
		undo, err := loadTakeoverUndo(outDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		deadline := undo.DeadlineAt
		if deadline.IsZero() && !undo.CreatedAt.IsZero() {
			deadline = undo.CreatedAt.Add(takeoverTimeout)
		}
		if deadline.IsZero() || now.Before(deadline) {
			return nil
		}
		recovered = true
		return recoverTakeoverLocked(outDir, undo, runner)
	})
	return recovered, err
}

// RunTakeoverWatchdog waits until the takeover journal's DeadlineAt and automatically
// executes recovery under the takeover lock if the journal still exists with matching expectedID.
// Confirmed or superseded takeovers exit cleanly as a no-op without racing ConfirmTakeover.
func RunTakeoverWatchdog(ctx context.Context, outDir, expectedID string, runner Runner) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	outDir = normalizeOutDir(outDir)
	undo, err := loadTakeoverUndo(outDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if expectedID != "" && undo.ID != expectedID {
		return false, nil
	}
	deadline := undo.DeadlineAt
	if deadline.IsZero() && !undo.CreatedAt.IsZero() {
		deadline = undo.CreatedAt.Add(takeoverTimeout)
	}
	if wait := time.Until(deadline); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
		}
	}

	// Re-check and recover atomically under the exclusive takeover lock so ConfirmTakeover
	// and the watchdog can never both succeed on the same transaction.
	recovered := false
	err = withTakeoverLock(outDir, func() error {
		cur, lerr := loadTakeoverUndo(outDir)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil
			}
			return lerr
		}
		if expectedID != "" && cur.ID != expectedID {
			return nil
		}
		recovered = true
		return recoverTakeoverLocked(outDir, cur, runner)
	})
	return recovered, err
}

// RecoverTakeover executes crash/timeout/manual recovery using `<outDir>/takeover-undo.json`,
// stopping Client services, restoring the previous `current` symlink, re-starting stopped `:53`
// stubs and prior services, restoring `applied-config.json`, `config.json.prev`, and desired
// `config.json` consistency, and removing the undo journal.
func RecoverTakeover(outDir string, runner Runner) error {
	outDir = normalizeOutDir(outDir)
	return withTakeoverLock(outDir, func() error {
		undoPath := filepath.Join(outDir, TakeoverUndoFilename)
		undo, err := loadTakeoverUndo(outDir)
		if err != nil {
			return fmt.Errorf("read takeover undo journal %s: %w", undoPath, err)
		}
		return recoverTakeoverLocked(outDir, undo, runner)
	})
}

func recoverTakeoverLocked(outDir string, undo *TakeoverUndo, runner Runner) error {
	if runner == nil {
		runner = ExecRunner{}
	}
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Stop started Client services in reverse order.
	for i := len(undo.StartedSvcs) - 1; i >= 0; i-- {
		_ = stopService(ctx, undo.InitSystem, undo.StartedSvcs[i], runner)
	}

	// Restore previous current symlink (or remove if there was none).
	currentLink := filepath.Join(outDir, "current")
	if undo.PreviousTarget != "" {
		if err := switchSymlinkAtomic(currentLink, undo.PreviousTarget); err != nil {
			return fmt.Errorf("restore previous current symlink: %w", err)
		}
	} else {
		_ = os.Remove(currentLink)
	}

	var restoreErr error
	for _, stub := range undo.StoppedStubs {
		restoreErr = errors.Join(restoreErr, restartService(ctx, undo.InitSystem, stub, runner))
	}
	if undo.PreviousTarget != "" {
		var priorServices []string
		for _, service := range AllClientServices {
			base := service + ".unit"
			source := filepath.Join(undo.PreviousTarget, base)
			if _, err := os.Stat(source); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			dest, mode := "/etc/init.d/"+service, "0755"
			if undo.InitSystem == InitSystemd {
				dest, mode = "/etc/systemd/system/"+service+".service", "0644"
			}
			if err := installFile(ctx, source, dest, mode, runner); err != nil {
				return err
			}
			priorServices = append(priorServices, service)
		}
		if len(priorServices) > 0 && undo.InitSystem == InitSystemd {
			if output, err := runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
				return fmt.Errorf("restore service definitions: %w (%s)", err, output)
			}
		}
		// The nftables sets need to exist before mosdns starts.
		if slices.Contains(priorServices, ServiceNft) {
			restoreErr = errors.Join(restoreErr, restartService(ctx, undo.InitSystem, ServiceNft, runner))
		}
		for _, service := range priorServices {
			if service != ServiceNft {
				restoreErr = errors.Join(restoreErr, restartService(ctx, undo.InitSystem, service, runner))
			}
		}
	}

	// Restore applied-config.json, config.json.prev, and desired config.json consistency.
	if undo.AppliedBackup.Path != "" {
		restoreErr = errors.Join(restoreErr, undo.AppliedBackup.restore())
	}
	if undo.PrevBackup.Path != "" {
		restoreErr = errors.Join(restoreErr, undo.PrevBackup.restore())
	}
	// If a previous applied config existed, synchronize desired config.json back to that
	// active config so desired, applied-config.json, and current symlink do not drift.
	// On a failed first-ever apply (no prior applied config), keep config.json intact so
	// the operator can adjust and safely retry.
	if undo.AppliedBackup.Exists && len(undo.AppliedBackup.Data) > 0 && strings.TrimSpace(undo.ConfigPath) != "" {
		mode := undo.DesiredBackup.Mode
		if mode == 0 {
			mode = 0o600
		}
		if err := writeBytesAtomic(undo.ConfigPath, undo.AppliedBackup.Data, mode); err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restore desired config %s: %w", undo.ConfigPath, err))
		}
	}

	if restoreErr != nil {
		return restoreErr
	}
	return os.Remove(undoPath)
}

func armTakeoverWatchdog(ctx context.Context, initSystem, outDir string, undo *TakeoverUndo, runner Runner) error {
	if undo == nil || undo.ID == "" {
		return nil
	}
	binPath := DefaultBinaryPath
	if exe, err := os.Executable(); err == nil && filepath.IsAbs(exe) {
		binPath = exe
	}
	secs := int(takeoverTimeout / time.Second)
	if secs <= 0 {
		secs = 1
	}
	if initSystem == InitSystemd {
		if _, err := runner.LookPath("systemd-run"); err == nil {
			unitName := "trew-takeover-watchdog-" + undo.ID
			_, err := runner.Run(ctx, "systemd-run",
				"--unit="+unitName,
				"--on-active="+strconv.Itoa(secs)+"s",
				binPath, "_takeover-watchdog", "--out", outDir, "--id", undo.ID,
			)
			if err == nil {
				return nil
			}
		}
	}
	// Portable detached fallback for OpenRC or systems without systemd-run.
	_, err := runner.Run(ctx, "sh", "-c", `nohup "$1" _takeover-watchdog --out "$2" --id "$3" >/dev/null 2>&1 </dev/null &`,
		"trew-watchdog", binPath, outDir, undo.ID)
	return err
}

func loadTakeoverUndo(outDir string) (*TakeoverUndo, error) {
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	data, err := os.ReadFile(undoPath)
	if err != nil {
		return nil, err
	}
	var undo TakeoverUndo
	if err := json.Unmarshal(data, &undo); err != nil {
		return nil, fmt.Errorf("parse takeover undo journal: %w", err)
	}
	return &undo, nil
}

func activeServicesForClient(rendered map[string]bool) []string {
	var svcs []string
	if rendered[render.NftClientPath] {
		svcs = append(svcs, ServiceNft)
	}
	if rendered[render.MosdnsClientPath] {
		svcs = append(svcs, ServiceMosdns, ServiceDNS)
	}
	if rendered[render.XrayClientPath] {
		svcs = append(svcs, ServiceXray)
	}
	if rendered[render.FWD1ClientPath] {
		svcs = append(svcs, ServiceFWD1)
	}
	if rendered[render.RproxySClientPath] {
		svcs = append(svcs, ServiceRproxyS)
	}
	if rendered[render.RproxyCClientPath] {
		svcs = append(svcs, ServiceRproxyC)
	}
	if rendered[render.WireGuardClientPath] {
		svcs = append(svcs, ServiceWG)
	}

	return svcs
}

func saveTakeoverUndo(outDir string, undo *TakeoverUndo) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(undo, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(outDir, TakeoverUndoFilename)
	f, err := os.CreateTemp(outDir, ".takeover-undo-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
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
