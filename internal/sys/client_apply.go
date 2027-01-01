package sys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
)

const TakeoverUndoFilename = "takeover-undo.json"

var conflictingPort53Stubs = []string{
	"systemd-resolved",
	"dnsmasq",
	"unbound",
}

// TakeoverUndo records state needed to safely recover from an unconfirmed or crashed Client LAN takeover.
type TakeoverUndo struct {
	CreatedAt      time.Time `json:"created_at"`
	ConfigPath     string    `json:"config_path,omitempty"`
	PreviousTarget string    `json:"previous_target,omitempty"`
	InitSystem     string    `json:"init_system"`
	StoppedStubs   []string  `json:"stopped_stubs,omitempty"`
	StartedSvcs    []string  `json:"started_services,omitempty"`
}

// ApplyClient renders Client artifacts, validates offline via `xray run -test`, persists
// `<outDir>/takeover-undo.json`, disables conflicting `:53` stub services, atomically switches
// `<outDir>/current`, starts/reloads Client services (rolling back on failure), and promotes
// the previous active config to `cfgPath+".prev"`.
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
		if out, err := runner.Run(ctx, "xray", "run", "-test", "-config", filepath.Join(stageDir, p)); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("xray offline test failed for %s: %w (%s)", p, err, strings.TrimSpace(out))
		}
	}

	currentLink := filepath.Join(outDir, "current")
	prevTarget, _ := os.Readlink(currentLink)
	services := activeServicesForClient(rendered)

	// 3. Persist undo journal BEFORE stopping :53 stub or switching current symlink.
	undo := TakeoverUndo{
		CreatedAt:      time.Now().UTC(),
		ConfigPath:     cfgPath,
		PreviousTarget: prevTarget,
		InitSystem:     rep.InitSystem,
		StoppedStubs:   append([]string(nil), conflictingPort53Stubs...),
		StartedSvcs:    services,
	}
	if err := saveTakeoverUndo(outDir, &undo); err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("persist takeover undo journal: %w", err)
	}

	// 4. Stop conflicting :53 stub services.
	disablePort53Stubs(ctx, rep.InitSystem, runner)

	// 5. Atomically switch <outDir>/current symlink.
	if err := switchSymlinkAtomic(currentLink, stageDir); err != nil {
		return fmt.Errorf("switch current symlink: %w", err)
	}

	// 6. Start/reload Client services; roll back on any failure.
	var started []string
	for _, svc := range services {
		if err := restartService(ctx, rep.InitSystem, svc, runner); err != nil {
			if prevTarget != "" {
				_ = switchSymlinkAtomic(currentLink, prevTarget)
				for _, prevSvc := range started {
					_ = restartService(ctx, rep.InitSystem, prevSvc, runner)
				}
				_ = restartService(ctx, rep.InitSystem, svc, runner)
			} else {
				_ = os.Remove(currentLink)
			}
			return fmt.Errorf("start/reload %s failed (rolled back): %w", svc, err)
		}
		started = append(started, svc)
	}

	// 7. Promote prior active config to cfgPath+".prev" and record current active config.
	if err := recordAppliedConfig(cfgPath, outDir, cfg); err != nil {
		return fmt.Errorf("save applied snapshot: %w", err)
	}
	return nil
}

// ConfirmTakeover finalizes a pending LAN takeover by removing `<outDir>/takeover-undo.json`.
func ConfirmTakeover(outDir string) error {
	outDir = normalizeOutDir(outDir)
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	if _, err := os.Stat(undoPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no pending takeover undo journal at %s", undoPath)
		}
		return err
	}
	return os.Remove(undoPath)
}

// RecoverTakeover executes crash/timeout recovery using `<outDir>/takeover-undo.json`,
// stopping Client services, restoring the previous `current` symlink, re-starting stopped `:53` stubs,
// and removing the undo journal.
func RecoverTakeover(outDir string, runner Runner) error {
	if runner == nil {
		runner = ExecRunner{}
	}
	outDir = normalizeOutDir(outDir)
	undoPath := filepath.Join(outDir, TakeoverUndoFilename)
	data, err := os.ReadFile(undoPath)
	if err != nil {
		return fmt.Errorf("read takeover undo journal %s: %w", undoPath, err)
	}
	var undo TakeoverUndo
	if err := json.Unmarshal(data, &undo); err != nil {
		return fmt.Errorf("parse takeover undo journal: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Stop started Client services in reverse order.
	for i := len(undo.StartedSvcs) - 1; i >= 0; i-- {
		stopService(ctx, undo.InitSystem, undo.StartedSvcs[i], runner)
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

	// Best-effort restart of previously stopped :53 stubs.
	for _, stub := range undo.StoppedStubs {
		_ = restartService(ctx, undo.InitSystem, stub, runner)
	}

	return os.Remove(undoPath)
}

func activeServicesForClient(rendered map[string]bool) []string {
	var svcs []string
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
	if rendered[render.NftClientPath] {
		svcs = append(svcs, ServiceNft)
	}
	return svcs
}

func disablePort53Stubs(ctx context.Context, initSys string, runner Runner) {
	switch initSys {
	case InitSystemd:
		for _, svc := range conflictingPort53Stubs {
			_, _ = runner.Run(ctx, "systemctl", "disable", "--now", svc)
		}
	case InitOpenRC:
		for _, svc := range conflictingPort53Stubs {
			_, _ = runner.Run(ctx, "rc-service", svc, "stop")
			_, _ = runner.Run(ctx, "rc-update", "del", svc, "default")
		}
	}
}

func stopService(ctx context.Context, initSys, svc string, runner Runner) {
	switch initSys {
	case InitSystemd:
		_, _ = runner.Run(ctx, "systemctl", "stop", svc)
	case InitOpenRC:
		_, _ = runner.Run(ctx, "rc-service", svc, "stop")
	}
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
