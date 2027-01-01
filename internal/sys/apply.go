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

var conflictingDistroServices = []string{
	"nginx",
	"unbound",
	"unbound-resolvconf",
}

// ApplyServer renders Server artifacts to a fresh staging directory, validates offline,
// disables conflicting distro services (never touching /etc/resolv.conf), atomically switches
// <outDir>/current, starts/reloads managed services with automatic rollback on failure,
// and records the applied snapshot at cfgPath+".prev" only after everything succeeds.
func ApplyServer(cfg *config.Config, cfgPath, outDir string, runner Runner) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil {
		return errors.New("ApplyServer requires role=server")
	}
	if runner == nil {
		runner = ExecRunner{}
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 2. Offline validation before touching current symlink or live services.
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

	services := activeServicesForServer(cfg.Server, rendered)
	if err := installServices(ctx, rep.InitSystem, outDir, stageDir, services, nil, runner); err != nil {
		return err
	}

	// 3. Disable conflicting distro services (never touch /etc/resolv.conf).
	disableConflictingDistroServices(ctx, rep.InitSystem, runner)

	// 4. Atomically switch <outDir>/current symlink, preserving previous target for rollback.
	currentLink := filepath.Join(outDir, "current")
	prevTarget, _ := os.Readlink(currentLink)
	if err := switchSymlinkAtomic(currentLink, stageDir); err != nil {
		return fmt.Errorf("switch current symlink: %w", err)
	}

	// 5. Start/reload managed services; rollback current symlink and reload previous services on any failure.
	if rendered[render.UnboundServerPath] {
		if err := syncUnbound(ctx, stageDir, runner); err != nil {
			if prevTarget != "" {
				return errors.Join(err, switchSymlinkAtomic(currentLink, prevTarget))
			}
			return errors.Join(err, os.Remove(currentLink))
		}
	}
	var started []string
	for _, svc := range services {
		if err := restartService(ctx, rep.InitSystem, svc, runner); err != nil {
			recovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if prevTarget != "" {
				if restore := switchSymlinkAtomic(currentLink, prevTarget); restore != nil {
					return errors.Join(err, restore)
				}
				if rendered[render.UnboundServerPath] {
					if _, exists := os.Stat(filepath.Join(prevTarget, render.UnboundServerPath)); exists == nil {
						if restore := syncUnbound(recovery, prevTarget, runner); restore != nil {
							return errors.Join(err, restore)
						}
					}
				}
				for _, prevSvc := range started {
					err = errors.Join(err, restartService(recovery, rep.InitSystem, prevSvc, runner))
				}
				err = errors.Join(err, restartService(recovery, rep.InitSystem, svc, runner))
			} else {
				for _, startedSvc := range append(started, svc) {
					stopService(recovery, rep.InitSystem, startedSvc, runner)
				}
				err = errors.Join(err, os.Remove(currentLink))
			}
			return fmt.Errorf("start/reload %s failed (rolled back): %w", svc, err)
		}
		started = append(started, svc)
	}

	// 6. Record previously active config to cfgPath+".prev", then persist current active config.
	if err := recordAppliedConfig(cfgPath, outDir, cfg); err != nil {
		return fmt.Errorf("save applied snapshot: %w", err)
	}
	return nil
}

func recordAppliedConfig(cfgPath, outDir string, cfg *config.Config) error {
	activePath := filepath.Join(outDir, "applied-config.json")
	if strings.TrimSpace(cfgPath) != "" {
		if info, err := os.Stat(activePath); err == nil && info.Size() > 0 {
			prevActive, err := config.Load(activePath)
			if err != nil {
				return fmt.Errorf("load active config %s: %w", activePath, err)
			}
			if err := config.SaveAppliedSnapshot(cfgPath, prevActive); err != nil {
				return err
			}
		}
	}
	return config.Save(activePath, cfg)
}

// Rollback restores cfgPath+".prev" and re-applies it.
func Rollback(cfgPath, outDir string, runner Runner) error {
	if strings.TrimSpace(cfgPath) == "" {
		return errors.New("config path is required for rollback")
	}
	prevPath := cfgPath + ".prev"
	prevCfg, err := config.Load(prevPath)
	if err != nil {
		return fmt.Errorf("load previous snapshot %s: %w", prevPath, err)
	}
	if err := config.Save(cfgPath, prevCfg); err != nil {
		return fmt.Errorf("restore config %s: %w", cfgPath, err)
	}
	if prevCfg.Role == config.RoleClient {
		return ApplyClient(prevCfg, cfgPath, outDir, "", runner)
	}
	return ApplyServer(prevCfg, cfgPath, outDir, runner)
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

func shortRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
