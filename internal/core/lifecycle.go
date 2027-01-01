package core

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/sys"
)

// StatusReport summarizes config, active release symlink, rollback availability, services, and TLS cert.
type StatusReport struct {
	ConfigPath string            `json:"config_path"`
	Role       string            `json:"role"`
	Preset     string            `json:"preset,omitempty"`
	Domain     string            `json:"domain,omitempty"`
	OutDir     string            `json:"out_dir"`
	Current    string            `json:"current,omitempty"`
	HasPrev    bool              `json:"has_prev"`
	Services   map[string]string `json:"services"`
	Cert       *cert.Status      `json:"cert,omitempty"`
}

// Preflight probes the host OS, init system, container type, and Nginx capabilities.
func Preflight(runner sys.Runner) (sys.Report, error) {
	if runner == nil {
		return sys.Preflight()
	}
	return sys.PreflightWithRunner(runner)
}

// Status collects configuration, release, service, and certificate status.
func Status(cfgPath, outDir string, runner sys.Runner) (*StatusReport, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	outDir = normalizeOutDir(outDir)
	curTarget, _ := os.Readlink(filepath.Join(outDir, "current"))
	_, prevErr := os.Stat(cfgPath + ".prev")

	rep := &StatusReport{
		ConfigPath: cfgPath,
		Role:       cfg.Role,
		OutDir:     outDir,
		Current:    curTarget,
		HasPrev:    prevErr == nil,
		Services:   sys.ServiceStatuses(outDir, runner),
	}
	if cfg.Role == config.RoleServer && cfg.Server != nil {
		rep.Preset = cfg.Server.Preset
		rep.Domain = cfg.Server.Domain
		certPath, keyPath := serverCertPaths(cfg.Server, outDir)
		st := cert.InspectPEM(certPath, keyPath, time.Now().UTC(), serverExpectedHosts(cfg.Server)...)
		rep.Cert = &st
	}
	return rep, nil
}

// Apply validates and activates the configuration at cfgPath.
func Apply(cfgPath, outDir string, runner sys.Runner) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	switch cfg.Role {
	case config.RoleServer:
		return sys.ApplyServer(cfg, cfgPath, normalizeOutDir(outDir), runner)
	case config.RoleClient:
		return sys.ApplyClient(cfg, cfgPath, normalizeOutDir(outDir), "", runner)
	default:
		return errors.New("apply requires role=server or role=client")
	}
}

// Rollback restores cfgPath+".prev" and re-applies it.
func Rollback(cfgPath, outDir string, runner sys.Runner) error {
	return sys.Rollback(cfgPath, normalizeOutDir(outDir), runner)
}
