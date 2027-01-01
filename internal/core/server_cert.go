package core

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
	"github.com/stuinx/trew/internal/sys"
)

// InspectServerCert inspects the Server's configured or default TLS certificate pair.
func InspectServerCert(cfgPath, outDir string, now time.Time) (cert.Status, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return cert.Status{}, err
	}
	certPath, keyPath := serverCertPaths(cfg.Server, outDir)
	hosts := serverExpectedHosts(cfg.Server)
	return cert.InspectPEM(certPath, keyPath, now, hosts...), nil
}

// ImportServerCert validates and atomically installs user-provided PEM cert/key files.
func ImportServerCert(cfgPath, outDir, certFile, keyFile string) (cert.Status, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return cert.Status{}, err
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return cert.Status{}, fmt.Errorf("read cert file: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return cert.Status{}, fmt.Errorf("read key file: %w", err)
	}
	certDir := filepath.Join(normalizeOutDir(outDir), "certs")
	hosts := serverExpectedHosts(cfg.Server)
	if err := cert.InstallPEM(certDir, certPEM, keyPEM, hosts...); err != nil {
		return cert.Status{}, err
	}

	certPath := filepath.Join(certDir, "cert.pem")
	keyPath := filepath.Join(certDir, "key.pem")
	cfg.Server.Cert.Mode = config.CertPEM
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = keyPath
	if err := config.Save(cfgPath, cfg); err != nil {
		return cert.Status{}, err
	}
	return cert.InspectPEM(certPath, keyPath, time.Now().UTC(), hosts...), nil
}

// GenerateServerSelfSignedCert generates and installs a P-384 self-signed cert covering the Server's domains.
func GenerateServerSelfSignedCert(cfgPath, outDir string, extraHosts []string, now time.Time) (cert.Status, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return cert.Status{}, err
	}
	hosts := serverExpectedHosts(cfg.Server)
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[h] = true
	}
	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1"}
	}

	certPEM, keyPEM, err := cert.GenerateSelfSigned(hosts, now)
	if err != nil {
		return cert.Status{}, err
	}
	certDir := filepath.Join(normalizeOutDir(outDir), "certs")
	if err := cert.InstallPEM(certDir, certPEM, keyPEM, hosts...); err != nil {
		return cert.Status{}, err
	}

	certPath := filepath.Join(certDir, "cert.pem")
	keyPath := filepath.Join(certDir, "key.pem")
	cfg.Server.Cert.Mode = config.CertSelfSigned
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = keyPath
	if err := config.Save(cfgPath, cfg); err != nil {
		return cert.Status{}, err
	}
	return cert.InspectPEM(certPath, keyPath, now, hosts...), nil
}

func serverCertPaths(s *config.ServerConfig, outDir string) (string, string) {
	certDir := filepath.Join(normalizeOutDir(outDir), "certs")
	certPath := strings.TrimSpace(s.Cert.CertPath)
	if certPath == "" {
		certPath = filepath.Join(certDir, "cert.pem")
	}
	keyPath := strings.TrimSpace(s.Cert.KeyPath)
	if keyPath == "" {
		keyPath = filepath.Join(certDir, "key.pem")
	}
	return certPath, keyPath
}

func serverExpectedHosts(s *config.ServerConfig) []string {
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	add(s.Domain)
	for _, in := range s.Inbounds {
		if !in.Enabled {
			continue
		}
		if in.Protocol == config.InboundVLESSXHTTP || in.Protocol == config.InboundVMessWS {
			add(in.Host)
		}
	}
	return hosts
}

func normalizeOutDir(outDir string) string {
	if strings.TrimSpace(outDir) == "" {
		return sys.DefaultOutDir
	}
	return strings.TrimSpace(outDir)
}

// RenewCertOptions configures ACME certificate issuance/renewal for the Server.
type RenewCertOptions struct {
	ConfigPath             string
	OutDir                 string
	IfDue                  bool
	Force                  bool
	RenewBeforeDays        int
	WebrootDir             string
	HTTP01ListenAddr       string
	DirectoryURL           string
	CFAPIToken             string
	CFAPIBaseURL           string
	NoReload               bool
	Now                    time.Time
	HTTPClient             *http.Client
	PollInterval           time.Duration
	PollTimeout            time.Duration
	DNSLookupTXT           func(ctx context.Context, name string) ([]string, error)
	DNSPropagationInterval time.Duration
	DNSPropagationTimeout  time.Duration
	Runner                 sys.Runner
	// Optional hooks for testing reload/apply behavior without mutating host services.
	ReloadFn func(ctx context.Context, service string, runner sys.Runner) error
	ApplyFn  func(cfgPath, outDir string, runner sys.Runner) error
}

// RenewCertResult reports the outcome of a server cert renew run.
type RenewCertResult struct {
	Mode     string      `json:"mode"`
	Renewed  bool        `json:"renewed"`
	Skipped  bool        `json:"skipped"`
	Reloaded bool        `json:"reloaded"`
	Applied  bool        `json:"applied"`
	Reason   string      `json:"reason,omitempty"`
	Status   cert.Status `json:"status"`
}

// RenewServerCert issues or renews the Server's TLS certificate via ACME HTTP-01
// or Cloudflare DNS-01, atomically installs the new cert/key pair, updates
// config.json paths, and either reloads trew-nginx (when paths & rendered nginx
// already match) or re-applies the release (when cert paths changed or on fresh
// bootstrap). If reload/apply fails, it restores the previous cert/key and config
// so the old cert stays intact and subsequent --if-due runs retry cleanly.
var defaultRenewHTTPClient *http.Client

func RenewServerCert(ctx context.Context, opts RenewCertOptions) (RenewCertResult, error) {
	cfg, err := loadServerConfig(opts.ConfigPath)
	if err != nil {
		return RenewCertResult{}, err
	}
	mode := strings.TrimSpace(cfg.Server.Cert.Mode)
	if mode != config.CertHTTP01 && mode != config.CertCFDNS01 {
		return RenewCertResult{}, fmt.Errorf("cert mode %q does not support ACME renewal (expected %q or %q)", mode, config.CertHTTP01, config.CertCFDNS01)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	renewDays := opts.RenewBeforeDays
	if renewDays <= 0 {
		renewDays = cert.DefaultRenewBeforeDays
	}

	outDir := normalizeOutDir(opts.OutDir)
	certDir := filepath.Join(outDir, "certs")
	certPath, keyPath := serverCertPaths(cfg.Server, outDir)
	hosts := serverExpectedHosts(cfg.Server)
	if len(hosts) == 0 {
		return RenewCertResult{}, fmt.Errorf("server config has no domains configured for ACME issuance")
	}

	currentStatus := cert.InspectPEM(certPath, keyPath, now, hosts...)
	if opts.IfDue && !opts.Force && !cert.NeedsRenewal(currentStatus, renewDays) {
		return RenewCertResult{
			Mode:    mode,
			Renewed: false,
			Skipped: true,
			Reason:  fmt.Sprintf("certificate valid for %d more days (threshold %d)", currentStatus.DaysLeft, renewDays),
			Status:  currentStatus,
		}, nil
	}

	webroot := strings.TrimSpace(opts.WebrootDir)
	if webroot == "" {
		webroot = render.ACMEWebrootDir(outDir, cfg.Server.DecoyRoot)
	}

	cfToken := strings.TrimSpace(opts.CFAPIToken)
	if cfToken == "" {
		cfToken = strings.TrimSpace(os.Getenv("TREW_CF_API_TOKEN"))
	}
	if cfToken == "" {
		cfToken = strings.TrimSpace(os.Getenv("CF_API_TOKEN"))
	}
	if cfToken == "" && mode == config.CertCFDNS01 {
		fileToken, err := cert.LoadRestrictedEnvToken(cert.ACMEEnvPath(opts.ConfigPath))
		if err != nil {
			return RenewCertResult{}, err
		}
		cfToken = fileToken
	}

	certPEM, keyPEM, err := cert.IssueACME(ctx, cert.ACMEOptions{
		DirectoryURL:           opts.DirectoryURL,
		Email:                  cfg.Server.Cert.ACMEEmail,
		AccountKeyPath:         filepath.Join(certDir, "acme-account.key"),
		Domains:                hosts,
		Mode:                   mode,
		WebrootDir:             webroot,
		HTTP01ListenAddr:       opts.HTTP01ListenAddr,
		CFAPIToken:             cfToken,
		CFAPIBaseURL:           opts.CFAPIBaseURL,
		HTTPClient:             func() *http.Client { if opts.HTTPClient != nil { return opts.HTTPClient }; return defaultRenewHTTPClient }(),
		PollInterval:           opts.PollInterval,
		PollTimeout:            opts.PollTimeout,
		DNSLookupTXT:           opts.DNSLookupTXT,
		DNSPropagationInterval: opts.DNSPropagationInterval,
		DNSPropagationTimeout:  opts.DNSPropagationTimeout,
	})
	if err != nil {
		return RenewCertResult{}, err
	}

	newCertPath := filepath.Join(certDir, "cert.pem")
	newKeyPath := filepath.Join(certDir, "key.pem")
	oldCertPathCfg := strings.TrimSpace(cfg.Server.Cert.CertPath)
	oldKeyPathCfg := strings.TrimSpace(cfg.Server.Cert.KeyPath)

	// Snapshot previous cert/key and config so failed reload/apply can roll back cleanly
	// without leaving a fresh cert on disk that would cause --if-due to skip retries.
	oldCertPEM, oldCertErr := os.ReadFile(newCertPath)
	oldKeyPEM, oldKeyErr := os.ReadFile(newKeyPath)
	hadOldPair := oldCertErr == nil && oldKeyErr == nil
	oldCfgBytes, _ := os.ReadFile(opts.ConfigPath)

	rollbackInstalled := func() {
		if hadOldPair {
			_ = cert.InstallPEM(certDir, oldCertPEM, oldKeyPEM)
		} else {
			_ = os.Remove(newCertPath)
			_ = os.Remove(newKeyPath)
		}
		if len(oldCfgBytes) > 0 {
			_ = os.WriteFile(opts.ConfigPath, oldCfgBytes, 0o600)
		}
	}

	if err := cert.InstallPEM(certDir, certPEM, keyPEM, hosts...); err != nil {
		return RenewCertResult{}, err
	}

	cfg.Server.Cert.CertPath = newCertPath
	cfg.Server.Cert.KeyPath = newKeyPath
	if err := config.Save(opts.ConfigPath, cfg); err != nil {
		rollbackInstalled()
		return RenewCertResult{}, err
	}

	reloaded := false
	applied := false
	if !opts.NoReload {
		needApply := oldCertPathCfg != newCertPath || oldKeyPathCfg != newKeyPath
		if !needApply {
			// Also require re-apply if no rendered nginx.conf exists yet or it does not reference newCertPath.
			nginxBytes, rerr := os.ReadFile(filepath.Join(outDir, "current", "nginx", "nginx.conf"))
			if rerr != nil || !strings.Contains(string(nginxBytes), newCertPath) {
				needApply = true
			}
		}

		if needApply {
			applyFn := opts.ApplyFn
			if applyFn == nil {
				applyFn = Apply
			}
			if err := applyFn(opts.ConfigPath, outDir, opts.Runner); err != nil {
				rollbackInstalled()
				return RenewCertResult{}, fmt.Errorf("apply after cert install failed (rolled back previous cert): %w", err)
			}
			applied = true
			reloaded = true
		} else {
			reloadFn := opts.ReloadFn
			if reloadFn == nil {
				reloadFn = sys.ReloadService
			}
			if err := reloadFn(ctx, sys.ServiceNginx, opts.Runner); err != nil {
				rollbackInstalled()
				return RenewCertResult{}, fmt.Errorf("reload %s after cert install failed (rolled back previous cert): %w", sys.ServiceNginx, err)
			}
			reloaded = true
		}
	}

	newStatus := cert.InspectPEM(newCertPath, newKeyPath, time.Now().UTC(), hosts...)
	return RenewCertResult{
		Mode:     mode,
		Renewed:  true,
		Skipped:  false,
		Reloaded: reloaded,
		Applied:  applied,
		Status:   newStatus,
	}, nil
}
