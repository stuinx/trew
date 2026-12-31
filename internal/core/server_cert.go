package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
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
