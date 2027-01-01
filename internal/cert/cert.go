// Package cert provides pure-stdlib TLS certificate generation, inspection, atomic installation, and renewal unit rendering.
package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultConfigPath = "/etc/trew/config.json"
	DefaultOutDir     = "/var/lib/trew"
	DefaultBinaryPath = "/usr/local/bin/trew"
)

// Status describes the health and coverage of an installed TLS certificate and private key pair.
type Status struct {
	Present      bool      `json:"present"`
	Valid        bool      `json:"valid"`
	KeyMatched   bool      `json:"key_matched"`
	SelfSigned   bool      `json:"self_signed"`
	Subject      string    `json:"subject,omitempty"`
	Issuer       string    `json:"issuer,omitempty"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPAddresses  []string  `json:"ip_addresses,omitempty"`
	NotBefore    time.Time `json:"not_before,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	DaysLeft     int       `json:"days_left"`
	MissingHosts []string  `json:"missing_hosts,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// GenerateSelfSigned generates an ECDSA P-384 self-signed TLS certificate and private key in PEM format.
func GenerateSelfSigned(hosts []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var (
		dnsNames []string
		ips      []net.IP
		seen     = map[string]bool{}
	)
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, errors.New("at least one host or IP is required")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate P-384 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial number: %w", err)
	}

	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else {
		cn = ips[0].String()
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"trew self-signed"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal EC private key: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// InspectPEM inspects a PEM certificate and key pair on disk.
func InspectPEM(certPath, keyPath string, now time.Time, expectedHosts ...string) Status {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return Status{Error: fmt.Sprintf("read cert: %v", err)}
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return Status{Error: fmt.Sprintf("read key: %v", err)}
	}
	return inspectBytes(certPEM, keyPEM, now, expectedHosts...)
}

func inspectBytes(certPEM, keyPEM []byte, now time.Time, expectedHosts ...string) Status {
	st := Status{Present: true}

	leaf, err := parseLeafCert(certPEM)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Subject = leaf.Subject.String()
	st.Issuer = leaf.Issuer.String()
	st.DNSNames = append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		st.IPAddresses = append(st.IPAddresses, ip.String())
	}
	st.NotBefore = leaf.NotBefore
	st.NotAfter = leaf.NotAfter
	st.DaysLeft = int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
		st.SelfSigned = true
	}

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		st.Error = fmt.Sprintf("certificate and private key do not match: %v", err)
		return st
	}
	st.KeyMatched = true

	for _, h := range expectedHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if err := leaf.VerifyHostname(h); err != nil {
			st.MissingHosts = append(st.MissingHosts, h)
		}
	}

	switch {
	case now.Before(leaf.NotBefore):
		st.Error = "certificate is not yet valid"
	case now.After(leaf.NotAfter):
		st.Error = "certificate has expired"
	case len(st.MissingHosts) > 0:
		st.Error = fmt.Sprintf("certificate does not cover host(s): %s", strings.Join(st.MissingHosts, ", "))
	default:
		st.Valid = true
	}
	return st
}

// InstallPEM validates certPEM and keyPEM (matching pair, not expired, covering expectedHosts)
// and atomically installs them as cert.pem (0644) and key.pem (0600) in certDir.
// On validation failure, any existing files in certDir are left untouched.
func InstallPEM(certDir string, certPEM, keyPEM []byte, expectedHosts ...string) error {
	if strings.TrimSpace(certDir) == "" {
		return errors.New("certDir is required")
	}
	st := inspectBytes(certPEM, keyPEM, time.Now().UTC(), expectedHosts...)
	if !st.KeyMatched {
		return errors.New(st.Error)
	}
	if !st.Valid {
		return errors.New(st.Error)
	}

	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return err
	}
	certDst := filepath.Join(certDir, "cert.pem")
	keyDst := filepath.Join(certDir, "key.pem")

	if err := writeFileAtomic(certDst, certPEM, 0o644); err != nil {
		return fmt.Errorf("install cert.pem: %w", err)
	}
	if err := writeFileAtomic(keyDst, keyPEM, 0o600); err != nil {
		return fmt.Errorf("install key.pem: %w", err)
	}
	return nil
}

// ACMEEnvPath returns the restricted (0600) environment file path for ACME
// credentials (such as TREW_CF_API_TOKEN) stored alongside configPath.
func ACMEEnvPath(configPath string) string {
	cfgPath, _ := normalizeRenewPaths(configPath, "")
	return filepath.Join(filepath.Dir(cfgPath), "acme.env")
}

// LoadRestrictedEnvToken reads TREW_CF_API_TOKEN or CF_API_TOKEN from a restricted
// (mode 0600 / no group or world permissions) env file. Returns ("", nil) if absent.
func LoadRestrictedEnvToken(envPath string) (string, error) {
	envPath = strings.TrimSpace(envPath)
	if envPath == "" {
		return "", nil
	}
	info, err := os.Stat(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat ACME env file %s: %w", envPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("ACME env file %s must be a regular file", envPath)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("ACME env file %s has insecure permissions %04o (require 0600)", envPath, info.Mode().Perm())
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		return "", fmt.Errorf("read ACME env file %s: %w", envPath, err)
	}
	var cfToken, fallback string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		switch k {
		case "TREW_CF_API_TOKEN":
			cfToken = strings.TrimSpace(v)
		case "CF_API_TOKEN":
			fallback = strings.TrimSpace(v)
		}
	}
	if cfToken != "" {
		return cfToken, nil
	}
	return fallback, nil
}

// RenderRenewSystemd renders the systemd service and timer units for automatic certificate renewal.
func RenderRenewSystemd(configPath, outDir string) (service, timer string) {
	cfgPath, out := normalizeRenewPaths(configPath, outDir)
	envPath := ACMEEnvPath(cfgPath)
	service = fmt.Sprintf(`[Unit]
Description=trew TLS certificate renewal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=-%s
ExecStart=%s server cert renew --if-due --yes --config %s --out %s
`, envPath, DefaultBinaryPath, cfgPath, out)

	timer = `[Unit]
Description=Daily trew TLS certificate renewal timer

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=1800
Persistent=true
Unit=trew-cert-renew.service

[Install]
WantedBy=timers.target
`
	return service, timer
}

// RenderRenewOpenRC renders the OpenRC/periodic renewal script for automatic certificate renewal.
func RenderRenewOpenRC(configPath, outDir string) string {
	cfgPath, out := normalizeRenewPaths(configPath, outDir)
	envPath := ACMEEnvPath(cfgPath)
	return fmt.Sprintf(`#!/bin/sh
set -eu
ENV_FILE=%q
if [ -f "$ENV_FILE" ]; then
    set -a
    . "$ENV_FILE"
    set +a
fi
exec %s server cert renew --if-due --yes --config %s --out %s
`, envPath, DefaultBinaryPath, cfgPath, out)
}

func normalizeRenewPaths(configPath, outDir string) (string, string) {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}
	if strings.TrimSpace(outDir) == "" {
		outDir = DefaultOutDir
	}
	return strings.TrimSpace(configPath), strings.TrimSpace(outDir)
}

func parseLeafCert(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, errors.New("no CERTIFICATE PEM block found")
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".trew-cert-*")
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
