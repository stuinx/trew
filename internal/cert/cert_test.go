package cert

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateInspectAndInstallSelfSigned(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	certPEM, keyPEM, err := GenerateSelfSigned([]string{"edge.example.com", "127.0.0.1"}, now)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := InstallPEM(dir, certPEM, keyPEM, "edge.example.com", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	ci, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if ci.Mode().Perm() != 0o644 {
		t.Fatalf("cert.pem perm = %o, want 0644", ci.Mode().Perm())
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if ki.Mode().Perm() != 0o600 {
		t.Fatalf("key.pem perm = %o, want 0600", ki.Mode().Perm())
	}

	st := InspectPEM(certPath, keyPath, now, "edge.example.com", "127.0.0.1")
	if !st.Present || !st.Valid || !st.KeyMatched || !st.SelfSigned {
		t.Fatalf("unexpected cert status: %+v", st)
	}
	if st.DaysLeft < 364 || st.DaysLeft > 366 {
		t.Fatalf("unexpected DaysLeft: %d", st.DaysLeft)
	}
	if len(st.MissingHosts) != 0 {
		t.Fatalf("unexpected MissingHosts: %v", st.MissingHosts)
	}

	// Check missing SAN detection
	stMissing := InspectPEM(certPath, keyPath, now, "other.example.com")
	if stMissing.Valid || len(stMissing.MissingHosts) != 1 || stMissing.MissingHosts[0] != "other.example.com" {
		t.Fatalf("expected missing host detection, got %+v", stMissing)
	}

	// Check expiry detection
	stExpired := InspectPEM(certPath, keyPath, now.AddDate(2, 0, 0), "edge.example.com")
	if stExpired.Valid || stExpired.DaysLeft >= 0 {
		t.Fatalf("expected expired status, got %+v", stExpired)
	}
}

func TestInstallPEMFailurePreservesExistingCert(t *testing.T) {
	now := time.Now().UTC()
	goodCert, goodKey, err := GenerateSelfSigned([]string{"good.example.com"}, now)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, otherKey, err := GenerateSelfSigned([]string{"other.example.com"}, now)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := InstallPEM(dir, goodCert, goodKey, "good.example.com"); err != nil {
		t.Fatal(err)
	}

	// Mismatched key must fail and keep original files intact
	if err := InstallPEM(dir, goodCert, otherKey, "good.example.com"); err == nil {
		t.Fatal("expected mismatched key install to fail")
	}
	// Wrong SAN must fail and keep original files intact
	if err := InstallPEM(dir, otherCert, otherKey, "good.example.com"); err == nil {
		t.Fatal("expected wrong SAN install to fail")
	}

	gotCert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCert, goodCert) || !bytes.Equal(gotKey, goodKey) {
		t.Fatal("failed InstallPEM modified existing certificate files")
	}
}

func TestRenderRenewUnits(t *testing.T) {
	svc, timer := RenderRenewSystemd("/etc/trew/config.json", "/var/lib/trew")
	wantCmd := "/usr/local/bin/trew server cert renew --if-due --yes --config /etc/trew/config.json --out /var/lib/trew"
	if !strings.Contains(svc, wantCmd) {
		t.Fatalf("systemd service missing command:\n%s", svc)
	}
	if !strings.Contains(timer, "[Timer]") || !strings.Contains(timer, "trew-cert-renew.service") {
		t.Fatalf("unexpected systemd timer:\n%s", timer)
	}

	openrc := RenderRenewOpenRC("/etc/trew/config.json", "/var/lib/trew")
	if !strings.Contains(openrc, wantCmd) || !strings.HasPrefix(openrc, "#!/bin/sh") {
		t.Fatalf("unexpected OpenRC script:\n%s", openrc)
	}
}
