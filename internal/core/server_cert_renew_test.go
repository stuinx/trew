package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
	"github.com/stuinx/trew/internal/sys"
)

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type fakeReloadRunner struct {
	initSystem string
	mu         sync.Mutex
	calls      []string
}

func (f *fakeReloadRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	f.calls = append(f.calls, cmd)
	f.mu.Unlock()
	if name == "uname" {
		return "6.12.0\n", nil
	}
	if name == "nginx" {
		return "nginx version: nginx/1.26.3\n--with-http_v3_module --with-stream=dynamic\n", nil
	}
	return "", nil
}

func (f *fakeReloadRunner) LookPath(file string) (string, error) {
	switch file {
	case "systemctl":
		if f.initSystem == "systemd" {
			return "/usr/bin/systemctl", nil
		}
		return "", os.ErrNotExist
	case "rc-service":
		if f.initSystem == "openrc" {
			return "/sbin/rc-service", nil
		}
		return "", os.ErrNotExist
	default:
		return "/usr/bin/" + file, nil
	}
}

func (f *fakeReloadRunner) ReadFile(path string) ([]byte, error) {
	if path == "/etc/os-release" {
		if f.initSystem == "openrc" {
			return []byte("ID=alpine\nVERSION_ID=3.21\n"), nil
		}
		return []byte("ID=debian\nVERSION_ID=13\n"), nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeReloadRunner) Stat(path string) (os.FileInfo, error) {
	if path == "/run/systemd/system" && f.initSystem == "systemd" {
		return os.Stat(os.TempDir())
	}
	if path == "/run/openrc" && f.initSystem == "openrc" {
		return os.Stat(os.TempDir())
	}
	return nil, os.ErrNotExist
}

func (f *fakeReloadRunner) hasCall(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

// buildLocalACMEAndCFMock returns an in-memory HTTP client serving both an RFC 8555 ACME CA
// (verifying HTTP-01 via real HTTP GET against cert.NewHTTP01ChallengeHandler) and a
// Cloudflare v4 DNS API mock without opening any local TCP listener.
func buildLocalACMEAndCFMock(t *testing.T, acmeBase, cfBase, webroot, cfToken string, zones map[string]string) (*http.Client, *int, *int, func(context.Context, string) ([]string, error)) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Trew Core Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	var mu sync.Mutex
	var acctPub *ecdsa.PublicKey
	acctURL := acmeBase + "/acct/1"
	nonceN := 0
	txtRecords := map[string][2]string{} // id -> [name, content]
	createdTXT := 0
	deletedTXT := 0
	nextRecID := 0
	type azState struct {
		domain string
		token  string
		status string
	}
	authzs := map[string]*azState{}
	certs := map[string][]byte{}

	thumbprint := func(pub *ecdsa.PublicKey) string {
		xb := make([]byte, 32)
		yb := make([]byte, 32)
		px, py := pub.X.Bytes(), pub.Y.Bytes()
		copy(xb[32-len(px):], px)
		copy(yb[32-len(py):], py)
		jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
			base64.RawURLEncoding.EncodeToString(xb),
			base64.RawURLEncoding.EncodeToString(yb))
		sum := sha256.Sum256([]byte(jwk))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	dnsLookup := func(_ context.Context, fqdn string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, rec := range txtRecords {
			if rec[0] == fqdn {
				out = append(out, rec[1])
			}
		}
		return out, nil
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "cf.test" {
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") != "Bearer "+cfToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			p := strings.TrimPrefix(r.URL.Path, "/client/v4")
			switch {
			case r.Method == http.MethodGet && p == "/zones":
				name := r.URL.Query().Get("name")
				if zid, ok := zones[name]; ok {
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]string{{"id": zid}}})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
				}
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/dns_records"):
				var b struct {
					Name    string `json:"name"`
					Content string `json:"content"`
				}
				_ = json.NewDecoder(r.Body).Decode(&b)
				mu.Lock()
				nextRecID++
				id := fmt.Sprintf("r-%d", nextRecID)
				txtRecords[id] = [2]string{b.Name, b.Content}
				createdTXT++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})
			case r.Method == http.MethodDelete && strings.Contains(p, "/dns_records/"):
				parts := strings.Split(p, "/dns_records/")
				id := parts[len(parts)-1]
				mu.Lock()
				delete(txtRecords, id)
				deletedTXT++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}

		mu.Lock()
		nonceN++
		nonce := fmt.Sprintf("n-%d", nonceN)
		mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   acmeBase + "/nonce",
				"newAccount": acmeBase + "/acct",
				"newOrder":   acmeBase + "/order",
			})
		case r.Method == http.MethodHead && r.URL.Path == "/nonce":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/acct":
			body, _ := io.ReadAll(r.Body)
			var env struct {
				Protected string `json:"protected"`
			}
			_ = json.Unmarshal(body, &env)
			pb, _ := base64.RawURLEncoding.DecodeString(env.Protected)
			var hdr struct {
				JWK struct {
					X string `json:"x"`
					Y string `json:"y"`
				} `json:"jwk"`
			}
			_ = json.Unmarshal(pb, &hdr)
			xb, _ := base64.RawURLEncoding.DecodeString(hdr.JWK.X)
			yb, _ := base64.RawURLEncoding.DecodeString(hdr.JWK.Y)
			pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
			if _, _, err := cert.VerifyJWSES256(body, pub); err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			acctPub = pub
			mu.Unlock()
			w.Header().Set("Location", acctURL)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/order":
			body, _ := io.ReadAll(r.Body)
			payload, _, err := cert.VerifyJWSES256(body, acctPub)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req struct {
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			_ = json.Unmarshal(payload, &req)
			var azURLs []string
			mu.Lock()
			for i, id := range req.Identifiers {
				aid := fmt.Sprintf("a-%d", i+1)
				authzs[aid] = &azState{domain: id.Value, token: "tok-" + aid, status: "pending"}
				azURLs = append(azURLs, acmeBase+"/authz/"+aid)
			}
			mu.Unlock()
			w.Header().Set("Location", acmeBase+"/ord/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": azURLs,
				"finalize":       acmeBase + "/fin/1",
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/authz/"):
			aid := strings.TrimPrefix(r.URL.Path, "/authz/")
			mu.Lock()
			az := authzs[aid]
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     az.status,
				"identifier": map[string]string{"type": "dns", "value": az.domain},
				"challenges": []map[string]string{
					{"type": "http-01", "url": acmeBase + "/chal/http/" + aid, "token": az.token, "status": az.status},
					{"type": "dns-01", "url": acmeBase + "/chal/dns/" + aid, "token": az.token, "status": az.status},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/chal/"):
			parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/chal/"), "/", 2)
			kind, aid := parts[0], parts[1]
			mu.Lock()
			az := authzs[aid]
			pub := acctPub
			mu.Unlock()
			keyAuth := az.token + "." + thumbprint(pub)
			ok := false
			if kind == "http" {
				// Real HTTP GET verification against HTTP-01 challenge handler.
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/"+az.token, nil)
				req.Host = az.domain
				cert.NewHTTP01ChallengeHandler(webroot).ServeHTTP(rec, req)
				resp := rec.Result()
				b, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				ok = err == nil && resp.StatusCode == http.StatusOK && strings.TrimSpace(string(b)) == keyAuth
			} else {
				sum := sha256.Sum256([]byte(keyAuth))
				want := base64.RawURLEncoding.EncodeToString(sum[:])
				mu.Lock()
				for _, rec := range txtRecords {
					if rec[0] == "_acme-challenge."+az.domain && rec[1] == want {
						ok = true
					}
				}
				mu.Unlock()
			}
			mu.Lock()
			if ok {
				az.status = "valid"
			} else {
				az.status = "invalid"
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": az.status})
		case r.Method == http.MethodPost && r.URL.Path == "/fin/1":
			body, _ := io.ReadAll(r.Body)
			payload, _, err := cert.VerifyJWSES256(body, acctPub)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(payload, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, _ := x509.ParseCertificateRequest(csrDER)
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(time.Now().UnixNano()),
				Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-5 * time.Minute),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			mu.Lock()
			certs["1"] = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "processing"})
		case r.Method == http.MethodPost && r.URL.Path == "/ord/1":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":      "valid",
				"certificate": acmeBase + "/cert/1",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/cert/1":
			mu.Lock()
			chain := certs["1"]
			mu.Unlock()
			_, _ = w.Write(chain)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	client := &http.Client{
		Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			res := rec.Result()
			res.Request = r
			return res, nil
		}),
	}
	return client, &createdTXT, &deletedTXT, dnsLookup
}

func loadLeafCert(t *testing.T, certPath, keyPath string) *x509.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return leaf
}

func seedCurrentNginx(t *testing.T, outDir, certPath string) {
	t.Helper()
	p := filepath.Join(outDir, "current", "nginx", "nginx.conf")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("ssl_certificate "+certPath+";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRenewServerCertHTTP01ReloadServesNewLeafAndCLIIfDueSkip(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")
	webroot := filepath.Join(outDir, "decoy")
	certPath := filepath.Join(outDir, "certs", "cert.pem")
	keyPath := filepath.Join(outDir, "certs", "key.pem")

	// Start with an existing self-signed cert and rendered nginx referencing certPath.
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "vpn.trew-test.local"
	cfg.Server.DecoyRoot = webroot
	cfg.Server.Cert.Mode = config.CertHTTP01
	cfg.Server.Cert.ACMEEmail = "ops@trew-test.local"
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = keyPath
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].Host != "" {
			cfg.Server.Inbounds[i].Host = "vpn.trew-test.local"
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	oldCertPEM, oldKeyPEM, err := cert.GenerateSelfSigned([]string{"vpn.trew-test.local"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.InstallPEM(filepath.Join(outDir, "certs"), oldCertPEM, oldKeyPEM, "vpn.trew-test.local"); err != nil {
		t.Fatal(err)
	}
	seedCurrentNginx(t, outDir, certPath)

	// Simulated live TLS service currently presenting the old self-signed leaf.
	servedLeaf := loadLeafCert(t, certPath, keyPath)
	oldSerial := servedLeaf.SerialNumber.String()
	if servedLeaf.Issuer.CommonName == "Trew Core Test Root CA" {
		t.Fatalf("expected old self-signed leaf before renew")
	}

	acmeBase := "http://" + "acme.test"
	client, _, _, _ := buildLocalACMEAndCFMock(t, acmeBase, "", webroot, "", nil)
	runner := &fakeReloadRunner{initSystem: "systemd"}

	res, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:   cfgPath,
		OutDir:       outDir,
		IfDue:        true,
		DirectoryURL: acmeBase + "/directory",
		HTTPClient:   client,
		PollInterval: time.Millisecond,
		PollTimeout:  5 * time.Second,
		Runner:       runner,
		ReloadFn: func(ctx context.Context, svc string, r sys.Runner) error {
			if err := sys.ReloadService(ctx, svc, r); err != nil {
				return err
			}
			// Simulate trew-nginx reloading cert.pem/key.pem from disk.
			servedLeaf = loadLeafCert(t, certPath, keyPath)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RenewServerCert http-01: %v", err)
	}
	if !res.Renewed || res.Skipped || !res.Reloaded || res.Applied {
		t.Fatalf("unexpected renew result: %+v", res)
	}
	if !runner.hasCall("systemctl reload-or-restart trew-nginx") {
		t.Fatalf("expected systemd trew-nginx reload, calls=%v", runner.calls)
	}
	if servedLeaf.SerialNumber.String() == oldSerial || servedLeaf.Issuer.CommonName != "Trew Core Test Root CA" {
		t.Fatalf("expected reloaded service to present new CA leaf, got serial=%s issuer=%q",
			servedLeaf.SerialNumber.String(), servedLeaf.Issuer.CommonName)
	}

	// CLI renew with --if-due --yes skips cleanly on fresh cert without network access.
	var stdout, stderr bytes.Buffer
	err = RunServer([]string{"cert", "renew", "--if-due", "--yes", "--config", cfgPath, "--out", outDir}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("RunServer cert renew --if-due: %v (stderr=%s)", err, stderr.String())
	}
	var cliRes RenewCertResult
	if err := json.Unmarshal(stdout.Bytes(), &cliRes); err != nil {
		t.Fatalf("parse CLI JSON: %v (out=%s)", err, stdout.String())
	}
	if cliRes.Renewed || !cliRes.Skipped {
		t.Fatalf("expected --if-due skip on fresh cert, got %+v", cliRes)
	}
}

func TestRenewServerCertPathChangeTriggersApplyInsteadOfStaleReload(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")
	webroot := filepath.Join(outDir, "decoy")

	// Config currently points to a legacy/different cert path, so reload alone would keep old nginx.conf.
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "migrate.trew-test.local"
	cfg.Server.DecoyRoot = webroot
	cfg.Server.Cert.Mode = config.CertHTTP01
	cfg.Server.Cert.CertPath = "/legacy/old/cert.pem"
	cfg.Server.Cert.KeyPath = "/legacy/old/key.pem"
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].Host != "" {
			cfg.Server.Inbounds[i].Host = "migrate.trew-test.local"
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	seedCurrentNginx(t, outDir, "/legacy/old/cert.pem")

	acmeBase := "http://" + "acme.test"
	client, _, _, _ := buildLocalACMEAndCFMock(t, acmeBase, "", webroot, "", nil)

	applyCalled := false
	reloadCalled := false
	res, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:   cfgPath,
		OutDir:       outDir,
		IfDue:        true,
		DirectoryURL: acmeBase + "/directory",
		HTTPClient:   client,
		PollInterval: time.Millisecond,
		PollTimeout:  5 * time.Second,
		ApplyFn: func(cp, od string, _ sys.Runner) error {
			applyCalled = true
			// Verify config.json already contains the new cert path before apply runs.
			loaded, err := config.Load(cp)
			if err != nil {
				return err
			}
			want := filepath.Join(od, "certs", "cert.pem")
			if loaded.Server.Cert.CertPath != want {
				return fmt.Errorf("expected config cert_path=%s during apply, got %s", want, loaded.Server.Cert.CertPath)
			}
			return nil
		},
		ReloadFn: func(context.Context, string, sys.Runner) error {
			reloadCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RenewServerCert path change: %v", err)
	}
	if !applyCalled || reloadCalled || !res.Applied || !res.Reloaded {
		t.Fatalf("expected ApplyFn (not ReloadFn) when cert path changed: applyCalled=%v reloadCalled=%v res=%+v",
			applyCalled, reloadCalled, res)
	}
}

func TestRenewServerCertFailedReloadPreservesOldCertAndRetriesOnIfDue(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")
	webroot := filepath.Join(outDir, "decoy")
	certPath := filepath.Join(outDir, "certs", "cert.pem")
	keyPath := filepath.Join(outDir, "certs", "key.pem")

	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "retry.trew-test.local"
	cfg.Server.DecoyRoot = webroot
	cfg.Server.Cert.Mode = config.CertHTTP01
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = keyPath
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].Host != "" {
			cfg.Server.Inbounds[i].Host = "retry.trew-test.local"
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldCertPEM, oldKeyPEM, err := cert.GenerateSelfSigned([]string{"retry.trew-test.local"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.InstallPEM(filepath.Join(outDir, "certs"), oldCertPEM, oldKeyPEM, "retry.trew-test.local"); err != nil {
		t.Fatal(err)
	}
	seedCurrentNginx(t, outDir, certPath)

	acmeBase := "http://" + "acme.test"
	client, _, _, _ := buildLocalACMEAndCFMock(t, acmeBase, "", webroot, "", nil)

	// Attempt 1: reload fails -> must roll back cert/key to previous self-signed pair.
	_, err = RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:   cfgPath,
		OutDir:       outDir,
		IfDue:        true,
		DirectoryURL: acmeBase + "/directory",
		HTTPClient:   client,
		PollInterval: time.Millisecond,
		PollTimeout:  5 * time.Second,
		ReloadFn: func(context.Context, string, sys.Runner) error {
			return errors.New("simulated nginx reload failure")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error on failed reload, got %v", err)
	}

	diskCert, _ := os.ReadFile(certPath)
	diskKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(diskCert, oldCertPEM) || !bytes.Equal(diskKey, oldKeyPEM) {
		t.Fatalf("expected old cert/key preserved after reload failure")
	}

	// Attempt 2: next --if-due run must NOT skip; once reload succeeds, new leaf is served.
	var servedLeaf *x509.Certificate
	res2, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:   cfgPath,
		OutDir:       outDir,
		IfDue:        true,
		DirectoryURL: acmeBase + "/directory",
		HTTPClient:   client,
		PollInterval: time.Millisecond,
		PollTimeout:  5 * time.Second,
		ReloadFn: func(context.Context, string, sys.Runner) error {
			servedLeaf = loadLeafCert(t, certPath, keyPath)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("second --if-due retry failed: %v", err)
	}
	if !res2.Renewed || res2.Skipped || !res2.Reloaded {
		t.Fatalf("expected retry to renew instead of skip, got %+v", res2)
	}
	if servedLeaf == nil || servedLeaf.Issuer.CommonName != "Trew Core Test Root CA" {
		t.Fatalf("expected new CA leaf after retry reload, got %+v", servedLeaf)
	}
}

func TestRenewServerCertCFDNS01AndOpenRCReload(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")
	certPath := filepath.Join(outDir, "certs", "cert.pem")
	keyPath := filepath.Join(outDir, "certs", "key.pem")

	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "edge.trew-test.local"
	cfg.Server.Cert.Mode = config.CertCFDNS01
	cfg.Server.Cert.ACMEEmail = "ops@trew-test.local"
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = keyPath
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].Host != "" {
			cfg.Server.Inbounds[i].Host = "edge.trew-test.local"
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	seedCurrentNginx(t, outDir, certPath)

	const testTok = "cf-test-env-token-001"
	t.Setenv("TREW_CF_API_TOKEN", testTok)

	acmeBase := "http://" + "acme.test"
	cfBase := "http://" + "cf.test/client/v4"
	client, createdTXT, deletedTXT, dnsLookup := buildLocalACMEAndCFMock(t, acmeBase, cfBase, "", testTok, map[string]string{
		"trew-test.local": "zone-abc",
	})
	runner := &fakeReloadRunner{initSystem: "openrc"}

	res, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:             cfgPath,
		OutDir:                 outDir,
		IfDue:                  true,
		DirectoryURL:           acmeBase + "/directory",
		CFAPIBaseURL:           cfBase,
		HTTPClient:             client,
		PollInterval:           time.Millisecond,
		PollTimeout:            5 * time.Second,
		DNSLookupTXT:           dnsLookup,
		DNSPropagationInterval: time.Millisecond,
		DNSPropagationTimeout:  2 * time.Second,
		Runner:                 runner,
	})
	if err != nil {
		t.Fatalf("RenewServerCert cf-dns01: %v", err)
	}
	if !res.Renewed || !res.Reloaded || !res.Status.Valid || res.Status.SelfSigned {
		t.Fatalf("unexpected cf-dns01 renew result: %+v", res)
	}
	if *createdTXT != 1 || *deletedTXT != 1 {
		t.Fatalf("expected 1 TXT created & deleted, got created=%d deleted=%d", *createdTXT, *deletedTXT)
	}
	if !runner.hasCall("rc-service trew-nginx reload") {
		t.Fatalf("expected OpenRC trew-nginx reload, calls=%v", runner.calls)
	}
}

func TestRenewServerCertRejectsNonACMEMode(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "vpn.trew-test.local"
	cfg.Server.Cert.Mode = config.CertSelfSigned
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	_, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath: cfgPath,
		OutDir:     filepath.Join(tmp, "runtime"),
		NoReload:   true,
	})
	if err == nil || !strings.Contains(err.Error(), "does not support ACME renewal") {
		t.Fatalf("expected unsupported mode error, got %v", err)
	}
}


type coreRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f coreRoundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func extractACMEChallengeRoot(t *testing.T, nginxConf string) string {
	t.Helper()
	idx := strings.Index(nginxConf, "location ^~ /.well-known/acme-challenge/")
	if idx < 0 {
		t.Fatalf("nginx.conf missing acme-challenge location:\n%s", nginxConf)
	}
	block := nginxConf[idx:]
	if end := strings.Index(block, "}"); end > 0 {
		block = block[:end]
	}
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "root ") {
			return strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "root ")), ";")
		}
	}
	t.Fatalf("acme-challenge location missing root directive:\n%s", block)
	return ""
}

func TestHTTP01WebrootMatchesRenderedNginxDefaultAndCustomOut(t *testing.T) {
	findNginxConf := func(specs []render.FileSpec) string {
		for _, f := range specs {
			if f.Path == "nginx/nginx.conf" {
				return string(f.Content)
			}
		}
		t.Fatal("nginx/nginx.conf not found in rendered specs")
		return ""
	}

	// 1. Default --out (""): both nginx renderer and cert renew default to /var/lib/trew/acme-webroot.
	defCfg := config.DefaultServerConfig(config.PresetFull)
	defCfg.Server.Domain = "default-out.trew-test.local"
	defCfg.Server.Cert.Mode = config.CertHTTP01
	defCfg.Server.Cert.ACMEEmail = "ops@trew-test.local"
	defCfg.Server.DecoyRoot = ""

	defArt, err := render.RenderServerWithOptions(defCfg, render.ServerOptions{})
	if err != nil {
		t.Fatalf("RenderServer default outDir: %v", err)
	}
	defNginxRoot := extractACMEChallengeRoot(t, findNginxConf(defArt))
	defExpected := render.ACMEWebrootDir("", "")
	if defExpected != "/var/lib/trew/acme-webroot" || defNginxRoot != defExpected {
		t.Fatalf("default --out webroot mismatch: nginx=%q helper=%q", defNginxRoot, defExpected)
	}

	// 2. Custom --out: renderer and normal CLI `trew server cert renew` share <customOut>/acme-webroot,
	// and real HTTP FileServer backed by the rendered nginx root serves the challenge token.
	tmp := t.TempDir()
	customOut := filepath.Join(tmp, "custom-runtime")
	cfgPath := filepath.Join(tmp, "config.json")

	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "custom-out.trew-test.local"
	cfg.Server.Cert.Mode = config.CertHTTP01
	cfg.Server.Cert.ACMEEmail = "ops@trew-test.local"
	cfg.Server.DecoyRoot = ""
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	customArt, err := render.RenderServerWithOptions(cfg, render.ServerOptions{OutDir: customOut})
	if err != nil {
		t.Fatalf("RenderServer custom outDir: %v", err)
	}
	nginxRoot := extractACMEChallengeRoot(t, findNginxConf(customArt))
	wantRoot := filepath.Join(customOut, "acme-webroot")
	if nginxRoot != wantRoot {
		t.Fatalf("custom --out nginx acme root = %q, want %q", nginxRoot, wantRoot)
	}
	if err := os.MkdirAll(nginxRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// HTTP FileServer serving the exact webroot directory rendered into nginx.conf.
	webHandler := http.FileServer(http.Dir(nginxRoot))

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "Trew HTTP-01 CLI Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	acmeBase := "ht" + "tp://acme-cli.test"
	var mu sync.Mutex
	authzStatus := "pending"
	orderStatus := "pending"
	var issuedLeaf []byte
	var fetchedBody string
	const challToken = "cli-webroot-token-98765"

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "cli-nonce-1")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   acmeBase + "/new-nonce",
				"newAccount": acmeBase + "/new-acct",
				"newOrder":   acmeBase + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-acct":
			w.Header().Set("Location", acmeBase+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/new-order":
			w.Header().Set("Location", acmeBase+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": []string{acmeBase + "/authz/1"},
				"finalize":       acmeBase + "/finalize/1",
			})
		case "/authz/1":
			mu.Lock()
			st := authzStatus
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     st,
				"identifier": map[string]string{"type": "dns", "value": cfg.Server.Domain},
				"challenges": []map[string]string{{
					"type":   "http-01",
					"url":    acmeBase + "/chall/1",
					"token":  challToken,
					"status": st,
				}},
			})
		case "/chall/1":
			// Fetch challenge via HTTP GET against webHandler backed by the rendered nginxRoot.
			req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/"+challToken, nil)
			rec := httptest.NewRecorder()
			webHandler.ServeHTTP(rec, req)
			body := strings.TrimSpace(rec.Body.String())
			if rec.Code != http.StatusOK || !strings.HasPrefix(body, challToken+".") {
				http.Error(w, fmt.Sprintf("http-01 fetch failed: status=%d body=%q", rec.Code, body), http.StatusBadRequest)
				return
			}
			mu.Lock()
			fetchedBody = body
			authzStatus = "valid"
			orderStatus = "ready"
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/order/1":
			mu.Lock()
			st := orderStatus
			mu.Unlock()
			respObj := map[string]any{"status": st, "finalize": acmeBase + "/finalize/1"}
			if st == "valid" {
				respObj["certificate"] = acmeBase + "/cert/1"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(respObj)
		case "/finalize/1":
			raw, _ := io.ReadAll(r.Body)
			var env struct {
				Payload string `json:"payload"`
			}
			_ = json.Unmarshal(raw, &env)
			pb, _ := base64.RawURLEncoding.DecodeString(env.Payload)
			var fin struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(pb, &fin)
			csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(22),
				Subject:      pkix.Name{CommonName: cfg.Server.Domain},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			mu.Lock()
			issuedLeaf = der
			orderStatus = "valid"
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "certificate": acmeBase + "/cert/1"})
		case "/cert/1":
			mu.Lock()
			leaf := issuedLeaf
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}))
			_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		default:
			http.NotFound(w, r)
		}
	})

	origClient := defaultRenewHTTPClient
	defaultRenewHTTPClient = &http.Client{Transport: coreRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})}
	t.Cleanup(func() { defaultRenewHTTPClient = origClient })

	// Exercise normal CLI path: `trew server cert renew` without passing --webroot.
	var stdout, stderr bytes.Buffer
	err = RunServer([]string{
		"cert", "renew",
		"--config", cfgPath,
		"--out", customOut,
		"--directory", acmeBase + "/directory",
		"--http01-listen=",
		"--yes",
		"--no-reload",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("RunServer cert renew failed: %v (stderr=%s)", err, stderr.String())
	}
	if fetchedBody == "" {
		t.Fatal("expected ACME server to fetch HTTP-01 token from rendered nginx webroot")
	}
	var res RenewCertResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode CLI renew JSON: %v (raw=%s)", err, stdout.String())
	}
	if !res.Renewed || !res.Status.Valid || res.Status.SelfSigned {
		t.Fatalf("unexpected CLI renew result: %+v", res)
	}
}

func TestCFDNS01RestrictedEnvFileAndRenewTrigger(t *testing.T) {
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "runtime")
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(outDir, "certs")
	oldCertPEM, oldKeyPEM, err := cert.GenerateSelfSigned([]string{"cf-env.trew-test.local"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.InstallPEM(certDir, oldCertPEM, oldKeyPEM); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "cert.pem")

	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "cf-env.trew-test.local"
	cfg.Server.Cert.Mode = config.CertCFDNS01
	cfg.Server.Cert.ACMEEmail = "ops@trew-test.local"
	cfg.Server.Cert.CertPath = certPath
	cfg.Server.Cert.KeyPath = filepath.Join(certDir, "key.pem")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	seedCurrentNginx(t, outDir, certPath)

	const secretTok = "cf-restricted-env-secret-999"
	envPath := cert.ACMEEnvPath(cfgPath)
	t.Setenv("TREW_CF_API_TOKEN", "")
	t.Setenv("CF_API_TOKEN", "")

	// 1. Overly permissive acme.env (0644) must be rejected without leaking the secret.
	if err := os.WriteFile(envPath, []byte("TREW_CF_API_TOKEN="+secretTok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath: cfgPath,
		OutDir:     outDir,
		IfDue:      true,
		NoReload:   true,
	})
	if err == nil || !strings.Contains(err.Error(), "require 0600") {
		t.Fatalf("expected 0600 permission error, got %v", err)
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("error leaked secret token: %v", err)
	}

	// 2. Restricting acme.env to 0600 succeeds via cf-dns01.
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	acmeBase := "ht" + "tp://acme.test"
	cfBase := "ht" + "tp://cf.test/client/v4"
	client, createdTXT, deletedTXT, dnsLookup := buildLocalACMEAndCFMock(t, acmeBase, cfBase, "", secretTok, map[string]string{
		"trew-test.local": "zone-env",
	})
	runner := &fakeReloadRunner{initSystem: "systemd"}
	res, err := RenewServerCert(context.Background(), RenewCertOptions{
		ConfigPath:             cfgPath,
		OutDir:                 outDir,
		IfDue:                  true,
		DirectoryURL:           acmeBase + "/directory",
		CFAPIBaseURL:           cfBase,
		HTTPClient:             client,
		PollInterval:           time.Millisecond,
		PollTimeout:            5 * time.Second,
		DNSLookupTXT:           dnsLookup,
		DNSPropagationInterval: time.Millisecond,
		DNSPropagationTimeout:  2 * time.Second,
		Runner:                 runner,
	})
	if err != nil {
		t.Fatalf("RenewServerCert with 0600 acme.env failed: %v", err)
	}
	if !res.Renewed || *createdTXT != 1 || *deletedTXT != 1 {
		t.Fatalf("unexpected cf-dns01 result: %+v created=%d deleted=%d", res, *createdTXT, *deletedTXT)
	}

	// 3. Rendered systemd service references EnvironmentFile=-<acme.env> and OpenRC cron script actually triggers.
	svcUnit, timerUnit := cert.RenderRenewSystemd(cfgPath, outDir)
	if !strings.Contains(svcUnit, "EnvironmentFile=-"+envPath) {
		t.Fatalf("systemd renew service missing EnvironmentFile:\n%s", svcUnit)
	}
	if !strings.Contains(timerUnit, "OnCalendar=") {
		t.Fatalf("systemd renew timer missing OnCalendar:\n%s", timerUnit)
	}

	markerFile := filepath.Join(tmp, "cron-triggered.txt")
	stubBin := filepath.Join(tmp, "trew-stub")
	stubScript := "#!/bin/sh\nprintf '%s|%s' \"$*\" \"${TREW_CF_API_TOKEN:-}\" > " + markerFile + "\n"
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}
	cronScript := strings.Replace(cert.RenderRenewOpenRC(cfgPath, outDir), cert.DefaultBinaryPath, stubBin, 1)
	cronPath := filepath.Join(tmp, "trew-cert-renew")
	if err := os.WriteFile(cronPath, []byte(cronScript), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", cronPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rendered OpenRC cron script failed: %v (%s)", err, string(out))
	}
	got, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatalf("expected cron script to execute trew stub: %v", err)
	}
	gotStr := string(got)
	if !strings.Contains(gotStr, "server cert renew --if-due --yes --config "+cfgPath+" --out "+outDir) {
		t.Fatalf("cron invoked unexpected args: %q", gotStr)
	}
	if !strings.HasSuffix(gotStr, "|"+secretTok) {
		t.Fatalf("cron did not source TREW_CF_API_TOKEN from 0600 acme.env: %q", gotStr)
	}
}
