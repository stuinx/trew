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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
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
