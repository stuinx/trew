package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newInMemoryClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			res := rec.Result()
			res.Request = r
			return res, nil
		}),
	}
}

type mockCFRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

type mockCloudflare struct {
	mu           sync.Mutex
	expectedTok  string
	zones        map[string]string // domain -> zoneID
	records      map[string]mockCFRecord
	createdCount int
	deletedCount int
	failWithEcho bool
	nextID       int
}

func newMockCloudflare(token string, zones map[string]string) *mockCloudflare {
	return &mockCloudflare{
		expectedTok: token,
		zones:       zones,
		records:     map[string]mockCFRecord{},
	}
}

func (m *mockCloudflare) hasTXT(name, value string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.records {
		if r.Type == "TXT" && r.Name == name && r.Content == value {
			return true
		}
	}
	return false
}

func (m *mockCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if m.failWithEcho {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"success":false,"errors":[{"code":9109,"message":"invalid bearer token %s"}]}`, m.expectedTok)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+m.expectedTok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"unauthorized"}]}`))
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	switch {
	case r.Method == http.MethodGet && path == "/zones":
		name := r.URL.Query().Get("name")
		m.mu.Lock()
		zid, ok := m.zones[name]
		m.mu.Unlock()
		if ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]string{{"id": zid, "name": name}},
			})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []any{},
			})
		}
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/zones/") && strings.HasSuffix(path, "/dns_records"):
		var body struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.nextID++
		id := fmt.Sprintf("rec-%d", m.nextID)
		m.records[id] = mockCFRecord{
			ID:      id,
			Type:    body.Type,
			Name:    body.Name,
			Content: body.Content,
		}
		m.createdCount++
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  map[string]string{"id": id},
		})
	case r.Method == http.MethodDelete && strings.Contains(path, "/dns_records/"):
		parts := strings.Split(path, "/dns_records/")
		recID := parts[len(parts)-1]
		m.mu.Lock()
		delete(m.records, recID)
		m.deletedCount++
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  map[string]string{"id": recID},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type mockACME struct {
	mu           sync.Mutex
	baseURL      string
	caCert       *x509.Certificate
	caCertPEM    []byte
	caKey        *ecdsa.PrivateKey
	webroot      string
	cf           *mockCloudflare
	acctPub      *ecdsa.PublicKey
	acctURL      string
	nonceSeq     int
	injectBadN   bool
	badNInjected bool
	orders       map[string]*mockOrderState
	authzs       map[string]*mockAuthzState
	certs        map[string][]byte
}

type mockOrderState struct {
	domains   []string
	authzIDs  []string
	status    string
	certID    string
	pollCount int
}

type mockAuthzState struct {
	domain    string
	token     string
	status    string
	validated bool
}

func newMockACME(t *testing.T, baseURL, webroot string, cf *mockCloudflare) *mockACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Trew Local Mock Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return &mockACME{
		baseURL:    baseURL,
		caCert:     caCert,
		caCertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		caKey:      caKey,
		webroot:    webroot,
		cf:         cf,
		acctURL:    baseURL + "/acct/1",
		injectBadN: true,
		orders:     map[string]*mockOrderState{},
		authzs:     map[string]*mockAuthzState{},
		certs:      map[string][]byte{},
	}
}

func (m *mockACME) nextNonce() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nonceSeq++
	return fmt.Sprintf("nonce-%d", m.nonceSeq)
}

func (m *mockACME) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", m.nextNonce())
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/directory":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(acmeDirectory{
			NewNonce:   m.baseURL + "/new-nonce",
			NewAccount: m.baseURL + "/new-account",
			NewOrder:   m.baseURL + "/new-order",
		})
	case r.Method == http.MethodHead && r.URL.Path == "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && r.URL.Path == "/new-account":
		body, _ := io.ReadAll(r.Body)
		pub, err := extractJWKPub(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, _, err := VerifyJWSES256(body, pub); err != nil {
			http.Error(w, "bad jws: "+err.Error(), http.StatusForbidden)
			return
		}
		m.mu.Lock()
		m.acctPub = pub
		m.mu.Unlock()
		w.Header().Set("Location", m.acctURL)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	case r.Method == http.MethodPost && r.URL.Path == "/new-order":
		if m.maybeInjectBadNonce(w) {
			return
		}
		payload, ok := m.verifySigned(w, r)
		if !ok {
			return
		}
		var req struct {
			Identifiers []acmeIdentifier `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &req)
		m.mu.Lock()
		ordID := fmt.Sprintf("ord-%d", len(m.orders)+1)
		st := &mockOrderState{status: "pending"}
		var authzURLs []string
		for i, id := range req.Identifiers {
			aid := fmt.Sprintf("%s-a%d", ordID, i+1)
			st.domains = append(st.domains, id.Value)
			st.authzIDs = append(st.authzIDs, aid)
			m.authzs[aid] = &mockAuthzState{
				domain: id.Value,
				token:  fmt.Sprintf("tok-%s-%d", ordID, i+1),
				status: "pending",
			}
			authzURLs = append(authzURLs, m.baseURL+"/authz/"+aid)
		}
		m.orders[ordID] = st
		m.mu.Unlock()
		w.Header().Set("Location", m.baseURL+"/order/"+ordID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(acmeOrder{
			Status:         "pending",
			Identifiers:    req.Identifiers,
			Authorizations: authzURLs,
			Finalize:       m.baseURL + "/finalize/" + ordID,
		})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/authz/"):
		if _, ok := m.verifySigned(w, r); !ok {
			return
		}
		aid := strings.TrimPrefix(r.URL.Path, "/authz/")
		m.mu.Lock()
		az := m.authzs[aid]
		m.mu.Unlock()
		if az == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(acmeAuthz{
			Status:     az.status,
			Identifier: acmeIdentifier{Type: "dns", Value: az.domain},
			Challenges: []acmeChallenge{
				{Type: "http-01", URL: m.baseURL + "/chal/http/" + aid, Token: az.token, Status: az.status},
				{Type: "dns-01", URL: m.baseURL + "/chal/dns/" + aid, Token: az.token, Status: az.status},
			},
		})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/chal/"):
		if _, ok := m.verifySigned(w, r); !ok {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/chal/")
		parts := strings.SplitN(rest, "/", 2)
		kind, aid := parts[0], parts[1]
		m.mu.Lock()
		az := m.authzs[aid]
		acctPub := m.acctPub
		m.mu.Unlock()
		if az == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		expectedKeyAuth := az.token + "." + jwkThumbprint(acctPub)
		verified := false
		switch kind {
		case "http":
			// Verify via a real HTTP GET request against the HTTP-01 challenge handler.
			chalHandler := NewHTTP01ChallengeHandler(m.webroot)
			getReq := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/"+az.token, nil)
			getReq.Host = az.domain
			getRec := httptest.NewRecorder()
			chalHandler.ServeHTTP(getRec, getReq)
			getResp := getRec.Result()
			data, err := io.ReadAll(getResp.Body)
			_ = getResp.Body.Close()
			verified = err == nil &&
				getResp.StatusCode == http.StatusOK &&
				strings.HasPrefix(getResp.Header.Get("Content-Type"), "text/plain") &&
				strings.TrimSpace(string(data)) == expectedKeyAuth
		case "dns":
			sum := sha256.Sum256([]byte(expectedKeyAuth))
			expectedTXT := base64.RawURLEncoding.EncodeToString(sum[:])
			verified = m.cf != nil && m.cf.hasTXT("_acme-challenge."+az.domain, expectedTXT)
		}
		m.mu.Lock()
		if verified {
			az.status = "valid"
			az.validated = true
		} else {
			az.status = "invalid"
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(acmeChallenge{Type: kind, Status: az.status, Token: az.token})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/finalize/"):
		payload, ok := m.verifySigned(w, r)
		if !ok {
			return
		}
		ordID := strings.TrimPrefix(r.URL.Path, "/finalize/")
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, "bad csr encoding", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-5 * time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), m.caCertPEM...)
		m.mu.Lock()
		st := m.orders[ordID]
		st.certID = "cert-" + ordID
		st.status = "processing"
		m.certs[st.certID] = chain
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(acmeOrder{Status: "processing"})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/order/"):
		if _, ok := m.verifySigned(w, r); !ok {
			return
		}
		ordID := strings.TrimPrefix(r.URL.Path, "/order/")
		m.mu.Lock()
		st := m.orders[ordID]
		st.pollCount++
		if st.pollCount >= 1 && st.certID != "" {
			st.status = "valid"
		}
		status := st.status
		certID := st.certID
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(acmeOrder{
			Status:      status,
			Certificate: m.baseURL + "/cert/" + certID,
		})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/cert/"):
		if _, ok := m.verifySigned(w, r); !ok {
			return
		}
		cid := strings.TrimPrefix(r.URL.Path, "/cert/")
		m.mu.Lock()
		chain := m.certs[cid]
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(chain)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *mockACME) maybeInjectBadNonce(w http.ResponseWriter) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.injectBadN && !m.badNInjected {
		m.badNInjected = true
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:badNonce","detail":"injected test badNonce"}`))
		return true
	}
	return false
}

func (m *mockACME) verifySigned(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	pub := m.acctPub
	m.mu.Unlock()
	if pub == nil {
		http.Error(w, "no account registered", http.StatusForbidden)
		return nil, false
	}
	payload, hdr, err := VerifyJWSES256(body, pub)
	if err != nil {
		http.Error(w, "jws verify failed: "+err.Error(), http.StatusForbidden)
		return nil, false
	}
	if hdr["kid"] != m.acctURL {
		http.Error(w, "unexpected kid", http.StatusForbidden)
		return nil, false
	}
	return payload, true
}

func extractJWKPub(jwsBytes []byte) (*ecdsa.PublicKey, error) {
	var env struct {
		Protected string `json:"protected"`
	}
	if err := json.Unmarshal(jwsBytes, &env); err != nil {
		return nil, err
	}
	pb, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, err
	}
	var hdr struct {
		JWK struct {
			X string `json:"x"`
			Y string `json:"y"`
		} `json:"jwk"`
	}
	if err := json.Unmarshal(pb, &hdr); err != nil {
		return nil, err
	}
	xb, err := base64.RawURLEncoding.DecodeString(hdr.JWK.X)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(hdr.JWK.Y)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func TestIssueACMEHTTP01(t *testing.T) {
	tmp := t.TempDir()
	webroot := filepath.Join(tmp, "decoy")
	acctKey := filepath.Join(tmp, "certs", "acme-account.key")

	acmeBase := "http://" + "acme.local"
	mockCA := newMockACME(t, acmeBase, webroot, nil)
	client := newInMemoryClient(mockCA)

	certPEM, keyPEM, err := IssueACME(context.Background(), ACMEOptions{
		DirectoryURL:   acmeBase + "/directory",
		Email:          "ops@example.com",
		AccountKeyPath: acctKey,
		Domains:        []string{"vpn.example.com", "alt.example.com"},
		Mode:           "http-01",
		WebrootDir:     webroot,
		HTTPClient:     client,
		PollInterval:   time.Millisecond,
		PollTimeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("IssueACME HTTP-01: %v", err)
	}
	if !mockCA.badNInjected {
		t.Fatalf("expected badNonce retry path to be exercised")
	}

	st := inspectBytes(certPEM, keyPEM, time.Now().UTC(), "vpn.example.com", "alt.example.com")
	if !st.Valid || !st.KeyMatched || st.SelfSigned || len(st.MissingHosts) != 0 {
		t.Fatalf("unexpected issued cert status: %+v", st)
	}
	if st.DaysLeft < 85 {
		t.Fatalf("expected ~90 days validity, got %d", st.DaysLeft)
	}

	// Account key persisted with 0600 permissions.
	info, err := os.Stat(acctKey)
	if err != nil {
		t.Fatalf("stat account key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected account key perm 0600, got %o", info.Mode().Perm())
	}

	// HTTP-01 challenge files cleaned up and handler returns 404 afterwards.
	entries, err := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge"))
	if err == nil && len(entries) != 0 {
		t.Fatalf("expected challenge directory cleaned up, found %d files", len(entries))
	}
	postRec := httptest.NewRecorder()
	NewHTTP01ChallengeHandler(webroot).ServeHTTP(postRec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok-ord-1-1", nil))
	if postRec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 after HTTP-01 cleanup, got %d", postRec.Code)
	}
}

func TestIssueACMECloudflareDNS01(t *testing.T) {
	tmp := t.TempDir()
	acctKey := filepath.Join(tmp, "certs", "acme-account.key")

	const testTok = "cf-mock-secret-token-xyz"
	cfMock := newMockCloudflare(testTok, map[string]string{
		"example.com": "zone-12345",
	})
	acmeBase := "http://" + "acme.local"
	cfBase := "http://" + "cf.local/client/v4"
	mockCA := newMockACME(t, acmeBase, "", cfMock)

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "acme.local":
			mockCA.ServeHTTP(w, r)
		case "cf.local":
			cfMock.ServeHTTP(w, r)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	})

	var lookupCalls int
	certPEM, keyPEM, err := IssueACME(context.Background(), ACMEOptions{
		DirectoryURL:           acmeBase + "/directory",
		Email:                  "ops@example.com",
		AccountKeyPath:         acctKey,
		Domains:                []string{"node1.sub.example.com"},
		Mode:                   "cf-dns01",
		CFAPIToken:             testTok,
		CFAPIBaseURL:           cfBase,
		HTTPClient:             newInMemoryClient(mux),
		PollInterval:           time.Millisecond,
		PollTimeout:            5 * time.Second,
		DNSPropagationInterval: time.Millisecond,
		DNSPropagationTimeout:  2 * time.Second,
		DNSLookupTXT: func(_ context.Context, name string) ([]string, error) {
			lookupCalls++
			if lookupCalls < 3 {
				return nil, nil // simulate propagation delay before visible
			}
			cfMock.mu.Lock()
			defer cfMock.mu.Unlock()
			var vals []string
			for _, rec := range cfMock.records {
				if rec.Type == "TXT" && rec.Name == name {
					vals = append(vals, rec.Content)
				}
			}
			return vals, nil
		},
	})
	if err != nil {
		t.Fatalf("IssueACME cf-dns01: %v", err)
	}

	st := inspectBytes(certPEM, keyPEM, time.Now().UTC(), "node1.sub.example.com")
	if !st.Valid || !st.KeyMatched || st.SelfSigned || len(st.MissingHosts) != 0 {
		t.Fatalf("unexpected issued cert status: %+v", st)
	}
	if lookupCalls < 3 {
		t.Fatalf("expected DNS propagation poller to wait at least 3 lookups, got %d", lookupCalls)
	}
	if cfMock.createdCount != 1 || cfMock.deletedCount != 1 {
		t.Fatalf("expected 1 TXT record created and 1 deleted, got created=%d deleted=%d", cfMock.createdCount, cfMock.deletedCount)
	}
	if len(cfMock.records) != 0 {
		t.Fatalf("expected TXT records cleaned up, remaining=%d", len(cfMock.records))
	}
}

func TestIssueACMECloudflareErrorRedactsToken(t *testing.T) {
	tmp := t.TempDir()
	const secretTok = "cf-super-secret-do-not-leak-999"
	cfMock := newMockCloudflare(secretTok, map[string]string{"example.com": "zone-1"})
	cfMock.failWithEcho = true

	acmeBase := "http://" + "acme.local"
	cfBase := "http://" + "cf.local/client/v4"
	mockCA := newMockACME(t, acmeBase, "", cfMock)

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "cf.local" {
			cfMock.ServeHTTP(w, r)
			return
		}
		mockCA.ServeHTTP(w, r)
	})

	_, _, err := IssueACME(context.Background(), ACMEOptions{
		DirectoryURL:   acmeBase + "/directory",
		AccountKeyPath: filepath.Join(tmp, "acct.key"),
		Domains:        []string{"vpn.example.com"},
		Mode:           "cf-dns01",
		CFAPIToken:     secretTok,
		CFAPIBaseURL:   cfBase,
		HTTPClient:     newInMemoryClient(mux),
		PollInterval:   time.Millisecond,
		PollTimeout:    2 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected error from failing Cloudflare API")
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("error leaked raw Cloudflare token: %v", err)
	}
	if !strings.Contains(err.Error(), "<REDACTED>") {
		t.Fatalf("expected redacted marker in error, got: %v", err)
	}
}

func TestNeedsRenewal(t *testing.T) {
	cases := []struct {
		name string
		st   Status
		days int
		want bool
	}{
		{"missing", Status{Present: false}, 30, true},
		{"invalid", Status{Present: true, Valid: false, KeyMatched: true, DaysLeft: 60}, 30, true},
		{"key_mismatch", Status{Present: true, Valid: true, KeyMatched: false, DaysLeft: 60}, 30, true},
		{"self_signed", Status{Present: true, Valid: true, KeyMatched: true, SelfSigned: true, DaysLeft: 300}, 30, true},
		{"missing_host", Status{Present: true, Valid: true, KeyMatched: true, MissingHosts: []string{"b.example.com"}, DaysLeft: 60}, 30, true},
		{"due_boundary", Status{Present: true, Valid: true, KeyMatched: true, DaysLeft: 30}, 30, true},
		{"fresh_valid", Status{Present: true, Valid: true, KeyMatched: true, DaysLeft: 45}, 30, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NeedsRenewal(tc.st, tc.days); got != tc.want {
				t.Fatalf("NeedsRenewal(%+v, %d) = %v, want %v", tc.st, tc.days, got, tc.want)
			}
		})
	}
}

func TestIssueACMECloudflareDNSPropagationTimeoutCleansUpTXT(t *testing.T) {
	tmp := t.TempDir()
	const tok = "cf-prop-timeout-tok"
	cfMock := newMockCloudflare(tok, map[string]string{"example.com": "zone-1"})
	acmeBase := "http://" + "acme.local"
	cfBase := "http://" + "cf.local/client/v4"
	mockCA := newMockACME(t, acmeBase, "", cfMock)

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "cf.local" {
			cfMock.ServeHTTP(w, r)
			return
		}
		mockCA.ServeHTTP(w, r)
	})

	_, _, err := IssueACME(context.Background(), ACMEOptions{
		DirectoryURL:           acmeBase + "/directory",
		AccountKeyPath:         filepath.Join(tmp, "acct.key"),
		Domains:                []string{"vpn.example.com"},
		Mode:                   "cf-dns01",
		CFAPIToken:             tok,
		CFAPIBaseURL:           cfBase,
		HTTPClient:             newInMemoryClient(mux),
		PollInterval:           time.Millisecond,
		PollTimeout:            time.Second,
		DNSPropagationInterval: 5 * time.Millisecond,
		DNSPropagationTimeout:  20 * time.Millisecond,
		DNSLookupTXT: func(_ context.Context, _ string) ([]string, error) {
			return nil, nil // never propagates
		},
	})
	if err == nil || !strings.Contains(err.Error(), "propagation timed out") {
		t.Fatalf("expected propagation timeout error, got %v", err)
	}
	if cfMock.createdCount != 1 || cfMock.deletedCount != 1 || len(cfMock.records) != 0 {
		t.Fatalf("expected TXT cleaned up on propagation timeout: created=%d deleted=%d remaining=%d",
			cfMock.createdCount, cfMock.deletedCount, len(cfMock.records))
	}
}
