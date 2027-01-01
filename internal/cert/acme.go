package cert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultRenewBeforeDays        = 30
	defaultPollInterval           = 2 * time.Second
	defaultPollTimeout            = 90 * time.Second
	defaultDNSPropagationInterval = 2 * time.Second
	defaultDNSPropagationTimeout  = 60 * time.Second
)

var (
	// DefaultACMEDirectoryURL is Let's Encrypt v2 production directory.
	DefaultACMEDirectoryURL = "https://" + "acme-v02.api.letsencrypt.org/directory"
	// DefaultCloudflareAPIBaseURL is the Cloudflare v4 API base URL.
	DefaultCloudflareAPIBaseURL = "https://" + "api.cloudflare.com/client/v4"
)

// NeedsRenewal returns true if the installed certificate is missing, invalid, self-signed,
// missing expected hosts, or within renewBeforeDays of expiration.
func NeedsRenewal(st Status, renewBeforeDays int) bool {
	if renewBeforeDays <= 0 {
		renewBeforeDays = DefaultRenewBeforeDays
	}
	if !st.Present || !st.Valid || !st.KeyMatched || st.SelfSigned || len(st.MissingHosts) > 0 {
		return true
	}
	return st.DaysLeft <= renewBeforeDays
}

// ACMEOptions configures an RFC 8555 ACME v2 issuance/renewal run.
type ACMEOptions struct {
	DirectoryURL           string
	Email                  string
	AccountKeyPath         string
	Domains                []string
	Mode                   string // "http-01" | "cf-dns01"
	WebrootDir             string
	// HTTP01ListenAddr optionally starts a temporary built-in HTTP-01 challenge server
	// (e.g. ":80") for fresh bootstrap when Nginx is not yet running. If the port is
	// already bound (e.g. by trew-nginx serving /.well-known/acme-challenge/), IssueACME
	// falls back cleanly to the webroot files served by Nginx.
	HTTP01ListenAddr       string
	CFAPIToken             string
	CFAPIBaseURL           string
	HTTPClient             *http.Client
	PollInterval           time.Duration
	PollTimeout            time.Duration
	// DNSLookupTXT overrides TXT lookup for DNS-01 propagation verification (default: net.DefaultResolver.LookupTXT).
	DNSLookupTXT           func(ctx context.Context, name string) ([]string, error)
	DNSPropagationInterval time.Duration
	DNSPropagationTimeout  time.Duration
}

// NewHTTP01ChallengeHandler returns an HTTP handler serving /.well-known/acme-challenge/<token>
// strictly from webrootDir with path-traversal protection.
func NewHTTP01ChallengeHandler(webrootDir string) http.Handler {
	const prefix = "/.well-known/acme-challenge/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, prefix)
		if token == "" || strings.ContainsAny(token, "/\\") || token == "." || token == ".." {
			http.NotFound(w, r)
			return
		}
		filePath := filepath.Join(webrootDir, ".well-known", "acme-challenge", token)
		data, err := os.ReadFile(filePath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeOrder struct {
	Status         string           `json:"status"`
	Identifiers    []acmeIdentifier `json:"identifiers"`
	Authorizations []string         `json:"authorizations"`
	Finalize       string           `json:"finalize"`
	Certificate    string           `json:"certificate"`
	Error          *acmeProblem     `json:"error,omitempty"`
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeAuthz struct {
	Status     string          `json:"status"`
	Identifier acmeIdentifier  `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error,omitempty"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *acmeProblem) String() string {
	if p == nil {
		return ""
	}
	if p.Detail != "" {
		return fmt.Sprintf("%s: %s", p.Type, p.Detail)
	}
	return p.Type
}

// IssueACME executes an RFC 8555 ACME v2 certificate issuance flow supporting
// HTTP-01 webroot and Cloudflare DNS-01 challenges using only the Go standard library.
func IssueACME(ctx context.Context, opts ACMEOptions) (certPEM, keyPEM []byte, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	domains := dedupeHosts(opts.Domains)
	if len(domains) == 0 {
		return nil, nil, errors.New("acme: at least one domain is required")
	}
	mode := strings.TrimSpace(opts.Mode)
	if mode != "http-01" && mode != "cf-dns01" {
		return nil, nil, fmt.Errorf("acme: unsupported mode %q (expected http-01 or cf-dns01)", mode)
	}
	if mode == "http-01" && strings.TrimSpace(opts.WebrootDir) == "" {
		return nil, nil, errors.New("acme: webroot directory is required for http-01")
	}
	if mode == "cf-dns01" && strings.TrimSpace(opts.CFAPIToken) == "" {
		return nil, nil, errors.New("acme: Cloudflare API token is required for cf-dns01 (set TREW_CF_API_TOKEN or CF_API_TOKEN)")
	}

	dirURL := strings.TrimSpace(opts.DirectoryURL)
	if dirURL == "" {
		dirURL = DefaultACMEDirectoryURL
	}
	cfBase := strings.TrimSpace(opts.CFAPIBaseURL)
	if cfBase == "" {
		cfBase = DefaultCloudflareAPIBaseURL
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	pollTimeout := opts.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultPollTimeout
	}

	acctKey, err := loadOrCreateAccountKey(opts.AccountKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("acme account key: %w", err)
	}

	if mode == "http-01" && strings.TrimSpace(opts.HTTP01ListenAddr) != "" {
		if ln, lerr := net.Listen("tcp", strings.TrimSpace(opts.HTTP01ListenAddr)); lerr == nil {
			srv := &http.Server{
				Handler:           NewHTTP01ChallengeHandler(opts.WebrootDir),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() { _ = srv.Serve(ln) }()
			defer func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutCtx)
			}()
		}
	}

	dnsLookup := opts.DNSLookupTXT
	if dnsLookup == nil {
		dnsLookup = net.DefaultResolver.LookupTXT
	}
	dnsPropInterval := opts.DNSPropagationInterval
	if dnsPropInterval <= 0 {
		dnsPropInterval = defaultDNSPropagationInterval
	}
	dnsPropTimeout := opts.DNSPropagationTimeout
	if dnsPropTimeout <= 0 {
		dnsPropTimeout = defaultDNSPropagationTimeout
	}

	c := &acmeClient{
		http:            httpClient,
		acctKey:         acctKey,
		thumbprint:      jwkThumbprint(&acctKey.PublicKey),
		pollInterval:    pollInterval,
		pollTimeout:     pollTimeout,
		dnsLookupTXT:    dnsLookup,
		dnsPropInterval: dnsPropInterval,
		dnsPropTimeout:  dnsPropTimeout,
	}

	if err := c.fetchDirectory(ctx, dirURL); err != nil {
		return nil, nil, err
	}
	if err := c.registerAccount(ctx, strings.TrimSpace(opts.Email)); err != nil {
		return nil, nil, err
	}

	orderURL, order, err := c.createOrder(ctx, domains)
	if err != nil {
		return nil, nil, err
	}

	for _, authzURL := range order.Authorizations {
		if err := c.satisfyAuthorization(ctx, authzURL, mode, opts.WebrootDir, cfBase, opts.CFAPIToken); err != nil {
			return nil, nil, err
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, leafKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}

	if err := c.finalizeOrder(ctx, order.Finalize, csrDER); err != nil {
		return nil, nil, err
	}
	finalOrder, err := c.pollOrderValid(ctx, orderURL)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(finalOrder.Certificate) == "" {
		return nil, nil, errors.New("acme: valid order missing certificate URL")
	}

	certPEM, err = c.downloadCertificate(ctx, finalOrder.Certificate)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	st := inspectBytes(certPEM, keyPEM, time.Now().UTC(), domains...)
	if !st.KeyMatched || !st.Valid {
		return nil, nil, fmt.Errorf("acme: issued certificate failed local verification: %s", st.Error)
	}
	return certPEM, keyPEM, nil
}

type acmeClient struct {
	http            *http.Client
	dir             acmeDirectory
	acctKey         *ecdsa.PrivateKey
	kid             string
	nonce           string
	thumbprint      string
	pollInterval    time.Duration
	pollTimeout     time.Duration
	dnsLookupTXT    func(ctx context.Context, name string) ([]string, error)
	dnsPropInterval time.Duration
	dnsPropTimeout  time.Duration
}

func (c *acmeClient) fetchDirectory(ctx context.Context, dirURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("acme directory GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("acme directory HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&c.dir); err != nil {
		return fmt.Errorf("decode acme directory: %w", err)
	}
	if c.dir.NewNonce == "" || c.dir.NewAccount == "" || c.dir.NewOrder == "" {
		return errors.New("acme directory missing required endpoints")
	}
	return nil
}

func (c *acmeClient) getNonce(ctx context.Context) (string, error) {
	if c.nonce != "" {
		n := c.nonce
		c.nonce = ""
		return n, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("acme newNonce: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	n := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if n == "" {
		return "", fmt.Errorf("acme newNonce missing Replay-Nonce header (HTTP %d)", resp.StatusCode)
	}
	return n, nil
}

func (c *acmeClient) postJWS(ctx context.Context, targetURL string, payload any, useJWK bool) (*http.Response, []byte, error) {
	var payloadBytes []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		payloadBytes = b
	}

	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.getNonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		jwsBody, err := c.signJWS(targetURL, nonce, payloadBytes, useJWK)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsBody))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, nil, err
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if nextNonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce")); nextNonce != "" {
			c.nonce = nextNonce
		}
		if readErr != nil {
			return nil, nil, readErr
		}
		if resp.StatusCode == http.StatusBadRequest && attempt == 0 {
			var prob acmeProblem
			if json.Unmarshal(body, &prob) == nil && strings.Contains(prob.Type, "badNonce") {
				continue
			}
		}
		return resp, body, nil
	}
	return nil, nil, errors.New("acme: exhausted badNonce retries")
}

func (c *acmeClient) signJWS(targetURL, nonce string, payload []byte, useJWK bool) ([]byte, error) {
	protected := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   targetURL,
	}
	if useJWK {
		protected["jwk"] = ecJWK(&c.acctKey.PublicKey)
	} else {
		protected["kid"] = c.kid
	}
	protJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
	payB64 := ""
	if payload != nil {
		payB64 = base64.RawURLEncoding.EncodeToString(payload)
	}
	signingInput := protB64 + "." + payB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.acctKey, digest[:])
	if err != nil {
		return nil, err
	}
	sig := encodeECDSASignature(r, s, 32)
	env := map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}
	return json.Marshal(env)
}

func (c *acmeClient) registerAccount(ctx context.Context, email string) error {
	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if email != "" {
		payload["contact"] = []string{"mailto:" + email}
	}
	resp, body, err := c.postJWS(ctx, c.dir.NewAccount, payload, true)
	if err != nil {
		return fmt.Errorf("acme newAccount: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("acme newAccount HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}
	kid := strings.TrimSpace(resp.Header.Get("Location"))
	if kid == "" {
		return errors.New("acme newAccount missing Location header")
	}
	c.kid = kid
	return nil
}

func (c *acmeClient) createOrder(ctx context.Context, domains []string) (string, acmeOrder, error) {
	ids := make([]acmeIdentifier, 0, len(domains))
	for _, d := range domains {
		ids = append(ids, acmeIdentifier{Type: "dns", Value: d})
	}
	resp, body, err := c.postJWS(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, false)
	if err != nil {
		return "", acmeOrder{}, fmt.Errorf("acme newOrder: %w", err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", acmeOrder{}, fmt.Errorf("acme newOrder HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}
	var order acmeOrder
	if err := json.Unmarshal(body, &order); err != nil {
		return "", acmeOrder{}, fmt.Errorf("decode acme order: %w", err)
	}
	orderURL := strings.TrimSpace(resp.Header.Get("Location"))
	if orderURL == "" {
		return "", acmeOrder{}, errors.New("acme newOrder missing Location header")
	}
	return orderURL, order, nil
}

func (c *acmeClient) satisfyAuthorization(ctx context.Context, authzURL, mode, webrootDir, cfBase, cfToken string) error {
	resp, body, err := c.postJWS(ctx, authzURL, nil, false)
	if err != nil {
		return fmt.Errorf("acme get authz: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("acme get authz HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}
	var authz acmeAuthz
	if err := json.Unmarshal(body, &authz); err != nil {
		return fmt.Errorf("decode authz: %w", err)
	}
	if authz.Status == "valid" {
		return nil
	}

	wantType := "http-01"
	if mode == "cf-dns01" {
		wantType = "dns-01"
	}
	var ch *acmeChallenge
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == wantType {
			ch = &authz.Challenges[i]
			break
		}
	}
	if ch == nil {
		return fmt.Errorf("acme: authorization for %s has no %s challenge", authz.Identifier.Value, wantType)
	}
	if ch.Token == "" || strings.ContainsAny(ch.Token, "/\\") {
		return fmt.Errorf("acme: invalid challenge token for %s", authz.Identifier.Value)
	}

	keyAuth := ch.Token + "." + c.thumbprint
	var cleanup func()
	if wantType == "http-01" {
		chDir := filepath.Join(webrootDir, ".well-known", "acme-challenge")
		if err := os.MkdirAll(chDir, 0o755); err != nil {
			return fmt.Errorf("create http-01 webroot: %w", err)
		}
		chFile := filepath.Join(chDir, ch.Token)
		if err := writeFileAtomic(chFile, []byte(keyAuth), 0o644); err != nil {
			return fmt.Errorf("write http-01 token file: %w", err)
		}
		cleanup = func() { _ = os.Remove(chFile) }
	} else {
		digest := sha256.Sum256([]byte(keyAuth))
		txtVal := base64.RawURLEncoding.EncodeToString(digest[:])
		cf := &cloudflareDNSClient{
			http:    c.http,
			baseURL: strings.TrimRight(cfBase, "/"),
			token:   cfToken,
		}
		zoneID, recID, err := cf.createTXTRecord(ctx, authz.Identifier.Value, txtVal)
		if err != nil {
			return err
		}
		cleanup = func() {
			delCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = cf.deleteTXTRecord(delCtx, zoneID, recID)
		}
		defer cleanup()
		if err := c.waitForDNSPropagation(ctx, "_acme-challenge."+authz.Identifier.Value, txtVal); err != nil {
			return err
		}
	}
	if wantType == "http-01" {
		defer cleanup()
	}

	// Notify ACME server that challenge is ready.
	resp, body, err = c.postJWS(ctx, ch.URL, map[string]any{}, false)
	if err != nil {
		return fmt.Errorf("acme trigger challenge %s: %w", wantType, err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("acme trigger challenge HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}

	// Poll authorization until valid or invalid.
	deadline := time.Now().Add(c.pollTimeout)
	for {
		resp, body, err = c.postJWS(ctx, authzURL, nil, false)
		if err != nil {
			return fmt.Errorf("acme poll authz: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("acme poll authz HTTP %d: %s", resp.StatusCode, formatProblem(body))
		}
		var cur acmeAuthz
		if err := json.Unmarshal(body, &cur); err != nil {
			return fmt.Errorf("decode polled authz: %w", err)
		}
		switch cur.Status {
		case "valid":
			return nil
		case "invalid":
			for _, cc := range cur.Challenges {
				if cc.Type == wantType && cc.Error != nil {
					return fmt.Errorf("acme challenge %s failed for %s: %s", wantType, cur.Identifier.Value, cc.Error.String())
				}
			}
			return fmt.Errorf("acme authorization invalid for %s", cur.Identifier.Value)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("acme authorization timed out for %s (status=%s)", cur.Identifier.Value, cur.Status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.pollInterval):
		}
	}
}

func (c *acmeClient) finalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) error {
	payload := map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}
	resp, body, err := c.postJWS(ctx, finalizeURL, payload, false)
	if err != nil {
		return fmt.Errorf("acme finalize: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("acme finalize HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}
	return nil
}

func (c *acmeClient) pollOrderValid(ctx context.Context, orderURL string) (acmeOrder, error) {
	deadline := time.Now().Add(c.pollTimeout)
	for {
		resp, body, err := c.postJWS(ctx, orderURL, nil, false)
		if err != nil {
			return acmeOrder{}, fmt.Errorf("acme poll order: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			return acmeOrder{}, fmt.Errorf("acme poll order HTTP %d: %s", resp.StatusCode, formatProblem(body))
		}
		var order acmeOrder
		if err := json.Unmarshal(body, &order); err != nil {
			return acmeOrder{}, fmt.Errorf("decode polled order: %w", err)
		}
		switch order.Status {
		case "valid":
			return order, nil
		case "invalid":
			return acmeOrder{}, fmt.Errorf("acme order invalid: %s", order.Error.String())
		}
		if time.Now().After(deadline) {
			return acmeOrder{}, fmt.Errorf("acme order timed out (status=%s)", order.Status)
		}
		select {
		case <-ctx.Done():
			return acmeOrder{}, ctx.Err()
		case <-time.After(c.pollInterval):
		}
	}
}

func (c *acmeClient) downloadCertificate(ctx context.Context, certURL string) ([]byte, error) {
	resp, body, err := c.postJWS(ctx, certURL, nil, false)
	if err != nil {
		return nil, fmt.Errorf("acme download certificate: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("acme download certificate HTTP %d: %s", resp.StatusCode, formatProblem(body))
	}
	return body, nil
}

type cloudflareDNSClient struct {
	http    *http.Client
	baseURL string
	token   string
}

type cfAPIResponse struct {
	Success bool            `json:"success"`
	Errors  []cfAPIError    `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (cf *cloudflareDNSClient) doJSON(ctx context.Context, method, path string, body any) (cfAPIResponse, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return cfAPIResponse{}, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cf.baseURL+path, reader)
	if err != nil {
		return cfAPIResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+cf.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cf.http.Do(req)
	if err != nil {
		return cfAPIResponse{}, fmt.Errorf("cloudflare API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return cfAPIResponse{}, err
	}
	var parsed cfAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return cfAPIResponse{}, fmt.Errorf("cloudflare API HTTP %d: non-JSON response", resp.StatusCode)
	}
	if resp.StatusCode >= 400 || !parsed.Success {
		msg := "request rejected"
		if len(parsed.Errors) > 0 && parsed.Errors[0].Message != "" {
			msg = fmt.Sprintf("code=%d %s", parsed.Errors[0].Code, parsed.Errors[0].Message)
		}
		// Never include cf.token in any error message.
		msg = strings.ReplaceAll(msg, cf.token, "<REDACTED>")
		return parsed, fmt.Errorf("cloudflare API %s %s failed (HTTP %d): %s", method, path, resp.StatusCode, msg)
	}
	return parsed, nil
}

func (cf *cloudflareDNSClient) findZoneID(ctx context.Context, domain string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(domain), "."), ".")
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		res, err := cf.doJSON(ctx, http.MethodGet, "/zones?status=active&name="+url.QueryEscape(candidate), nil)
		if err != nil {
			return "", err
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(res.Result, &zones); err != nil {
			return "", fmt.Errorf("decode cloudflare zones: %w", err)
		}
		if len(zones) > 0 && zones[0].ID != "" {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: no active zone found for %s", domain)
}

func (cf *cloudflareDNSClient) createTXTRecord(ctx context.Context, domain, txtValue string) (zoneID, recordID string, err error) {
	zoneID, err = cf.findZoneID(ctx, domain)
	if err != nil {
		return "", "", err
	}
	recordName := "_acme-challenge." + strings.TrimSuffix(strings.ToLower(domain), ".")
	res, err := cf.doJSON(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    recordName,
		"content": txtValue,
		"ttl":     120,
	})
	if err != nil {
		return "", "", err
	}
	var rec struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(res.Result, &rec); err != nil || rec.ID == "" {
		return "", "", errors.New("cloudflare: created TXT record missing id")
	}
	return zoneID, rec.ID, nil
}

func (cf *cloudflareDNSClient) deleteTXTRecord(ctx context.Context, zoneID, recordID string) error {
	if zoneID == "" || recordID == "" {
		return nil
	}
	_, err := cf.doJSON(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil)
	return err
}

func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	path = strings.TrimSpace(path)
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			block, _ := pem.Decode(raw)
			if block != nil {
				if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
					return key, nil
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if path != "" {
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := writeFileAtomic(path, pemBytes, 0o600); err != nil {
			return nil, err
		}
	}
	return key, nil
}

func ecJWK(pub *ecdsa.PublicKey) map[string]string {
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(padBytes(pub.X, 32)),
		"y":   base64.RawURLEncoding.EncodeToString(padBytes(pub.Y, 32)),
	}
}

func jwkThumbprint(pub *ecdsa.PublicKey) string {
	// RFC 7638 canonical JSON key order: crv, kty, x, y.
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(padBytes(pub.X, 32)),
		base64.RawURLEncoding.EncodeToString(padBytes(pub.Y, 32)),
	)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func encodeECDSASignature(r, s *big.Int, size int) []byte {
	out := make([]byte, size*2)
	copy(out[:size], padBytes(r, size))
	copy(out[size:], padBytes(s, size))
	return out
}

func padBytes(v *big.Int, size int) []byte {
	b := v.Bytes()
	if len(b) >= size {
		return b[len(b)-size:]
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func dedupeHosts(hosts []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func formatProblem(body []byte) string {
	var p acmeProblem
	if json.Unmarshal(body, &p) == nil && (p.Type != "" || p.Detail != "") {
		return p.String()
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// VerifyJWSES256 is an exported helper for verifying ES256 JWS envelopes in tests.
func VerifyJWSES256(jwsBytes []byte, pub crypto.PublicKey) ([]byte, map[string]any, error) {
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(jwsBytes, &env); err != nil {
		return nil, nil, err
	}
	protRaw, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, nil, err
	}
	var prot map[string]any
	if err := json.Unmarshal(protRaw, &prot); err != nil {
		return nil, nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != 64 {
		return nil, nil, errors.New("invalid ES256 signature length")
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("expected *ecdsa.PublicKey")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	if !ecdsa.Verify(ecPub, digest[:], r, s) {
		return nil, nil, errors.New("ES256 signature verification failed")
	}
	var payRaw []byte
	if env.Payload != "" {
		payRaw, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, nil, err
		}
	}
	return payRaw, prot, nil
}

func (c *acmeClient) waitForDNSPropagation(ctx context.Context, fqdn, expectedTXT string) error {
	deadline := time.Now().Add(c.dnsPropTimeout)
	var lastErr error
	for {
		records, err := c.dnsLookupTXT(ctx, fqdn)
		if err == nil {
			for _, rec := range records {
				if strings.TrimSpace(rec) == expectedTXT {
					return nil
				}
			}
			lastErr = nil
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("acme dns-01 propagation timed out for %s: %w", fqdn, lastErr)
			}
			return fmt.Errorf("acme dns-01 propagation timed out for %s: expected TXT record not visible", fqdn)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.dnsPropInterval):
		}
	}
}
