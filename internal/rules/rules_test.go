package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Line(data []byte, name string) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:]) + "  " + name + "\n"
}

func TestSyncOfflineDirAndExcludeDomesticAI(t *testing.T) {
	offline := t.TempDir()
	target := t.TempDir()

	geosite := []byte("fake-geosite-binary-payload")
	geoip := []byte("fake-geoip-binary-payload")
	if err := os.WriteFile(filepath.Join(offline, "geosite.dat"), geosite, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(offline, "geosite.dat.sha256sum"), []byte(sha256Line(geosite, "geosite.dat")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(offline, "geoip.dat"), geoip, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(offline, "geoip.dat.sha256sum"), []byte(sha256Line(geoip, "geoip.dat")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(offline, "direct-list.txt"), []byte("full:cn.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sbDir := filepath.Join(offline, "rules", "sing-box")
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	openaiJSON := `{"version":1,"rules":[{"domain":["api.example.com"],"domain_suffix":["a.example.com"]}]}`
	cnAIJSON := `{"version":1,"rules":[{"domain":["domestic.example.com"]}]}`
	if err := os.WriteFile(filepath.Join(sbDir, "openai.json"), []byte(openaiJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "deepseek-cn.json"), []byte(cnAIJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Sync(context.Background(), SyncOptions{
		TargetDir:  target,
		OfflineDir: offline,
	})
	if err != nil {
		t.Fatalf("Sync offline failed: %v", err)
	}
	if len(res.ExcludedAISets) != 1 || res.ExcludedAISets[0] != "deepseek-cn.json" {
		t.Fatalf("expected deepseek-cn.json excluded, got %v", res.ExcludedAISets)
	}
	gotAI, err := os.ReadFile(filepath.Join(target, "ai-proxy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotAI), "domain:a.example.com") || strings.Contains(string(gotAI), "domestic.example.com") {
		t.Fatalf("unexpected ai-proxy.txt:\n%s", string(gotAI))
	}
	gotDat, err := os.ReadFile(filepath.Join(target, "geosite.dat"))
	if err != nil || !bytes.Equal(gotDat, geosite) {
		t.Fatalf("geosite.dat mismatch: err=%v", err)
	}
}

func TestSyncFailurePreservesExistingRules(t *testing.T) {
	offline := t.TempDir()
	target := t.TempDir()

	oldData := []byte("existing-good-geosite")
	if err := os.WriteFile(filepath.Join(target, "geosite.dat"), oldData, 0o644); err != nil {
		t.Fatal(err)
	}

	// Write corrupted checksum in offline dir
	if err := os.WriteFile(filepath.Join(offline, "geosite.dat"), []byte("new-bad-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(offline, "geosite.dat.sha256sum"), []byte(strings.Repeat("0", 64)+"  geosite.dat\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := Sync(context.Background(), SyncOptions{
		TargetDir:  target,
		OfflineDir: offline,
	}); err == nil {
		t.Fatal("expected Sync to fail on sha256 mismatch")
	}

	got, err := os.ReadFile(filepath.Join(target, "geosite.dat"))
	if err != nil || !bytes.Equal(got, oldData) {
		t.Fatalf("existing geosite.dat was altered on failed sync: got %q", string(got))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSyncOnlineWithMirrorPrefix(t *testing.T) {
	target := t.TempDir()
	mirror := "https://example.com/mirror"
	datPayload := []byte("online-dat")
	aiJSON := `{"version":1,"rules":[{"domain_suffix":["a.example.com"]}]}`

	var seenMirror bool
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.String(), mirror+"/") {
				seenMirror = true
			}
			var body string
			switch {
			case strings.HasSuffix(r.URL.Path, ".sha256sum"):
				body = sha256Line(datPayload, "file.dat")
			case strings.HasSuffix(r.URL.Path, ".dat"):
				body = string(datPayload)
			case strings.HasSuffix(r.URL.Path, ".json"):
				body = aiJSON
			default:
				body = "a.example.com\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	res, err := Sync(context.Background(), SyncOptions{
		TargetDir:  target,
		Mirror:     mirror,
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("online Sync failed: %v", err)
	}
	if !seenMirror {
		t.Fatal("expected mirror prefix to be applied to outbound URLs")
	}
	if len(res.UpdatedFiles) == 0 {
		t.Fatal("expected updated files")
	}
}
