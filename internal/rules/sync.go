// Package rules synchronizes, verifies, and atomically installs routing rule assets.
package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultRulesDir = "/var/lib/trew/rules"

	v2rayRulesRepoURL = "https://github.com/Loyalsoldier/v2ray-rules-dat"
	rejectListRawURL  = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt"
)

var (
	baseDatFiles = []string{
		"geosite.dat",
		"geoip.dat",
	}
	baseTextFiles = []string{
		"direct-list.txt",
		"china-list.txt",
		"apple-cn.txt",
		"proxy-list.txt",
		"reject-list.txt",
	}
	defaultAIRuleNames = []string{
		"openai.json",
		"anthropic.json",
		"google-gemini.json",
	}
)

// SyncOptions configures online (--mirror) or offline (--offline-dir) rule synchronization.
type SyncOptions struct {
	TargetDir  string
	Mirror     string
	OfflineDir string
	HTTPClient *http.Client
}

// SyncResult reports which rule files were verified and atomically updated.
type SyncResult struct {
	TargetDir      string   `json:"target_dir"`
	UpdatedFiles   []string `json:"updated_files"`
	AISets         []string `json:"ai_sets,omitempty"`
	ExcludedAISets []string `json:"excluded_ai_sets,omitempty"`
}

type singBoxRuleSet struct {
	Version int `json:"version"`
	Rules   []struct {
		Domain        []string `json:"domain"`
		DomainSuffix  []string `json:"domain_suffix"`
		DomainKeyword []string `json:"domain_keyword"`
	} `json:"rules"`
}

// ApplyMirror prepends mirror prefix to rawURL when mirror is non-empty.
func ApplyMirror(mirror, rawURL string) string {
	m := strings.TrimSpace(mirror)
	if m == "" {
		return rawURL
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return m + rawURL
}

// IsDomesticAIRule reports whether a sing-box AI rule filename represents a domestic *-cn service.
func IsDomesticAIRule(filename string) bool {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(filename)), ".json")
	return strings.HasSuffix(base, "-cn")
}

// VerifySHA256Sum verifies data against a standard "<hex>  <filename>" .sha256sum payload.
func VerifySHA256Sum(data []byte, sumText string) error {
	fields := strings.Fields(strings.TrimSpace(sumText))
	if len(fields) == 0 {
		return errors.New("empty sha256sum content")
	}
	expected := strings.ToLower(fields[0])
	if len(expected) != 64 {
		return fmt.Errorf("invalid sha256sum digest length %d", len(expected))
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return fmt.Errorf("invalid sha256sum hex: %w", err)
	}
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != expected {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", actualHex, expected)
	}
	return nil
}

// ParseSingBoxRuleJSON parses a VPSDance/ai-proxy-rules sing-box JSON rule file into normalized domain lines.
func ParseSingBoxRuleJSON(data []byte) ([]string, error) {
	var rs singBoxRuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("invalid sing-box JSON: %w", err)
	}
	if len(rs.Rules) == 0 {
		return nil, errors.New("sing-box rule-set contains no rules")
	}
	seen := map[string]bool{}
	var out []string
	add := func(line string) {
		if line != "" && !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	for _, r := range rs.Rules {
		for _, d := range r.Domain {
			if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
				add("full:" + s)
			}
		}
		for _, d := range r.DomainSuffix {
			if s := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), ".")); s != "" {
				add("domain:" + s)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// Sync fetches/reads, validates, and atomically installs rule files into opts.TargetDir.
// On any validation error, existing files in TargetDir remain untouched.
func Sync(ctx context.Context, opts SyncOptions) (*SyncResult, error) {
	targetDir := strings.TrimSpace(opts.TargetDir)
	if targetDir == "" {
		targetDir = DefaultRulesDir
	}
	staged := map[string][]byte{}
	res := &SyncResult{TargetDir: targetDir}

	if offline := strings.TrimSpace(opts.OfflineDir); offline != "" {
		if err := stageOffline(offline, staged, res); err != nil {
			return nil, err
		}
	} else {
		client := opts.HTTPClient
		if client == nil {
			client = &http.Client{Timeout: 30 * time.Second}
		}
		if err := stageOnline(ctx, client, opts.Mirror, staged, res); err != nil {
			return nil, err
		}
	}

	if len(staged) == 0 {
		return nil, errors.New("no rule files were staged for installation")
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, fmt.Errorf("create target rules dir: %w", err)
	}

	names := make([]string, 0, len(staged))
	for name := range staged {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dst := filepath.Join(targetDir, name)
		if err := writeAtomic(dst, staged[name], 0o644); err != nil {
			return nil, fmt.Errorf("install %s: %w", name, err)
		}
		res.UpdatedFiles = append(res.UpdatedFiles, name)
	}
	return res, nil
}

func stageOffline(offlineDir string, staged map[string][]byte, res *SyncResult) error {
	for _, dat := range baseDatFiles {
		datPath := filepath.Join(offlineDir, dat)
		data, err := os.ReadFile(datPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		sumPath := datPath + ".sha256sum"
		sumBytes, err := os.ReadFile(sumPath)
		if err != nil {
			return fmt.Errorf("missing checksum for %s: %w", dat, err)
		}
		if err := VerifySHA256Sum(data, string(sumBytes)); err != nil {
			return fmt.Errorf("verify %s: %w", dat, err)
		}
		staged[dat] = data
	}

	for _, txt := range baseTextFiles {
		p := filepath.Join(offlineDir, txt)
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		staged[txt] = data
	}

	sbDir := filepath.Join(offlineDir, "rules", "sing-box")
	entries, err := os.ReadDir(sbDir)
	if err == nil {
		var aiLines []string
		seen := map[string]bool{}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			if IsDomesticAIRule(e.Name()) {
				res.ExcludedAISets = append(res.ExcludedAISets, e.Name())
				continue
			}
			raw, err := os.ReadFile(filepath.Join(sbDir, e.Name()))
			if err != nil {
				return err
			}
			lines, err := ParseSingBoxRuleJSON(raw)
			if err != nil {
				return fmt.Errorf("parse %s: %w", e.Name(), err)
			}
			res.AISets = append(res.AISets, e.Name())
			for _, l := range lines {
				if !seen[l] {
					seen[l] = true
					aiLines = append(aiLines, l)
				}
			}
		}
		if len(aiLines) > 0 {
			sort.Strings(aiLines)
			staged["ai-proxy.txt"] = []byte(strings.Join(aiLines, "\n") + "\n")
		}
	}
	return nil
}

func stageOnline(ctx context.Context, client *http.Client, mirror string, staged map[string][]byte, res *SyncResult) error {
	releaseBase := v2rayRulesRepoURL + "/releases/latest/download/"
	rawBase := strings.TrimSuffix(rejectListRawURL, "reject-list.txt")
	aiBase := strings.Replace(rawBase, "Loyalsoldier/v2ray-rules-dat/release/", "VPSDance/ai-proxy-rules/main/rules/sing-box/", 1)

	for _, dat := range baseDatFiles {
		data, err := fetchURL(ctx, client, ApplyMirror(mirror, releaseBase+dat))
		if err != nil {
			return fmt.Errorf("fetch %s: %w", dat, err)
		}
		sumData, err := fetchURL(ctx, client, ApplyMirror(mirror, releaseBase+dat+".sha256sum"))
		if err != nil {
			return fmt.Errorf("fetch %s.sha256sum: %w", dat, err)
		}
		if err := VerifySHA256Sum(data, string(sumData)); err != nil {
			return fmt.Errorf("verify %s: %w", dat, err)
		}
		staged[dat] = data
	}

	for _, txt := range baseTextFiles {
		data, err := fetchURL(ctx, client, ApplyMirror(mirror, rawBase+txt))
		if err != nil {
			return fmt.Errorf("fetch %s: %w", txt, err)
		}
		staged[txt] = data
	}

	var aiLines []string
	seen := map[string]bool{}
	for _, name := range defaultAIRuleNames {
		if IsDomesticAIRule(name) {
			res.ExcludedAISets = append(res.ExcludedAISets, name)
			continue
		}
		raw, err := fetchURL(ctx, client, ApplyMirror(mirror, aiBase+name))
		if err != nil {
			return fmt.Errorf("fetch ai rule %s: %w", name, err)
		}
		lines, err := ParseSingBoxRuleJSON(raw)
		if err != nil {
			return fmt.Errorf("parse ai rule %s: %w", name, err)
		}
		res.AISets = append(res.AISets, name)
		for _, l := range lines {
			if !seen[l] {
				seen[l] = true
				aiLines = append(aiLines, l)
			}
		}
	}
	if len(aiLines) > 0 {
		sort.Strings(aiLines)
		staged["ai-proxy.txt"] = []byte(strings.Join(aiLines, "\n") + "\n")
	}
	return nil
}

func fetchURL(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, u)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".trew-rule-*")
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
