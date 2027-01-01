package sys

import (
	"fmt"
	"path/filepath"
	"strings"
)

const (
	AppArmorEnabledSysPath          = "/sys/module/apparmor/parameters/enabled"
	DefaultUnboundAppArmorProfile   = "/etc/apparmor.d/usr.sbin.unbound"
	DefaultUnboundAppArmorLocalPath = "/etc/apparmor.d/local/usr.sbin.unbound"
)

// AppArmorCheckResult reports whether Debian/Ubuntu AppArmor permits trew-unbound
// to read its staged configs under outDir without disabling AppArmor.
type AppArmorCheckResult struct {
	Active          bool     `json:"active"`
	ProfilePresent  bool     `json:"profile_present"`
	LocalPath       string   `json:"local_path"`
	OutDir          string   `json:"out_dir"`
	OK              bool     `json:"ok"`
	Error           string   `json:"error,omitempty"`
	MissingRules    []string `json:"missing_rules,omitempty"`
	InstallCommands []string `json:"install_commands,omitempty"`
}

func escapeAppArmorPrefix(outDir string) (cleanOut, escapedPrefix string, needsQuote bool, err error) {
	raw := normalizeOutDir(outDir)
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", "", false, fmt.Errorf("invalid control character in AppArmor outDir")
		}
	}
	if !filepath.IsAbs(raw) {
		return "", "", false, fmt.Errorf("AppArmor outDir must be an absolute path (got %q)", raw)
	}
	cleanOut = filepath.Clean(raw)
	prefix := strings.TrimRight(cleanOut, "/")

	var b strings.Builder
	for _, r := range prefix {
		switch r {
		case '\\', '"', '*', '?', '[', ']', '{', '}':
			b.WriteByte('\\')
			b.WriteRune(r)
			if r == '"' {
				needsQuote = true
			}
		case ' ', '#', ';', ',':
			needsQuote = true
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return cleanOut, b.String(), needsQuote, nil
}

func formatAppArmorRule(escapedPrefix, suffix string, needsQuote bool) string {
	path := escapedPrefix + suffix
	if needsQuote {
		return fmt.Sprintf(`"%s" r,`, path)
	}
	return fmt.Sprintf("%s r,", path)
}

func shellSingleQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\*?[]{}#$;&|()<>`~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// UnboundAppArmorRulesSafe validates outDir and returns the minimal read-only AppArmor rules
// with glob metacharacters escaped in outDir and paths quoted when spaces or special delimiters are present.
func UnboundAppArmorRulesSafe(outDir string) ([]string, error) {
	_, escapedPrefix, needsQuote, err := escapeAppArmorPrefix(outDir)
	if err != nil {
		return nil, err
	}
	return []string{
		formatAppArmorRule(escapedPrefix, "/current/unbound/unbound.conf", needsQuote),
		formatAppArmorRule(escapedPrefix, "/releases/*/unbound/unbound.conf", needsQuote),
	}, nil
}

// UnboundAppArmorRules returns the minimal read-only AppArmor rules needed for
// trew-managed Unbound to read <outDir>/current and <outDir>/releases/*/unbound/unbound.conf.
func UnboundAppArmorRules(outDir string) []string {
	rules, err := UnboundAppArmorRulesSafe(outDir)
	if err != nil {
		return nil
	}
	return rules
}

// RenderUnboundAppArmorLocalSafe validates outDir and renders the minimal-privilege
// read-only AppArmor local override snippet. It never disables AppArmor.
func RenderUnboundAppArmorLocalSafe(outDir string) (string, error) {
	rules, err := UnboundAppArmorRulesSafe(outDir)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# trew-managed-unbound-apparmor (minimal read-only override; never disable AppArmor)\n")
	b.WriteString("# Append to /etc/apparmor.d/local/usr.sbin.unbound and reload:\n")
	b.WriteString("#   apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound\n")
	for _, r := range rules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderUnboundAppArmorLocal renders a minimal-privilege read-only AppArmor local override
// snippet for /etc/apparmor.d/local/usr.sbin.unbound. It never disables AppArmor.
func RenderUnboundAppArmorLocal(outDir string) string {
	s, err := RenderUnboundAppArmorLocalSafe(outDir)
	if err != nil {
		return ""
	}
	return s
}

// CheckUnboundAppArmor performs a read-only check of whether AppArmor is enforcing the
// usr.sbin.unbound profile and whether /etc/apparmor.d/local/usr.sbin.unbound contains
// the minimal read-only rules for outDir.
func CheckUnboundAppArmor(outDir string, runner Runner) AppArmorCheckResult {
	if runner == nil {
		runner = ExecRunner{}
	}
	cleanOut, _, _, err := escapeAppArmorPrefix(outDir)
	if err != nil {
		return AppArmorCheckResult{
			LocalPath: DefaultUnboundAppArmorLocalPath,
			OutDir:    outDir,
			OK:        false,
			Error:     err.Error(),
		}
	}
	res := AppArmorCheckResult{
		LocalPath: DefaultUnboundAppArmorLocalPath,
		OutDir:    cleanOut,
		OK:        true,
	}

	if enabledBytes, err := runner.ReadFile(AppArmorEnabledSysPath); err == nil {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(enabledBytes))), "Y") {
			res.Active = true
		}
	}
	if _, err := runner.Stat(DefaultUnboundAppArmorProfile); err == nil {
		res.ProfilePresent = true
	}

	if !res.Active || !res.ProfilePresent {
		return res
	}

	existing := map[string]bool{}
	if localBytes, err := runner.ReadFile(DefaultUnboundAppArmorLocalPath); err == nil {
		for _, line := range strings.Split(string(localBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			existing[trimmed] = true
		}
	}

	rules, _ := UnboundAppArmorRulesSafe(cleanOut)
	for _, rule := range rules {
		if !existing[rule] {
			res.MissingRules = append(res.MissingRules, rule)
		}
	}
	if len(res.MissingRules) > 0 {
		res.OK = false
		res.InstallCommands = []string{
			fmt.Sprintf("trew server apparmor render --out %s >> %s", shellSingleQuote(cleanOut), DefaultUnboundAppArmorLocalPath),
			fmt.Sprintf("apparmor_parser -r %s", DefaultUnboundAppArmorProfile),
		}
	}
	return res
}
