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
	MissingRules    []string `json:"missing_rules,omitempty"`
	InstallCommands []string `json:"install_commands,omitempty"`
}

// UnboundAppArmorRules returns the minimal read-only AppArmor rules needed for
// trew-managed Unbound to read <outDir>/current and <outDir>/releases/*/unbound/unbound.conf.
func UnboundAppArmorRules(outDir string) []string {
	out := filepath.Clean(normalizeOutDir(outDir))
	return []string{
		fmt.Sprintf("%s/current/unbound/unbound.conf r,", out),
		fmt.Sprintf("%s/releases/*/unbound/unbound.conf r,", out),
	}
}

// RenderUnboundAppArmorLocal renders a minimal-privilege read-only AppArmor local override
// snippet for /etc/apparmor.d/local/usr.sbin.unbound. It never disables AppArmor.
func RenderUnboundAppArmorLocal(outDir string) string {
	rules := UnboundAppArmorRules(outDir)
	var b strings.Builder
	b.WriteString("# trew-managed-unbound-apparmor (minimal read-only override; never disable AppArmor)\n")
	b.WriteString("# Append to /etc/apparmor.d/local/usr.sbin.unbound and reload:\n")
	b.WriteString("#   apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound\n")
	for _, r := range rules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	return b.String()
}

// CheckUnboundAppArmor performs a read-only check of whether AppArmor is enforcing the
// usr.sbin.unbound profile and whether /etc/apparmor.d/local/usr.sbin.unbound contains
// the minimal read-only rules for outDir.
func CheckUnboundAppArmor(outDir string, runner Runner) AppArmorCheckResult {
	if runner == nil {
		runner = ExecRunner{}
	}
	out := filepath.Clean(normalizeOutDir(outDir))
	res := AppArmorCheckResult{
		LocalPath: DefaultUnboundAppArmorLocalPath,
		OutDir:    out,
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

	for _, rule := range UnboundAppArmorRules(out) {
		if !existing[rule] {
			res.MissingRules = append(res.MissingRules, rule)
		}
	}
	if len(res.MissingRules) > 0 {
		res.OK = false
		res.InstallCommands = []string{
			fmt.Sprintf("trew server apparmor render --out %s >> %s", out, DefaultUnboundAppArmorLocalPath),
			fmt.Sprintf("apparmor_parser -r %s", DefaultUnboundAppArmorProfile),
		}
	}
	return res
}
