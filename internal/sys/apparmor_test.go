package sys

import (
	"strings"
	"testing"
)

func TestRenderUnboundAppArmorLocalDefaultAndCustomOutDir(t *testing.T) {
	def := RenderUnboundAppArmorLocal("")
	for _, want := range []string{
		"/var/lib/trew/current/unbound/unbound.conf r,",
		"/var/lib/trew/releases/*/unbound/unbound.conf r,",
		"apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound",
	} {
		if !strings.Contains(def, want) {
			t.Fatalf("default AppArmor local snippet missing %q:\n%s", want, def)
		}
	}

	// Ensure minimal privilege: no write/exec/recursive wildcard or disable directives.
	for _, forbidden := range []string{" w,", " rw,", " ix,", "/**", "aa-disable", "complain"} {
		if strings.Contains(def, forbidden) {
			t.Fatalf("AppArmor snippet must not contain over-broad or disable token %q:\n%s", forbidden, def)
		}
	}

	custom := RenderUnboundAppArmorLocal("/srv/custom-trew/")
	for _, want := range []string{
		"/srv/custom-trew/current/unbound/unbound.conf r,",
		"/srv/custom-trew/releases/*/unbound/unbound.conf r,",
	} {
		if !strings.Contains(custom, want) {
			t.Fatalf("custom outDir AppArmor snippet missing %q:\n%s", want, custom)
		}
	}
}

func TestCheckUnboundAppArmor(t *testing.T) {
	t.Run("inactive_apparmor_is_ok", func(t *testing.T) {
		mr := newSystemdMockRunner()
		res := CheckUnboundAppArmor("", mr)
		if res.Active || !res.OK || len(res.MissingRules) != 0 {
			t.Fatalf("expected OK when AppArmor inactive, got %+v", res)
		}
	})

	t.Run("active_and_missing_local_rules_fails_with_guidance", func(t *testing.T) {
		mr := newSystemdMockRunner()
		mr.files[AppArmorEnabledSysPath] = "Y\n"
		mr.stats[DefaultUnboundAppArmorProfile] = true
		mr.files[DefaultUnboundAppArmorLocalPath] = "# Site-specific additions\n"

		res := CheckUnboundAppArmor("/var/lib/trew", mr)
		if !res.Active || !res.ProfilePresent || res.OK {
			t.Fatalf("expected Active=true ProfilePresent=true OK=false, got %+v", res)
		}
		if len(res.MissingRules) != 2 {
			t.Fatalf("expected 2 missing rules, got %+v", res.MissingRules)
		}
		if len(res.InstallCommands) != 2 || !strings.Contains(res.InstallCommands[1], "apparmor_parser -r") {
			t.Fatalf("expected install/reload guidance, got %+v", res.InstallCommands)
		}
	})

	t.Run("active_and_custom_outdir_rules_present_is_ok", func(t *testing.T) {
		mr := newSystemdMockRunner()
		mr.files[AppArmorEnabledSysPath] = "Y\n"
		mr.stats[DefaultUnboundAppArmorProfile] = true
		mr.files[DefaultUnboundAppArmorLocalPath] = RenderUnboundAppArmorLocal("/tmp/trew-verify/var")

		res := CheckUnboundAppArmor("/tmp/trew-verify/var", mr)
		if !res.Active || !res.ProfilePresent || !res.OK || len(res.MissingRules) != 0 {
			t.Fatalf("expected OK when custom outDir rules exist, got %+v", res)
		}
	})

	t.Run("active_with_default_rules_only_fails_for_custom_outdir", func(t *testing.T) {
		mr := newSystemdMockRunner()
		mr.files[AppArmorEnabledSysPath] = "Y\n"
		mr.stats[DefaultUnboundAppArmorProfile] = true
		mr.files[DefaultUnboundAppArmorLocalPath] = RenderUnboundAppArmorLocal("/var/lib/trew")

		res := CheckUnboundAppArmor("/opt/trew-alt", mr)
		if res.OK || len(res.MissingRules) != 2 {
			t.Fatalf("expected failure when only /var/lib/trew rules are present for custom outDir, got %+v", res)
		}
	})
}
