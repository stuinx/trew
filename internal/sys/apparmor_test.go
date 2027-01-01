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

func TestAppArmorCustomOutDirSpacesGlobsAndValidation(t *testing.T) {
	t.Run("spaces_are_quoted_and_check_passes", func(t *testing.T) {
		outDir := "/opt/my trew/var"
		snippet, err := RenderUnboundAppArmorLocalSafe(outDir)
		if err != nil {
			t.Fatalf("RenderUnboundAppArmorLocalSafe: %v", err)
		}
		for _, want := range []string{
			`"/opt/my trew/var/current/unbound/unbound.conf" r,`,
			`"/opt/my trew/var/releases/*/unbound/unbound.conf" r,`,
		} {
			if !strings.Contains(snippet, want) {
				t.Fatalf("expected quoted rule %s in:\n%s", want, snippet)
			}
		}

		mr := newSystemdMockRunner()
		mr.files[AppArmorEnabledSysPath] = "Y\n"
		mr.stats[DefaultUnboundAppArmorProfile] = true
		mr.files[DefaultUnboundAppArmorLocalPath] = "# empty\n"
		missingRes := CheckUnboundAppArmor(outDir, mr)
		if missingRes.OK || len(missingRes.InstallCommands) == 0 || !strings.Contains(missingRes.InstallCommands[0], "'/opt/my trew/var'") {
			t.Fatalf("expected shell-quoted install command for space path, got %+v", missingRes)
		}

		mr.files[DefaultUnboundAppArmorLocalPath] = snippet
		okRes := CheckUnboundAppArmor(outDir, mr)
		if !okRes.OK || len(okRes.MissingRules) != 0 {
			t.Fatalf("expected CheckUnboundAppArmor OK for quoted space rules, got %+v", okRes)
		}
	})

	t.Run("glob_metacharacters_in_outdir_are_escaped_while_release_wildcard_preserved", func(t *testing.T) {
		outDir := "/srv/trew*[1]?{a,b}"
		rules, err := UnboundAppArmorRulesSafe(outDir)
		if err != nil {
			t.Fatalf("UnboundAppArmorRulesSafe: %v", err)
		}
		want0 := `"/srv/trew\*\[1\]\?\{a,b\}/current/unbound/unbound.conf" r,`
		want1 := `"/srv/trew\*\[1\]\?\{a,b\}/releases/*/unbound/unbound.conf" r,`
		if len(rules) != 2 || rules[0] != want0 || rules[1] != want1 {
			t.Fatalf("unexpected escaped rules:\ngot:  %q\nwant: [%q %q]", rules, want0, want1)
		}
	})

	t.Run("rejects_newline_injection_and_relative_paths", func(t *testing.T) {
		for _, bad := range []string{"/var/lib/trew\n/** rwk,", "relative/trew/dir"} {
			if _, err := RenderUnboundAppArmorLocalSafe(bad); err == nil {
				t.Fatalf("expected error for invalid outDir %q", bad)
			}
			res := CheckUnboundAppArmor(bad, newSystemdMockRunner())
			if res.OK || res.Error == "" {
				t.Fatalf("expected CheckUnboundAppArmor to fail for %q, got %+v", bad, res)
			}
		}
	})
}
