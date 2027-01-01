package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func repoInstallScriptPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "packaging", "install.sh")
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatalf("abs install.sh: %v", err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("install.sh not found at %s: %v", abs, err)
	}
	return abs
}

type fakeReleaseOpts struct {
	includeInstallSH bool
	corruptInstallSH bool
	installSHPath    string
	trewCallLog      string
	stageCheckDir    string
}

func buildFakeOfflineRelease(t *testing.T, opts fakeReleaseOpts) string {
	t.Helper()
	dir := t.TempDir()

	trewScript := "#!/bin/sh\n" +
		"if [ -n \"${TREW_TEST_CALL_LOG:-}\" ]; then printf '%s\\n' \"$*\" >> \"$TREW_TEST_CALL_LOG\"; fi\n" +
		"if [ \"${1:-}\" = \"setup\" ] && [ -n \"${TREW_TEST_TMPDIR:-}\" ]; then\n" +
		"  leftover=$(find \"$TREW_TEST_TMPDIR\" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')\n" +
		"  printf 'STAGE_LEFTOVER=%s\\n' \"$leftover\"\n" +
		"fi\n" +
		"if [ \"${1:-}\" = \"version\" ]; then echo 'trew test-v0.0.0'; fi\n" +
		"exit 0\n"
	trewPath := filepath.Join(dir, "trew-linux-amd64")
	if err := os.WriteFile(trewPath, []byte(trewScript), 0o755); err != nil {
		t.Fatal(err)
	}

	writeZip := func(zipName, innerName, body string) string {
		zp := filepath.Join(dir, zipName)
		f, err := os.Create(zp)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, err := zw.Create(innerName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return zp
	}

	xrayZip := writeZip("Xray-linux-64.zip", "xray", "#!/bin/sh\necho 'Xray test-26.12.22'\n")
	mosdnsZip := writeZip("mosdns-linux-amd64.zip", "mosdns", "#!/bin/sh\necho 'mosdns test-v5.3.4'\n")

	sumLine := func(path, name string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(b)
		return fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), name)
	}

	var manifest strings.Builder
	manifest.WriteString(sumLine(trewPath, "trew-linux-amd64"))
	manifest.WriteString(sumLine(xrayZip, "Xray-linux-64.zip"))
	manifest.WriteString(sumLine(mosdnsZip, "mosdns-linux-amd64.zip"))

	if opts.includeInstallSH {
		src, err := os.ReadFile(opts.installSHPath)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, "install.sh")
		if err := os.WriteFile(dst, src, 0o755); err != nil {
			t.Fatal(err)
		}
		if opts.corruptInstallSH {
			manifest.WriteString(strings.Repeat("0", 64) + "  install.sh\n")
		} else {
			manifest.WriteString(sumLine(dst, "install.sh"))
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(manifest.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func setupInstallTestEnv(t *testing.T) (binDir, stateDir, tmpStageRoot string, env []string) {
	t.Helper()
	root := t.TempDir()
	binDir = filepath.Join(root, "bin")
	stateDir = filepath.Join(root, "state")
	stubBin := filepath.Join(root, "stub-bin")
	tmpStageRoot = filepath.Join(root, "tmp")
	for _, d := range []string{binDir, stateDir, stubBin, tmpStageRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	osRelease := filepath.Join(root, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubBin, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	env = append(os.Environ(),
		"PATH="+stubBin+":"+os.Getenv("PATH"),
		"TMPDIR="+tmpStageRoot,
		"TREW_BIN_DIR="+binDir,
		"TREW_STATE_DIR="+stateDir,
		"TREW_OS_RELEASE="+osRelease,
		"TREW_SKIP_PKG=1",
		"TREW_ALLOW_NONROOT=1",
		"TREW_ARCH_OVERRIDE=x86_64",
	)
	return binDir, stateDir, tmpStageRoot, env
}

func TestInstallScriptVerificationAndSetupBehavior(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell installer test skipped on Windows")
	}
	for _, req := range []string{"sh", "bash", "unzip", "sha256sum"} {
		if _, err := exec.LookPath(req); err != nil {
			t.Skipf("required tool %q not available: %v", req, err)
		}
	}
	scriptPath := repoInstallScriptPath(t)

	t.Run("regular_file_offline_without_install_sh_manifest_succeeds", func(t *testing.T) {
		offlineDir := buildFakeOfflineRelease(t, fakeReleaseOpts{includeInstallSH: false})
		binDir, stateDir, tmpStageRoot, env := setupInstallTestEnv(t)

		cmd := exec.Command("sh", scriptPath, "--offline-dir", offlineDir)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("regular-file offline install failed: %v\noutput:\n%s", err, string(out))
		}
		for _, name := range []string{"trew", "xray", "mosdns"} {
			if _, err := os.Stat(filepath.Join(binDir, name)); err != nil {
				t.Fatalf("expected installed binary %s: %v", name, err)
			}
		}
		if _, err := os.Stat(filepath.Join(stateDir, "install.sh")); err != nil {
			t.Fatalf("expected state/install.sh: %v", err)
		}
		entries, err := os.ReadDir(tmpStageRoot)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected empty staging tmpdir after exit, got %d entries (err=%v)", len(entries), err)
		}
	})

	t.Run("process_substitution_missing_install_sh_manifest_does_not_clobber_binaries", func(t *testing.T) {
		offlineDir := buildFakeOfflineRelease(t, fakeReleaseOpts{includeInstallSH: false})
		binDir, stateDir, tmpStageRoot, env := setupInstallTestEnv(t)

		sentinels := map[string]string{
			"trew":   "OLD-TREW-SENTINEL\n",
			"xray":   "OLD-XRAY-SENTINEL\n",
			"mosdns": "OLD-MOSDNS-SENTINEL\n",
		}
		for name, body := range sentinels {
			if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		cmd := exec.Command("bash", "-c", `bash <(cat "$1") --offline-dir "$2"`, "_", scriptPath, offlineDir)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected process-substitution install without install.sh in SHA256SUMS to fail, output:\n%s", string(out))
		}
		for name, want := range sentinels {
			got, rerr := os.ReadFile(filepath.Join(binDir, name))
			if rerr != nil || string(got) != want {
				t.Fatalf("binary %s was clobbered on pre-install failure: got=%q want=%q err=%v", name, string(got), want, rerr)
			}
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "install.sh")); !os.IsNotExist(statErr) {
			t.Fatalf("state/install.sh must not exist after failed verification, statErr=%v", statErr)
		}
		entries, err := os.ReadDir(tmpStageRoot)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected empty staging tmpdir after failure, got %d entries (err=%v)", len(entries), err)
		}
	})

	t.Run("process_substitution_corrupted_install_sh_checksum_does_not_clobber_binaries", func(t *testing.T) {
		offlineDir := buildFakeOfflineRelease(t, fakeReleaseOpts{
			includeInstallSH: true,
			corruptInstallSH: true,
			installSHPath:    scriptPath,
		})
		binDir, _, _, env := setupInstallTestEnv(t)

		const wantTrew = "KEEP-EXISTING-TREW\n"
		if err := os.WriteFile(filepath.Join(binDir, "trew"), []byte(wantTrew), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("bash", "-c", `bash <(cat "$1") --offline-dir "$2"`, "_", scriptPath, offlineDir)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected corrupted install.sh checksum to fail, output:\n%s", string(out))
		}
		got, rerr := os.ReadFile(filepath.Join(binDir, "trew"))
		if rerr != nil || string(got) != wantTrew {
			t.Fatalf("existing trew binary was overwritten on checksum failure: got=%q err=%v", string(got), rerr)
		}
	})

	t.Run("process_substitution_valid_manifest_offline_dir_setup_non_tty", func(t *testing.T) {
		offlineDir := buildFakeOfflineRelease(t, fakeReleaseOpts{
			includeInstallSH: true,
			installSHPath:    scriptPath,
		})
		binDir, stateDir, tmpStageRoot, env := setupInstallTestEnv(t)
		callLog := filepath.Join(t.TempDir(), "trew-calls.log")
		env = append(env, "TREW_TEST_CALL_LOG="+callLog)

		cmd := exec.Command("bash", "-c", `bash <(cat "$1") --offline-dir "$2" --setup`, "_", scriptPath, offlineDir)
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("process-substitution --offline-dir --setup non-TTY failed: %v\noutput:\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "no interactive terminal is available") {
			t.Fatalf("expected non-interactive terminal notice, got:\n%s", string(out))
		}
		if _, err := os.Stat(filepath.Join(binDir, "trew")); err != nil {
			t.Fatalf("expected installed trew: %v", err)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "install.sh")); err != nil {
			t.Fatalf("expected verified state/install.sh: %v", err)
		}
		calls, err := os.ReadFile(callLog)
		if err != nil {
			t.Fatalf("read call log: %v", err)
		}
		if strings.TrimSpace(string(calls)) != "version" {
			t.Fatalf("expected only 'version' call in non-TTY mode, got:\n%s", string(calls))
		}
		entries, err := os.ReadDir(tmpStageRoot)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected empty staging tmpdir after exit, got %d entries (err=%v)", len(entries), err)
		}
	})

	for _, tc := range []struct {
		flag string
		want string
	}{
		{"--setup", "setup"},
		{"-s", "setup"},
		{"-c", "setup --role client"},
	} {
		t.Run("offline_setup_on_tty_"+tc.flag, func(t *testing.T) {
			if _, err := exec.LookPath("script"); err != nil {
				t.Skip("script(1) not available for PTY test")
			}
			offlineDir := buildFakeOfflineRelease(t, fakeReleaseOpts{
				includeInstallSH: true,
				installSHPath:    scriptPath,
			})
			_, _, tmpStageRoot, env := setupInstallTestEnv(t)
			callLog := filepath.Join(t.TempDir(), "trew-pty-calls.log")
			env = append(env,
				"TREW_TEST_CALL_LOG="+callLog,
				"TREW_TEST_TMPDIR="+tmpStageRoot,
			)

			var cmd *exec.Cmd
			if runtime.GOOS == "darwin" {
				cmd = exec.Command("script", "-q", "/dev/null", "sh", scriptPath, "--offline-dir", offlineDir, tc.flag)
			} else {
				cmd = exec.Command("script", "-qec", fmt.Sprintf("sh %q --offline-dir %q %s", scriptPath, offlineDir, tc.flag), "/dev/null")
			}
			cmd.Env = env
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				t.Fatalf("PTY --offline-dir --setup failed: %v\noutput:\n%s", err, out.String())
			}
			if !strings.Contains(out.String(), "STAGE_LEFTOVER=0") {
				t.Fatalf("expected staging dir cleaned BEFORE launching trew setup, output:\n%s", out.String())
			}
			callsBytes, err := os.ReadFile(callLog)
			if err != nil {
				t.Fatalf("read PTY call log: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(callsBytes)), "\n")
			if len(lines) != 2 || lines[0] != "version" || lines[1] != tc.want {
				t.Fatalf("expected trew invocations [version, %s], got %v", tc.want, lines)
			}
		})
	}
	t.Run("reject_conflicting_roles", func(t *testing.T) {
		cmd := exec.Command("sh", scriptPath, "-s", "-c")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Choose either -s or -c") {
			t.Fatalf("expected rejection for conflicting roles, got %v: %s", err, out)
		}
	})
}
