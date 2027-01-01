package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/sys"
)

func TestIsValidSetupDomainStrictASCII(t *testing.T) {
	valid := []string{
		"node.trew-test.local",
		"sub-1.edge.trew-test.local",
		"A.B.TREW",
		"123.trew-test.local",
		strings.Repeat("a", 63) + ".trew-test.local",
	}
	for _, d := range valid {
		if !isValidSetupDomain(d) {
			t.Errorf("expected valid domain %q", d)
		}
	}

	invalid := []string{
		"",
		"localhost",
		".trew-test.local",
		"trew-test.local.",
		"a..b.local",
		"-bad.trew-test.local",
		"bad-.trew-test.local",
		"bad.-label.local",
		"bad.label-.local",
		"bad_underscore.trew-test.local",
		"bad.local;return 200;",
		"bad.local{listen 80;}",
		"bad.local$host",
		"bad.local\"quote",
		"bad.local'quote",
		"bad.local path",
		"192.0.2.1",
		"sub.1234",
		"例え.local",
		strings.Repeat("a", 64) + ".trew-test.local",
	}
	for _, d := range invalid {
		if isValidSetupDomain(d) {
			t.Errorf("expected invalid domain %q to be rejected", d)
		}
	}
}

func TestRunSetupExistingConfigOpensMenuWithoutOverwriting(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")

	orig := config.DefaultServerConfig(config.PresetFull)
	orig.Server.Domain = "existing.trew-test.local"
	if err := config.Save(cfgPath, orig); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	menuCalled := false
	var menuArgs []string
	var stdout, stderr bytes.Buffer
	err = runSetupWithDeps(cfgPath, outDir, strings.NewReader("0\n"), &stdout, &stderr, SetupDeps{
		RunMenu: func(args []string, stdin io.Reader, out, errOut io.Writer) error {
			menuCalled = true
			menuArgs = append([]string(nil), args...)
			return nil
		},
		Apply: func(string, string, sys.Runner) error {
			t.Fatal("Apply must not be called when config already exists")
			return nil
		},
	})
	if err != nil {
		t.Fatalf("runSetupWithDeps existing config: %v", err)
	}
	if !menuCalled {
		t.Fatal("expected existing config to open management menu")
	}
	if strings.Join(menuArgs, " ") != "--config "+cfgPath+" --out "+outDir {
		t.Fatalf("unexpected menu args: %v", menuArgs)
	}
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("existing config.json was modified")
	}
}

func TestRunSetupAtomicNoClobberAndDanglingSymlink(t *testing.T) {
	t.Run("initial_dangling_symlink_rejected_without_clobber", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		missingTarget := filepath.Join(tmp, "missing-target.json")
		if err := os.Symlink(missingTarget, cfgPath); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(""), &stdout, &stderr, SetupDeps{})
		if err == nil || !strings.Contains(err.Error(), "拒绝覆盖") {
			t.Fatalf("expected dangling symlink rejection, got %v", err)
		}
		linkDest, lerr := os.Readlink(cfgPath)
		if lerr != nil || linkDest != missingTarget {
			t.Fatalf("dangling symlink was altered: dest=%q err=%v", linkDest, lerr)
		}
		if _, statErr := os.Stat(missingTarget); !os.IsNotExist(statErr) {
			t.Fatalf("dangling symlink target must not be created, statErr=%v", statErr)
		}
	})

	t.Run("concurrent_regular_file_created_before_write_not_clobbered", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		sentinel := []byte(`{"sentinel":"keep-me"}`)

		input := strings.Join([]string{
			"race.trew-test.local",
			"443",
			"443",
			"3",
			"y",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			BeforeWrite: func(p string) {
				if werr := os.WriteFile(p, sentinel, 0o600); werr != nil {
					t.Fatalf("BeforeWrite regular file: %v", werr)
				}
			},
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run when config write was aborted")
				return nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "防止覆盖") {
			t.Fatalf("expected no-clobber error, got %v", err)
		}
		got, rerr := os.ReadFile(cfgPath)
		if rerr != nil || !bytes.Equal(got, sentinel) {
			t.Fatalf("existing file was clobbered: got=%q err=%v", string(got), rerr)
		}
	})

	t.Run("concurrent_dangling_symlink_created_before_write_not_clobbered", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		missingTarget := filepath.Join(tmp, "nope.json")

		input := strings.Join([]string{
			"symlink-race.trew-test.local",
			"443",
			"443",
			"3",
			"y",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			BeforeWrite: func(p string) {
				if serr := os.Symlink(missingTarget, p); serr != nil {
					t.Fatalf("BeforeWrite symlink: %v", serr)
				}
			},
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run when config write was aborted")
				return nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "防止覆盖") {
			t.Fatalf("expected no-clobber error for symlink race, got %v", err)
		}
		linkDest, lerr := os.Readlink(cfgPath)
		if lerr != nil || linkDest != missingTarget {
			t.Fatalf("symlink was altered: dest=%q err=%v", linkDest, lerr)
		}
		if _, statErr := os.Stat(missingTarget); !os.IsNotExist(statErr) {
			t.Fatalf("dangling symlink target must not be created, statErr=%v", statErr)
		}
	})
}

func TestRunSetupAutoEntersMenuOnTTYAndPreservesBufferedInput(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")

	input := strings.Join([]string{
		"tty-auto.trew-test.local",
		"443",
		"443",
		"3",
		"y",
		"menu-choice-0",
	}, "\n") + "\n"

	var menuCalled bool
	var menuArgs []string
	var menuStdinRemainder string
	var stdout, stderr bytes.Buffer

	err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
		IsInteractive: func(io.Reader, io.Writer) bool { return true },
		Apply:         func(string, string, sys.Runner) error { return nil },
		Status:        func(string, string, sys.Runner) (*StatusReport, error) { return &StatusReport{}, nil },
		RunMenu: func(args []string, stdin io.Reader, out, errOut io.Writer) error {
			menuCalled = true
			menuArgs = append([]string(nil), args...)
			raw, rerr := io.ReadAll(stdin)
			if rerr != nil {
				return rerr
			}
			menuStdinRemainder = strings.TrimSpace(string(raw))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("TTY auto-menu setup failed: %v", err)
	}
	if !menuCalled {
		t.Fatal("expected RunMenu to be called automatically after setup succeeds on TTY")
	}
	if strings.Join(menuArgs, " ") != "--config "+cfgPath+" --out "+outDir {
		t.Fatalf("unexpected menu args: %v", menuArgs)
	}
	if menuStdinRemainder != "menu-choice-0" {
		t.Fatalf("buffered stdin input was lost before RunMenu: got %q, want %q", menuStdinRemainder, "menu-choice-0")
	}
}

func TestRunSetupCancelAndEOFDoesNotWriteConfig(t *testing.T) {
	t.Run("cancel_at_confirmation", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")

		input := strings.Join([]string{
			"cancel.trew-test.local",
			"443",
			"",
			"3",
			"n",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run when cancelled")
				return nil
			},
		})
		if err != nil {
			t.Fatalf("cancelled setup returned error: %v", err)
		}
		if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected no config.json after cancel, stat err=%v", statErr)
		}
		if !strings.Contains(stdout.String(), "已取消安装") {
			t.Fatalf("expected Chinese cancel message, got:\n%s", stdout.String())
		}
	})

	t.Run("immediate_eof", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(""), &stdout, &stderr, SetupDeps{})
		if err != nil {
			t.Fatalf("EOF setup returned error: %v", err)
		}
		if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected no config.json on EOF, stat err=%v", statErr)
		}
	})
}

func TestRunSetupSelfSignedNATFlowAndNoCredentialEcho(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	outDir := filepath.Join(tmp, "runtime")

	input := strings.Join([]string{
		"nat.trew-test.local",
		"8443",
		"443",
		"3",
		"y",
	}, "\n") + "\n"

	var appliedCfgPath, appliedOutDir string
	statusCalled := false
	var stdout, stderr bytes.Buffer

	err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
		IsInteractive: func(io.Reader, io.Writer) bool { return false },
		Apply: func(c, o string, _ sys.Runner) error {
			appliedCfgPath, appliedOutDir = c, o
			return nil
		},
		Status: func(c, o string, _ sys.Runner) (*StatusReport, error) {
			statusCalled = true
			return &StatusReport{
				Role: config.RoleServer,
				Services: map[string]string{
					sys.ServiceNginx:   "active",
					sys.ServiceXray:    "active",
					sys.ServiceDoH:     "active",
					sys.ServiceUnbound: "active",
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("runSetupWithDeps self-signed NAT: %v", err)
	}
	if appliedCfgPath != cfgPath || appliedOutDir != outDir {
		t.Fatalf("Apply called with (%q, %q), want (%q, %q)", appliedCfgPath, appliedOutDir, cfgPath, outDir)
	}
	if !statusCalled {
		t.Fatal("expected Status to be called after Apply")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil || cfg.Server.Preset != config.PresetFull {
		t.Fatalf("unexpected saved role/preset: %+v", cfg)
	}
	if cfg.Server.Domain != "nat.trew-test.local" || cfg.Server.ListenPort != 8443 || cfg.Server.PublicPort != 443 || !cfg.Server.NATMode {
		t.Fatalf("unexpected saved server network config: %+v", cfg.Server)
	}
	if cfg.Server.Cert.Mode != config.CertSelfSigned || cfg.Server.Cert.CertPath == "" || cfg.Server.Cert.KeyPath == "" {
		t.Fatalf("expected installed self-signed cert paths, got %+v", cfg.Server.Cert)
	}

	outStr := stdout.String()
	if !strings.Contains(outStr, "trew menu") || !strings.Contains(outStr, "trew server node export --config "+cfgPath) {
		t.Fatalf("expected menu and explicit export command hint in output:\n%s", outStr)
	}
	for _, ib := range cfg.Server.Inbounds {
		if ib.UUID != "" && strings.Contains(outStr, ib.UUID) {
			t.Fatalf("setup output leaked inbound UUID %s", ib.UUID)
		}
	}
	if strings.Contains(outStr, "BEGIN PRIVATE KEY") || strings.Contains(outStr, "vless:"+"//") || strings.Contains(outStr, "vmess:"+"//") {
		t.Fatalf("setup output leaked credentials or share URI:\n%s", outStr)
	}
}

func TestRunSetupPEMAndHTTP01ModesAndErrors(t *testing.T) {
	t.Run("pem_import", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		pemDir := filepath.Join(tmp, "src-pem")

		cPEM, kPEM, err := cert.GenerateSelfSigned([]string{"pem.trew-test.local"}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.InstallPEM(pemDir, cPEM, kPEM); err != nil {
			t.Fatal(err)
		}
		srcCert := filepath.Join(pemDir, "cert.pem")
		srcKey := filepath.Join(pemDir, "key.pem")

		input := strings.Join([]string{
			"pem.trew-test.local",
			"",
			"",
			"2",
			srcCert,
			srcKey,
			"yes",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err = runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			IsInteractive: func(io.Reader, io.Writer) bool { return false },
			Apply:         func(string, string, sys.Runner) error { return nil },
			Status:        func(string, string, sys.Runner) (*StatusReport, error) { return &StatusReport{}, nil },
		})
		if err != nil {
			t.Fatalf("PEM setup failed: %v", err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Cert.Mode != config.CertPEM || cfg.Server.Cert.CertPath != filepath.Join(outDir, "certs", "cert.pem") {
			t.Fatalf("unexpected PEM cert config: %+v", cfg.Server.Cert)
		}
		if strings.Contains(stdout.String(), "PRIVATE KEY") {
			t.Fatal("PEM setup output leaked private key material")
		}
	})

	t.Run("http01_failure_explains_recovery_steps", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")

		input := strings.Join([]string{
			"acme-fail.trew-test.local",
			"443",
			"443",
			"1",
			"ops@trew-test.local",
			"y",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			RenewCert: func(_ context.Context, _ RenewCertOptions) (RenewCertResult, error) {
				return RenewCertResult{}, errors.New("port 80 unreachable")
			},
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run after HTTP-01 failure")
				return nil
			},
		})
		if err == nil {
			t.Fatal("expected HTTP-01 failure error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "trew server cert renew --yes") || !strings.Contains(msg, "trew apply") || !strings.Contains(msg, "trew menu") {
			t.Fatalf("expected explicit recovery instructions in HTTP-01 error, got: %s", msg)
		}
	})

	t.Run("http01_reuses_acme_and_surfaces_apply_error", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")

		input := strings.Join([]string{
			"acme.trew-test.local",
			"443",
			"443",
			"1",
			"ops@trew-test.local",
			"y",
		}, "\n") + "\n"

		var gotRenewOpts RenewCertOptions
		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			RenewCert: func(_ context.Context, opts RenewCertOptions) (RenewCertResult, error) {
				gotRenewOpts = opts
				return RenewCertResult{Renewed: true}, nil
			},
			Apply: func(string, string, sys.Runner) error {
				return errors.New("nginx -t failed")
			},
		})
		if err == nil || !strings.Contains(err.Error(), "应用配置并启动服务失败") || !strings.Contains(err.Error(), "trew apply") {
			t.Fatalf("expected clear Chinese Apply recovery error, got %v", err)
		}
		if !gotRenewOpts.Force || !gotRenewOpts.NoReload || gotRenewOpts.HTTP01ListenAddr != ":80" || gotRenewOpts.ConfigPath != cfgPath {
			t.Fatalf("unexpected RenewCertOptions passed by setup: %+v", gotRenewOpts)
		}
	})
}
