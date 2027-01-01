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
			Apply:  func(string, string, sys.Runner) error { return nil },
			Status: func(string, string, sys.Runner) (*StatusReport, error) { return &StatusReport{}, nil },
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
		if err == nil || !strings.Contains(err.Error(), "应用配置并启动服务失败") {
			t.Fatalf("expected clear Chinese Apply error, got %v", err)
		}
		if !gotRenewOpts.Force || !gotRenewOpts.NoReload || gotRenewOpts.HTTP01ListenAddr != ":80" || gotRenewOpts.ConfigPath != cfgPath {
			t.Fatalf("unexpected RenewCertOptions passed by setup: %+v", gotRenewOpts)
		}
	})
}
