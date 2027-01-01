package core

import (
	"bytes"
	"context"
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

func testServerSetupConfig(t *testing.T, dir string) (string, string, *config.Config) {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.json")
	outDir := filepath.Join(dir, "runtime")
	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = "orig.trew-test.local"
	cfg.Server.ListenPort = 443
	cfg.Server.PublicPort = 443
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	return cfgPath, outDir, cfg
}

func TestServerSetupExistingConfigReinstallBackupAndCancel(t *testing.T) {
	t.Run("enter_keeps_existing_config", func(t *testing.T) {
		cfgPath, outDir, _ := testServerSetupConfig(t, t.TempDir())
		origBytes, _ := os.ReadFile(cfgPath)

		menuCalled := false
		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader("\n"), &stdout, &stderr, SetupDeps{
			RunMenu: func([]string, io.Reader, io.Writer, io.Writer) error {
				menuCalled = true
				return nil
			},
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run when keeping existing config")
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !menuCalled {
			t.Fatal("expected menu to open when pressing Enter")
		}
		afterBytes, _ := os.ReadFile(cfgPath)
		if !bytes.Equal(origBytes, afterBytes) {
			t.Fatal("config.json changed unexpectedly")
		}
		if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
			t.Fatal(".bak must not be created when keeping existing config")
		}
	})

	t.Run("choice_2_cancel_keeps_original_and_no_bak", func(t *testing.T) {
		cfgPath, outDir, _ := testServerSetupConfig(t, t.TempDir())
		origBytes, _ := os.ReadFile(cfgPath)

		input := strings.Join([]string{
			"2",
			"new.trew-test.local:8443",
			"8443",
			"3",
			"n",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			Apply: func(string, string, sys.Runner) error {
				t.Fatal("Apply must not run on cancelled reinstall")
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		afterBytes, _ := os.ReadFile(cfgPath)
		if !bytes.Equal(origBytes, afterBytes) {
			t.Fatal("original config.json was altered on cancelled reinstall")
		}
		if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
			t.Fatal(".bak must not be created on cancelled reinstall")
		}
	})

	t.Run("choice_2_confirm_backs_up_0600_and_applies", func(t *testing.T) {
		cfgPath, outDir, _ := testServerSetupConfig(t, t.TempDir())
		origBytes, _ := os.ReadFile(cfgPath)

		input := strings.Join([]string{
			"2",
			"reinstalled.trew-test.local:9443",
			"443",
			"3",
			"y",
		}, "\n") + "\n"

		applyCalls := 0
		var stdout, stderr bytes.Buffer
		err := runSetupWithDeps(cfgPath, outDir, strings.NewReader(input), &stdout, &stderr, SetupDeps{
			IsInteractive: func(io.Reader, io.Writer) bool { return false },
			SelfSignedCert: func(string, string, []string, time.Time) (cert.Status, error) {
				return cert.Status{Present: true}, nil
			},
			Apply: func(string, string, sys.Runner) error {
				applyCalls++
				return nil
			},
			Status: func(string, string, sys.Runner) (*StatusReport, error) {
				return &StatusReport{Role: config.RoleServer}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if applyCalls != 1 {
			t.Fatalf("expected 1 Apply call, got %d", applyCalls)
		}
		bakPath := cfgPath + ".bak"
		bakInfo, err := os.Stat(bakPath)
		if err != nil {
			t.Fatalf("expected backup file %s: %v", bakPath, err)
		}
		if bakInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected backup mode 0600, got %o", bakInfo.Mode().Perm())
		}
		bakBytes, _ := os.ReadFile(bakPath)
		if !bytes.Equal(origBytes, bakBytes) {
			t.Fatal("backup content does not match original config.json")
		}
		updated, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if updated.Server.Domain != "reinstalled.trew-test.local" || updated.Server.ListenPort != 9443 || updated.Server.PublicPort != 443 || !updated.Server.NATMode {
			t.Fatalf("unexpected reinstalled server config: %+v", updated.Server)
		}
	})
}

func TestDeGWDFullServerMenuAndStatusHeader(t *testing.T) {
	cfgPath, outDir, _ := testServerSetupConfig(t, t.TempDir())
	applyCalls := 0
	selfSignedCalls := 0
	autoUpdateOn := false

	deps := menuDeps{
		Apply: func(string, string, sys.Runner) error {
			applyCalls++
			return nil
		},
		Status: func(string, string, sys.Runner) (*StatusReport, error) {
			return &StatusReport{
				Role: config.RoleServer,
				Services: map[string]string{
					sys.ServiceNginx:   "active",
					sys.ServiceXray:    "active",
					sys.ServiceRproxyS: "inactive",
					sys.ServiceDoH:     "not-found",
					sys.ServiceUnbound: "failed",
				},
			}, nil
		},
		SelfSignedCert: func(string, string, []string, time.Time) (cert.Status, error) {
			selfSignedCalls++
			return cert.Status{Present: true}, nil
		},
		AutoUpdateEnabled: func() bool { return autoUpdateOn },
		ToggleAutoUpdate: func(enable bool, stdout, _ io.Writer) error {
			autoUpdateOn = enable
			return nil
		},
		OSVersion:     func() string { return "Debian GNU/Linux 13 (trixie)" },
		KernelVersion: func() string { return "6.12.0-test" },
	}

	const customUUID = "11111111-2222-4333-8444-555555555555"
	const updatedUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	input := strings.Join([]string{
		// 1: reinstall via domain:port, auto-prints node info (11)
		"1", "reinst.trew-test.local:10443", "10443", "3", "y",
		// 2 -> 1: add XHTTP node (protocol 1) with custom ID, UUID, Path (no leading /), independent port, Enter saves & applies & prints
		"2", "1", "1", "custom_xhttp", customUUID, "legacy-path", "2", "18443", "28443", "",
		// 4: quick edit main node UUID/Path -> Enter applies & prints
		"4", "main", updatedUUID, "main-path", "",
		// 11: direct print node info & share links WITHOUT confirmation
		"11",
		// 3 -> 4: update domain:port -> Enter applies
		"3", "4", "edge.trew-test.local:9443", "443", "",
		// 3 -> 5: regenerate self-signed cert -> y -> Enter applies
		"3", "5", "y", "",
		// 44 -> 1: add L4 relay -> Enter applies
		"44", "1", "203.0.113.10:443", "30443", "1", "1", "",
		// 44 -> 2: delete L4 relay -> Enter applies
		"44", "2", "relay_1", "",
		// 44 -> 3: configure & enable RproxyS tunnel -> Enter applies
		"44", "3", "24443", "", "", "",
		// 44 -> 4: add RproxyS mapping -> Enter applies
		"44", "4", "28080", "192.168.1.10", "8080", "3", "",
		// 44 -> 5: delete RproxyS mapping -> Enter applies
		"44", "5", "28080", "",
		// 44 -> 6: disable RproxyS -> Enter applies
		"44", "6", "",
		// 00 -> y: enable auto-update
		"00", "y",
		// 2 -> 3: toggle custom_xhttp -> Enter applies
		"2", "3", "custom_xhttp", "",
		// 2 -> 4: delete custom_xhttp -> y -> Enter applies
		"2", "4", "custom_xhttp", "y", "",
		// 0: exit
		"0",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := runMenuWithDeps([]string{"--config", cfgPath, "--out", outDir, "--no-color"}, strings.NewReader(input), &stdout, &stderr, deps)
	if err != nil {
		t.Fatalf("de_GWD server menu flow failed: %v\noutput:\n%s", err, stdout.String())
	}

	outStr := stdout.String()
	if strings.Contains(outStr, "\x1b[") {
		t.Fatalf("--no-color output must not contain ANSI escapes:\n%s", outStr)
	}
	for _, want := range []string{
		serverMenuBanner,
		"[ ✓ ]",
		"[ - ]",
		"[ ✕ ]",
		"trew-rproxys     [ - ]",
		"AutoUpdate",
		"Debian GNU/Linux 13 (trixie)",
		"6.12.0-test",
		"1. 安装 / 重装 trew",
		"11. 打印节点信息与分享链接",
		"44. 端口转发 / RproxyS 设置",
		"/legacy-path",
		"/main-path",
		"vless://",
		"已更新节点 \"main\"。",
		"已保存端口转发 \"relay_1\"（:30443 -> 203.0.113.10:443）。",
		"已删除端口转发 \"relay_1\"。",
		"已配置并启用 RproxyS 隧道（端口 24443，TLS true）。",
		"已新增 RproxyS 端口映射 :28080 -> 192.168.1.10:8080 (tcp,udp)。",
		"已删除外部端口 28080 的 RproxyS 映射。",
		"已停用 RproxyS。",
		"已重新生成自签证书。",
		"已切换为：停用。",
		"已删除节点 \"custom_xhttp\"。",
	} {
		if !strings.Contains(outStr, want) {
			t.Errorf("expected output to contain %q\nfull output:\n%s", want, outStr)
		}
	}
	if strings.Contains(outStr, "BEGIN PRIVATE KEY") {
		t.Fatal("menu output leaked private key material")
	}
	if !autoUpdateOn {
		t.Fatal("expected auto-update toggle to enable autoUpdateOn")
	}
	if selfSignedCalls != 2 {
		t.Fatalf("expected 2 self-signed calls (reinstall + regenerate), got %d", selfSignedCalls)
	}
	if applyCalls != 13 {
		t.Fatalf("expected 13 Apply calls, got %d", applyCalls)
	}
}

func TestServerL4RelayAndRproxySPersistence(t *testing.T) {
	cfgPath, _, _ := testServerSetupConfig(t, t.TempDir())

	relay, err := AddServerL4Relay(cfgPath, config.L4Relay{
		Enabled:    true,
		Engine:     "nftables",
		Network:    "tcp,udp",
		ListenPort: 30443,
		TargetHost: "203.0.113.10",
		TargetPort: 443,
	})
	if err != nil {
		t.Fatalf("AddServerL4Relay failed: %v", err)
	}
	if relay.ID == "" {
		t.Fatal("expected generated relay ID")
	}
	if err := DeleteServerL4Relay(cfgPath, relay.ID); err != nil {
		t.Fatalf("DeleteServerL4Relay failed: %v", err)
	}

	rp, err := ConfigureServerRproxyS(cfgPath, 24443, "", true, true)
	if err != nil {
		t.Fatalf("ConfigureServerRproxyS failed: %v", err)
	}
	if !rp.Enabled || rp.TunnelPort != 24443 || !rp.TLS || rp.UUID == "" {
		t.Fatalf("unexpected RproxyS config: %+v", rp)
	}

	m := config.PortMapping{Protocol: "tcp,udp", ExtPort: 28080, IntIP: "192.168.1.10", IntPort: 8080}
	if err := AddServerRproxySMapping(cfgPath, m); err != nil {
		t.Fatalf("AddServerRproxySMapping failed: %v", err)
	}
	if err := AddServerRproxySMapping(cfgPath, m); err == nil {
		t.Fatal("expected duplicate ExtPort error")
	}
	if err := DeleteServerRproxySMapping(cfgPath, 28080); err != nil {
		t.Fatalf("DeleteServerRproxySMapping failed: %v", err)
	}
}

func TestDeGWDFullClientMenu(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	outDir := filepath.Join(dir, "runtime")
	nodes := filepath.Join(dir, "nodes.txt")
	if err := os.WriteFile(nodes, []byte("socks5://user:synthetic-pw@192.0.2.1:1080#n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultClientConfig()
	cfg.Client.LANIface = "eth0"
	cfg.Client.LANCIDR = "192.168.10.0/24"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	syncCalls := 0
	applyCalls := 0
	const newWebPW = "super-secret-test-password-1234"
	deps := menuDeps{
		Apply: func(string, string, sys.Runner) error {
			applyCalls++
			return nil
		},
		Status: func(string, string, sys.Runner) (*StatusReport, error) {
			return &StatusReport{
				Role: config.RoleClient,
				Services: map[string]string{
					sys.ServiceMosdns: "active",
					sys.ServiceXray:   "active",
				},
			}, nil
		},
		SyncClientRules: func(context.Context, string, string, string) (any, error) {
			syncCalls++
			return nil, nil
		},
		AutoUpdateEnabled: func() bool { return false },
		OSVersion:         func() string { return "Debian GNU/Linux 13" },
		KernelVersion:     func() string { return "6.12.0" },
	}

	input := strings.Join([]string{
		// 1: reinstall client config (cancel with n so original stays intact)
		"1", "eth1", "10.0.0.0/24", "", "n",
		// 2 -> 1: batch import nodes
		"2", "1", nodes,
		// 3: sync rules
		"3",
		// 5: apply & takeover -> n
		"5", "n",
		// 8: change web port -> 8443 -> Enter applies
		"8", "8443", "",
		// 9: change web password -> Enter applies
		"9", newWebPW, "",
		// 0: exit
		"0",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := runMenuWithDeps([]string{"--config", cfgPath, "--out", outDir, "--no-color"}, strings.NewReader(input), &stdout, &stderr, deps); err != nil {
		t.Fatalf("de_GWD client menu flow failed: %v\noutput:\n%s", err, stdout.String())
	}

	outStr := stdout.String()
	if strings.Contains(outStr, "\x1b[") {
		t.Fatalf("--no-color client output must not contain ANSI escapes:\n%s", outStr)
	}
	if strings.Contains(outStr, newWebPW) {
		t.Fatal("client menu echoed plaintext web password")
	}
	for _, want := range []string{
		clientMenuBanner,
		"[ ✓ ]",
		"AutoUpdate",
		"8. 修改 Web 面板端口",
		"9. 修改 Web 面板密码",
		"分流规则已同步。",
		"已更新 Web 面板端口为 8443。",
		"不回显明文",
	} {
		if !strings.Contains(outStr, want) {
			t.Errorf("expected client output to contain %q\nfull output:\n%s", want, outStr)
		}
	}
	if syncCalls != 1 {
		t.Fatalf("expected 1 rule sync call, got %d", syncCalls)
	}
	if applyCalls != 2 {
		t.Fatalf("expected 2 Apply calls (web port + web password), got %d", applyCalls)
	}
	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Client.Web.Port != 8443 {
		t.Fatalf("expected web port 8443, got %d", updated.Client.Web.Port)
	}
	pwPath := filepath.Join(dir, "web-password")
	pwInfo, err := os.Stat(pwPath)
	if err != nil {
		t.Fatalf("expected web-password file: %v", err)
	}
	if pwInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected web-password mode 0600, got %o", pwInfo.Mode().Perm())
	}
	pwRaw, _ := os.ReadFile(pwPath)
	if strings.TrimSpace(string(pwRaw)) != newWebPW {
		t.Fatal("web-password file content mismatch")
	}
}
