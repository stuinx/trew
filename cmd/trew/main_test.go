package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/sys"
)

func TestBareTrewBehaviorTTYAndNonTTY(t *testing.T) {
	t.Run("non_tty_prints_usage_even_when_config_exists", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		cfg := config.DefaultServerConfig(config.PresetFull)
		cfg.Server.Domain = "bare.trew-test.local"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, sys.AppliedConfigFilename), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		origOut := defaultMenuOutDir
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
			defaultMenuOutDir = origOut
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return false }
		defaultMenuConfigLoc = cfgPath
		defaultMenuOutDir = outDir

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew non-TTY failed: %v", err)
		}
		if !strings.Contains(stdout.String(), "Usage: trew <command>") || !strings.Contains(stdout.String(), "setup") {
			t.Fatalf("expected usage with setup command, got:\n%s", stdout.String())
		}
	})

	t.Run("tty_with_applied_config_opens_menu", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		cfg := config.DefaultServerConfig(config.PresetFull)
		cfg.Server.Domain = "bare-tty.trew-test.local"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, sys.AppliedConfigFilename), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		origOut := defaultMenuOutDir
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
			defaultMenuOutDir = origOut
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return true }
		defaultMenuConfigLoc = cfgPath
		defaultMenuOutDir = outDir

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader("0\n"), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew TTY with applied config failed: %v", err)
		}
		if strings.Contains(stdout.String(), "Usage: trew <command>") {
			t.Fatalf("expected interactive menu instead of CLI usage, got:\n%s", stdout.String())
		}
	})

	t.Run("tty_with_unapplied_config_does_not_open_menu", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		outDir := filepath.Join(tmp, "runtime")
		cfg := config.DefaultServerConfig(config.PresetFull)
		cfg.Server.Domain = "unapplied.trew-test.local"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		origOut := defaultMenuOutDir
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
			defaultMenuOutDir = origOut
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return true }
		defaultMenuConfigLoc = cfgPath
		defaultMenuOutDir = outDir

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew TTY with unapplied config failed: %v", err)
		}
		out := stdout.String()
		if !strings.Contains(out, "尚未完成应用") || !strings.Contains(out, "Usage: trew <command>") {
			t.Fatalf("expected unapplied warning + CLI usage instead of opening menu, got:\n%s", out)
		}
	})

	t.Run("tty_without_config_prints_usage", func(t *testing.T) {
		tmp := t.TempDir()
		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		origOut := defaultMenuOutDir
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
			defaultMenuOutDir = origOut
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return true }
		defaultMenuConfigLoc = filepath.Join(tmp, "missing-config.json")
		defaultMenuOutDir = filepath.Join(tmp, "missing-runtime")

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew TTY without config failed: %v", err)
		}
		if !strings.Contains(stdout.String(), "Usage: trew <command>") {
			t.Fatalf("expected CLI usage when no config exists, got:\n%s", stdout.String())
		}
	})

	t.Run("setup_subcommand_cancels_cleanly_on_eof", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		var stdout, stderr bytes.Buffer
		if err := run([]string{"setup", "--config", cfgPath, "--out", filepath.Join(tmp, "rt")}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("trew setup EOF failed: %v", err)
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("expected no config written on EOF, stat err=%v", err)
		}
	})
}
