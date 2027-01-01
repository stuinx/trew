package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinx/trew/internal/config"
)

func TestBareTrewBehaviorTTYAndNonTTY(t *testing.T) {
	t.Run("non_tty_prints_usage_even_when_config_exists", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		cfg := config.DefaultServerConfig(config.PresetFull)
		cfg.Server.Domain = "bare.trew-test.local"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return false }
		defaultMenuConfigLoc = cfgPath

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew non-TTY failed: %v", err)
		}
		if !strings.Contains(stdout.String(), "Usage: trew <command>") || !strings.Contains(stdout.String(), "setup") {
			t.Fatalf("expected usage with setup command, got:\n%s", stdout.String())
		}
	})

	t.Run("tty_with_existing_config_opens_menu", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.json")
		cfg := config.DefaultServerConfig(config.PresetFull)
		cfg.Server.Domain = "bare-tty.trew-test.local"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return true }
		defaultMenuConfigLoc = cfgPath

		var stdout, stderr bytes.Buffer
		if err := run(nil, strings.NewReader("0\n"), &stdout, &stderr); err != nil {
			t.Fatalf("bare trew TTY with existing config failed: %v", err)
		}
		if strings.Contains(stdout.String(), "Usage: trew <command>") {
			t.Fatalf("expected interactive menu instead of CLI usage, got:\n%s", stdout.String())
		}
	})

	t.Run("tty_without_config_prints_usage", func(t *testing.T) {
		tmp := t.TempDir()
		origTTY := isInteractiveTermFn
		origCfg := defaultMenuConfigLoc
		t.Cleanup(func() {
			isInteractiveTermFn = origTTY
			defaultMenuConfigLoc = origCfg
		})
		isInteractiveTermFn = func(io.Reader, io.Writer) bool { return true }
		defaultMenuConfigLoc = filepath.Join(tmp, "missing-config.json")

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
