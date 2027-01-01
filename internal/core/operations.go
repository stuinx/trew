package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"github.com/stuinx/trew/internal/menu"
	"github.com/stuinx/trew/internal/sys"
)

const releaseInstaller = "/usr/local/lib/trew/install.sh"

func RunMenu(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFS("menu", stderr)
	cfg := fs.String("config", DefaultConfigPath, "path to config.json")
	out := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return err
	}
	color := false
	if terminal, ok := stdout.(*os.File); ok && !*noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		if info, err := terminal.Stat(); err == nil {
			color = info.Mode()&os.ModeCharDevice != 0
		}
	}
	return menu.Run(stdin, stdout, color, func() {
		status, err := Status(*cfg, *out, nil)
		if err != nil {
			fmt.Fprintln(stdout, err)
			return
		}
		fmt.Fprintf(stdout, "  Role      %s\n  Release   %s\n  Rollback  %t\n", status.Role, filepath.Base(status.Current), status.HasPrev)
		services := make([]string, 0, len(status.Services))
		for service := range status.Services {
			services = append(services, service)
		}
		sort.Strings(services)
		for _, service := range services {
			fmt.Fprintf(stdout, "  %-16s %s\n", service, status.Services[service])
		}
	}, func(choice string) error {
		switch choice {
		case "88":
			return RunUpdate(nil, stdout, stderr)
		case "00":
			return RunUpdate([]string{"--automatic"}, stdout, stderr)
		case "advanced-1":
			status, err := Preflight(nil)
			if err != nil {
				return err
			}
			return writeJSON(stdout, status)
		case "advanced-2":
			return Apply(*cfg, *out, nil)
		case "advanced-3":
			return Rollback(*cfg, *out, nil)
		default:
			return errors.New("Invalid selection")
		}
	})
}

func RunUpdate(args []string, stdout, stderr io.Writer) error {
	fs := newFS("update", stderr)
	automatic := fs.Bool("automatic", false, "enable a daily systemd update timer")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(releaseInstaller); err != nil {
		return fmt.Errorf("locate release installer: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if *automatic {
		return enableAutoUpdate(ctx)
	}
	cmd := exec.CommandContext(ctx, "sh", releaseInstaller, "--update")
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

func enableAutoUpdate(ctx context.Context) error {
	report, err := Preflight(nil)
	if err != nil {
		return err
	}
	switch report.InitSystem {
	case sys.InitSystemd:
		units := map[string]string{
			"trew-update.service": "[Unit]\nDescription=Install verified trew updates\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/trew update\n",
			"trew-update.timer":   "[Unit]\nDescription=Check for trew updates daily\n[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n",
		}
		for name, contents := range units {
			if err := os.WriteFile(filepath.Join("/etc/systemd/system", name), []byte(contents), 0o644); err != nil {
				return err
			}
		}
		for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "trew-update.timer"}} {
			if output, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl %s: %w (%s)", args[0], err, output)
			}
		}
		return nil
	case sys.InitOpenRC:
		script := "/etc/periodic/daily/trew-update"
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexec /usr/local/bin/trew update\n"), 0o755); err != nil {
			return err
		}
		for _, command := range [][]string{{"rc-update", "add", "crond", "default"}, {"rc-service", "crond", "start"}} {
			if output, err := exec.CommandContext(ctx, command[0], command[1:]...).CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %w (%s)", command[0], err, output)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported init system %q", report.InitSystem)
	}
}
