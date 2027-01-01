package core

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/stuinx/trew/internal/sys"
)

const releaseInstaller = "/usr/local/lib/trew/install.sh"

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
