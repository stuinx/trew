package sys

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/render"
)

const unboundRuntimeConfig = "/etc/unbound/trew-unbound.conf"

func installServices(ctx context.Context, initSystem, outDir, stageDir string, services []string, client *config.ClientConfig, runner Runner) error {
	if len(services) == 0 {
		return nil
	}
	for _, service := range services {
		var content, path, mode string
		var err error
		switch initSystem {
		case InitSystemd:
			content, err = RenderSystemdUnit(service, outDir)
			path, mode = "/etc/systemd/system/"+service+".service", "0644"
		case InitOpenRC:
			content, err = RenderOpenRCScript(service, outDir)
			path, mode = "/etc/init.d/"+service, "0755"
		default:
			return fmt.Errorf("unsupported init system %q", initSystem)
		}
		if err != nil {
			return err
		}
		if client != nil && service == ServiceNft {
			content = strings.ReplaceAll(content, render.NftServerPath, render.NftClientPath)
			if initSystem == InitSystemd {
				content = strings.Replace(content, "ExecStart=", "ExecStartPre=/usr/sbin/ip route replace local default dev lo table 109\nExecStartPre=/usr/sbin/ip rule add priority 10900 fwmark 0x9 lookup 109\nExecStopPost=-/usr/sbin/ip rule del priority 10900 fwmark 0x9 lookup 109\nExecStopPost=-/usr/sbin/ip route del local default dev lo table 109\nExecStart=", 1)
			} else {
				content = strings.Replace(content, "start() {", "start() {\n    ip route replace local default dev lo table 109 || return 1\n    ip rule add priority 10900 fwmark 0x9 lookup 109 || return 1", 1)
				content = strings.Replace(content, "stop() {", "stop() {\n    ip rule del priority 10900 fwmark 0x9 lookup 109\n    ip route del local default dev lo table 109", 1)
			}
		}
		if client != nil && service == ServiceDNS {
			if client.DNS.Listen != "" {
				content = strings.Replace(content, "--listen :53", "--listen "+client.DNS.Listen, 1)
			}
			if !client.DNS.AdBlock.Enabled {
				content = strings.Replace(content, " --adlist "+filepath.Join(outDir, "rules/reject-list.txt"), "", 1)
			}
		}
		if client != nil && service == ServiceXray && initSystem == InitSystemd {
			content = strings.Replace(content, "[Service]", "[Service]\nEnvironment=XRAY_LOCATION_ASSET="+filepath.Join(outDir, "rules"), 1)
		}
		source := filepath.Join(stageDir, service+".unit")
		if err := os.WriteFile(source, []byte(content), 0o600); err != nil {
			return err
		}
		if err := installFile(ctx, source, path, mode, runner); err != nil {
			return err
		}
	}
	if initSystem == InitSystemd {
		if out, err := runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	return nil
}

func syncUnbound(ctx context.Context, stageDir string, runner Runner) error {
	return installFile(ctx, filepath.Join(stageDir, render.UnboundServerPath), unboundRuntimeConfig, "0644", runner)
}

func installFile(ctx context.Context, source, path, mode string, runner Runner) error {
	out, err := runner.Run(ctx, "sh", "-ec", `tmp=$(mktemp "$2.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cat "$1" > "$tmp"
chmod "$3" "$tmp"
mv -f "$tmp" "$2"`, "trew-install", source, path, mode)
	if err != nil {
		return fmt.Errorf("install %s: %w (%s)", path, err, strings.TrimSpace(out))
	}
	return nil
}
