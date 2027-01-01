package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/core"
	"github.com/stuinx/trew/internal/dns"
	"github.com/stuinx/trew/internal/doh"
	"github.com/stuinx/trew/internal/sys"
)

var (
	version              = "v0.1.0-dev"
	isInteractiveTermFn  = core.IsInteractiveTerminal
	defaultMenuConfigLoc = core.DefaultConfigPath
	defaultMenuOutDir    = sys.DefaultOutDir
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		if isInteractiveTermFn(stdin, stdout) {
			_, cfgErr := os.Stat(defaultMenuConfigLoc)
			_, appliedErr := os.Stat(filepath.Join(defaultMenuOutDir, sys.AppliedConfigFilename))
			if cfgErr == nil && appliedErr == nil {
				return core.RunMenu([]string{"--config", defaultMenuConfigLoc, "--out", defaultMenuOutDir}, stdin, stdout, stderr)
			}
			if cfgErr == nil && appliedErr != nil {
				fmt.Fprintf(stdout, "检测到配置文件 %s 但尚未完成应用（缺少 %s）；请先修复证书或运行 trew apply，或显式运行 trew menu。\n\n",
					defaultMenuConfigLoc, filepath.Join(defaultMenuOutDir, sys.AppliedConfigFilename))
			}
		}
		printUsage(stdout)
		return nil
	}
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "trew %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "setup":
		return core.RunSetup(args[1:], stdin, stdout, stderr)
	case "menu":
		return core.RunMenu(args[1:], stdin, stdout, stderr)
	case "web":
		return core.RunWeb(args[1:], stderr)
	case "update":
		return core.RunUpdate(args[1:], stdout, stderr)
	case "init":
		return core.RunInit(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "preflight":
		return cmdPreflight(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "apply":
		return cmdApply(args[1:], stdout, stderr)
	case "rollback":
		return cmdRollback(args[1:], stdout, stderr)
	case "server":
		return core.RunServer(args[1:], stdout, stderr)
	case "client":
		return core.RunClient(args[1:], stdin, stdout, stderr)
	case "node":
		return core.RunNode(args[1:], stdin, stdout, stderr)
	case "_wait-mosdns":
		return core.WaitMosdns()
	case "_takeover-watchdog":
		return core.RunTakeoverWatchdog(args[1:], stderr)
	case "_doh":
		return cmdDoH(args[1:], stderr)
	case "_dns":
		return cmdDNS(args[1:], stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: trew <command> [flags]

Commands:
  setup      Interactive Chinese first-install wizard for Server (full)
  menu       Interactive status and operations
  web        Serve the embedded HTTPS administration panel
  update     Run the installed release updater
  init       Initialize default config.json (--role server|client [--preset full|landing|relay])
  validate   Validate config.json
  preflight  Inspect OS, init system, container, and Nginx capabilities [--json]
  status     Show config, active release, services, and TLS certificate status
  apply      Render, validate offline, and atomically activate Server or Client configuration
  rollback   Restore last applied config.json.prev and re-activate
  server     Manage Server nodes (node list|add|enable|disable|del|export), certs (cert inspect|import|self-signed|renew), units (units render), and apparmor (apparmor render|check)
  client     Manage Client nodes (node list|add|del|export), rules (rules sync), and takeover (takeover confirm|recover)
  node       Parse or rewrite share links (parse [--batch] [URI] | relay-link --via HOST:PORT [URI])
  version    Print version and platform
  help       Show this help`)
}

func newFS(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdValidate(args []string, stdout, stderr io.Writer) error {
	fs := newFS("validate", stderr)
	path := fs.String("config", core.DefaultConfigPath, "path to config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ok: %s (role=%s, schema=%d)\n", *path, cfg.Role, cfg.SchemaVersion)
	return nil
}

func cmdPreflight(args []string, stdout, stderr io.Writer) error {
	fs := newFS("preflight", stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := core.Preflight(nil)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "os=%s version=%s kernel=%s arch=%s init=%s lxc=%v http3=%v stream_module=%s\n",
		rep.OS, rep.Version, rep.Kernel, rep.Arch, rep.InitSystem, rep.IsLXC, rep.NginxHTTP3, rep.StreamModulePath)
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFS("status", stderr)
	cfgPath := fs.String("config", core.DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := core.Status(*cfgPath, *outDir, nil)
	if err != nil {
		return err
	}
	return writeJSON(stdout, rep)
}

func cmdApply(args []string, stdout, stderr io.Writer) error {
	fs := newFS("apply", stderr)
	cfgPath := fs.String("config", core.DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := core.Apply(*cfgPath, *outDir, nil); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "applied %s -> %s\n", *cfgPath, *outDir)
	return nil
}

func cmdRollback(args []string, stdout, stderr io.Writer) error {
	fs := newFS("rollback", stderr)
	cfgPath := fs.String("config", core.DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := core.Rollback(*cfgPath, *outDir, nil); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "rolled back %s -> %s\n", *cfgPath, *outDir)
	return nil
}

func cmdDoH(args []string, stderr io.Writer) error {
	fs := newFS("_doh", stderr)
	listen := fs.String("listen", doh.DefaultListenAddr, "listen address")
	upstream := fs.String("upstream", doh.DefaultUpstream, "upstream DNS address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return doh.ListenAndServe(*listen, *upstream)
}

func cmdDNS(args []string, stderr io.Writer) error {
	fs := newFS("_dns", stderr)
	listen := fs.String("listen", dns.DefaultListenAddr, "listen address")
	upstream := fs.String("upstream", dns.DefaultUpstream, "upstream DNS address")
	statsSocket := fs.String("stats-socket", "", "Unix socket for local DNS statistics")
	adlist := fs.String("adlist", "", "adblock domain list file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return dns.ListenAndServeWithStats(*listen, *upstream, *adlist, *statsSocket)
}
