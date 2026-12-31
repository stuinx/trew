package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

const defaultConfigPath = "/etc/trew/config.json"

var version = "v0.1.0-dev"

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
		printUsage(stdout)
		return nil
	}
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "trew %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "node":
		return cmdNode(args[1:], stdin, stdout, stderr)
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
  init       Initialize default config.json (--role server|client [--preset full|landing|relay])
  validate   Validate config.json
  node       Parse or rewrite share links (parse [--batch] [URI] | relay-link --via HOST:PORT [URI])
  version    Print version and platform
  help       Show this help`)
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	role := fs.String("role", config.RoleServer, "role: server or client")
	preset := fs.String("preset", config.PresetFull, "server preset: full, landing, or relay")
	domain := fs.String("domain", "", "public domain for server full preset")
	path := fs.String("config", defaultConfigPath, "path to config.json")
	force := fs.Bool("force", false, "overwrite existing config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*force {
		if _, err := os.Stat(*path); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", *path)
		}
	}
	var cfg *config.Config
	switch strings.ToLower(strings.TrimSpace(*role)) {
	case config.RoleServer:
		cfg = config.DefaultServerConfig(strings.ToLower(strings.TrimSpace(*preset)))
		if d := strings.TrimSpace(*domain); d != "" {
			cfg.Server.Domain = d
		}
	case config.RoleClient:
		cfg = config.DefaultClientConfig()
	default:
		return errors.New("init requires --role server or --role client")
	}
	if err := config.Save(*path, cfg); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "initialized %s config at %s\n", cfg.Role, *path)
	return nil
}

func cmdValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", defaultConfigPath, "path to config.json")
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

func cmdNode(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew node parse|relay-link [flags]")
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "parse":
		fs := flag.NewFlagSet("node parse", flag.ContinueOnError)
		fs.SetOutput(stderr)
		batch := fs.Bool("batch", false, "parse multiple URIs from stdin")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *batch {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return err
			}
			return enc.Encode(protocol.ParseBatch(string(data)))
		}
		if fs.NArg() != 1 {
			return errors.New("expected a single URI argument (or use --batch)")
		}
		n, warns, err := protocol.ParseURI(fs.Arg(0))
		if err != nil {
			return err
		}
		return enc.Encode(struct {
			Node     *protocol.Node `json:"node"`
			Warnings []string       `json:"warnings,omitempty"`
		}{Node: n, Warnings: warns})

	case "relay-link":
		fs := flag.NewFlagSet("node relay-link", flag.ContinueOnError)
		fs.SetOutput(stderr)
		via := fs.String("via", "", "relay dial address (host:port)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *via == "" {
			return errors.New("relay-link requires --via host:port")
		}
		var raw string
		if fs.NArg() == 1 {
			raw = fs.Arg(0)
		} else {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return err
			}
			raw = string(data)
		}
		out, err := protocol.RewriteRelay(raw, *via)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, out)
		return nil

	default:
		return fmt.Errorf("unknown node subcommand %q (expected parse|relay-link)", args[0])
	}
}
