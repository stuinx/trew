package core

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
	"github.com/stuinx/trew/internal/sys"
)

const DefaultConfigPath = "/etc/trew/config.json"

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

func targetID(flagVal string, fs *flag.FlagSet) string {
	if flagVal != "" {
		return flagVal
	}
	if fs.NArg() > 0 {
		return fs.Arg(0)
	}
	return ""
}

// RunInit initializes a default Server or Client config.json.
func RunInit(args []string, stdout, stderr io.Writer) error {
	fs := newFS("init", stderr)
	role := fs.String("role", config.RoleServer, "role: server or client")
	preset := fs.String("preset", config.PresetFull, "server preset: full, landing, or relay")
	domain := fs.String("domain", "", "public domain for server full preset")
	path := fs.String("config", DefaultConfigPath, "path to config.json")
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

// RunServer dispatches `trew server node|cert|units ...`.
func RunServer(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew server node|cert|units <action> [flags]")
	}
	switch args[0] {
	case "node":
		return runServerNode(args[1:], stdout, stderr)
	case "cert":
		return runServerCert(args[1:], stdout, stderr)
	case "units":
		return runServerUnits(args[1:], stdout, stderr)
	case "apparmor":
		return runServerAppArmor(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown server subcommand %q (expected node|cert|units|apparmor)", args[0])
	}
}


func runServerAppArmor(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew server apparmor render|check [--out DIR]")
	}
	fs := newFS("server apparmor "+args[0], stderr)
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "render":
		snippet, err := sys.RenderUnboundAppArmorLocalSafe(*outDir)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, snippet)
		return err
	case "check":
		res := sys.CheckUnboundAppArmor(*outDir, nil)
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
		if !res.OK {
			return fmt.Errorf("AppArmor local override %s is missing %d rule(s) for %s", res.LocalPath, len(res.MissingRules), res.OutDir)
		}
		return nil
	default:
		return fmt.Errorf("unknown server apparmor action %q (expected render|check)", args[0])
	}
}

func runServerUnits(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "render" {
		return errors.New("usage: trew server units render --init systemd|openrc --service <name> [--out DIR]")
	}
	fs := newFS("server units render", stderr)
	initSys := fs.String("init", sys.InitSystemd, "init system: systemd|openrc")
	service := fs.String("service", "", "service name (e.g. trew-nginx)")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*service) == "" {
		return errors.New("--service is required")
	}
	var (
		content string
		err     error
	)
	switch strings.TrimSpace(*initSys) {
	case sys.InitSystemd:
		content, err = sys.RenderSystemdUnit(*service, *outDir)
	case sys.InitOpenRC:
		content, err = sys.RenderOpenRCScript(*service, *outDir)
	default:
		return fmt.Errorf("unsupported init system %q (expected systemd|openrc)", *initSys)
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, content)
	return err
}

func runServerNode(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew server node list|add|enable|disable|del|export [flags]")
	}
	fs := newFS("server node "+args[0], stderr)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	switch args[0] {
	case "list":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		nodes, err := ListServerNodes(*cfgPath)
		if err != nil {
			return err
		}
		return writeJSON(stdout, nodes)
	case "add":
		var o AddNodeOptions
		fs.StringVar(&o.ID, "id", "", "node id")
		fs.StringVar(&o.Protocol, "protocol", config.InboundVLESSXHTTP, "vless-xhttp|vless-reality|vmess-ws")
		fs.StringVar(&o.UUID, "uuid", "", "client uuid")
		fs.StringVar(&o.Path, "path", "", "HTTP path")
		fs.StringVar(&o.Host, "host", "", "virtual host")
		fs.StringVar(&o.SNI, "sni", "", "TLS SNI")
		fs.IntVar(&o.ListenPort, "listen-port", 0, "listen port")
		fs.IntVar(&o.PublicPort, "public-port", 0, "public port")
		fs.BoolVar(&o.ShareMainPort, "share-main-port", false, "share main port")
		fs.StringVar(&o.RealityTarget, "reality-target", "", "REALITY target host:port")
		fs.StringVar(&o.ShortID, "short-id", "", "REALITY shortId")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := AddServerNode(*cfgPath, o)
		if err != nil {
			return err
		}
		return writeJSON(stdout, in)
	case "enable", "disable":
		id := fs.String("id", "", "node id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := SetServerNodeEnabled(*cfgPath, targetID(*id, fs), args[0] == "enable")
		if err != nil {
			return err
		}
		return writeJSON(stdout, in)
	case "del":
		id := fs.String("id", "", "node id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		t := targetID(*id, fs)
		if err := DeleteServerNode(*cfgPath, t); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "deleted server node %s\n", t)
		return nil
	case "export":
		id := fs.String("id", "", "node id")
		host := fs.String("host", "", "dial host override")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		res, err := ExportServerNodes(*cfgPath, targetID(*id, fs), *host)
		if err != nil {
			return err
		}
		return writeJSON(stdout, res)
	default:
		return fmt.Errorf("unknown server node action %q", args[0])
	}
}

func runServerCert(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew server cert inspect|import|self-signed|renew [flags]")
	}
	fs := newFS("server cert "+args[0], stderr)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	switch args[0] {
	case "inspect":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := InspectServerCert(*cfgPath, *outDir, time.Now().UTC())
		if err != nil {
			return err
		}
		return writeJSON(stdout, st)
	case "import":
		certFile := fs.String("cert", "", "PEM cert file")
		keyFile := fs.String("key", "", "PEM key file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *certFile == "" || *keyFile == "" {
			return errors.New("import requires --cert and --key")
		}
		st, err := ImportServerCert(*cfgPath, *outDir, *certFile, *keyFile)
		if err != nil {
			return err
		}
		return writeJSON(stdout, st)
	case "self-signed":
		hosts := fs.String("hosts", "", "comma-separated extra SAN hosts/IPs")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var extra []string
		if strings.TrimSpace(*hosts) != "" {
			extra = strings.Split(*hosts, ",")
		}
		st, err := GenerateServerSelfSignedCert(*cfgPath, *outDir, extra, time.Now().UTC())
		if err != nil {
			return err
		}
		return writeJSON(stdout, st)
	case "renew":
		ifDue := fs.Bool("if-due", false, "only renew when missing, invalid, self-signed, or within --days of expiry")
		_ = fs.Bool("yes", false, "non-interactive confirmation (for systemd/OpenRC renew units)")
		force := fs.Bool("force", false, "force ACME renewal even if certificate is not due")
		days := fs.Int("days", cert.DefaultRenewBeforeDays, "renew threshold in days before expiry")
		webroot := fs.String("webroot", "", "override HTTP-01 webroot directory")
		http01Listen := fs.String("http01-listen", ":80", "temporary HTTP-01 bootstrap listen address (ignored if port already in use; empty to disable)")
		directory := fs.String("directory", "", "override ACME directory URL")
		cfBase := fs.String("cf-api-base", "", "override Cloudflare API base URL")
		noReload := fs.Bool("no-reload", false, "skip reloading trew-nginx after installing renewed cert")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		res, err := RenewServerCert(context.Background(), RenewCertOptions{
			ConfigPath:      *cfgPath,
			OutDir:          *outDir,
			IfDue:           *ifDue,
			Force:           *force,
			RenewBeforeDays: *days,
			WebrootDir:       *webroot,
			HTTP01ListenAddr: *http01Listen,
			DirectoryURL:    *directory,
			CFAPIBaseURL:    *cfBase,
			NoReload:        *noReload,
		})
		if err != nil {
			return err
		}
		return writeJSON(stdout, res)
	default:
		return fmt.Errorf("unknown server cert action %q", args[0])
	}
}

// RunNode dispatches `trew node parse|relay-link ...`.
func RunNode(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew node parse|relay-link [flags]")
	}
	switch args[0] {
	case "parse":
		fs := newFS("node parse", stderr)
		batch := fs.Bool("batch", false, "parse multiple URIs from stdin")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *batch {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return err
			}
			return writeJSON(stdout, protocol.ParseBatch(string(data)))
		}
		if fs.NArg() != 1 {
			return errors.New("expected a single URI argument (or use --batch)")
		}
		n, warns, err := protocol.ParseURI(fs.Arg(0))
		if err != nil {
			return err
		}
		return writeJSON(stdout, struct {
			Node     *protocol.Node `json:"node"`
			Warnings []string       `json:"warnings,omitempty"`
		}{Node: n, Warnings: warns})
	case "relay-link":
		fs := newFS("node relay-link", stderr)
		via := fs.String("via", "", "relay dial address (host:port)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *via == "" {
			return errors.New("relay-link requires --via host:port")
		}
		raw := fs.Arg(0)
		if fs.NArg() != 1 {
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
