package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/dns"
	"github.com/stuinx/trew/internal/sys"
	"github.com/stuinx/trew/internal/web"
)

func RunWeb(args []string, stderr io.Writer) error {
	fs := newFS("web", stderr)
	path := fs.String("config", DefaultConfigPath, "path to config.json")
	dir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	listen := fs.String("listen", "", "HTTPS address (default loopback)")
	cert := fs.String("cert", "", "TLS certificate PEM")
	key := fs.String("key", "", "TLS private key PEM")
	passwordFile := fs.String("password-file", "/etc/trew/web-password", "private file with the admin password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if *listen == "" {
		port := 8443
		if cfg.Client != nil && cfg.Client.Web.Port != 0 {
			port = cfg.Client.Web.Port
		}
		*listen = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	if cfg.Client != nil && cfg.Client.Web.LANOnly {
		host, _, err := net.SplitHostPort(*listen)
		ip := net.ParseIP(host)
		if err != nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
			return errors.New("LAN-only Web requires a loopback or private IP listen address")
		}
	}
	if cfg.Server != nil && *cert == "" && *key == "" {
		*cert, *key = serverCertPaths(cfg.Server, *dir)
	}
	if *cert == "" || *key == "" {
		return errors.New("provide --cert and --key for HTTPS")
	}
	info, err := os.Stat(*passwordFile)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("web password file must be private and regular")
	}
	secret, err := os.ReadFile(*passwordFile)
	if err != nil {
		return err
	}
	password := strings.TrimRight(string(secret), "\r\n")
	if len(password) < 16 {
		return errors.New("web password must contain at least 16 characters")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(*dir, "dns-stats.sock"))
	}}
	stats := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	handler := web.Handler(password, web.Operations{
		Overview: func() (any, error) { return Status(*path, *dir, nil) },
		Nodes:    func() (any, error) { return webNodes(*path) },
		Network: func() (any, error) {
			cfg, err := config.Load(*path)
			if err != nil {
				return nil, err
			}
			if c := cfg.Client; c != nil {
				return map[string]any{
					"fwd0":      map[string]any{"enabled": c.FWD0.Enabled, "port": c.FWD0.ListenPort},
					"fwd1":      map[string]any{"enabled": c.FWD1.Enabled, "port": c.FWD1.ListenPort},
					"wireguard": c.WireGuard, "ddns": c.DDNS,
					"rproxys_enabled": c.RproxyS.Enabled, "rproxyc_enabled": c.RproxyC.Enabled,
				}, nil
			}
			return map[string]any{"l4_relays": cfg.Server.L4Relays, "rproxys_enabled": cfg.Server.RproxyS.Enabled}, nil
		},
		DNS: func() (any, error) {
			resp, err := stats.Get("http://localhost/stats")
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			var snapshot dns.StatsSnapshot
			err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&snapshot)
			return snapshot, err
		},
		Backup: func() ([]byte, error) { return os.ReadFile(*path) },
		Update: func() error { return RunUpdate(nil, io.Discard, stderr) },
	})
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 6 * time.Minute, IdleTimeout: 30 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	fmt.Fprintln(stderr, "Web panel listening on https://"+*listen)
	return server.ListenAndServeTLS(*cert, *key)
}

func webNodes(path string) (any, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	nodes := make([]map[string]any, 0)
	if c := cfg.Client; c != nil {
		for _, n := range c.Nodes {
			nodes = append(nodes, map[string]any{"id": n.ID, "protocol": n.Protocol, "host": n.Host, "port": n.Port})
		}
		return map[string]any{"nodes": nodes, "main_pool": c.MainPool, "groups": c.NodeSM, "custom_rules": c.NodeCU, "ip_rules": c.NodeDT}, nil
	}
	for _, n := range cfg.Server.Inbounds {
		nodes = append(nodes, map[string]any{"id": n.ID, "protocol": n.Protocol, "enabled": n.Enabled})
	}
	return nodes, nil
}
