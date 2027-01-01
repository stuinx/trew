package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
	"github.com/stuinx/trew/internal/rules"
	"github.com/stuinx/trew/internal/sys"
)

func loadClientConfig(cfgPath string) (*config.Config, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleClient || cfg.Client == nil {
		return nil, errors.New("operation requires role=client config")
	}
	return cfg, nil
}

// ListClientNodes returns all configured Client outbound nodes.
func ListClientNodes(cfgPath string) ([]protocol.Node, error) {
	cfg, err := loadClientConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.Node, len(cfg.Client.Nodes))
	copy(out, cfg.Client.Nodes)
	return out, nil
}

// AddClientNodes parses single or batch URIs, deduplicates node IDs, and saves config.json.
func AddClientNodes(cfgPath, raw string, batch bool) (*protocol.BatchResult, error) {
	cfg, err := loadClientConfig(cfgPath)
	if err != nil {
		return nil, err
	}

	var res protocol.BatchResult
	if batch {
		res = protocol.ParseBatch(raw)
	} else {
		n, warns, err := protocol.ParseURI(raw)
		if err != nil {
			return nil, err
		}
		res.Nodes = []protocol.Node{*n}
		res.Warnings = warns
	}
	if len(res.Nodes) == 0 {
		return &res, errors.New("no valid node URIs provided")
	}

	appendClientNodes(cfg.Client, res.Nodes)
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	return &res, nil
}

func appendClientNodes(client *config.ClientConfig, nodes []protocol.Node) {
	used := map[string]bool{}
	for _, existing := range client.Nodes {
		if existing.ID != "" {
			used[existing.ID] = true
		}
	}
	for i := range nodes {
		base := nodes[i].ID
		if base == "" {
			base = fmt.Sprintf("node-%d", len(client.Nodes)+1)
		}
		id := base
		for suffix := 2; used[id]; suffix++ {
			id = fmt.Sprintf("%s-%d", base, suffix)
		}
		nodes[i].ID = id
		used[id] = true
		client.Nodes = append(client.Nodes, nodes[i])
	}
}

// DeleteClientNode removes a Client node by ID and cleans references from MainPool.
func DeleteClientNode(cfgPath, id string) error {
	cfg, err := loadClientConfig(cfgPath)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	idx := -1
	for i := range cfg.Client.Nodes {
		if cfg.Client.Nodes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("client node %q not found", id)
	}
	cfg.Client.Nodes = append(cfg.Client.Nodes[:idx], cfg.Client.Nodes[idx+1:]...)
	var newPool []string
	for _, pid := range cfg.Client.MainPool {
		if pid != id {
			newPool = append(newPool, pid)
		}
	}
	cfg.Client.MainPool = newPool
	return config.Save(cfgPath, cfg)
}

// ExportClientNodes exports share links for one Client node or all Client nodes when id is empty.
func ExportClientNodes(cfgPath, id string) ([]ExportedNode, error) {
	cfg, err := loadClientConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	var out []ExportedNode
	for i := range cfg.Client.Nodes {
		n := &cfg.Client.Nodes[i]
		if id != "" && n.ID != id {
			continue
		}
		uri, err := protocol.ExportURI(n)
		if err != nil {
			return nil, fmt.Errorf("export client node %q: %w", n.ID, err)
		}
		out = append(out, ExportedNode{
			ID:       n.ID,
			Protocol: n.Protocol,
			URI:      uri,
		})
	}
	if id != "" && len(out) == 0 {
		return nil, fmt.Errorf("client node %q not found", id)
	}
	return out, nil
}

// SyncClientRules synchronizes rule assets into <outDir>/rules (or targetDir).
func SyncClientRules(ctx context.Context, outDir, mirror, offlineDir string) (*rules.SyncResult, error) {
	targetDir := filepath.Join(normalizeOutDir(outDir), "rules")
	return rules.Sync(ctx, rules.SyncOptions{
		TargetDir:  targetDir,
		Mirror:     mirror,
		OfflineDir: offlineDir,
	})
}

// ConfirmClientTakeover confirms a pending Client LAN takeover.
func ConfirmClientTakeover(outDir string) error {
	return sys.ConfirmTakeover(normalizeOutDir(outDir))
}

// RecoverClientTakeover rolls back an unconfirmed or crashed Client LAN takeover.
func RecoverClientTakeover(outDir string, runner sys.Runner) error {
	return sys.RecoverTakeover(normalizeOutDir(outDir), runner)
}

// RunClient dispatches `trew client node|rules|takeover ...`.
func RunClient(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew client node|rules|takeover <action> [flags]")
	}
	switch args[0] {
	case "node":
		return runClientNode(args[1:], stdin, stdout, stderr)
	case "rules":
		return runClientRules(args[1:], stdout, stderr)
	case "takeover":
		return runClientTakeover(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown client subcommand %q (expected node|rules|takeover)", args[0])
	}
}

func runClientNode(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew client node list|add|del|export [flags]")
	}
	fs := newFS("client node "+args[0], stderr)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	switch args[0] {
	case "list":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		nodes, err := ListClientNodes(*cfgPath)
		if err != nil {
			return err
		}
		return writeJSON(stdout, nodes)
	case "add":
		batch := fs.Bool("batch", false, "read multiple URIs from stdin")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var raw string
		if *batch || fs.NArg() == 0 {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return err
			}
			raw = string(data)
		} else {
			raw = fs.Arg(0)
		}
		res, err := AddClientNodes(*cfgPath, raw, *batch)
		if err != nil {
			return err
		}
		return writeJSON(stdout, res)
	case "del":
		id := fs.String("id", "", "node id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		t := targetID(*id, fs)
		if err := DeleteClientNode(*cfgPath, t); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "deleted client node %s\n", t)
		return nil
	case "export":
		id := fs.String("id", "", "node id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		res, err := ExportClientNodes(*cfgPath, targetID(*id, fs))
		if err != nil {
			return err
		}
		return writeJSON(stdout, res)
	default:
		return fmt.Errorf("unknown client node action %q", args[0])
	}
}

func runClientRules(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "sync" {
		return errors.New("usage: trew client rules sync [--mirror URL | --offline-dir DIR] [--out DIR]")
	}
	fs := newFS("client rules sync", stderr)
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	mirror := fs.String("mirror", "", "optional mirror URL prefix")
	offlineDir := fs.String("offline-dir", "", "local offline rules directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	res, err := SyncClientRules(context.Background(), *outDir, *mirror, *offlineDir)
	if err != nil {
		return err
	}
	return writeJSON(stdout, res)
}

func runClientTakeover(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: trew client takeover confirm|recover [--out DIR]")
	}
	fs := newFS("client takeover "+args[0], stderr)
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "confirm":
		if err := ConfirmClientTakeover(*outDir); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "takeover confirmed")
		return nil
	case "recover":
		if err := RecoverClientTakeover(*outDir, nil); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "takeover recovered")
		return nil
	default:
		return fmt.Errorf("unknown client takeover action %q (expected confirm|recover)", args[0])
	}
}

// RunTakeoverWatchdog executes the internal 60-second automatic takeover recovery watchdog.
func RunTakeoverWatchdog(args []string, stderr io.Writer) error {
	fs := newFS("_takeover-watchdog", stderr)
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	id := fs.String("id", "", "expected takeover undo journal id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, err := sys.RunTakeoverWatchdog(context.Background(), *outDir, *id, nil)
	return err
}

// WaitMosdns keeps activation pending until the local upstream accepts TCP connections.
func WaitMosdns() error {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:5341", 150*time.Millisecond)
		if err == nil {
			return conn.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("mosdns did not open TCP 127.0.0.1:5341")
}
