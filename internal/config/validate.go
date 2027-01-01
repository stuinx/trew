package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/stuinx/trew/internal/protocol"
)

// Validate verifies structural invariants across Server or Client configuration.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (want %d)", c.SchemaVersion, SchemaVersion)
	}
	switch c.Role {
	case RoleServer:
		if c.Server == nil {
			return errors.New("server config is required when role=server")
		}
		return c.Server.validate()
	case RoleClient:
		if c.Client == nil {
			return errors.New("client config is required when role=client")
		}
		return c.Client.validate()
	default:
		return fmt.Errorf("invalid role %q (expected server or client)", c.Role)
	}
}

func (s *ServerConfig) validate() error {
	switch s.Preset {
	case PresetFull, PresetLanding, PresetRelay:
	default:
		return fmt.Errorf("invalid server preset %q", s.Preset)
	}
	if s.Preset == PresetFull {
		if strings.TrimSpace(s.Domain) == "" {
			return errors.New("server domain is required when preset=full")
		}
		if err := checkPort("server listen_port", s.ListenPort); err != nil {
			return err
		}
		pub := s.PublicPort
		if pub == 0 {
			pub = s.ListenPort
		}
		if err := checkPort("server public_port", pub); err != nil {
			return err
		}
		switch s.Cert.Mode {
		case CertHTTP01, CertCFDNS01, CertPEM, CertSelfSigned:
		default:
			return fmt.Errorf("invalid cert mode %q", s.Cert.Mode)
		}
	}

	tcpUsed := map[int]string{}
	udpUsed := map[int]string{}
	claim := func(table map[int]string, port int, owner string, proto string) error {
		if prev, exists := table[port]; exists {
			return fmt.Errorf("%s port %d conflicts between %s and %s", proto, port, prev, owner)
		}
		table[port] = owner
		return nil
	}
	if s.Preset == PresetFull && s.ListenPort > 0 {
		tcpUsed[s.ListenPort] = "server-https"
		udpUsed[s.ListenPort] = "server-https"
	}

	seenID := map[string]bool{}
	seenRoutes := map[string]string{}
	httpPorts := map[int]bool{}
	if s.Preset == PresetFull && s.ListenPort > 0 {
		httpPorts[s.ListenPort] = true
	}
	for _, in := range s.Inbounds {
		if in.ID == "" {
			return errors.New("server inbound id is required")
		}
		if seenID[in.ID] {
			return fmt.Errorf("duplicate server inbound id %q", in.ID)
		}
		seenID[in.ID] = true
		if !in.Enabled {
			continue
		}
		if in.UUID == "" {
			return fmt.Errorf("inbound %q requires uuid", in.ID)
		}
		switch in.Protocol {
		case InboundVLESSXHTTP, InboundVMessWS:
			p := strings.TrimSpace(in.Path)
			if p == "" || !strings.HasPrefix(p, "/") {
				return fmt.Errorf("inbound %q requires path starting with '/'", in.ID)
			}
			if in.Protocol == InboundVLESSXHTTP && strings.TrimSpace(in.Extra) != "" {
				if _, err := protocol.ParseExtraObject(in.Extra); err != nil {
					return fmt.Errorf("inbound %q: %w", in.ID, err)
				}
			}
			host := strings.ToLower(strings.TrimSpace(in.Host))
			if host == "" {
				host = strings.ToLower(strings.TrimSpace(s.Domain))
			}
			port := in.ListenPort
			if port == 0 {
				port = s.ListenPort
			}
			if s.EnableDoH && p == "/dq" && port == s.ListenPort && host == strings.ToLower(strings.TrimSpace(s.Domain)) {
				return fmt.Errorf("inbound %q path /dq conflicts with built-in DoH endpoint", in.ID)
			}
			key := fmt.Sprintf("%s:%d:%s", host, port, p)
			if prev, dup := seenRoutes[key]; dup {
				return fmt.Errorf("inbound %q HTTP route %s conflicts with %q", in.ID, key, prev)
			}
			seenRoutes[key] = in.ID
			if !httpPorts[port] {
				if err := claim(tcpUsed, port, "http:"+in.ID, "tcp"); err != nil {
					return err
				}
				if err := claim(udpUsed, port, "http:"+in.ID, "udp"); err != nil {
					return err
				}
				httpPorts[port] = true
			}
		case InboundVLESSReality:
			if strings.TrimSpace(in.PrivateKey) == "" {
				return fmt.Errorf("inbound %q requires private_key", in.ID)
			}
			if !in.ShareMainPort {
				if err := checkPort("reality listen_port", in.ListenPort); err != nil {
					return fmt.Errorf("inbound %q: %w", in.ID, err)
				}
				if err := claim(tcpUsed, in.ListenPort, "reality:"+in.ID, "tcp"); err != nil {
					return err
				}
			}
			if strings.TrimSpace(in.RealityTarget) == "" {
				return fmt.Errorf("inbound %q requires reality_target", in.ID)
			}
		default:
			return fmt.Errorf("inbound %q has unsupported protocol %q", in.ID, in.Protocol)
		}
	}

	for _, r := range s.L4Relays {
		if !r.Enabled {
			continue
		}
		if err := checkPort("l4_relay listen_port", r.ListenPort); err != nil {
			return fmt.Errorf("l4_relay %q: %w", r.ID, err)
		}
		netLower := strings.ToLower(r.Network)
		if strings.Contains(netLower, "tcp") {
			if err := claim(tcpUsed, r.ListenPort, "relay:"+r.ID, "tcp"); err != nil {
				return err
			}
		}
		if strings.Contains(netLower, "udp") {
			if err := claim(udpUsed, r.ListenPort, "relay:"+r.ID, "udp"); err != nil {
				return err
			}
		}
	}

	if s.RproxyS.Enabled && s.RproxyS.TunnelPort > 0 {
		if err := claim(tcpUsed, s.RproxyS.TunnelPort, "rproxys-tunnel", "tcp"); err != nil {
			return err
		}
		for _, m := range s.RproxyS.Mappings {
			netLower := strings.ToLower(m.Protocol)
			if strings.Contains(netLower, "tcp") {
				if err := claim(tcpUsed, m.ExtPort, "rproxys-mapping", "tcp"); err != nil {
					return err
				}
			}
			if strings.Contains(netLower, "udp") {
				if err := claim(udpUsed, m.ExtPort, "rproxys-mapping", "udp"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *ClientConfig) validate() error {
	seenNodes := map[string]bool{}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		if err := n.Validate(); err != nil {
			return fmt.Errorf("node[%d]: %w", i, err)
		}
		if n.ID != "" {
			if seenNodes[n.ID] {
				return fmt.Errorf("duplicate node id %q", n.ID)
			}
			seenNodes[n.ID] = true
		}
	}
	for _, id := range c.MainPool {
		if !seenNodes[id] {
			return fmt.Errorf("main_pool references unknown node %q", id)
		}
	}
	if c.DNS.Listen != "" {
		host, port, err := net.SplitHostPort(c.DNS.Listen)
		number, numberErr := strconv.Atoi(port)
		if err != nil || numberErr != nil || (host != "" && net.ParseIP(host) == nil) {
			return errors.New("dns.listen must be an IP address and numeric port")
		}
		if err := checkPort("dns.listen", number); err != nil {
			return err
		}
	}
	if len(c.DNS.CNUpstreams) == 0 {
		return errors.New("dns.cn_upstreams must not be empty")
	}
	if len(c.DNS.GlobalDoH) == 0 {
		return errors.New("dns.global_doh must not be empty")
	}
	if c.Web.Port != 0 {
		if err := checkPort("web.port", c.Web.Port); err != nil {
			return err
		}
	}
	return nil
}

func checkPort(name string, p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%s must be between 1 and 65535 (got %d)", name, p)
	}
	return nil
}

// Load reads and validates a JSON configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save validates and writes cfg atomically with mode 0600.
// It does not overwrite path+".prev"; callers record applied rollback snapshots
// explicitly via SaveAppliedSnapshot after activation succeeds.
func Save(path string, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeAtomic(path, data, 0o600)
}

// SaveAppliedSnapshot validates and persists the last known-good active config at path+".prev".
func SaveAppliedSnapshot(path string, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeAtomic(path+".prev", data, 0o600)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".trew-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
