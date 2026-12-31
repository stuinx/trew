// Package core contains application-level business logic shared by CLI and future TUI/Web surfaces.
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

// AddNodeOptions configures a new Server inbound node.
type AddNodeOptions struct {
	ID            string
	Protocol      string
	UUID          string
	Path          string
	Host          string
	SNI           string
	ListenPort    int
	PublicPort    int
	ShareMainPort bool
	RealityTarget string
	ShortID       string
}

// ExportedNode pairs an inbound ID and protocol with its shareable URI.
type ExportedNode struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	URI      string `json:"uri"`
}

// ListServerNodes returns all configured Server inbounds.
func ListServerNodes(cfgPath string) ([]config.Inbound, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	out := make([]config.Inbound, len(cfg.Server.Inbounds))
	copy(out, cfg.Server.Inbounds)
	return out, nil
}

// AddServerNode adds a new vless-xhttp, vless-reality, or vmess-ws inbound to Server config.
func AddServerNode(cfgPath string, opts AddNodeOptions) (*config.Inbound, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = config.InboundVLESSXHTTP
	}

	id := strings.TrimSpace(opts.ID)
	if id == "" {
		id = nextInboundID(cfg.Server.Inbounds, proto)
	}
	uuid := strings.TrimSpace(opts.UUID)
	if uuid == "" {
		uuid = newUUIDv4()
	}

	in := config.Inbound{
		ID:         id,
		Enabled:    true,
		Protocol:   proto,
		UUID:       uuid,
		Host:       strings.TrimSpace(opts.Host),
		SNI:        strings.TrimSpace(opts.SNI),
		ListenPort: opts.ListenPort,
		PublicPort: opts.PublicPort,
	}

	switch proto {
	case config.InboundVLESSXHTTP, config.InboundVMessWS:
		p := strings.TrimSpace(opts.Path)
		if p == "" {
			p = "/" + randomHex(8)
		} else if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		in.Path = p

	case config.InboundVLESSReality:
		priv, pub, err := config.GenerateRealityKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate reality key pair: %w", err)
		}
		in.PrivateKey = priv
		in.PublicKey = pub
		in.ShareMainPort = opts.ShareMainPort
		in.RealityTarget = strings.TrimSpace(opts.RealityTarget)
		if in.RealityTarget == "" {
			in.RealityTarget = "www.microsoft.com:443"
		}
		in.ShortID = strings.TrimSpace(opts.ShortID)
		if in.ShortID == "" {
			in.ShortID = randomHex(4)
		}
		if !in.ShareMainPort && in.ListenPort == 0 {
			in.ListenPort = nextFreeRealityPort(cfg.Server)
		}
		if !in.ShareMainPort && in.PublicPort == 0 {
			in.PublicPort = in.ListenPort
		}

	default:
		return nil, fmt.Errorf("unsupported server node protocol %q (expected vless-xhttp, vless-reality, or vmess-ws)", proto)
	}

	cfg.Server.Inbounds = append(cfg.Server.Inbounds, in)
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	return &in, nil
}

// SetServerNodeEnabled toggles an inbound's enabled flag and persists config.json.
func SetServerNodeEnabled(cfgPath, id string, enabled bool) (*config.Inbound, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].ID == id {
			cfg.Server.Inbounds[i].Enabled = enabled
			if err := config.Save(cfgPath, cfg); err != nil {
				return nil, err
			}
			cp := cfg.Server.Inbounds[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("server node %q not found", id)
}

// DeleteServerNode removes an inbound by ID and persists config.json.
func DeleteServerNode(cfgPath, id string) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	idx := -1
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("server node %q not found", id)
	}
	cfg.Server.Inbounds = append(cfg.Server.Inbounds[:idx], cfg.Server.Inbounds[idx+1:]...)
	return config.Save(cfgPath, cfg)
}

// ExportServerNodes exports share links for a specific inbound ID or all enabled inbounds when id is empty.
func ExportServerNodes(cfgPath, id, hostOverride string) ([]ExportedNode, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	hostOverride = strings.TrimSpace(hostOverride)
	var out []ExportedNode

	for _, in := range cfg.Server.Inbounds {
		if id != "" && in.ID != id {
			continue
		}
		if id == "" && !in.Enabled {
			continue
		}
		n, err := inboundToProtocolNode(cfg.Server, in, hostOverride)
		if err != nil {
			return nil, fmt.Errorf("export node %q: %w", in.ID, err)
		}
		uri, err := protocol.ExportURI(n)
		if err != nil {
			return nil, fmt.Errorf("export node %q: %w", in.ID, err)
		}
		out = append(out, ExportedNode{
			ID:       in.ID,
			Protocol: in.Protocol,
			URI:      uri,
		})
	}
	if id != "" && len(out) == 0 {
		return nil, fmt.Errorf("server node %q not found", id)
	}
	return out, nil
}

func inboundToProtocolNode(s *config.ServerConfig, in config.Inbound, hostOverride string) (*protocol.Node, error) {
	dialHost := hostOverride
	if dialHost == "" {
		dialHost = strings.TrimSpace(in.Host)
	}
	if dialHost == "" {
		dialHost = strings.TrimSpace(s.Domain)
	}
	if dialHost == "" {
		return nil, errors.New("server domain or --host is required to export URI")
	}

	switch in.Protocol {
	case config.InboundVLESSXHTTP:
		port := resolvePublicPort(s, in)
		sni := firstNonEmpty(in.SNI, in.Host, s.Domain, dialHost)
		hostHdr := firstNonEmpty(in.Host, s.Domain, dialHost)
		return &protocol.Node{
			ID:         in.ID,
			Remark:     in.ID,
			Protocol:   protocol.ProtocolVLESS,
			Host:       dialHost,
			Port:       port,
			UUID:       in.UUID,
			Transport:  protocol.TransportXHTTP,
			Security:   protocol.SecurityTLS,
			SNI:        sni,
			HostHeader: hostHdr,
			Path:       in.Path,
		}, nil

	case config.InboundVMessWS:
		port := resolvePublicPort(s, in)
		sni := firstNonEmpty(in.SNI, in.Host, s.Domain, dialHost)
		hostHdr := firstNonEmpty(in.Host, s.Domain, dialHost)
		return &protocol.Node{
			ID:         in.ID,
			Remark:     in.ID,
			Protocol:   protocol.ProtocolVMess,
			Host:       dialHost,
			Port:       port,
			UUID:       in.UUID,
			Transport:  protocol.TransportWS,
			Security:   protocol.SecurityTLS,
			SNI:        sni,
			HostHeader: hostHdr,
			Path:       in.Path,
		}, nil

	case config.InboundVLESSReality:
		port := in.PublicPort
		if port == 0 {
			if in.ShareMainPort {
				port = s.PublicPort
				if port == 0 {
					port = s.ListenPort
				}
			} else {
				port = in.ListenPort
			}
		}
		if port == 0 {
			port = 443
		}
		sni := in.SNI
		if sni == "" {
			if h, _, err := net.SplitHostPort(in.RealityTarget); err == nil {
				sni = h
			} else {
				sni = in.RealityTarget
			}
		}
		return &protocol.Node{
			ID:          in.ID,
			Remark:      in.ID,
			Protocol:    protocol.ProtocolVLESS,
			Host:        dialHost,
			Port:        port,
			UUID:        in.UUID,
			Transport:   protocol.TransportTCP,
			Security:    protocol.SecurityReality,
			Flow:        "xtls-rprx-vision",
			SNI:         sni,
			Fingerprint: "chrome",
			PublicKey:   in.PublicKey,
			ShortID:     in.ShortID,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", in.Protocol)
	}
}

func resolvePublicPort(s *config.ServerConfig, in config.Inbound) int {
	if in.PublicPort > 0 {
		return in.PublicPort
	}
	if in.ListenPort > 0 {
		return in.ListenPort
	}
	if s.PublicPort > 0 {
		return s.PublicPort
	}
	if s.ListenPort > 0 {
		return s.ListenPort
	}
	return 443
}

func loadServerConfig(cfgPath string) (*config.Config, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleServer || cfg.Server == nil {
		return nil, errors.New("operation requires role=server config")
	}
	return cfg, nil
}

func nextInboundID(inbounds []config.Inbound, prefix string) string {
	used := map[string]bool{}
	for _, in := range inbounds {
		used[in.ID] = true
	}
	base := strings.ReplaceAll(prefix, "-", "_")
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func nextFreeRealityPort(s *config.ServerConfig) int {
	used := map[int]bool{s.ListenPort: true}
	for _, in := range s.Inbounds {
		used[in.ListenPort] = true
	}
	for p := 8443; p < 65535; p++ {
		if !used[p] {
			return p
		}
	}
	return 8443
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
