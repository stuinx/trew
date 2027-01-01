// Package core contains application-level business logic shared by CLI and future TUI/Web surfaces.
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

// UpdateNodeOptions selectively updates mutable fields on an existing Server inbound node.
type UpdateNodeOptions struct {
	UUID          *string
	Path          *string
	RealityTarget *string
	ShortID       *string
	ListenPort    *int
	PublicPort    *int
	ShareMainPort *bool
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

// UpdateServerNode selectively updates UUID, Path, RealityTarget, ShortID, or port fields on an inbound node.
func UpdateServerNode(cfgPath, id string, opts UpdateNodeOptions) (*config.Inbound, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	for i := range cfg.Server.Inbounds {
		if cfg.Server.Inbounds[i].ID != id {
			continue
		}
		in := &cfg.Server.Inbounds[i]
		if opts.UUID != nil {
			u := strings.TrimSpace(*opts.UUID)
			if u != "" {
				in.UUID = u
			}
		}
		switch in.Protocol {
		case config.InboundVLESSXHTTP, config.InboundVMessWS:
			if opts.Path != nil {
				p := strings.TrimSpace(*opts.Path)
				if p != "" {
					if !strings.HasPrefix(p, "/") {
						p = "/" + p
					}
					in.Path = p
				}
			}
		case config.InboundVLESSReality:
			if opts.RealityTarget != nil {
				t := strings.TrimSpace(*opts.RealityTarget)
				if t != "" {
					in.RealityTarget = t
				}
			}
			if opts.ShortID != nil {
				s := strings.TrimSpace(*opts.ShortID)
				if s != "" {
					in.ShortID = s
				}
			}
		}
		if opts.ShareMainPort != nil {
			in.ShareMainPort = *opts.ShareMainPort
		}
		if opts.ListenPort != nil {
			in.ListenPort = *opts.ListenPort
		}
		if opts.PublicPort != nil {
			in.PublicPort = *opts.PublicPort
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return nil, err
		}
		cp := *in
		return &cp, nil
	}
	return nil, fmt.Errorf("server node %q not found", id)
}

// SetServerRproxySEnabled toggles Server RproxyS port forwarding and persists config.json.
func SetServerRproxySEnabled(cfgPath string, enabled bool) (*config.RproxySConfig, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	cfg.Server.RproxyS.Enabled = enabled
	if enabled {
		if cfg.Server.RproxyS.TunnelPort == 0 {
			cfg.Server.RproxyS.TunnelPort = 24443
		}
		if strings.TrimSpace(cfg.Server.RproxyS.UUID) == "" {
			cfg.Server.RproxyS.UUID = newUUIDv4()
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	cp := cfg.Server.RproxyS
	return &cp, nil
}

// AddServerL4Relay appends a validated L4 port-forward relay to Server config.
func AddServerL4Relay(cfgPath string, relay config.L4Relay) (*config.L4Relay, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	relay.ID = strings.TrimSpace(relay.ID)
	if relay.ID == "" {
		used := map[string]bool{}
		for _, r := range cfg.Server.L4Relays {
			used[r.ID] = true
		}
		for i := 1; ; i++ {
			cand := fmt.Sprintf("relay_%d", i)
			if !used[cand] {
				relay.ID = cand
				break
			}
		}
	}
	if !relay.Enabled {
		relay.Enabled = true
	}
	relay.Engine = strings.ToLower(strings.TrimSpace(relay.Engine))
	if relay.Engine == "" {
		relay.Engine = "nginx"
	}
	relay.Network = strings.ToLower(strings.TrimSpace(relay.Network))
	if relay.Network == "" {
		relay.Network = "tcp"
	}
	relay.TargetHost = strings.TrimSpace(relay.TargetHost)
	cfg.Server.L4Relays = append(cfg.Server.L4Relays, relay)
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	cp := relay
	return &cp, nil
}

// DeleteServerL4Relay removes an L4 relay by ID and persists config.json.
func DeleteServerL4Relay(cfgPath, id string) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	idx := -1
	for i := range cfg.Server.L4Relays {
		if cfg.Server.L4Relays[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("端口转发 %q 不存在", id)
	}
	cfg.Server.L4Relays = append(cfg.Server.L4Relays[:idx], cfg.Server.L4Relays[idx+1:]...)
	return config.Save(cfgPath, cfg)
}

// ConfigureServerRproxyS updates Server RproxyS tunnel settings and persists config.json.
func ConfigureServerRproxyS(cfgPath string, tunnelPort int, uuid string, tls bool, enabled bool) (*config.RproxySConfig, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	rp := &cfg.Server.RproxyS
	if tunnelPort > 0 {
		rp.TunnelPort = tunnelPort
	} else if rp.TunnelPort == 0 {
		rp.TunnelPort = 24443
	}
	if u := strings.TrimSpace(uuid); u != "" {
		rp.UUID = u
	} else if strings.TrimSpace(rp.UUID) == "" {
		rp.UUID = newUUIDv4()
	}
	rp.TLS = tls
	rp.Enabled = enabled
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	cp := *rp
	return &cp, nil
}

// AddServerRproxySMapping validates and appends a port mapping to Server RproxyS.
func AddServerRproxySMapping(cfgPath string, m config.PortMapping) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	m.Protocol = strings.ToLower(strings.TrimSpace(m.Protocol))
	if m.Protocol == "" {
		m.Protocol = "tcp"
	}
	m.IntIP = strings.TrimSpace(m.IntIP)
	if m.ExtPort < 1 || m.ExtPort > 65535 {
		return fmt.Errorf("无效外部端口: %d", m.ExtPort)
	}
	if m.IntPort < 1 || m.IntPort > 65535 {
		return fmt.Errorf("无效内网目标端口: %d", m.IntPort)
	}
	if m.IntIP == "" {
		return errors.New("内网目标 IP 不能为空")
	}
	for _, existing := range cfg.Server.RproxyS.Mappings {
		if existing.ExtPort == m.ExtPort {
			return fmt.Errorf("外部端口 %d 已存在映射", m.ExtPort)
		}
	}
	cfg.Server.RproxyS.Mappings = append(cfg.Server.RproxyS.Mappings, m)
	return config.Save(cfgPath, cfg)
}

// DeleteServerRproxySMapping removes a RproxyS mapping by external port and persists config.json.
func DeleteServerRproxySMapping(cfgPath string, extPort int) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	idx := -1
	for i, m := range cfg.Server.RproxyS.Mappings {
		if m.ExtPort == extPort {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("未找到外部端口 %d 的映射", extPort)
	}
	cfg.Server.RproxyS.Mappings = append(cfg.Server.RproxyS.Mappings[:idx], cfg.Server.RproxyS.Mappings[idx+1:]...)
	return config.Save(cfgPath, cfg)
}

// UpdateClientWebPort updates Client Web panel port and persists config.json.
func UpdateClientWebPort(cfgPath string, port int) (int, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return 0, err
	}
	if cfg.Role != config.RoleClient || cfg.Client == nil {
		return 0, errors.New("operation requires role=client config")
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("无效 Web 端口: %d", port)
	}
	cfg.Client.Web.Port = port
	if err := config.Save(cfgPath, cfg); err != nil {
		return 0, err
	}
	return port, nil
}

// UpdateClientWebPassword atomically writes a new Client Web panel password (min 16 chars)
// to web-password alongside config.json with mode 0600 without ever returning or logging it.
func UpdateClientWebPassword(cfgPath, password string) (string, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", err
	}
	if cfg.Role != config.RoleClient || cfg.Client == nil {
		return "", errors.New("operation requires role=client config")
	}
	pw := strings.TrimRight(password, "\r\n")
	if len(pw) < 16 {
		return "", errors.New("Web 密码长度至少为 16 位")
	}
	pwPath := filepath.Join(filepath.Dir(cfgPath), "web-password")
	if err := os.MkdirAll(filepath.Dir(pwPath), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(pwPath), ".web-pw-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.WriteString(pw + "\n"); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Rename(tmpName, pwPath); err != nil {
		cleanup()
		return "", err
	}
	return pwPath, nil
}

// UpdateServerDomainPorts updates the server domain, listen port, public port, and NATMode flag.
func UpdateServerDomainPorts(cfgPath, domain string, listenPort, publicPort int) (*config.ServerConfig, error) {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain != "" {
		if !isValidSetupDomain(domain) {
			return nil, fmt.Errorf("域名格式无效: %q", domain)
		}
		cfg.Server.Domain = domain
	}
	if listenPort > 0 {
		if listenPort < 1 || listenPort > 65535 {
			return nil, fmt.Errorf("无效监听端口: %d", listenPort)
		}
		cfg.Server.ListenPort = listenPort
	}
	if publicPort > 0 {
		if publicPort < 1 || publicPort > 65535 {
			return nil, fmt.Errorf("无效公网端口: %d", publicPort)
		}
		cfg.Server.PublicPort = publicPort
	}
	cfg.Server.NATMode = cfg.Server.PublicPort != cfg.Server.ListenPort
	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}
	cp := *cfg.Server
	return &cp, nil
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
			Mode:       in.Mode,
			Extra:      in.Extra,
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
