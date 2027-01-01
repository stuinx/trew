// Package config defines the single-source-of-truth schema, validation, and atomic storage for trew.
package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/stuinx/trew/internal/protocol"
)

const (
	SchemaVersion = 1

	RoleServer = "server"
	RoleClient = "client"

	PresetFull    = "full"
	PresetLanding = "landing"
	PresetRelay   = "relay"

	InboundVLESSXHTTP   = "vless-xhttp"
	InboundVMessWS      = "vmess-ws"
	InboundVLESSReality = "vless-reality"

	CertHTTP01     = "http-01"
	CertCFDNS01    = "cf-dns01"
	CertPEM        = "pem"
	CertSelfSigned = "self-signed"
)

// Config is the root configuration persisted at /etc/trew/config.json.
type Config struct {
	SchemaVersion int           `json:"schema_version"`
	Role          string        `json:"role"`
	Server        *ServerConfig `json:"server,omitempty"`
	Client        *ClientConfig `json:"client,omitempty"`
}

type ServerConfig struct {
	Preset     string        `json:"preset"`
	Domain     string        `json:"domain,omitempty"`
	ListenPort int           `json:"listen_port"`
	PublicPort int           `json:"public_port"`
	NATMode    bool          `json:"nat_mode,omitempty"`
	DecoyRoot  string        `json:"decoy_root,omitempty"`
	Cert       CertConfig    `json:"cert"`
	EnableDoH  bool          `json:"enable_doh"`
	Unbound    UnboundConfig `json:"unbound"`
	Inbounds   []Inbound     `json:"inbounds"`
	L4Relays   []L4Relay     `json:"l4_relays,omitempty"`
	RproxyS    RproxySConfig `json:"rproxys,omitempty"`
}

type CertConfig struct {
	Mode      string `json:"mode"`
	ACMEEmail string `json:"acme_email,omitempty"`
	CertPath  string `json:"cert_path,omitempty"`
	KeyPath   string `json:"key_path,omitempty"`
}

type UnboundConfig struct {
	Enabled          bool     `json:"enabled"`
	ForwardUpstreams []string `json:"forward_upstreams,omitempty"`
}

// Inbound describes a Server node.
// Pipeline A (HTTP path multiplexing via Nginx): vless-xhttp, vmess-ws.
// Pipeline B (direct or stream_ssl_preread): vless-reality.
type Inbound struct {
	ID            string `json:"id"`
	Enabled       bool   `json:"enabled"`
	Protocol      string `json:"protocol"`
	UUID          string `json:"uuid"`
	Path          string `json:"path,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Extra         string `json:"extra,omitempty"`
	Host          string `json:"host,omitempty"`
	SNI           string `json:"sni,omitempty"`
	ListenPort    int    `json:"listen_port,omitempty"`
	PublicPort    int    `json:"public_port,omitempty"`
	ShareMainPort bool   `json:"share_main_port,omitempty"`
	RealityTarget string `json:"reality_target,omitempty"`
	PrivateKey    string `json:"private_key,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
}

type L4Relay struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Engine     string `json:"engine"` // nginx | nftables | xray
	Network    string `json:"network"`
	ListenPort int    `json:"listen_port"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
}

type RproxySConfig struct {
	Enabled    bool          `json:"enabled"`
	TunnelPort int           `json:"tunnel_port,omitempty"`
	UUID       string        `json:"uuid,omitempty"`
	TLS        bool          `json:"tls,omitempty"`
	Mappings   []PortMapping `json:"mappings,omitempty"`
}

type RproxyCConfig struct {
	Enabled  bool          `json:"enabled"`
	Server   string        `json:"server,omitempty"`
	Port     int           `json:"port,omitempty"`
	UUID     string        `json:"uuid,omitempty"`
	TLS      bool          `json:"tls,omitempty"`
	Mappings []PortMapping `json:"mappings,omitempty"`
}

type PortMapping struct {
	Protocol string `json:"protocol"` // tcp | udp | tcp,udp
	ExtPort  int    `json:"ext_port"`
	IntIP    string `json:"int_ip"`
	IntPort  int    `json:"int_port"`
}

type ClientConfig struct {
	LANIface  string          `json:"lan_iface,omitempty"`
	LANCIDR   string          `json:"lan_cidr,omitempty"`
	Nodes     []protocol.Node `json:"nodes"`
	MainPool  []string        `json:"main_pool,omitempty"`
	NodeSM    NodeSMConfig    `json:"node_sm"`
	NodeCU    []CustomRule    `json:"node_cu,omitempty"`
	NodeDT    NodeDTConfig    `json:"node_dt"`
	DNS       DNSConfig       `json:"dns"`
	FWD0      FWDConfig       `json:"fwd0"`
	FWD1      FWDConfig       `json:"fwd1"`
	RproxyS   RproxySConfig   `json:"rproxys"`
	RproxyC   RproxyCConfig   `json:"rproxyc"`
	WireGuard WireGuardConfig `json:"wireguard"`
	DDNS      DDNSConfig      `json:"ddns"`
	Web       WebConfig       `json:"web"`
}

type NodeSMGroup struct {
	Mode    string `json:"mode"` // direct | proxy | node
	Primary string `json:"primary,omitempty"`
	Backup  string `json:"backup,omitempty"`
}

// NodeSMConfig holds the 9 modernized split groups.
type NodeSMConfig struct {
	OpenAI        NodeSMGroup `json:"openai"`
	Claude        NodeSMGroup `json:"claude"`
	GoogleGemini  NodeSMGroup `json:"google_gemini"`
	YouTube       NodeSMGroup `json:"youtube"`
	Netflix       NodeSMGroup `json:"netflix"`
	DisneyHBOHulu NodeSMGroup `json:"disney_hbo_hulu"`
	HKTWMedia     NodeSMGroup `json:"hk_tw_media"`
	Apple         NodeSMGroup `json:"apple"`
	Steam         NodeSMGroup `json:"steam"`
}

type CustomRule struct {
	Name    string   `json:"name"`
	NodeID  string   `json:"node_id"`
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
}

type NodeDTConfig struct {
	NodeID      string   `json:"node_id,omitempty"`
	DirectIPs   []string `json:"direct_ips,omitempty"`
	GlobalIPs   []string `json:"global_ips,omitempty"`
	CHNProxyIPs []string `json:"chn_proxy_ips,omitempty"`
}

type DNSConfig struct {
	Listen      string            `json:"listen"`
	CNUpstreams []string          `json:"cn_upstreams"`
	GlobalDoH   []string          `json:"global_doh"`
	BlockPort53 bool              `json:"block_port_53"`
	BlockQUIC   bool              `json:"block_quic"`
	FilterAAAA  bool              `json:"filter_aaaa"`
	Hosts       map[string]string `json:"hosts,omitempty"`
	ListB       []string          `json:"list_b,omitempty"`
	ListW       []string          `json:"list_w,omitempty"`
	AdBlock     AdBlockConfig     `json:"adblock"`
}

type AdBlockConfig struct {
	Enabled bool     `json:"enabled"`
	URLs    []string `json:"urls,omitempty"`
}

type FWDConfig struct {
	Enabled    bool   `json:"enabled"`
	ListenPort int    `json:"listen_port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	UUID       string `json:"uuid,omitempty"`
	TargetNode string `json:"target_node,omitempty"`
}

type WireGuardConfig struct {
	Enabled  bool   `json:"enabled"`
	Port     int    `json:"port,omitempty"`
	Subnet   string `json:"subnet,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type DDNSConfig struct {
	Enabled  bool   `json:"enabled"`
	Hostname string `json:"hostname,omitempty"`
	Interval int    `json:"interval_sec,omitempty"`
}

type WebConfig struct {
	Port    int  `json:"port"`
	LANOnly bool `json:"lan_only"`
}

// DefaultServerConfig creates a valid starter configuration for the given Server preset.
func DefaultServerConfig(preset string) *Config {
	if preset == "" {
		preset = PresetFull
	}
	s := &ServerConfig{
		Preset:     preset,
		ListenPort: 443,
		PublicPort: 443,
		Cert:       CertConfig{Mode: CertHTTP01},
		EnableDoH:  preset == PresetFull,
		Unbound:    UnboundConfig{Enabled: preset == PresetFull},
	}
	switch preset {
	case PresetFull:
		s.Domain = "example.com"
		s.Inbounds = []Inbound{{
			ID:       "main",
			Enabled:  true,
			Protocol: InboundVLESSXHTTP,
			UUID:     newUUIDv4(),
			Path:     "/" + randomHex(8),
		}}
	case PresetLanding:
		s.Cert.Mode = ""
		priv, pub, err := GenerateRealityKeyPair()
		if err != nil {
			panic(fmt.Sprintf("generate reality key pair: %v", err))
		}
		s.Inbounds = []Inbound{{
			ID:            "main",
			Enabled:       true,
			Protocol:      InboundVLESSReality,
			UUID:          newUUIDv4(),
			ListenPort:    443,
			PublicPort:    443,
			RealityTarget: "www.microsoft.com:443",
			PrivateKey:    priv,
			PublicKey:     pub,
			ShortID:       randomHex(4),
		}}
	case PresetRelay:
		s.Cert.Mode = ""
		s.RproxyS = RproxySConfig{
			Enabled:    true,
			TunnelPort: 24443,
			UUID:       newUUIDv4(),
			TLS:        true,
		}
	}
	return &Config{
		SchemaVersion: SchemaVersion,
		Role:          RoleServer,
		Server:        s,
	}
}

// DefaultClientConfig creates a valid starter configuration for a Gateway client.
func DefaultClientConfig() *Config {
	return &Config{
		SchemaVersion: SchemaVersion,
		Role:          RoleClient,
		Client: &ClientConfig{
			NodeSM: NodeSMConfig{
				OpenAI:        NodeSMGroup{Mode: "proxy"},
				Claude:        NodeSMGroup{Mode: "proxy"},
				GoogleGemini:  NodeSMGroup{Mode: "proxy"},
				YouTube:       NodeSMGroup{Mode: "proxy"},
				Netflix:       NodeSMGroup{Mode: "proxy"},
				DisneyHBOHulu: NodeSMGroup{Mode: "proxy"},
				HKTWMedia:     NodeSMGroup{Mode: "proxy"},
				Apple:         NodeSMGroup{Mode: "direct"},
				Steam:         NodeSMGroup{Mode: "direct"},
			},
			DNS: DNSConfig{
				Listen:      ":53",
				CNUpstreams: []string{"223.5.5.5", "119.29.29.29"},
				GlobalDoH:   []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
				BlockPort53: true,
				BlockQUIC:   false,
				FilterAAAA:  true,
				AdBlock: AdBlockConfig{
					Enabled: true,
					URLs:    []string{"https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt"},
				},
			},
			FWD0: FWDConfig{
				ListenPort: 20443,
				Protocol:   InboundVLESSReality,
			},
			FWD1: FWDConfig{
				ListenPort: 20444,
				Protocol:   InboundVLESSReality,
			},
			WireGuard: WireGuardConfig{
				Port:   51820,
				Subnet: "172.16.66.0/24",
			},
			DDNS: DDNSConfig{
				Interval: 300,
			},
			Web: WebConfig{
				Port:    443,
				LANOnly: true,
			},
		},
	}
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

// GenerateRealityKeyPair generates a raw-base64url X25519 key pair for REALITY.
func GenerateRealityKeyPair() (priv, pub string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()),
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		nil
}
