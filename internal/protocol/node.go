// Package protocol defines normalized proxy nodes, URI parsing/export, and relay rewriting.
package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	ProtocolVLESS       = "vless"
	ProtocolVMess       = "vmess"
	ProtocolTrojan      = "trojan"
	ProtocolShadowsocks = "ss"
	ProtocolSOCKS5      = "socks5"

	TransportTCP   = "tcp"
	TransportXHTTP = "xhttp"
	TransportWS    = "ws"
	TransportGRPC  = "grpc"

	SecurityNone    = "none"
	SecurityTLS     = "tls"
	SecurityReality = "reality"
)

// Node is the canonical representation shared by Server exports and Client outbounds.
type Node struct {
	ID            string `json:"id"`
	Remark        string `json:"remark,omitempty"`
	Protocol      string `json:"protocol"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	UUID          string `json:"uuid,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	Method        string `json:"method,omitempty"`
	AlterID       int    `json:"alter_id,omitempty"`
	Transport     string `json:"transport,omitempty"`
	Security      string `json:"security,omitempty"`
	Flow          string `json:"flow,omitempty"`
	SNI           string `json:"sni,omitempty"`
	HostHeader    string `json:"host_header,omitempty"`
	Path          string `json:"path,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Extra         string `json:"extra,omitempty"`
	ServiceName   string `json:"service_name,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	ECHConfigList string `json:"ech_config_list,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
	AllowInsecure bool   `json:"allow_insecure,omitempty"`
}

// Normalize lowercases canonical enum fields and fills safe defaults.
func (n *Node) Normalize() {
	n.ID = strings.TrimSpace(n.ID)
	n.Remark = strings.TrimSpace(n.Remark)
	n.Protocol = strings.ToLower(strings.TrimSpace(n.Protocol))
	if n.Protocol == "shadowsocks" {
		n.Protocol = ProtocolShadowsocks
	}
	n.Host = strings.TrimSpace(n.Host)
	n.Transport = strings.ToLower(strings.TrimSpace(n.Transport))
	if n.Transport == "" {
		n.Transport = TransportTCP
	}
	n.Security = strings.ToLower(strings.TrimSpace(n.Security))
	if n.Security == "" {
		n.Security = SecurityNone
	}
	n.SNI = strings.TrimSpace(n.SNI)
	n.HostHeader = strings.TrimSpace(n.HostHeader)
	n.Path = strings.TrimSpace(n.Path)
	n.Mode = strings.TrimSpace(n.Mode)
	n.Extra = strings.TrimSpace(n.Extra)
	n.ServiceName = strings.TrimSpace(n.ServiceName)
	n.Flow = strings.TrimSpace(n.Flow)
	n.Fingerprint = strings.TrimSpace(n.Fingerprint)
	n.ECHConfigList = strings.TrimSpace(n.ECHConfigList)
	n.PublicKey = strings.TrimSpace(n.PublicKey)
	n.ShortID = strings.TrimSpace(n.ShortID)
	if n.Protocol == ProtocolVMess {
		n.AlterID = 0
	}
}

// ParseExtraObject validates that raw (when non-empty) is a single JSON object
// and returns its decoded map representation.
func ParseExtraObject(raw string) (map[string]any, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("invalid extra JSON object: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("extra must be a single JSON object")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("extra must contain only a single JSON object")
	}
	return obj, nil
}

// Validate checks required fields for the node's protocol, transport, and security layer.
func (n *Node) Validate() error {
	if n == nil {
		return errors.New("node is nil")
	}
	n.Normalize()
	if n.Host == "" {
		return errors.New("node host is required")
	}
	if n.Port < 1 || n.Port > 65535 {
		return fmt.Errorf("invalid port %d", n.Port)
	}
	switch n.Protocol {
	case ProtocolVLESS:
		if n.UUID == "" {
			return errors.New("vless requires uuid")
		}
	case ProtocolVMess:
		if n.UUID == "" {
			return errors.New("vmess requires uuid")
		}
	case ProtocolTrojan:
		if n.Password == "" {
			return errors.New("trojan requires password")
		}
	case ProtocolShadowsocks:
		if n.Method == "" || n.Password == "" {
			return errors.New("ss requires method and password")
		}
	case ProtocolSOCKS5:
		// username and password are optional for socks5
	default:
		return fmt.Errorf("unsupported protocol %q", n.Protocol)
	}
	switch n.Transport {
	case TransportTCP, TransportXHTTP, TransportWS, TransportGRPC:
	default:
		return fmt.Errorf("unsupported transport %q", n.Transport)
	}
	switch n.Security {
	case SecurityNone, SecurityTLS:
	case SecurityReality:
		if n.Protocol != ProtocolVLESS {
			return errors.New("reality security requires vless protocol")
		}
		if n.PublicKey == "" {
			return errors.New("reality requires public_key")
		}
	default:
		return fmt.Errorf("unsupported security %q", n.Security)
	}
	if n.Extra != "" {
		if _, err := ParseExtraObject(n.Extra); err != nil {
			return err
		}
	}
	return nil
}

// RedactedSummary returns a human-readable line with no credentials, UUIDs, or secret paths.
func (n *Node) RedactedSummary() string {
	cp := *n
	cp.Normalize()
	label := cp.ID
	if label == "" {
		label = cp.Remark
	}
	if label == "" {
		label = "node"
	}
	return fmt.Sprintf("%s · %s/%s/%s · %s", label, cp.Protocol, cp.Transport, cp.Security, net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)))
}
