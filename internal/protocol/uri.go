package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// BatchResult holds parsed nodes, warnings, and per-line errors from multi-line URI input.
type BatchResult struct {
	Nodes    []Node   `json:"nodes"`
	Warnings []string `json:"warnings,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

// ParseURI parses vless://, vmess://, trojan://, ss://, or socks5:// share links.
func ParseURI(raw string) (*Node, []string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, errors.New("empty URI")
	}
	lower := strings.ToLower(raw)
	var (
		n     *Node
		warns []string
		err   error
	)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		n, warns, err = parseVLESS(raw)
	case strings.HasPrefix(lower, "vmess://"):
		n, warns, err = parseVMess(raw)
	case strings.HasPrefix(lower, "trojan://"):
		n, warns, err = parseTrojan(raw)
	case strings.HasPrefix(lower, "ss://"):
		n, warns, err = parseShadowsocks(raw)
	case strings.HasPrefix(lower, "socks5://") || strings.HasPrefix(lower, "socks://"):
		n, warns, err = parseSOCKS5(raw)
	default:
		return nil, nil, fmt.Errorf("unsupported URI scheme")
	}
	if err != nil {
		return nil, warns, err
	}
	if err := n.Validate(); err != nil {
		return nil, warns, err
	}
	return n, warns, nil
}

// ParseBatch parses one URI per non-empty, non-comment line.
func ParseBatch(text string) BatchResult {
	var res BatchResult
	usedIDs := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, warns, err := ParseURI(line)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		if n.ID == "" {
			base := slugID(n.Remark)
			if base == "" {
				base = fmt.Sprintf("node-%d", len(res.Nodes)+1)
			}
			id := base
			for suffix := 2; usedIDs[id]; suffix++ {
				id = fmt.Sprintf("%s-%d", base, suffix)
			}
			n.ID = id
		}
		usedIDs[n.ID] = true
		res.Nodes = append(res.Nodes, *n)
		for _, w := range warns {
			res.Warnings = append(res.Warnings, fmt.Sprintf("line %d: %s", i+1, w))
		}
	}
	return res
}

// ExportURI formats a normalized Node as a standard share link.
func ExportURI(n *Node) (string, error) {
	if err := n.Validate(); err != nil {
		return "", err
	}
	cp := *n
	cp.Normalize()
	remark := cp.Remark
	if remark == "" {
		remark = cp.ID
	}

	switch cp.Protocol {
	case ProtocolVLESS:
		q := url.Values{}
		q.Set("type", cp.Transport)
		q.Set("security", cp.Security)
		if cp.Flow != "" {
			q.Set("flow", cp.Flow)
		}
		if cp.SNI != "" {
			q.Set("sni", cp.SNI)
		}
		if cp.HostHeader != "" {
			q.Set("host", cp.HostHeader)
		}
		if cp.Path != "" {
			q.Set("path", cp.Path)
		}
		if cp.Mode != "" {
			q.Set("mode", cp.Mode)
		}
		if cp.Extra != "" {
			q.Set("extra", cp.Extra)
		}
		if cp.ServiceName != "" {
			q.Set("serviceName", cp.ServiceName)
		}
		if cp.Fingerprint != "" {
			q.Set("fp", cp.Fingerprint)
		}
		if cp.ECHConfigList != "" {
			// XTLS/Xray-core Discussion #716 (4.4.3): query parameter "ech" maps to tlsSettings.echConfigList
			q.Set("ech", cp.ECHConfigList)
		}
		if cp.PublicKey != "" {
			q.Set("pbk", cp.PublicKey)
		}
		if cp.ShortID != "" {
			q.Set("sid", cp.ShortID)
		}
		if cp.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u := url.URL{
			Scheme:   ProtocolVLESS,
			User:     url.User(cp.UUID),
			Host:     net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
			RawQuery: q.Encode(),
			Fragment: remark,
		}
		return u.String(), nil

	case ProtocolVMess:
		payload := map[string]any{
			"v":    "2",
			"ps":   remark,
			"add":  cp.Host,
			"port": strconv.Itoa(cp.Port),
			"id":   cp.UUID,
			"aid":  "0",
			"net":  cp.Transport,
			"host": cp.HostHeader,
			"path": cp.Path,
			"tls":  "",
			"sni":  cp.SNI,
		}
		if cp.Security == SecurityTLS {
			payload["tls"] = "tls"
		}
		if cp.ECHConfigList != "" {
			payload["ech"] = cp.ECHConfigList
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(data), nil

	case ProtocolTrojan:
		q := url.Values{}
		q.Set("type", cp.Transport)
		if cp.Security != SecurityNone {
			q.Set("security", cp.Security)
		}
		if cp.SNI != "" {
			q.Set("sni", cp.SNI)
		}
		if cp.HostHeader != "" {
			q.Set("host", cp.HostHeader)
		}
		if cp.Path != "" {
			q.Set("path", cp.Path)
		}
		if cp.Mode != "" {
			q.Set("mode", cp.Mode)
		}
		if cp.Extra != "" {
			q.Set("extra", cp.Extra)
		}
		if cp.ServiceName != "" {
			q.Set("serviceName", cp.ServiceName)
		}
		if cp.ECHConfigList != "" {
			q.Set("ech", cp.ECHConfigList)
		}
		if cp.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u := url.URL{
			Scheme:   ProtocolTrojan,
			User:     url.User(cp.Password),
			Host:     net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
			RawQuery: q.Encode(),
			Fragment: remark,
		}
		return u.String(), nil

	case ProtocolShadowsocks:
		creds := base64.RawURLEncoding.EncodeToString([]byte(cp.Method + ":" + cp.Password))
		u := url.URL{
			Scheme:   ProtocolShadowsocks,
			Host:     net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
			Fragment: remark,
		}
		return "ss://" + creds + "@" + u.Host + func() string {
			if u.Fragment == "" {
				return ""
			}
			return "#" + url.QueryEscape(u.Fragment)
		}(), nil

	case ProtocolSOCKS5:
		var user *url.Userinfo
		if cp.Username != "" {
			user = url.UserPassword(cp.Username, cp.Password)
		}
		u := url.URL{
			Scheme:   ProtocolSOCKS5,
			User:     user,
			Host:     net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
			Fragment: remark,
		}
		return u.String(), nil

	default:
		return "", fmt.Errorf("unsupported protocol %q", cp.Protocol)
	}
}

// RewriteRelay rewrites a share link's dial address to dialAddr (host:port) while preserving
// TLS SNI, Host header, path, and REALITY parameters from the original node.
func RewriteRelay(rawURI, dialAddr string) (string, error) {
	n, _, err := ParseURI(rawURI)
	if err != nil {
		return "", err
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(dialAddr))
	if err != nil {
		return "", fmt.Errorf("relay address must be host:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid relay port %q", portStr)
	}
	if n.Security == SecurityTLS && n.SNI == "" {
		n.SNI = n.Host
	}
	if (n.Transport == TransportWS || n.Transport == TransportXHTTP) && n.HostHeader == "" {
		if n.SNI != "" {
			n.HostHeader = n.SNI
		} else {
			n.HostHeader = n.Host
		}
	}
	n.Host = host
	n.Port = port
	return ExportURI(n)
}

func parseVLESS(raw string) (*Node, []string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, redactedParseErr(ProtocolVLESS, err)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, nil, err
	}
	q := u.Query()
	n := &Node{
		Protocol:      ProtocolVLESS,
		Host:          u.Hostname(),
		Port:          port,
		UUID:          u.User.Username(),
		Remark:        u.Fragment,
		Transport:     q.Get("type"),
		Security:      q.Get("security"),
		Flow:          q.Get("flow"),
		SNI:           q.Get("sni"),
		HostHeader:    q.Get("host"),
		Path:          q.Get("path"),
		Mode:          q.Get("mode"),
		Extra:         q.Get("extra"),
		ServiceName:   q.Get("serviceName"),
		Fingerprint:   q.Get("fp"),
		ECHConfigList: q.Get("ech"),
		PublicKey:     q.Get("pbk"),
		ShortID:       q.Get("sid"),
		AllowInsecure: q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true"),
	}
	return n, nil, nil
}

func parseTrojan(raw string) (*Node, []string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, redactedParseErr(ProtocolTrojan, err)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, nil, err
	}
	q := u.Query()
	sec := q.Get("security")
	if sec == "" {
		sec = SecurityTLS
	}
	n := &Node{
		Protocol:      ProtocolTrojan,
		Host:          u.Hostname(),
		Port:          port,
		Password:      u.User.Username(),
		Remark:        u.Fragment,
		Transport:     q.Get("type"),
		Security:      sec,
		SNI:           q.Get("sni"),
		HostHeader:    q.Get("host"),
		Path:          q.Get("path"),
		Mode:          q.Get("mode"),
		Extra:         q.Get("extra"),
		ServiceName:   q.Get("serviceName"),
		ECHConfigList: q.Get("ech"),
		AllowInsecure: q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true"),
	}
	return n, nil, nil
}

func parseVMess(raw string) (*Node, []string, error) {
	encoded := strings.TrimSpace(raw[len("vmess://"):])
	decoded, err := decodeBase64Flexible(encoded)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid vmess base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, nil, fmt.Errorf("invalid vmess JSON: %w", err)
	}
	port, err := parsePort(fmt.Sprint(m["port"]))
	if err != nil {
		return nil, nil, err
	}
	sec := SecurityNone
	if strings.EqualFold(strField(m, "tls"), "tls") {
		sec = SecurityTLS
	}
	n := &Node{
		Protocol:      ProtocolVMess,
		Host:          strField(m, "add"),
		Port:          port,
		UUID:          strField(m, "id"),
		Remark:        strField(m, "ps"),
		Transport:     strField(m, "net"),
		Security:      sec,
		HostHeader:    strField(m, "host"),
		Path:          strField(m, "path"),
		SNI:           strField(m, "sni"),
		ECHConfigList: strField(m, "ech"),
	}
	return n, nil, nil
}

func parseShadowsocks(raw string) (*Node, []string, error) {
	body := raw[len("ss://"):]
	remark := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		remark, _ = url.QueryUnescape(body[idx+1:])
		body = body[:idx]
	}
	var method, password, hostPort string
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		// SIP002 format: base64(method:password)@host:port
		userPart := body[:at]
		hostPort = body[at+1:]
		if q := strings.IndexByte(hostPort, '?'); q >= 0 {
			hostPort = hostPort[:q]
		}
		if colon := strings.IndexByte(userPart, ':'); colon >= 0 {
			method = userPart[:colon]
			password = userPart[colon+1:]
		} else {
			dec, err := decodeBase64Flexible(userPart)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid ss userinfo: %w", err)
			}
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) != 2 {
				return nil, nil, errors.New("ss userinfo must be method:password")
			}
			method, password = parts[0], parts[1]
		}
	} else {
		// Legacy format: base64(method:password@host:port)
		dec, err := decodeBase64Flexible(body)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid ss base64: %w", err)
		}
		at := strings.LastIndexByte(string(dec), '@')
		if at < 0 {
			return nil, nil, errors.New("invalid legacy ss URI")
		}
		parts := strings.SplitN(string(dec[:at]), ":", 2)
		if len(parts) != 2 {
			return nil, nil, errors.New("ss userinfo must be method:password")
		}
		method, password = parts[0], parts[1]
		hostPort = string(dec[at+1:])
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ss host:port: %w", err)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, nil, err
	}
	return &Node{
		Protocol: ProtocolShadowsocks,
		Host:     host,
		Port:     port,
		Method:   method,
		Password: password,
		Remark:   remark,
	}, nil, nil
}

func parseSOCKS5(raw string) (*Node, []string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, redactedParseErr(ProtocolSOCKS5, err)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, nil, err
	}
	pass, _ := u.User.Password()
	return &Node{
		Protocol: ProtocolSOCKS5,
		Host:     u.Hostname(),
		Port:     port,
		Username: u.User.Username(),
		Password: pass,
		Remark:   u.Fragment,
	}, nil, nil
}

func redactedParseErr(scheme string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return fmt.Errorf("invalid %s URI: %v", scheme, urlErr.Err)
	}
	return fmt.Errorf("invalid %s URI", scheme)
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if data, err := enc.DecodeString(s); err == nil {
			return data, nil
		}
	}
	return nil, errors.New("not valid base64")
}

func strField(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func slugID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
				b.WriteByte('-')
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
