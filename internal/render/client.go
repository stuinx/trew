package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

const (
	MosdnsClientPath    = "mosdns/config.yaml"
	NftClientPath       = "nftables/trew-client.nft"
	XrayClientPath      = "xray/config.json"
	FWD1ClientPath      = "fwd1/config.json"
	RproxySClientPath   = "rproxys/config.json"
	RproxyCClientPath   = "rproxyc/config.json"
	WireGuardClientPath = "wireguard/wg0.conf"

	clientTProxyPort = 9896
	clientMosdnsAddr = "127.0.0.1:5341"
	clientXrayMark   = 255
)

type nodeSMDef struct {
	name    string
	group   config.NodeSMGroup
	geosite string
	domains []string
}

func nodeSMDefs(sm config.NodeSMConfig) []nodeSMDef {
	return []nodeSMDef{
		{name: "openai", group: sm.OpenAI, geosite: "geosite:openai", domains: []string{"domain:openai.com", "domain:chatgpt.com"}},
		{name: "claude", group: sm.Claude, geosite: "geosite:anthropic", domains: []string{"domain:anthropic.com", "domain:claude.ai"}},
		{name: "google_gemini", group: sm.GoogleGemini, geosite: "geosite:google-gemini", domains: []string{"domain:gemini.google.com", "domain:aistudio.google.com"}},
		{name: "youtube", group: sm.YouTube, geosite: "geosite:youtube", domains: []string{"domain:youtube.com", "domain:googlevideo.com"}},
		{name: "netflix", group: sm.Netflix, geosite: "geosite:netflix", domains: []string{"domain:netflix.com", "domain:nflxvideo.net"}},
		{name: "disney_hbo_hulu", group: sm.DisneyHBOHulu, geosite: "geosite:disney", domains: []string{"domain:disneyplus.com", "domain:hbo.com", "domain:hulu.com"}},
		{name: "hk_tw_media", group: sm.HKTWMedia, geosite: "geosite:bahamut", domains: []string{"domain:bahamut.com.tw", "domain:gamer.com.tw"}},
		{name: "apple", group: sm.Apple, geosite: "geosite:apple-cn", domains: []string{"domain:apple.com", "domain:icloud.com"}},
		{name: "steam", group: sm.Steam, geosite: "geosite:steam", domains: []string{"domain:steampowered.com", "domain:steamcommunity.com"}},
	}
}

// RenderClient compiles a validated Client config into mosdns, nftables, xray, isolated tunnel/FWD, and WireGuard files.
func RenderClient(cfg *config.Config, rulesDir string) ([]FileSpec, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleClient || cfg.Client == nil {
		return nil, errors.New("RenderClient requires role=client")
	}
	if strings.TrimSpace(rulesDir) == "" {
		rulesDir = "/var/lib/trew/rules"
	}
	c := cfg.Client

	var files []FileSpec
	files = append(files,
		FileSpec{Path: MosdnsClientPath, Content: []byte(buildClientMosdns(c, rulesDir)), Mode: 0o644},
		FileSpec{Path: NftClientPath, Content: []byte(buildClientNft(c)), Mode: 0o600},
	)

	_, geositeErr := os.Stat(filepath.Join(rulesDir, "geosite.dat"))
	xrayJSON, err := buildClientXray(c, geositeErr == nil)
	if err != nil {
		return nil, err
	}
	files = append(files, FileSpec{Path: XrayClientPath, Content: xrayJSON, Mode: 0o600})

	if c.FWD1.Enabled {
		fwd1JSON, err := buildClientFWD1(c)
		if err != nil {
			return nil, err
		}
		files = append(files, FileSpec{Path: FWD1ClientPath, Content: fwd1JSON, Mode: 0o600})
	}
	if c.RproxyS.Enabled {
		rpJSON, err := buildClientRproxyS(c)
		if err != nil {
			return nil, err
		}
		files = append(files, FileSpec{Path: RproxySClientPath, Content: rpJSON, Mode: 0o600})
	}
	if c.RproxyC.Enabled {
		rcJSON, err := buildClientRproxyC(c)
		if err != nil {
			return nil, err
		}
		files = append(files, FileSpec{Path: RproxyCClientPath, Content: rcJSON, Mode: 0o600})
	}
	if c.WireGuard.Enabled {
		files = append(files, FileSpec{Path: WireGuardClientPath, Content: []byte(buildClientWireGuard(c.WireGuard)), Mode: 0o600})
	}
	return files, nil
}

func buildClientMosdns(c *config.ClientConfig, rulesDir string) string {
	var b strings.Builder
	b.WriteString("log:\n  level: warn\n\nplugins:\n")

	// Built-in cache with lazy_cache_ttl: 86400
	b.WriteString("  - tag: cache\n    type: cache\n    args:\n      size: 65536\n      lazy_cache_ttl: 86400\n\n")

	// Hosts
	b.WriteString("  - tag: hosts\n    type: hosts\n    args:\n      entries:\n")
	if len(c.DNS.Hosts) == 0 {
		b.WriteString("        - \"localhost 127.0.0.1\"\n")
	} else {
		hostKeys := make([]string, 0, len(c.DNS.Hosts))
		for k := range c.DNS.Hosts {
			hostKeys = append(hostKeys, k)
		}
		sort.Strings(hostKeys)
		for _, k := range hostKeys {
			b.WriteString(fmt.Sprintf("        - %q\n", k+" "+c.DNS.Hosts[k]))
		}
	}

	// Node domains
	nodeDomains := collectNodeDomains(c.Nodes)
	b.WriteString("\n  - tag: node_domains\n    type: domain_set\n    args:\n      exps:\n")
	if len(nodeDomains) == 0 {
		b.WriteString("        - \"full:trew-placeholder.invalid\"\n")
	} else {
		for _, d := range nodeDomains {
			b.WriteString(fmt.Sprintf("        - \"full:%s\"\n", d))
		}
	}

	// force_proxy = listB U NodeCU domains U NodeSM (mode=proxy|node)
	forceProxy := collectForceProxyDomains(c)
	b.WriteString("\n  - tag: force_proxy_domains\n    type: domain_set\n    args:\n      exps:\n")
	if len(forceProxy) == 0 {
		b.WriteString("        - \"full:trew-proxy-placeholder.invalid\"\n")
	} else {
		for _, d := range forceProxy {
			b.WriteString(fmt.Sprintf("        - %q\n", d))
		}
	}

	// force_direct = listW U Apple/Steam when direct
	forceDirect := collectForceDirectDomains(c)
	b.WriteString("\n  - tag: force_direct_domains\n    type: domain_set\n    args:\n      exps:\n")
	if len(forceDirect) == 0 {
		b.WriteString("        - \"full:trew-direct-placeholder.invalid\"\n")
	} else {
		for _, d := range forceDirect {
			b.WriteString(fmt.Sprintf("        - %q\n", d))
		}
	}

	// Mosdns requires listed files to exist, including on a fresh installation.
	b.WriteString("\n  - tag: cn_domains\n    type: domain_set\n    args:\n      exps: [full:trew-cn-placeholder.invalid]\n")
	var domainFiles []string
	for _, name := range []string{"direct-list.txt", "china-list.txt"} {
		file := filepath.Join(rulesDir, name)
		if _, err := os.Stat(file); err == nil {
			domainFiles = append(domainFiles, file)
		}
	}
	if len(domainFiles) > 0 {
		b.WriteString("      files:\n")
		for _, file := range domainFiles {
			fmt.Fprintf(&b, "        - %q\n", file)
		}
	}
	b.WriteString("\n  - tag: chnroute_ips\n    type: ip_set\n    args:\n      ips: [127.0.0.1/32]\n")
	chnRoute := filepath.Join(rulesDir, "chnroute.txt")
	if _, err := os.Stat(chnRoute); err == nil {
		fmt.Fprintf(&b, "      files:\n        - %q\n", chnRoute)
	}

	// Upstreams: CN concurrent & Global DoH
	b.WriteString("\n  - tag: forward_cn\n    type: forward\n    args:\n      concurrent: 2\n      upstreams:\n")
	for _, u := range c.DNS.CNUpstreams {
		b.WriteString(fmt.Sprintf("        - addr: %q\n", strings.TrimSpace(u)))
	}
	b.WriteString("\n  - tag: forward_global\n    type: forward\n    args:\n      concurrent: 2\n      upstreams:\n")
	for _, u := range c.DNS.GlobalDoH {
		b.WriteString(fmt.Sprintf("        - addr: %q\n", strings.TrimSpace(u)))
	}

	// Global sequence (with optional FilterAAAA)
	b.WriteString("\n  - tag: query_global\n    type: sequence\n    args:\n")
	if c.DNS.FilterAAAA {
		b.WriteString("      - matches: qtype 28\n        exec: reject 0\n")
	}
	b.WriteString("      - exec: $forward_global\n")

	b.WriteString(`
  - tag: query_force_proxy
    type: sequence
    args:
      - exec: $query_global
      - exec: nftset ip,trew,listB,ipv4_addr,32

  - tag: query_force_direct
    type: sequence
    args:
      - exec: $forward_cn
      - exec: nftset ip,trew,listW,ipv4_addr,32

  - tag: query_cn_with_check
    type: sequence
    args:
      - exec: $forward_cn
      - matches: "!resp_ip $chnroute_ips"
        exec: drop_resp

  - tag: fallback_cn_global
    type: fallback
    args:
      primary: query_cn_with_check
      secondary: query_global
      threshold: 100
      always_standby: true

  - tag: main_sequence
    type: sequence
    args:
      - exec: $hosts
      - matches: has_resp
        exec: accept
      - exec: $cache
      - matches: has_resp
        exec: accept
      - matches: qname $node_domains
        exec: $forward_cn
      - matches: qname $node_domains
        exec: nftset ip,trew,V2NODE,ipv4_addr,32
      - matches: has_resp
        exec: accept
      - matches: qname $force_proxy_domains
        exec: goto query_force_proxy
      - matches: qname $force_direct_domains
        exec: goto query_force_direct
      - matches: qname $cn_domains
        exec: $fallback_cn_global
      - matches: has_resp
        exec: accept
      - exec: goto query_global

  - tag: udp_server
    type: udp_server
    args:
      entry: main_sequence
      listen: ` + clientMosdnsAddr + `

  - tag: tcp_server
    type: tcp_server
    args:
      entry: main_sequence
      listen: ` + clientMosdnsAddr + "\n")

	return b.String()
}

func buildClientNft(c *config.ClientConfig) string {
	var b strings.Builder
	b.WriteString(`table ip trew {
    set GlobalDNS {
        type ipv4_addr
        flags interval
    }
    set V2NODE {
        type ipv4_addr
        flags interval
    }
    set CHNROUTE {
        type ipv4_addr
        flags interval
    }
    set listB {
        type ipv4_addr
        flags interval, timeout
        timeout 1h
    }
    set listW {
        type ipv4_addr
        flags interval, timeout
        timeout 1h
    }
    set listBlan {
        type ipv4_addr
        flags interval
    }
    set listWlan {
        type ipv4_addr
        flags interval
    }

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "lo" meta mark != 0x9 return
        meta mark != 0x9 fib daddr type local return
        udp dport { 67, 68, 123, 5353 } return
        tcp dport { 5341, 9896 } return
        udp dport { 5341, 9896 } return
`)
	if c.DNS.BlockPort53 {
		b.WriteString("        tcp dport { 53, 853 } drop\n        udp dport { 53, 853 } drop\n")
	} else {
		b.WriteString("        tcp dport 53 return\n        udp dport 53 return\n")
	}
	if c.DNS.BlockQUIC {
		b.WriteString("        udp dport 443 drop\n")
	}
	b.WriteString(fmt.Sprintf(`        ip saddr @listWlan return
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        ip daddr @V2NODE return
        ip daddr @listW return
        ip daddr @CHNROUTE ip daddr != @listB ip saddr != @listBlan return
        meta l4proto { tcp, udp } tproxy to 127.0.0.1:%d meta mark set 0x9 accept
    }

    chain output {
        type route hook output priority mangle; policy accept;
        meta mark 0xff return
        fib daddr type local return
        udp dport { 67, 68, 123, 5353 } return
        tcp dport { 53, 5341, 9896 } return
        udp dport { 53, 5341, 9896 } return
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        ip daddr @V2NODE return
        ip daddr @listW return
        ip daddr @GlobalDNS meta mark set 0x9 accept
        ip daddr @CHNROUTE ip daddr != @listB return
        meta l4proto { tcp, udp } meta mark set 0x9 accept
    }

    chain forward {
        type filter hook forward priority mangle; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
        oifname "wg0" tcp flags syn tcp option maxseg size set rt mtu
        iifname "wg0" tcp flags syn tcp option maxseg size set rt mtu
    }
}
`, clientTProxyPort))
	return b.String()
}

func buildClientXray(c *config.ClientConfig, geosite bool) ([]byte, error) {
	inbounds := []map[string]any{
		{
			"tag":      "tproxy-in",
			"listen":   "127.0.0.1",
			"port":     clientTProxyPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"network":        "tcp,udp",
				"followRedirect": true,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"tproxy": "tproxy"},
			},
		},
	}

	if c.FWD0.Enabled {
		inbounds = append(inbounds, buildFWDInbound("fwd0-in", c.FWD0))
	}

	var outbounds []map[string]any
	nodeTags := map[string]bool{}
	var firstNodeTag string
	for i := range c.Nodes {
		ob := buildNodeOutbound(&c.Nodes[i])
		tag := ob["tag"].(string)
		if firstNodeTag == "" {
			firstNodeTag = tag
		}
		nodeTags[tag] = true
		outbounds = append(outbounds, ob)
	}
	outbounds = append(outbounds,
		map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"mark": clientXrayMark},
			},
		},
		map[string]any{
			"tag":      "blocked",
			"protocol": "blackhole",
		},
	)

	// MainPool balancer if multiple nodes
	var balancers []map[string]any
	defaultProxyTag := firstNodeTag
	if defaultProxyTag == "" {
		defaultProxyTag = "direct"
	}
	if len(c.MainPool) > 0 {
		balancers = append(balancers, map[string]any{
			"tag":      "main-pool",
			"selector": c.MainPool,
		})
	}

	var rules []map[string]any
	if c.FWD0.Enabled {
		lanCIDR := strings.TrimSpace(c.LANCIDR)
		if lanCIDR == "" {
			lanCIDR = "192.168.0.0/16"
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"fwd0-in"},
			"ip":          []string{lanCIDR},
			"outboundTag": "direct",
		})
	}

	// NodeDT IP rules
	if len(c.NodeDT.DirectIPs) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          c.NodeDT.DirectIPs,
			"outboundTag": "direct",
		})
	}
	if len(c.NodeDT.GlobalIPs) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          c.NodeDT.GlobalIPs,
			"outboundTag": defaultProxyTag,
		})
	}
	if len(c.NodeDT.CHNProxyIPs) > 0 {
		dtTag := strings.TrimSpace(c.NodeDT.NodeID)
		if dtTag == "" || !nodeTags[dtTag] {
			dtTag = defaultProxyTag
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          c.NodeDT.CHNProxyIPs,
			"outboundTag": dtTag,
		})
	}

	// NodeCU custom rules
	for _, cu := range c.NodeCU {
		tag := strings.TrimSpace(cu.NodeID)
		if tag == "" {
			tag = defaultProxyTag
		}
		rule := map[string]any{
			"type":        "field",
			"outboundTag": tag,
		}
		if len(cu.Domains) > 0 {
			rule["domain"] = cu.Domains
		}
		if len(cu.CIDRs) > 0 {
			rule["ip"] = cu.CIDRs
		}
		if len(cu.Domains) > 0 || len(cu.CIDRs) > 0 {
			rules = append(rules, rule)
		}
	}

	// NodeSM 9 groups
	for _, def := range nodeSMDefs(c.NodeSM) {
		domains := def.domains
		if geosite {
			domains = append([]string{"ext:geosite.dat:" + strings.TrimPrefix(def.geosite, "geosite:")}, domains...)
		}
		rule := map[string]any{
			"type":   "field",
			"domain": domains,
		}
		switch strings.ToLower(strings.TrimSpace(def.group.Mode)) {
		case "direct":
			rule["outboundTag"] = "direct"
		case "node":
			target := strings.TrimSpace(def.group.Primary)
			if target != "" && nodeTags[target] {
				rule["outboundTag"] = target
			} else {
				rule["outboundTag"] = defaultProxyTag
			}
		default: // proxy
			if len(c.MainPool) > 0 {
				rule["balancerTag"] = "main-pool"
			} else {
				rule["outboundTag"] = defaultProxyTag
			}
		}
		rules = append(rules, rule)
	}

	// Catch-all routing rule
	if len(c.MainPool) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"balancerTag": "main-pool",
		})
	} else {
		rules = append(rules, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": defaultProxyTag,
		})
	}

	routing := map[string]any{
		"domainStrategy": "AsIs",
		"rules":          rules,
	}
	if len(balancers) > 0 {
		routing["balancers"] = balancers
	}

	doc := map[string]any{
		"log":       map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func buildNodeOutbound(n *protocol.Node) map[string]any {
	cp := *n
	cp.Normalize()
	tag := cp.ID
	if tag == "" {
		tag = "node-" + cp.Host
	}

	ss := map[string]any{
		"network":  cp.Transport,
		"security": cp.Security,
		"sockopt": map[string]any{
			"mark": clientXrayMark,
		},
	}
	switch cp.Transport {
	case protocol.TransportXHTTP:
		x := map[string]any{"path": cp.Path}
		if cp.HostHeader != "" {
			x["host"] = cp.HostHeader
		}
		if cp.Mode != "" {
			x["mode"] = cp.Mode
		}
		if extraObj, err := protocol.ParseExtraObject(cp.Extra); err == nil && len(extraObj) > 0 {
			x["extra"] = extraObj
		}
		ss["xhttpSettings"] = x
	case protocol.TransportWS:
		ws := map[string]any{"path": cp.Path}
		if cp.HostHeader != "" {
			ws["headers"] = map[string]any{"Host": cp.HostHeader}
		}
		ss["wsSettings"] = ws
	case protocol.TransportGRPC:
		ss["grpcSettings"] = map[string]any{"serviceName": cp.ServiceName}
	}
	switch cp.Security {
	case protocol.SecurityTLS:
		tlsCfg := map[string]any{}
		if cp.SNI != "" {
			tlsCfg["serverName"] = cp.SNI
		}
		if cp.Fingerprint != "" {
			tlsCfg["fingerprint"] = cp.Fingerprint
		}
		if cp.ECHConfigList != "" {
			tlsCfg["echConfigList"] = cp.ECHConfigList
		}
		ss["tlsSettings"] = tlsCfg
	case protocol.SecurityReality:
		ss["realitySettings"] = map[string]any{
			"serverName":  cp.SNI,
			"fingerprint": cp.Fingerprint,
			"password":    cp.PublicKey,
			"shortId":     cp.ShortID,
		}
	}

	var settings map[string]any
	switch cp.Protocol {
	case protocol.ProtocolVLESS:
		settings = map[string]any{"address": cp.Host, "port": cp.Port, "id": cp.UUID, "encryption": "none"}
		if cp.Flow != "" {
			settings["flow"] = cp.Flow
		}
	case protocol.ProtocolVMess:
		settings = map[string]any{
			"address": cp.Host, "port": cp.Port, "id": cp.UUID, "security": "auto",
		}
	case protocol.ProtocolTrojan:
		settings = map[string]any{
			"servers": []map[string]any{{
				"address":  cp.Host,
				"port":     cp.Port,
				"password": cp.Password,
			}},
		}
	case protocol.ProtocolShadowsocks:
		settings = map[string]any{
			"servers": []map[string]any{{
				"address":  cp.Host,
				"port":     cp.Port,
				"method":   cp.Method,
				"password": cp.Password,
			}},
		}
	case protocol.ProtocolSOCKS5:
		srv := map[string]any{"address": cp.Host, "port": cp.Port}
		if cp.Username != "" {
			srv["users"] = []map[string]any{{"user": cp.Username, "pass": cp.Password}}
		}
		settings = map[string]any{"servers": []map[string]any{srv}}
	}

	return map[string]any{
		"tag":            tag,
		"protocol":       cp.Protocol,
		"settings":       settings,
		"streamSettings": ss,
	}
}

func buildFWDInbound(tag string, f config.FWDConfig) map[string]any {
	port := f.ListenPort
	if port == 0 {
		port = 20443
	}
	return map[string]any{
		"tag":      tag,
		"listen":   "0.0.0.0",
		"port":     port,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    []map[string]any{{"id": f.UUID}},
			"decryption": "none",
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    true,
		},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "none",
			"sockopt": map[string]any{
				"tcpUserTimeout": 15000,
			},
		},
	}
}

func buildClientFWD1(c *config.ClientConfig) ([]byte, error) {
	outbounds := []map[string]any{
		{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"mark": clientXrayMark, "tcpUserTimeout": 15000},
			},
		},
	}
	for i := range c.Nodes {
		if c.Nodes[i].ID == c.FWD1.TargetNode {
			ob := buildNodeOutbound(&c.Nodes[i])
			ss := ob["streamSettings"].(map[string]any)
			ss["sockopt"] = map[string]any{"mark": clientXrayMark, "tcpUserTimeout": 15000}
			outbounds = append([]map[string]any{ob}, outbounds...)
			break
		}
	}
	doc := map[string]any{
		"log":       map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds":  []map[string]any{buildFWDInbound("fwd1-in", c.FWD1)},
		"outbounds": outbounds,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func buildClientRproxyS(c *config.ClientConfig) ([]byte, error) {
	s := &config.ServerConfig{RproxyS: c.RproxyS}
	raw, err := buildServerRproxyS(s)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	// Ensure outbounds carry sockopt.mark: 255 and tcpUserTimeout: 15000.
	doc["outbounds"] = []map[string]any{
		{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"mark": clientXrayMark, "tcpUserTimeout": 15000},
			},
		},
		{"tag": "blocked", "protocol": "blackhole"},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func buildClientRproxyC(c *config.ClientConfig) ([]byte, error) {
	rc := c.RproxyC
	sec := "none"
	if rc.TLS {
		sec = "tls"
	}
	outbounds := []map[string]any{
		{
			"tag":      "rproxyc-tunnel",
			"protocol": "vless",
			"settings": map[string]any{
				"address": rc.Server, "port": rc.Port, "id": rc.UUID, "encryption": "none",
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": sec,
				"sockopt": map[string]any{
					"mark":           clientXrayMark,
					"tcpUserTimeout": 15000,
				},
			},
		},
		{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{
					"mark":           clientXrayMark,
					"tcpUserTimeout": 15000,
				},
			},
		},
	}

	rules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{"bridge"},
			"domain":      []string{"full:rproxy.trew.internal"},
			"outboundTag": "rproxyc-tunnel",
		},
		{
			"type":        "field",
			"inboundTag":  []string{"bridge"},
			"outboundTag": "direct",
		},
	}

	doc := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"reverse": map[string]any{
			"bridges": []map[string]any{
				{"tag": "bridge", "domain": "rproxy.trew.internal"},
			},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"rules": rules,
		},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func buildClientWireGuard(wg config.WireGuardConfig) string {
	port := wg.Port
	if port == 0 {
		port = 51820
	}
	subnet := strings.TrimSpace(wg.Subnet)
	if subnet == "" {
		subnet = "172.16.66.1/24"
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("Address = " + subnet + "\n")
	b.WriteString("ListenPort = " + strconv.Itoa(port) + "\n")
	b.WriteString("# PrivateKey = <configure-wireguard-private-key>\n")
	if strings.TrimSpace(wg.Endpoint) != "" {
		b.WriteString("\n# Endpoint = " + strings.TrimSpace(wg.Endpoint) + "\n")
	}
	return b.String()
}

func collectNodeDomains(nodes []protocol.Node) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range nodes {
		h := strings.TrimSpace(n.Host)
		if h == "" || net.ParseIP(h) != nil || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func collectForceProxyDomains(c *config.ClientConfig) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range c.DNS.ListB {
		add(d)
	}
	for _, cu := range c.NodeCU {
		for _, d := range cu.Domains {
			add(d)
		}
	}
	for _, def := range nodeSMDefs(c.NodeSM) {
		m := strings.ToLower(strings.TrimSpace(def.group.Mode))
		if m == "proxy" || m == "node" {
			for _, d := range def.domains {
				add(d)
			}
		}
	}
	sort.Strings(out)
	return out
}

func collectForceDirectDomains(c *config.ClientConfig) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range c.DNS.ListW {
		add(d)
	}
	for _, def := range nodeSMDefs(c.NodeSM) {
		if (def.name == "apple" || def.name == "steam") && strings.EqualFold(strings.TrimSpace(def.group.Mode), "direct") {
			for _, d := range def.domains {
				add(d)
			}
		}
	}
	sort.Strings(out)
	return out
}
