# trew Architecture & Design

`trew` is a clean-slate, low-complexity successor to `de_GWD` built around **system packages + official `xray` + a single Go binary (`trew`)**, preserving `de_GWD`'s classic terminal experience while natively supporting modern OSes, protocols, and safe atomic updates.

## 1. Target Platforms
- **Debian 12 / 13** (`systemd`, `amd64` / `arm64`). Debian 12 does **not** add third-party Nginx repos; `trew` detects `http_v3_module` via `nginx -V` and disables QUIC/Alt-Svc automatically if absent.
- **Alpine Linux 3.20+** (`OpenRC`, `amd64` / `arm64`).
- **Dependency allowlist**: Phase 0 uses pure Go standard library. Later phases may only add `github.com/miekg/dns`, `golang.org/x/crypto`, and `golang.org/x/net`.

## 2. Component Matrix
| Role | Runtime Components | Replaced Legacy Components |
| --- | --- | --- |
| **Server** | Self-managed `trew-nginx` (`nginx -c .../nginx/nginx.conf`, distro `nginx.service` disabled), self-managed `trew-unbound` (`127.0.0.1:5353`, distro `unbound.service` / `unbound-resolvconf.service` disabled), official `xray`, `trew` (built-in DoH `/dq`, ACME, menu/CLI) | `caddy`, `haproxy`, custom-compiled `nginx`, external `doh-server`, `acme.sh` |
| **Client (Gateway)** | Official `xray` (main `trew-xray` + on-demand isolated `trew-fwd1` / `trew-rproxys` / `trew-rproxyc`), official `mosdns v5` (`127.0.0.1:5341`, single cache + split + native Netlink `nftset` with `mask4: 32`), `trew` (`:53` thin adblock hot-swap + in-memory ring stats, native TLS `net/http` zero-build embedded Web UI, node failover, WG/CF DDNS) | `nginx` on Client, Docker Pi-hole, `2x smartdns`, `coredns`, `php-fpm`, `yq`, `caddy` |

## 3. Unified Protocol Matrix
- **Server Pipeline A (HTTP path multiplexing via standalone Nginx)**:
  - Default Full install creates a single `VLESS + XHTTP + TLS` primary node.
  - For CDN deployments, the recommended client mode is `packet-up`. Enable ECH when the CDN edge supports it. The origin keeps its own TLS certificate for the CDN-to-Nginx connection.
  - Additional `VLESS + XHTTP + TLS` nodes share domain/port/cert with independent UUID & path on `127.0.0.1:10081+`, with `client_max_body_size 0` and `proxy_request_buffering off`.
  - An XHTTP inbound accepts optional `mode` and `extra` fields. Leave the server mode unset when clients need to use different XHTTP modes. Store `extra` as a JSON object encoded in a string. trew renders it as the `xhttpSettings.extra` object.
  - Legacy `VMess + WS + TLS` migration nodes support independent `host`, `sni`, `listen_port`, and `public_port` and can be removed cleanly after migration.
- **Server Pipeline B (Direct / SNI passthrough)**:
  - REALITY is an optional low-latency direct path.
  - `VLESS + REALITY + Vision` on a dedicated port or sharing the main TCP port via Nginx `stream_ssl_preread` (all HTTP virtual hosts on the main port listen on `127.0.0.1:10443 ssl proxy_protocol`, shared REALITY Xray inbounds enable `acceptProxyProtocol: true`, UDP `quic reuseport` stays on the main port once).
  - Relay preset (`RproxyS` and `nftables` L4 relays) renders firewall rules in Phase 0; full tunnel/forwarding service rendering arrives in Phase 1.
- **Client Outbound Normalization**:
  - Single or batch paste of standard URIs: `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://` (with safe redacted errors and Unicode-safe deduplicated node IDs).
  - `trew node relay-link --via host:port` can select a tested CDN edge address. It preserves the original TLS SNI, HTTP Host, path, `mode`, `extra`, ECH configuration, and REALITY parameters.
  - The node's optional `ech_config_list` maps to Xray's `tlsSettings.echConfigList` and the VLESS URI's `ech` parameter. Xray can use a static ECHConfigList or query one from the CDN hostname's HTTPS DNS record. Use the CDN hostname as the SNI when dialing an IP.
  - Client `extra` is a JSON object encoded in a string. It conditionally carries options such as `xmux`. An omitted `xmux` uses Xray defaults.
  - Release acceptance for this path covers direct Nginx, the CDN hostname, and a tested CDN edge IP. Verify concurrent transfers with byte counts and hashes, and verify ECH acceptance independently of the HTTP status.
- **FWD & Rproxy Isolation**:
  - `FWD0` runs inside main `trew-xray` (inherits gateway routing, allows detected LAN subnets, enables `sniffing(http,tls,quic)` with `routeOnly: true`).
  - `FWD1`, `RproxyS`, and `RproxyC` run as isolated `xray` processes only when enabled so changing main nodes never drops remote reverse-tunnel access.

## 4. Three-Layer Split Routing & Rule Sources
All routing rules are compiled from a single `/etc/trew/config.json` into `mosdns/config.yaml`, `nftables/trew.nft`, and `xray/config.json`:
- **Base rules**: [`Loyalsoldier/v2ray-rules-dat`](https://github.com/Loyalsoldier/v2ray-rules-dat) (`geosite.dat`, `geoip.dat` verified via `.sha256sum`, plus `direct-list.txt`, `china-list.txt`, `apple-cn.txt`, `proxy-list.txt`, `reject-list.txt`).
- **AI rules**: [`VPSDance/ai-proxy-rules`](https://github.com/VPSDance/ai-proxy-rules) (`rules/sing-box/*.json`), excluding `*-cn` domestic AI services so domestic traffic stays direct.
- **Modern `NodeSM` (9 groups)**: `openai`, `claude`, `google_gemini`, `youtube`, `netflix`, `disney_hbo_hulu`, `hk_tw_media`, `apple`, `steam`. Each group supports `mode` (`direct`/`proxy`/`node`), `primary`, and optional `backup` (preferring Xray native `burstObservatory` + balancer if `<3s` failover is confirmed).
- **Dynamic `nftset`**: `mosdns v5` writes resolved IPs directly into kernel `@listB` / `@listW` sets with `mask4: 32` and timeout via Netlink.

## 5. Production Guardrails (Day-1 Constraints)
1. Optional LAN block for outbound TCP/UDP `53` & `853` (DoT) and optional outbound UDP `443` (QUIC).
2. Listen on `[::]:53` as well as IPv4 so IPv6 DNS queries enter split routing and filter AAAA for international domains.
3. Permanently bypass UDP `123` (NTP), DHCP, and mDNS in `nftables`; persist `@V2NODE` / `@GlobalDNS` IPs to `/var/lib/trew/bootstrap-ips.json` to prevent cold-start deadlock.
4. Dynamic TCP MSS clamping (`tcp option maxseg size set rt mtu`) on forwarded/WireGuard traffic.
5. Background DDNS/node IP watcher updates `@V2NODE` / `@GlobalDNS` atomically without restarting Xray.
6. Rule sync supports `--mirror` prefix and optional proxy egress, switching atomically only after checksum/JSON validation.
7. `stream_ssl_preread` uses `proxy_protocol` on both Nginx HTTPS and shared REALITY backends while keeping UDP QUIC bound once per port.
8. DNS query stats live in a fixed-size in-memory ring buffer; Nginx sets `access_log off` to protect 3–5 GB NAT disks.

## 6. Configuration & Update Model
- Single source of truth: `/etc/trew/config.json` (`0600`). `config.Save` validates and writes atomically without overwriting rollback state.
- `/etc/trew/config.json.prev` stores the **last successfully applied config** and is written exclusively by the apply executor via `config.SaveAppliedSnapshot` after activation succeeds.
- Changes validate offline (`nginx -t`, `xray run -test`) before reload, and CI/container tests verify both processes bind cleanly together.
- First-time Client LAN takeover runs pre-takeover probes (main node + CN DNS + global DNS) before touching `:53`/TPROXY, writes a persistent undo journal, and requires 60s confirmation.

## 7. Roadmap
- **Phase 0 (current)**: Repo init, `docs/DESIGN.md`, `internal/protocol`, `internal/config`, `internal/render` (Server), thin `cmd/trew` CLI, static amd64/arm64 builds.
- **Phase 1**: Server apply executor (`SaveAppliedSnapshot`), built-in DoH `/dq`, ACME HTTP-01 / CF DNS-01 with auto-renew, Relay `RproxyS` & `nftables` forwarding rendering, systemd/OpenRC units.
- **Phase 2**: Client `mosdns` + `nftset` + `xray` rendering, rule sync (`Loyalsoldier` + `VPSDance`), `:53` thin adblock & ring stats, safe LAN takeover with 60s confirm & crash recovery.
- **Phase 3**: `de_GWD`-style classic interactive menu, zero-build `go:embed` Web UI (native TLS), `install.sh` + signed release pipeline.
