# trew Architecture & Design

`trew` is a clean-slate, low-complexity successor to `de_GWD` built around **system packages + official `xray` + a single Go binary (`trew`)**, preserving `de_GWD`'s classic terminal experience while natively supporting modern OSes, protocols, and safe atomic updates.

## 1. Target Platforms
- **Debian 12 / 13** (`systemd`, `amd64` / `arm64`). Debian 12 automatically enables an `nginx 1.26+` repository for HTTP/3 (`quic`) and `stream_ssl_preread`.
- **Alpine Linux 3.20+** (`OpenRC`, `amd64` / `arm64`).

## 2. Component Matrix
| Role | Runtime Components | Replaced Legacy Components |
| --- | --- | --- |
| **Server** | System `nginx` (H2/H3, decoy site, `/dq`, XHTTP/WS reverse proxy, `stream` L4/SNI), system `unbound` (`127.0.0.1:5353`, non-intrusive), official `xray`, `trew` (built-in DoH `/dq`, ACME, menu/CLI) | `caddy`, `haproxy`, custom-compiled `nginx`, external `doh-server`, `acme.sh` |
| **Client (Gateway)** | System `nginx` (panel HTTPS), official `xray` (main `trew-xray` + on-demand isolated `trew-fwd1` / `trew-rproxys` / `trew-rproxyc`), official `mosdns v5` (`127.0.0.1:5341`, single cache + split + native Netlink `nftset`), `trew` (`:53` thin adblock hot-swap + in-memory ring stats, zero-build embedded Web UI, `<3s` node failover, WG/CF DDNS) | Docker Pi-hole, `2x smartdns`, `coredns`, `php-fpm`, `yq`, `caddy` |

## 3. Unified Protocol Matrix
- **Server Pipeline A (HTTP path multiplexing via Nginx)**:
  - Default Full install creates a single `VLESS + XHTTP + TLS` primary node.
  - Additional `VLESS + XHTTP + TLS` nodes share domain/port/cert with independent UUID & path on `127.0.0.1:10081+`.
  - Legacy `VMess + WS + TLS` migration nodes support independent `host`, `sni`, `listen_port`, and `public_port` and can be removed cleanly after migration.
- **Server Pipeline B (Direct / SNI passthrough)**:
  - `VLESS + REALITY + Vision` on a dedicated port or sharing the main TCP port via Nginx `stream_ssl_preread` (forwarding main domain with `proxy_protocol` to local HTTPS, UDP `quic reuseport` stays on main port).
  - Relay preset supports L4 forwarding (`nginx stream` / `nftables` / `xray`) and `RproxyS`.
- **Client Outbound Normalization**:
  - Single or batch paste of standard URIs: `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`.
  - `trew node relay-link --via host:port` rewrites dial address while preserving original TLS SNI, Host header, path, and REALITY parameters.
- **FWD & Rproxy Isolation**:
  - `FWD0` runs inside main `trew-xray` (inherits gateway routing, allows detected LAN subnets).
  - `FWD1`, `RproxyS`, and `RproxyC` run as isolated `xray` processes only when enabled so changing main nodes never drops remote reverse-tunnel access.

## 4. Three-Layer Split Routing & Rule Sources
All routing rules are compiled from a single `/etc/trew/config.json` into `mosdns/config.yaml`, `nftables/trew.nft`, and `xray/config.json`:
- **Base rules**: [`Loyalsoldier/v2ray-rules-dat`](https://github.com/Loyalsoldier/v2ray-rules-dat) (`geosite.dat`, `geoip.dat` verified via `.sha256sum`, plus `direct-list.txt`, `china-list.txt`, `apple-cn.txt`, `proxy-list.txt`, `reject-list.txt`).
- **AI rules**: [`VPSDance/ai-proxy-rules`](https://github.com/VPSDance/ai-proxy-rules) (`rules/sing-box/*.json`), compiled into both `mosdns` (`nftset @listB`) and `xray` exact domain/CIDR rules.
- **Modern `NodeSM` (9 groups)**: `openai`, `claude`, `google_gemini`, `youtube`, `netflix`, `disney_hbo_hulu`, `hk_tw_media`, `apple`, `steam`. Each group supports `mode` (`direct`/`proxy`/`node`), `primary`, and optional `backup` with `<3s` failover.
- **Dynamic `nftset`**: `mosdns v5` writes resolved IPs directly into kernel `@listB` / `@listW` sets with timeout via Netlink.

## 5. Production Guardrails (Day-1 Constraints)
1. Optional LAN block for outbound TCP/UDP `53` & `853` (DoT) and optional outbound UDP `443` (QUIC).
2. Listen on `[::]:53` as well as IPv4 so IPv6 DNS queries enter split routing and filter AAAA for international domains.
3. Permanently bypass UDP `123` (NTP), DHCP, and mDNS in `nftables`; persist `@V2NODE` / `@GlobalDNS` IPs to `/var/lib/trew/bootstrap-ips.json` to prevent cold-start deadlock.
4. Dynamic TCP MSS clamping (`tcp option maxseg size set rt mtu`) on forwarded/WireGuard traffic.
5. Background DDNS/node IP watcher updates `@V2NODE` / `@GlobalDNS` atomically without restarting Xray.
6. Rule sync supports `--mirror` prefix and optional proxy egress, switching atomically only after checksum/JSON validation.
7. `stream_ssl_preread` uses `proxy_protocol` to preserve real client IPs while keeping UDP QUIC bound separately.
8. DNS query stats live in a fixed-size in-memory ring buffer; Nginx sets `access_log off` to protect 3–5 GB NAT disks.

## 6. Configuration & Update Model
- Single source of truth: `/etc/trew/config.json` (`0600`) with automatic single-slot backup `/etc/trew/config.json.prev`.
- Changes validate offline (`nginx -t`, `xray run -test`) before reload and auto-revert on failure.
- First-time Client LAN takeover runs pre-takeover probes (main node + CN DNS + global DNS) before touching `:53`/TPROXY, writes a persistent undo journal, and requires 60s confirmation.

## 7. Roadmap
- **Phase 0 (current)**: Repo init, `docs/DESIGN.md`, `internal/protocol`, `internal/config`, `internal/render` (Server), thin `cmd/trew` CLI, static amd64/arm64 builds.
- **Phase 1**: Server built-in DoH `/dq`, ACME HTTP-01 / CF DNS-01 with auto-renew, `nginx`/`unbound`/`xray` host executor.
- **Phase 2**: Client `mosdns` + `nftset` + `xray` rendering, rule sync (`Loyalsoldier` + `VPSDance`), `:53` thin adblock & ring stats, safe LAN takeover with 60s confirm & crash recovery.
- **Phase 3**: `de_GWD`-style classic interactive menu, zero-build `go:embed` Web UI, `install.sh` + signed release pipeline.
