# Phase 1 Server Isolated PVE Verification Scripts

Repeatable verification scripts for **Debian 13 (systemd)** and **Alpine (OpenRC)** disposable PVE test VMs.

## Safety & Scope
- Run **only** on isolated, disposable test VMs (never on production or existing business VMs).
- Uses local test domains (`trew-test-a.local`, `trew-test-b.local`, `trew-test-c.local`, `reality.trew-test.local`) and ephemeral self-signed certs/keys generated at runtime.
- Never prints UUIDs, private keys, public keys, shortIds, or certificate PEMs.
- Restores `/etc/hosts` and removes `/tmp/trew-pve-verify` automatically on exit (`KEEP_WORKDIR=1` to keep for debugging).

## What Is Verified
1. `trew init`, `trew server node add` (shared-port REALITY + same-port VMess + XHTTP), `trew server cert self-signed`, `trew validate`.
2. Offline validators on active release: `nginx -t`, `xray run -test`, `unbound-checkconf`.
3. Simultaneous startup of `trew-unbound`, `trew-doh`, `trew-xray`, `trew-nginx` on shared port `443`.
4. Built-in DoH (`/dq`): both direct `127.0.0.1:8053/dq` and Nginx HTTPS `:443/dq`.
5. Real Xray client dataplane tests against `:443`:
   - VLESS + XHTTP (`mode: "stream-up"`) sustained chunked upload (8 x 256 KiB = 2 MiB) with end-to-end SHA-256 & byte-count verification.
   - Shared-port VLESS + REALITY (`:443` SNI mux to local TLS camouflage target).
   - Same-port VMess + WebSocket (`:443` HTTPS mux).
6. Lifecycle & fault recovery:
   - First Apply A (verifies no `.prev`, `applied-config.json == A`).
   - Apply B (verifies `.prev == A`, `applied-config.json == B`, `current` switch).
   - Rollback A (verifies `desired == A`, `applied-config.json == A`, `.prev == B`, services & DoH healthy).
   - Offline validation failure drill (bad cert path fails `nginx -t`; symlink, snapshots, and live services untouched).
   - Controlled partial-startup failure drill (`trew-nginx` blocked; verifies automatic rollback of `current` and snapshots).

## Usage (Inside Isolated Test VM)
Build `trew` for Linux on the host or VM and place it at `/usr/local/bin/trew` (with `xray` at `/usr/local/bin/xray`):

```sh
# Debian 13 (systemd)
INSTALL_DEPS=1 bash scripts/verify/verify-debian13-systemd.sh

# Alpine (OpenRC)
INSTALL_DEPS=1 sh scripts/verify/verify-alpine-openrc.sh
```

## Known Release Blockers (Not Covered by This Script)
- **ACME / `trew server cert renew` not implemented**: `internal/cert/cert.go` (`RenderRenewSystemd` / `RenderRenewOpenRC`) renders renewal units invoking `trew server cert renew --if-due --yes ...`, which does not exist in `cmd/trew` / `internal/core/cli.go`. Only self-signed and manual PEM import are currently delivered.
- **Unit rendering via CLI**: These verification scripts invoke the production renderer `trew server units render --init systemd|openrc --service <name> --out <outDir>` directly so no hand-written unit files can mask production unit bugs (automated `install-units` / `enable` packaging is still separate).

## Debian 13 AppArmor Minimal-Privilege Setup (Unbound)
Debian 13 enforces `/etc/apparmor.d/usr.sbin.unbound`, which denies `trew-unbound` from reading `<outDir>/releases/*/unbound/unbound.conf` by default. **Never disable AppArmor.** Instead, install only the minimal read-only local override for your `outDir` (default `/var/lib/trew`, or custom `--out <outDir>`):

```sh
# 1. Inspect / verify current status (exits non-zero if rules are missing while AppArmor is active)
trew server apparmor check --out /var/lib/trew

# 2. Install minimal read-only rule for default /var/lib/trew (or replace with custom outDir)
trew server apparmor render --out /var/lib/trew >> /etc/apparmor.d/local/usr.sbin.unbound
apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound

# 3. Re-verify
trew server apparmor check --out /var/lib/trew
```

## Per-Protocol Independent Selection & Narrow Temporary Freedom Allow

Xray 26.12.22+ `freedom` outbound blocks loopback and reserved ranges (including TEST-NET) by default.
To keep production configs strictly protected while verifying local echo/upload dataplane traffic:
- Production `trew apply` never emits any `freedom` `firewall` allow rule.
- During `verify_xray_dataplane` only, `verify-server-common.sh` backs up the current release's
  `xray/config.json`, adds a single narrow official `freedom` `firewall` allow rule for
  `tcp 127.0.0.1/32:18080`, runs the selected protocol probes, and immediately restores the
  production `xray/config.json` (also guarded by the `EXIT/INT/TERM` `trap`) before asserting
  that the production config contains zero `firewall` allow rules.

Both entrypoint scripts forward CLI flags to `verify-server-common.sh`:

```bash
# Run a single protocol quickly (Apply A + DoH + selected protocol only)
./scripts/verify/verify-debian13-systemd.sh --protocols vmess --dataplane-only
./scripts/verify/verify-debian13-systemd.sh --protocols reality --dataplane-only
./scripts/verify/verify-alpine-openrc.sh --protocols xhttp --dataplane-only

# Run multiple protocols or full suite (Apply A/B, Rollback, Fault Drills)
./scripts/verify/verify-debian13-systemd.sh --protocols reality,vmess
./scripts/verify/verify-alpine-openrc.sh --protocols all
```
