# ACME TLS Issuance, Fresh Bootstrap, and Auto-Renewal

`trew` includes a pure Go standard-library RFC 8555 ACME v2 client supporting both **HTTP-01** (`mode: "http-01"`) and **Cloudflare DNS-01** (`mode: "cf-dns01"`), with zero external dependencies and no `acme.sh` required.

## 1. Fresh Bootstrap (First-Time Server Deployment)

On a brand-new server before any TLS certificate exists on disk, `trew-nginx` cannot start yet because `ssl_certificate` is missing. Use the bootstrap flow below so issuance and activation succeed cleanly on the first run:

### Option A: HTTP-01 (`cert.mode = "http-01"`)
Ensure DNS A/AAAA records for `server.domain` (and any extra inbound hosts) point to the server and TCP port 80 is reachable from the public internet.

1. Initialize and edit `/etc/trew/config.json` (`server.domain`, `server.cert.mode = "http-01"`, `server.cert.acme_email`):
   ```bash
   trew init --role server --preset full --config /etc/trew/config.json
   ```
2. Run initial ACME issuance + atomic apply:
   ```bash
   trew server cert renew --yes --config /etc/trew/config.json --out /var/lib/trew
   ```
   - Because `trew-nginx` is not yet listening on `:80`, `trew` automatically binds a temporary built-in HTTP-01 challenge listener on `--http01-listen :80`, serves `/.well-known/acme-challenge/<token>` from `<out>/decoy`, cleans up the challenge file, and shuts down the temporary `:80` listener immediately after issuance.
   - Because no rendered `<out>/current/nginx/nginx.conf` exists yet (or `cert_path` changed), `trew` automatically invokes `apply` to render the production Nginx config (including the `:80` `/.well-known/acme-challenge/` server block and `nftables` TCP 80 rule) and start all services.
   - Alternatively, pass `--no-reload` to only issue and install `/var/lib/trew/certs/{cert.pem,key.pem}` first, then run `trew apply --config /etc/trew/config.json --out /var/lib/trew`.

### Option B: Cloudflare DNS-01 (`cert.mode = "cf-dns01"`)
Port 80 does not need to be exposed. Provide a scoped Cloudflare API Token (Zone:DNS:Edit) via environment variable (`TREW_CF_API_TOKEN` or `CF_API_TOKEN`; never store tokens in `config.json`):

```bash
export TREW_CF_API_TOKEN="<your-scoped-token>"
trew server cert renew --yes --config /etc/trew/config.json --out /var/lib/trew
```
- `trew` resolves the matching Cloudflare zone, creates `_acme-challenge.<domain>` TXT records, polls DNS until the TXT record is visibly propagated before triggering ACME CA validation, and always deletes the temporary TXT record afterward (even on failure/timeout).

## 2. Steady-State Auto-Renewal & Rollback Safety

Systemd (`trew-cert-renew.timer` + `trew-cert-renew.service`) and OpenRC periodic jobs invoke:
```bash
trew server cert renew --if-due --yes --config /etc/trew/config.json --out /var/lib/trew
```

- **Due check (`--if-due`)**: Renews only when the certificate is missing, invalid, mismatched with `key.pem`, self-signed, missing any configured SAN host, or within `--days` (default `30`) of expiration; otherwise exits cleanly with `"skipped": true`.
- **Steady-state HTTP-01**: When `trew-nginx` is already listening on `:80`, `trew` detects `:80` is bound and serves challenges via `<decoy>/.well-known/acme-challenge/` through the rendered Nginx `:80` server block.
- **Path-change vs. hot reload**:
  - When `cert_path`/`key_path` already match `<out>/certs/{cert.pem,key.pem}` and `<out>/current/nginx/nginx.conf` references them, `trew` hot-reloads `trew-nginx` (`systemctl reload-or-restart` / `rc-service trew-nginx reload`).
  - When `cert_path`/`key_path` changed or no release is active yet, `trew` re-renders and applies a new release instead of reloading stale Nginx config.
- **Failure rollback**: If reload or apply fails after installing the new cert/key pair, `trew` atomically restores the previous `cert.pem`/`key.pem` and `config.json` so the live service keeps its previous valid pair and the next `--if-due` run retries cleanly instead of falsely skipping.
