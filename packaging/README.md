# Install and operate trew

Run the installer as root on Debian 12 or 13 with systemd, or Alpine with OpenRC. Initialize a Server or a Client configuration, prepare its certificate or rules as applicable, then run `trew apply` to install and start the role's service definitions.

```sh
sh packaging/install.sh --mirror https://releases.example.org/trew/latest
```

The HTTPS release endpoint is the trust source for both artifacts and their `SHA256SUMS` manifest. Publish the manifest only after reviewing and verifying the binaries and archives. The installer defaults to the trew GitHub release endpoint. For an unpublished build, use `--offline-dir /path/to/release`. Add `--check` to verify and stage a release without installing packages or binaries.

Each release directory contains these files.

| Architecture | trew | Xray archive | mosdns archive |
| --- | --- | --- | --- |
| amd64 | `trew-linux-amd64` | `Xray-linux-64.zip` | `mosdns-linux-amd64.zip` |
| arm64 | `trew-linux-arm64` | `Xray-linux-arm64-v8a.zip` | `mosdns-linux-arm64.zip` |

Generate trew binaries with `make clean && make build-linux VERSION=<tag>`. The Xray and mosdns ZIPs must contain the respective executable at the archive root. Write a standard `sha256sum` manifest for each published release. Pinned release targets: Xray `26.12.22` (or compatible 26.12.22+) and mosdns `v5.3.4`.

`trew menu --no-color` works with piped input. Use `88` for an on-demand binary update and `00` to enable the daily systemd timer or OpenRC cron job. The updater uses the HTTPS endpoint saved at installation. Run `trew apply` after updating to activate the new binaries in currently running services.

## HTTPS panel

Create a private file with an administrator password of at least 16 characters. Start the panel with a PEM certificate and key covering the hostname or IP in the URL. For a Server, the panel can reuse the configured certificate if both TLS flags are omitted.

```sh
trew web --config /etc/trew/config.json --listen 127.0.0.1:8443 \
  --password-file /etc/trew/web-password --cert /path/to/cert.pem --key /path/to/key.pem
```

Sign in as `admin`. The download contains the complete configuration and may contain credentials. Client DNS entries are served from the running DNS worker's in-memory ring over a private Unix socket. The Web process needs access to the runtime directory and configuration. Dedicated HTTPS serving works for both roles.

## Guided Server First-Install (`--setup` and `trew setup`)

For a one-command interactive Server (`full`) first install, pass `--setup` to the installer (including via Bash process substitution from a pinned release):

```sh
bash <(wget -qO- "<RELEASE_BASE_URL>/install.sh") --setup --mirror "<RELEASE_BASE_URL>"
```

- When invoked via process substitution (`/dev/fd/N`), `install.sh` requires `install.sh` to be listed in `SHA256SUMS` and verifies it from the selected release source before replacing any installed binary or saving `/usr/local/lib/trew/install.sh`; if `install.sh` is missing from `SHA256SUMS` or fails verification, installation aborts without touching existing binaries. Regular-file offline invocations (e.g. `sh packaging/install.sh --offline-dir ...`) continue to copy the local script directly even when `SHA256SUMS` omits `install.sh`.
- `--check`, `--update`, and plain `--offline-dir` installs without `--setup` stay completely non-interactive.
- `trew setup` walks through domain, actual listen port, public NAT port, and TLS certificate mode (ACME HTTP-01, existing PEM, or self-signed), writes `/etc/trew/config.json` atomically without clobbering existing files only after confirmation, applies services, prints the explicit `trew server node export` command without echoing credentials by default, and automatically enters `trew menu` when running in an interactive TTY.
- If `/etc/trew/config.json` already exists, `trew setup` opens `trew menu` without overwriting existing configuration. In an interactive TTY, bare `trew` opens `trew menu` only when both `/etc/trew/config.json` and `/var/lib/trew/applied-config.json` exist; if `config.json` exists but has not been applied yet, bare `trew` prompts you to finish certificate setup or run `trew apply` (or run `trew menu` explicitly) and prints CLI help instead. Non-TTY invocations of bare `trew` always print CLI help.

### Reproducing Process Substitution Verification Offline

Prepare an offline release directory containing `SHA256SUMS`, `trew-linux-<arch>`, `Xray-linux-<target>.zip`, `mosdns-linux-<arch>.zip`, and `install.sh` (listed in `SHA256SUMS`), then run inside an isolated Debian 12/13 or Alpine VM:

```sh
# Dry-run checksum verification via process substitution (zero prompts):
bash <(cat packaging/install.sh) --check --offline-dir /path/to/offline-release

# Full local install + guided setup via process substitution (verifies /dev/fd/$0 re-fetch + SHA256SUMS):
bash <(cat packaging/install.sh) --setup --offline-dir /path/to/offline-release
```
