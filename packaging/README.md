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

## Guided first install

Run the command as root in an interactive terminal. Use `-s` for Server or `-c` for Client.

```bash
bash <(wget -qO- https://github.com/stuinx/trew/releases/latest/download/install.sh) -s
```

- When invoked via process substitution (`/dev/fd/N`), `install.sh` requires `install.sh` to be listed in `SHA256SUMS` and verifies it from the selected release source before replacing any installed binary or saving `/usr/local/lib/trew/install.sh`; if `install.sh` is missing from `SHA256SUMS` or fails verification, installation aborts without touching existing binaries. Regular-file offline invocations (e.g. `sh packaging/install.sh --offline-dir ...`) continue to copy the local script directly even when `SHA256SUMS` omits `install.sh`.
- The installer opens a setup wizard only when given `-s` (also `--setup`) or `-c`. The `--check` and `--update` modes remain non-interactive.
- `trew setup` walks through domain, actual listen port, public NAT port, and TLS certificate mode (ACME HTTP-01, existing PEM, or self-signed), writes `/etc/trew/config.json` atomically without clobbering existing files only after confirmation, applies services, prints the explicit `trew server node export` command without echoing credentials by default, and automatically enters `trew menu` when running in an interactive TTY.
- `trew setup --role client` saves the LAN settings and optionally imports a local file with one node link per line. In the menu, choose **5** to apply the configuration and take over network traffic. Verify connectivity, then choose **6** to confirm. An unconfirmed takeover is recovered automatically after 60 seconds. Choose **7** for immediate recovery.
- With an existing configuration for the selected role, setup opens its management menu and preserves the file. Running `trew` in a terminal also opens the menu when a configuration exists, including before the first apply. Running it without a terminal prints CLI help.

### Reproducing Process Substitution Verification Offline

Prepare an offline release directory containing `SHA256SUMS`, `trew-linux-<arch>`, `Xray-linux-<target>.zip`, `mosdns-linux-<arch>.zip`, and `install.sh` (listed in `SHA256SUMS`), then run inside an isolated Debian 12/13 or Alpine VM:

```sh
# Dry-run checksum verification via process substitution (zero prompts):
bash <(cat packaging/install.sh) --check --offline-dir /path/to/offline-release

# Full local install + guided Server setup. Use -c in a separate VM for Client.
bash <(cat packaging/install.sh) -s --offline-dir /path/to/offline-release
```
