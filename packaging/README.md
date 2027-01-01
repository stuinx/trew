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
