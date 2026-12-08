# ROS Origin Portable license server

`licensed` issues Ed25519-signed 5-day Pro trials and location licenses. `licensectl` creates location keys and writes update announcements. This port supplies the client library; wiring it into the Windows launcher's **Launch Game** action is separate.

## Run locally

From the repository root:

```sh
export ADMIN_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/licensed
```

The service listens on `127.0.0.1:8096`. Check `http://127.0.0.1:8096/v1/health`. Its defaults are `license-server/data/licenses.db` (SQLite), `license-server/license.key` and `license-server/updates/latest.json`. Override them with `LICENSE_ADDR`, `LICENSE_DB`, `LICENSE_KEY_FILE` or `UPDATES_FILE`.

On first start it creates a **local** private key (mode `0600`) and prints the corresponding public key. The `internal/license/public_key.txt` in this repo is a public-only placeholder; it does not match that local key. To test a launcher build against your own server, put that server's printed public key in the embed file and rebuild. The client requires an HTTPS endpoint; the local HTTP listener is for the reverse proxy or direct health checks.

## Location licenses

```sh
# Local SQLite database
go run ./cmd/licensectl create --label "Shop name" --db license-server/data/licenses.db

# Remote admin API (reads ADMIN_TOKEN from the environment)
go run ./cmd/licensectl create --label "Shop name" --server https://rosorigin.svenprotech.com
```

Keys look like `ROSO-XXXX-XXXX-XXXX-XXXX`. Redeeming one key binds the location to its physical router and public IPv4. Up to 50 PCs on that LAN can activate automatically. Paid leases last seven days; the client can renew after 24 hours. An unlicensed PC can start one 5-day Pro trial online. A revoked paid lease returns the client to free mode on its next check-in.

The launcher library resolves the licensing endpoint in this order: `ROSORIGIN_LICENSE_URL`, `license-endpoint.txt` beside the executable, then the embedded `https://rosorigin.svenprotech.com`. A value containing `license.example.com` disables remote licensing. The signed token cache on Windows is `%AppData%\ROS Origin Portable\license.json`.

## Administration

The dashboard at `https://rosorigin.svenprotech.com/admin` issues batches of 1–50 keys, reports trials, usage and donations, and supports revocation, restoration, router resets and CSV export. **Copy Key + Guide** includes activation instructions for the ROS Origin Portable launcher.

To enable Google sign-in, register `https://rosorigin.svenprotech.com/admin/oauth/callback` as a redirect URI for a Google OAuth web client. Set the following in `/etc/rosorigin/licensed.env` (root-owned, mode `0600`) and restart `rosorigin-licensed`. `ADMIN_EMAIL` is a single-address alternative to `ADMIN_ALLOWED_EMAILS`.

```ini
ADMIN_TOKEN=<unique-random-token>
PUBLIC_BASE_URL=https://rosorigin.svenprotech.com
GOOGLE_CLIENT_ID=<client-id>
GOOGLE_CLIENT_SECRET=<client-secret>
ADMIN_ALLOWED_EMAILS=admin@example.com
```

Only allowlisted Google accounts can sign in. The admin API also accepts `Authorization: Bearer <ADMIN_TOKEN>`.

## Updates

`GET /api/updates/latest.json` serves a notification manifest, initially version `1.0.0` with empty notes. No installers are hosted by this service. To prepare a new announcement:

```sh
go run ./cmd/licensectl announce-update --version 1.0.1 --notes "Describe the changes."
```

Install the resulting `license-server/updates/latest.json` at the production `UPDATES_FILE` path when publishing the announcement.

## Ubuntu deployment

The files in `deploy/` target a dedicated `rosorigin` account and `rosorigin-licensed.service`. The unit runs `/opt/rosorigin-license/licensed` on `127.0.0.1:8096`, reads its environment and signing key from `/etc/rosorigin`, and stores the database and update manifest under `/var/lib/rosorigin`. The nginx site `rosorigin-license` forwards requests and serves ACME challenges from `/var/www/rosorigin-acme`.

Before deploying, provision `/etc/rosorigin/license.key` on the signing host (standard base64 of the 64-byte Go Ed25519 private key). Replace the placeholder with its matching **public** key and rebuild the client. The installer checks the match before replacing installed files; it never uploads a private key.

For deployment, set `HOST`, `SSH_USER` and optionally `SSH_KEY`. `DOMAIN` defaults to `rosorigin.svenprotech.com`; set `EXPECTED_IP` to check DNS and `CERTBOT_EMAIL` to request an initial certificate. Provide `ADMIN_TOKEN` on first install unless `/etc/rosorigin/licensed.env` already exists. Run `./license-server/deploy/deploy.sh` from the repository root when ready to deploy. Re-running preserves the existing env file, signing key and database.
