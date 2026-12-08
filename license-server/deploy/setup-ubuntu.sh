#!/usr/bin/env bash
# Install the ROS Origin Portable license server on the shared Lightsail box.
# Expects the compiled binary and install files beside this script.
# licensed.env is required only on the first install. Other sites are left in place.
set -euo pipefail

DOMAIN="${DOMAIN:-rosorigin.svenprotech.com}"
EXPECTED_IP="${EXPECTED_IP:-}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Re-running with sudo..."
  exec sudo env DOMAIN="$DOMAIN" EXPECTED_IP="$EXPECTED_IP" CERTBOT_EMAIL="${CERTBOT_EMAIL:-}" bash "$0" "$@"
fi

stage="$(cd -- "$(dirname -- "$0")" && pwd)"
if [[ ! "$DOMAIN" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
  echo "DOMAIN must be a hostname (no scheme or path)." >&2
  exit 1
fi

for f in licensed public_key.txt latest.json nginx.conf rosorigin-licensed.service; do
  if [[ ! -f "$stage/$f" ]]; then
    echo "Missing $stage/$f" >&2
    exit 1
  fi
done
if [[ ! -f /etc/rosorigin/licensed.env && ! -f "$stage/licensed.env" ]]; then
  echo "Supply ADMIN_TOKEN or provision /etc/rosorigin/licensed.env for the first install." >&2
  exit 1
fi

if ! id -u rosorigin >/dev/null 2>&1; then
  useradd --system --user-group --home /opt/rosorigin-license --shell /usr/sbin/nologin rosorigin
fi

mkdir -p /opt/rosorigin-license /var/lib/rosorigin/updates /etc/rosorigin /var/www/rosorigin-acme

# Generate the Ed25519 signing key on this host when missing. Never reuse the NBA key.
# Go's ed25519 private key is seed||public (64 bytes), stored as standard base64.
python3 - "$stage/public_key.txt" <<'PY'
import base64
import pathlib
import sys

path = pathlib.Path('/etc/rosorigin/license.key')
pub_path = pathlib.Path('/etc/rosorigin/license.pub')
expected = base64.b64decode(pathlib.Path(sys.argv[1]).read_bytes().strip(), validate=True)
if len(expected) != 32:
    raise SystemExit('Uploaded public_key.txt is not a 32-byte Ed25519 public key.')

def write_pub(public: bytes) -> None:
    pub_path.write_bytes(base64.b64encode(public) + b'\n')
    pub_path.chmod(0o644)

if not path.is_file():
    try:
        from nacl.signing import SigningKey
    except ImportError:
        import subprocess
        subprocess.check_call(['apt-get', 'update', '-y'], stdout=subprocess.DEVNULL)
        subprocess.check_call(['apt-get', 'install', '-y', 'python3-nacl'], stdout=subprocess.DEVNULL)
        from nacl.signing import SigningKey
    sk = SigningKey.generate()
    private = bytes(sk) + bytes(sk.verify_key)
    public = bytes(sk.verify_key)
    path.write_bytes(base64.b64encode(private) + b'\n')
    path.chmod(0o640)
    write_pub(public)
    print('Generated a new signing key at /etc/rosorigin/license.key')
    print('PUBLIC_KEY=' + base64.b64encode(public).decode())
    if public != expected:
        raise SystemExit(
            'Generated a new signing key. Fetch /etc/rosorigin/license.pub into '
            'internal/license/public_key.txt, rebuild the Windows app, and redeploy.'
        )

private = base64.b64decode(path.read_bytes().strip(), validate=True)
public = private[32:]
if len(private) != 64 or public != expected:
    write_pub(public)
    print('PUBLIC_KEY=' + base64.b64encode(public).decode())
    raise SystemExit('Installed signing key does not match the Windows public key.')
if not pub_path.is_file():
    write_pub(public)
PY

install -m 755 -o root -g root "$stage/licensed" /opt/rosorigin-license/licensed
chown root:rosorigin /etc/rosorigin/license.key
chmod 640 /etc/rosorigin/license.key
install -m 644 -o rosorigin -g rosorigin "$stage/latest.json" /var/lib/rosorigin/updates/latest.json
chown -R rosorigin:rosorigin /var/lib/rosorigin
chmod 750 /var/lib/rosorigin /var/lib/rosorigin/updates

if [[ -f /etc/rosorigin/licensed.env ]]; then
  echo "Keeping the existing admin token."
else
  install -m 600 -o root -g root "$stage/licensed.env" /etc/rosorigin/licensed.env
  echo "Installed a new admin token."
fi
# Never overwrite Google OAuth secrets on an existing env file.
chmod 600 /etc/rosorigin/licensed.env
chown root:root /etc/rosorigin/licensed.env

install -m 644 "$stage/rosorigin-licensed.service" /etc/systemd/system/rosorigin-licensed.service
systemctl daemon-reload
systemctl enable rosorigin-licensed
systemctl restart rosorigin-licensed

sed "s/server_name rosorigin\\.svenprotech\\.com;/server_name $DOMAIN;/" \
  "$stage/nginx.conf" > /etc/nginx/sites-available/rosorigin-license
chmod 644 /etc/nginx/sites-available/rosorigin-license
ln -sfn /etc/nginx/sites-available/rosorigin-license /etc/nginx/sites-enabled/rosorigin-license
nginx -t
systemctl reload nginx

RESOLVED="$(getent ahostsv4 "$DOMAIN" | awk 'NR == 1 {print $1}' || true)"
if [[ -d "/etc/letsencrypt/live/$DOMAIN" ]]; then
  certbot install --cert-name "$DOMAIN" --nginx --non-interactive --redirect
  nginx -t
  systemctl reload nginx
  echo "Reapplied HTTPS for $DOMAIN"
elif [[ -n "$EXPECTED_IP" && "$RESOLVED" != "$EXPECTED_IP" ]]; then
  echo "DNS for $DOMAIN is '${RESOLVED:-missing}', expected $EXPECTED_IP. HTTP is up; HTTPS waits on that record."
else
  if ! command -v certbot >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y certbot python3-certbot-nginx
  fi
  EMAIL="${CERTBOT_EMAIL:-}"
  if [[ -z "$EMAIL" ]]; then
    echo "Set CERTBOT_EMAIL to issue Let's Encrypt. HTTP is up."
  else
    certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "$EMAIL" --redirect
    echo "HTTPS configured for $DOMAIN"
  fi
fi

echo "Health: curl -fsS -H 'Host: $DOMAIN' http://127.0.0.1/v1/health"
