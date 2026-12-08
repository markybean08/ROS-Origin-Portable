#!/usr/bin/env bash
# Build the Linux service locally; send only ROS Origin install files to Ubuntu.
# Does not touch the NBA licensed unit, port 8080, or nba.svenprotech.com.
set -euo pipefail
: "${HOST:?Set HOST to the target Ubuntu host}"
: "${SSH_USER:?Set SSH_USER to the login account}"
DOMAIN="${DOMAIN:-rosorigin.svenprotech.com}"
KEY_PATH="${SSH_KEY:-$HOME/Dropbox/LightsailDefaultKey-ap-southeast-1.pem}"
ROOT="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$ROOT"
SSH=(ssh -i "$KEY_PATH" -o StrictHostKeyChecking=accept-new)

# Ensure the signing key exists on the server and pull its public half first so
# the uploaded public_key.txt matches before systemd starts.
"${SSH[@]}" "$SSH_USER@$HOST" 'sudo bash -s' <<'REMOTE'
set -euo pipefail
mkdir -p /etc/rosorigin /var/lib/rosorigin/updates /opt/rosorigin-license /var/www/rosorigin-acme
if [[ ! -f /etc/rosorigin/license.key ]]; then
  if ! python3 -c 'import nacl.signing' 2>/dev/null; then
    apt-get update -y
    apt-get install -y python3-nacl
  fi
  python3 - <<'PY'
from nacl.signing import SigningKey
import base64, pathlib
sk = SigningKey.generate()
private = bytes(sk) + bytes(sk.verify_key)
public = bytes(sk.verify_key)
path = pathlib.Path('/etc/rosorigin/license.key')
pub = pathlib.Path('/etc/rosorigin/license.pub')
path.write_bytes(base64.b64encode(private) + b'\n')
path.chmod(0o640)
pub.write_bytes(base64.b64encode(public) + b'\n')
pub.chmod(0o644)
print('generated signing key')
PY
fi
if [[ ! -f /etc/rosorigin/license.pub ]]; then
  python3 - <<'PY'
import base64, pathlib
private = base64.b64decode(pathlib.Path('/etc/rosorigin/license.key').read_bytes().strip(), validate=True)
pathlib.Path('/etc/rosorigin/license.pub').write_bytes(base64.b64encode(private[32:]) + b'\n')
PY
  chmod 644 /etc/rosorigin/license.pub
fi
REMOTE

pub="$("${SSH[@]}" "$SSH_USER@$HOST" 'sudo cat /etc/rosorigin/license.pub')"
printf '%s\n' "$pub" > "$ROOT/internal/license/public_key.txt"
echo "Embedded public key from server into internal/license/public_key.txt"

umask 077
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$stage/licensed" ./cmd/licensed
cp internal/license/public_key.txt license-server/updates/latest.json \
  license-server/deploy/{nginx.conf,rosorigin-licensed.service,setup-ubuntu.sh} "$stage/"
# The installer preserves an existing env file. On first install, supply a token.
if [[ -n "${ADMIN_TOKEN:-}" ]]; then
  printf 'ADMIN_TOKEN=%s\nPUBLIC_BASE_URL=https://%s\n' "$ADMIN_TOKEN" "$DOMAIN" > "$stage/licensed.env"
fi
printf '%s\n' "$DOMAIN" > "$stage/domain"
printf '%s\n' "${EXPECTED_IP:-}" > "$stage/expected-ip"
printf '%s\n' "${CERTBOT_EMAIL:-}" > "$stage/certbot-email"

COPYFILE_DISABLE=1 tar -C "$stage" -cf - . |
  "${SSH[@]}" "$SSH_USER@$HOST" '
    set -eu
    stage=$(mktemp -d)
    trap '\''rm -rf -- "$stage"'\'' EXIT
    tar -C "$stage" -xf -
    sudo env DOMAIN="$(cat "$stage/domain")" EXPECTED_IP="$(cat "$stage/expected-ip")" \
      CERTBOT_EMAIL="$(cat "$stage/certbot-email")" bash "$stage/setup-ubuntu.sh"
  '
printf 'Admin page: https://%s/admin\n' "$DOMAIN"
printf 'Health: curl -fsS https://%s/v1/health\n' "$DOMAIN"
