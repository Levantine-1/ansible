#!/bin/bash
# Renews the levantine.io wildcard cert via Route53 DNS-01, pushes it into
# Vault, then deploys it everywhere via roles/os_configs/deploySSLCerts.yml.
# Runs weekly on `service` from levantine-ssl-renew.timer (deployed by
# roles/applications/ssl_renew/install.yml).
#
# Vault access: the service-host AppRole from /etc/vault-approle.env
# (EnvironmentFile of the unit). Until 2026-12-18 this used the root token
# from /etc/levantine-ssl-renew.env, and the script lived only on the host.
set -euo pipefail

: "${VAULT_ADDR:?VAULT_ADDR missing (from /etc/vault-approle.env)}"
: "${VAULT_ROLE_ID:?VAULT_ROLE_ID missing}" "${VAULT_SECRET_ID:?VAULT_SECRET_ID missing}"
CERT_NAME="levantine.io"
LIVE_DIR="/etc/letsencrypt/live/${CERT_NAME}"
ANSIBLE_DIR="/home/automation/ansible"

echo "[1/4] Renewing certificate (no-op if not yet due)..."
if [ ! -d "${LIVE_DIR}" ]; then
  AWS_PROFILE=delegate certbot certonly --dns-route53 --non-interactive --agree-tos \
    --email letsencrypt@levantine.io -d levantine.io -d '*.levantine.io' \
    --cert-name "${CERT_NAME}"
else
  AWS_PROFILE=delegate certbot renew --cert-name "${CERT_NAME}" --non-interactive
fi

echo "[2/4] Pushing cert to Vault..."
LIVE_DIR="${LIVE_DIR}" python3 - <<'PYEOF'
import json, os, urllib.request

addr = os.environ["VAULT_ADDR"].rstrip("/")
def call(path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    req = urllib.request.Request(f"{addr}/v1/{path}", data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}

token = call("auth/approle/login", {"role_id": os.environ["VAULT_ROLE_ID"],
                                    "secret_id": os.environ["VAULT_SECRET_ID"]})["auth"]["client_token"]
live = os.environ["LIVE_DIR"]
data = {}
for name in ("cert", "chain", "fullchain", "privkey"):
    with open(f"{live}/{name}.pem") as f:
        data[name] = f.read()
call("kv/data/ssl_certs/levantine_io", {"data": data}, token)
print("Cert pushed to kv/data/ssl_certs/levantine_io")
PYEOF

echo "[3/4] Deploying cert via ansible..."
cd "${ANSIBLE_DIR}"
sudo -u automation git pull --quiet --rebase --autostash
ansible-playbook -i inventories/production/production.ini \
  roles/os_configs/deploySSLCerts.yml \
  --user automation \
  --private-key /home/automation/.ssh/automation.pem

echo "[4/4] Done."
