#!/bin/bash
# Git credential helper for github.com: asks Vault for a 1-hour GitHub App
# installation token (github/token/git-push, contents:write on Levantine-1
# repos; see hashicorp_vault/configure_github_app.yml), logging in with the
# service-host AppRole. Nothing is stored on disk. Configured via:
#   git config --global credential.https://github.com.helper \
#     "!/usr/local/bin/git-credential-vault-github"
# Git invokes credential helpers with get/store/erase; we only answer "get".
set -euo pipefail

if [ "${1:-}" != "get" ]; then
  exit 0
fi

source /etc/vault-approle.env

TOKEN=$(curl -sf -X POST \
  -d "{\"role_id\":\"${VAULT_ROLE_ID}\",\"secret_id\":\"${VAULT_SECRET_ID}\"}" \
  "${VAULT_ADDR}/v1/auth/approle/login" | python3 -c "import sys,json; print(json.load(sys.stdin)['auth']['client_token'])")

GH=$(curl -sf -H "X-Vault-Token: ${TOKEN}" \
  "${VAULT_ADDR}/v1/github/token/git-push" | \
  python3 -c "import sys,json; print(json.load(sys.stdin)['data']['token'])")

echo "username=x-access-token"
echo "password=${GH}"
