# Managing Vault itself: policies, auth methods, audit, secrets engines.
# Equivalent to root -- the difference is that it only ever exists as
# 1-hour tokens from the vault-admin AppRole (secret_id in
# /etc/vault-admin.env on `service`, owner automation, 0600), never as a
# standing token. There is no root token (revoked 2026-12-18); for a real
# emergency, mint one with `vault operator generate-root` and the unseal keys
# in 1Password, and revoke it afterwards.
path "*" {
  capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"]
}
