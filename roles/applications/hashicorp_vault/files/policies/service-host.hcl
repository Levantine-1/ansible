path "kv/data/ssl_certs/*" {
  capabilities = ["read", "create", "update"]
}
path "kv/metadata/ssl_certs/*" {
  capabilities = ["read", "list"]
}
path "kv/data/splunk/*" {
  capabilities = ["read"]
}
path "kv/data/k8clusters/*" {
  capabilities = ["read", "create", "update"]
}
path "kv/data/proxmox/*" {
  capabilities = ["read"]
}
path "kv/data/jenkins/*" {
  capabilities = ["read"]
}
path "kv/data/ssh/*" {
  capabilities = ["read"]
}
path "kv/data/theia/*" {
  capabilities = ["read"]
}
path "kv/data/github/*" {
  capabilities = ["read"]
}
path "kv/data/opnsense/*" {
  capabilities = ["read"]
}
path "kv/data/semaphore/*" {
  capabilities = ["read"]
}
path "kv/data/monitoring/*" {
  capabilities = ["read"]
}
path "kv/data/zammad/*" {
  capabilities = ["read"]
}
path "kv/data/percona_cluster/*" {
  capabilities = ["read", "create", "update"]
}
path "kv/data/cameras/*" {
  capabilities = ["read"]
}
path "kv/data/livecam/*" {
  capabilities = ["read"]
}
# Broad read+list added for the vault_backup role (backup_vault_secrets.py)
# -- it needs to discover and read every secret path to produce a full
# backup, not just the per-app prefixes above. Read-only: doesn't grant
# create/update/delete beyond what the specific paths above already have.
path "kv/metadata/*" {
  capabilities = ["read", "list"]
}
path "kv/data/*" {
  capabilities = ["read"]
}
# Raft snapshot for the nightly backup (vault_backup role), since the
# 2026-12-18 move to integrated storage. A snapshot is barrier-encrypted:
# useless without the unseal keys.
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}

# AWS keys owned and rotated by Vault (Vault plan, phase 1).
path "aws/static-creds/*" {
  capabilities = ["read"]
}
path "aws-delegate/static-creds/*" {
  capabilities = ["read"]
}

# 1-hour GitHub App tokens (Vault plan, phase 2; configure_github_app.yml).
path "github/token/git-push" {
  capabilities = ["read", "update"]
}
