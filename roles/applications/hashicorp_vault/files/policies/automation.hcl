# Ansible and Terraform runs (on `service` and in Semaphore): read and write
# KV secrets, nothing else. No delete -- removing a secret is an admin job.
# Replaces the root token those runs used until 2026-12-18.
path "kv/data/*" {
  capabilities = ["create", "read", "update"]
}
path "kv/metadata/*" {
  capabilities = ["read", "list"]
}

# AWS keys owned and rotated by Vault (Vault plan, phase 1).
path "aws/static-creds/*" {
  capabilities = ["read"]
}
path "aws-delegate/static-creds/*" {
  capabilities = ["read"]
}

# 1-hour GitHub App tokens (Vault plan, phase 2; configure_github_app.yml).
path "github/token/runner-registration" {
  capabilities = ["read", "update"]
}

# Sign host SSH keys (Vault plan, phase 3; roles/os_configs/ssh_certs.yml).
path "ssh-host-signer/sign/host" {
  capabilities = ["update"]
}

# Issue internal certificates (Vault plan, phase 4; e.g. the Percona cluster).
path "pki_int/issue/internal" {
  capabilities = ["update"]
}
