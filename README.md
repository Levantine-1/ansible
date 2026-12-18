# Ansible Playbooks Repository

This repository contains a collection of Ansible playbooks for managing and configuring servers. The playbooks are organized into different categories based on their purpose and functionality.

## Playbook Categories

### OS Configurations (`os_configs`)

Playbooks in this category are responsible for configuring the operating system on the hosts. This includes tasks such as installing and updating basic packages, setting up specific software like Firefox, and deploying SSL certificates. These playbooks ensure that the hosts are set up with the necessary software and configurations to run the services they are intended for.

Run the app.yml to cover all the playbooks in this category.

### Applications (`applications`)

The `applications` category contains playbooks for setting up and configuring specific applications on the hosts. This could include tasks such as installing and configuring web servers, databases, and other application-specific software. These playbooks are used to set up the specific services that the hosts are intended to run.

# Note:
### SSL Certificates:
The SSL certificates are stored in hashicorp vault so the playbook will need access to retrieve the certificates from vault and deploy them to the hosts.

## The `service` host (control plane)

`service.internal.levantine.io` is the permanent control plane: it holds this repo and the `terraform` repo (cloned under `/home/automation/`), runs `terraform` and `ansible-playbook` directly, and is where recurring automation jobs live. Credentials on `service`:

- `/root/.aws/credentials` — `[default]` (`terraform_admin`) and `[delegate]` (`terraform_admin` in the `levantine.io` zone account 361127977446), written by Vault Agent (`roles/applications/vault_agent`, re-read every 5 minutes). Do not edit it by hand.
- **AWS keys (since 2026-12-18) are owned by Vault**, not Terraform and not KV. Vault's AWS engines (`aws/` main account, `aws-delegate/` zone account; `roles/applications/hashicorp_vault/configure_aws_engines.yml`) rotate them every 30 days as static roles: `terraform_admin` (both accounts), `timelapse_backup`, `config_backup`, `ecr_reader` (all image pulls). Read them from `aws/static-creds/<role>` / `aws-delegate/static-creds/<role>`. Each engine authenticates as its own `vault_aws_engine` IAM user, whose key Vault itself replaces quarterly (`vault-aws-root-rotation.timer`; scheduled root rotation is Enterprise-only). GitHub Actions hold no AWS keys: every workflow pushes to ECR through its OIDC role `github_actions_<repo>`. While Vault is down, rotation pauses and every key keeps working.
- `/etc/vault-approle.env` — a scoped Vault AppRole (policy `service-host`: read on `kv/data/splunk/*`, `kv/data/proxmox/*`, `kv/data/ssh/*`, `kv/data/theia/*`, `kv/data/opnsense/*`, `kv/data/github/*`, `kv/data/semaphore/*`, `kv/data/monitoring/*`, `kv/data/zammad/*`, read/write on `kv/data/ssl_certs/*` and `kv/data/k8clusters/*`) for `service`'s own ongoing use. There is no root token at all since 2026-12-18 (see below). (`k8clusters` needs write too, not just read: a fresh control-plane node generates and stores its own join token/cert hash there during `kubeadm init` -- found via the first real rebuild-fleet.sh run failing to store it.)
- **Vault access for Ansible and Terraform** (since 2026-12-18; the root token that used to sit in `vault.yml` is revoked). Vault is at `https://vault.levantine.io:8443` (HTTPS only; LAN-only DNS name, Let's Encrypt wildcard). `group_vars/all` mints short-lived tokens from AppRoles via `roles/applications/hashicorp_vault/files/vault_token.py` (cached ~1h): `/etc/vault-automation.env` (policy `automation`: KV read/write, no delete) for normal runs, `/etc/vault-admin.env` (policy `vault-admin`) for playbooks that set `vault_token_role: vault-admin`, and Semaphore's own `semaphore` AppRole from its environment secrets. `hashi_vault` lookups must use `{{ vault_lookup_auth }}`, never an inline `token=`: requests 2.28 rejects Ansible's string subclass as a header value. Terraform on `service`: pass `vault_token` from `vault_token.py vault-admin`. Unseal keys live in 1Password (Homelab vault); the unseal watchdog brings Vault back after reboots. Policies and roles: `roles/applications/hashicorp_vault/configure_vault_auth.yml`. A human admin login (userpass user `admin`, policy `vault-admin`) exists for the UI/CLI; its password is only in 1Password ("Homelab Vault admin login").
- **SSH** (since 2026-12-18): Vault is an SSH CA (`roles/applications/hashicorp_vault/configure_ssh_ca.yml`). Every host trusts the user CA and presents a 1-year host certificate (`roles/os_configs/ssh_certs.yml`, in `all.yml`; renewed weekly by `ssh-host-certs.timer` on `service`). People run `roles/applications/hashicorp_vault/files/vault-ssh.ps1`: it logs in as userpass `admin` with password + TOTP (both in 1Password "Homelab Vault admin login"), gets a 16-hour certificate for `automation`, and sets up `~/.ssh/config` and the `@cert-authority` known_hosts line. `automation.pem` stays as the machine key for unattended jobs (fleet recovery, cert deploys, the incident agent, Semaphore), which must work while Vault is sealed. If Vault is down, use the break-glass key, which lives only in 1Password ("Homelab break-glass SSH key") and is in every `authorized_keys`.
- **GitHub credentials** (since 2026-12-18): no PAT. The GitHub App `levantine-homelab-automation` (installed on all Levantine-1 repos) is mounted in Vault at `github/` (`roles/applications/hashicorp_vault/configure_github_app.yml`), which issues 1-hour tokens: `github/token/git-push` (the git credential helper on `service`) and `github/token/runner-registration` (`github_runner/install.yml`). The app's private key is in Vault's plugin config and 1Password. CI logs in to Vault with GitHub OIDC (`configure_github_jwt.yml`), so the repos hold no secrets.
- `/etc/proxmox-token.env` — a dedicated Proxmox API token (`terraform@pve`, `PVEAdmin` role) for terraform's Proxmox provider.
- `/etc/ansible-vault-password.txt` (owned by `automation`, 0600) — the ansible-vault password, referenced by `ansible.cfg`'s `vault_password_file` (that file is gitignored — it's machine-specific). This means playbooks that `vars_files: vault.yml` run **unmodified** from `service`; no need for the extra-var workarounds used earlier in this repo's history.
- `service` has its own WireGuard client identity (see `inventories/production/group_vars/Wireguard`) so it's reachable over the tunnel from anywhere, not just the home network.

### Job scheduler convention

Recurring jobs on `service` are plain **systemd timers**, not a separate scheduling system. Each job is a pair:

- `/etc/systemd/system/<name>.service` — `Type=oneshot`, `ExecStart=/usr/local/bin/<name>.sh`, secrets via `EnvironmentFile=/etc/<name>.env` (root-only, 0600, never committed anywhere).
- `/etc/systemd/system/<name>.timer` — an `OnCalendar=` schedule with `RandomizedDelaySec=` to avoid thundering-herd, `Persistent=true` so a missed run (e.g. host was down) fires on next boot.

Logs go to journald (`journalctl -u <name>.service`) — no separate log aggregation for job output. `levantine-ssl-renew.service`/`.timer` (`/usr/local/bin/renew_levantine_ssl.sh`, deployed by `roles/applications/ssl_renew/install.yml`) is the reference example: renews the `levantine.io` cert via `certbot-dns-route53`, pushes it to Vault, deploys it to the `Nginx` group via `roles/os_configs/deploySSLCerts.yml`.

`opnsense-config-backup.service`/`.timer` (`/usr/local/bin/backup_opnsense_config.py`, deployed by `roles/applications/opnsense/backup.yml`) is the other example: daily pull of OPNsense's `config.xml` via its session-based API, encrypted with the backup passphrase (`/etc/backup-passphrase`) and uploaded to the private, versioned bucket `s3://prod-levantine-config-backups/opnsense/` with the write-only `config_backup` IAM key from Vault.

`vault-secrets-backup.service`/`.timer` (`/usr/local/bin/backup_vault_secrets.py`, deployed by `roles/applications/vault_backup/backup.yml`) is the same pattern applied to Vault itself: daily walk of every `kv/` path, piped straight into `ansible-vault encrypt` with the backup passphrase (the plaintext dump never touches disk) and uploaded to `s3://prod-levantine-config-backups/vault/`. Until 2026-12-17 both backups were committed to this (public) repo; they were moved off it after an AWS key leak.

This is deliberately the same pattern a future automation/incident-response agent on `service` would plug into — same SSH access, same credentials, same job convention.

### The "one button" fleet rebuild

`rebuild-fleet.service` (`/usr/local/bin/rebuild_fleet.sh`, deployed by `roles/os_configs/deploy_fleet_rebuild_job.yml`) is the one exception to "every job gets a timer" — it's **on-demand only**, triggered manually with `systemctl start rebuild-fleet.service` and watched with `journalctl -u rebuild-fleet.service -f`. It `terraform destroy`s every Proxmox VM in the non-critical tier (target list built dynamically from `terraform state list`, so it stays in sync as VMs are added/removed from `proxmox/vms.tf` — except the critical tier below, which is excluded by an explicit name match, not just by omission), `terraform apply`s to rebuild them, waits for SSH, then runs `roles/os_configs/all.yml` fleet-wide (which now covers Theia's install too, not just base OS bootstrap).

`service` can't destroy itself while orchestrating its own destruction — a full rebuild including `service` has to be kicked off from somewhere else. **`pxdbc1-3` (Percona) and the `kube-*` nodes have no persistent-disk separation or backup/restore step** — this script wipes their data on every run. Don't use it expecting that state to survive; that's tracked as unresolved follow-up work, not something this script handles.

### The critical tier: OPNsense, Vault, pi-hole, `service`

`opnsense`, `vault`, and `pi-hole` are all terraform-managed now (previously hand-built, imported later to close a real IaC gap), but — along with `service` — they're deliberately never touched by `rebuild-fleet.service`. OPNsense is the router/DHCP/DNS for the whole internal network; Vault holds every other credential in the fleet with no data backup on the VM itself; pi-hole is lower stakes but still excluded on principle; `service` runs the rebuild and can't destroy itself. None of the first three has a clean unattended rebuild path even now that they're declared in terraform — OPNsense in particular still needs a manual ISO install (no cloud-init support, no unattended-install mechanism exists for it).

Vault's secrets and OPNsense's config each have automated daily backups (`vault-secrets-backup.service`/`.timer` and `opnsense-config-backup.service`/`.timer`, same job-scheduler convention as above, both encrypted and uploaded to a private S3 bucket, never to this public repo) with matching restore scripts for actually using them. See **`docs/disaster-recovery.md`** for the full runbooks — both a partial rebuild (non-critical tier only) and a from-scratch rebuild after total physical host loss.