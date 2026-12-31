# Disaster Recovery

Three scenarios, covering different amounts of loss: **A** (rebuild the
non-critical tier), **B** (physical host gone), and **C** (power outage —
nothing lost, just everything restarted at once; most common, and the one to
reach for first if the hardware is fine). Both assume the reader
starts from this repo and `terraform` (the sibling infra repo) checked out,
and is comfortable running `ansible-playbook`/`terraform` by hand.

Before either scenario is usable for real, three things must already be
true, set up **before** any disaster, not during one:

- **Vault's unseal keys** (5 shares, threshold 3; rekeyed 2026-12-18) are in
  1Password, vault "Homelab", item "HashiCorp Vault Keys". Nothing below
  works without them. Day to day, the unseal watchdog on `service`
  (`vault-unseal-watchdog.timer`, 3 shares in `/etc/vault-unseal-keys`)
  unseals Vault after a reboot; a rebuilt `service` needs that file put
  back by hand. There is **no standing root token** (revoked 2026-12-18):
  when one is needed, mint it with `vault operator generate-root` and 3
  keys, and revoke it afterwards. The Raft snapshot in
  `s3://prod-levantine-config-backups/vault/raft.snap.vault` restores
  everything (policies and auth included) with
  `vault operator raft snapshot restore -force` plus the unseal keys.
- **The backup passphrase** (`/etc/backup-passphrase` on `service`, also in
  Vault at `kv/backups/passphrase`) is retained in 1Password. It decrypts the
  Vault secrets and OPNsense config backups, which live in the private,
  versioned bucket `s3://prod-levantine-config-backups/` (`vault/` and
  `opnsense/`) -- not in this repo, which is public. Downloading them needs
  admin AWS credentials (or the AWS root login, also outside the homelab).
- **The ansible-vault password** (`/etc/ansible-vault-password.txt` on
  `service`) is retained too, for `vault.yml` in this repo.
- Both of the above are periodically verified to still work, not just
  written down once and forgotten.

## Scenario A: soft DR — rebuild a stateless VM

**When to use:** one of the stateless VMs is broken badly enough that
rebuilding it is faster than debugging (or you're deliberately testing that
the IaC still works).

**What it may touch (allowlist, since 2026-12-31):** only `vmwarebastion`,
`incident-agent` and `theia`. Everything on them is rebuilt by Ansible.
`roles/os_configs/files/rebuild_fleet.sh` lists them explicitly
(`REBUILDABLE`) and refuses any VM with data disks even if someone adds it.
Before 2026-12-31 it took everything except three hosts, which by then
included Immich's photo disks; that is why it is an allowlist now.

**Never touched by it, and why:**

| Host | What it holds | How it comes back instead |
|---|---|---|
| `opnsense` | Router/DHCP/DNS for `192.168.1.0/24` | Scenario B Stage 2 (config from S3) |
| `vault` | Every secret | Raft snapshot from S3 (prerequisites above); Terraform `prevent_destroy` |
| `service` | Runs the rebuild; Prometheus, Loki, Zammad, Semaphore, Grafana, registry | Rebuild by hand, then "Restoring app data" below |
| `immich` | The family's photos (phones back up to it) | Reattach its disks, or "Immich from S3" below; Terraform `prevent_destroy` |
| `dockerhost1` | Home Assistant and clipboard data disks, livecam, CI runners | "Restoring app data" below; Terraform `prevent_destroy` |
| `dockerhost2` | Authentik's database, the portfolio apps | "Restoring app data" below |
| `frigate` | 1.9 TB of recordings (exports are in S3) | Recreate by hand if it's ever needed; footage is lost |

`incident-agent` is in the allowlist on purpose: nothing depends on it, so
losing it degrades the fleet to "tickets wait for a human". What does not
survive a rebuild is `/var/lib/incident-agent/` (incident history and
`learned_notes.md`); every RCA is also in Zammad. Promote anything durable
from `learned_notes.md` into `roles/applications/incident-agent/files/AGENT_CONTEXT.md`
by hand now and then.

### Steps

1. **Dry run first.** On `service`: `/usr/local/bin/rebuild_fleet.sh --dry-run`
   lists exactly what it would destroy.
2. **Run it.** `sudo systemctl start rebuild-fleet.service`, then
   `journalctl -u rebuild-fleet.service -f`. It destroys and re-applies only
   the allowlisted VMs, waits for SSH, then runs `roles/os_configs/all.yml
   --limit <rebuilt hosts>` (which includes theia's and the incident agent's
   installs).
3. **Verify:** the rebuilt hosts are `up` in Prometheus, public sites answer
   through `vmwarebastion`, and the incident agent opens a test ticket.

## Scenario B: hard DR — total physical host loss

**When to use:** the physical machine hosting the fleet is gone —
hardware failure, theft, fire, whatever. Starting point: a new laptop with
this repo and `terraform` cloned, and new (or repaired) hardware to install
Proxmox on.

This is a bootstrap-ordering problem before it's anything else: normal
operation reads *every* credential (Proxmox API token, AWS keys, DB
passwords) from Vault, but Vault doesn't exist yet in this scenario — it's
one of the things being rebuilt. The stages below exist specifically to get
from "nothing" to "Vault is back with its real secrets," after which
everything reverts to the normal, fully-automated path.

### Stage 0 — manual

Install Proxmox on the new hardware. Note root/API access — this is used
directly, once, in Stage 1; it doesn't need to go anywhere durable.

### Stage 1 — break-glass terraform apply

`incident-agent` is deliberately **not** part of this stage. It is not needed
to bootstrap anything — nothing else depends on it, and an incident responder
is of no use when the whole fleet is being rebuilt by hand anyway. It returns
normally in Stage 3's full `terraform apply` + `all.yml`, with no
bootstrap-specific handling. Do not add it to `terraform/proxmox-bootstrap/`:
that config's value is being minimal and Vault-free, and every VM added to it
is another thing that must work during the worst possible moment.

Vault, OPNsense, and `service` are the three hosts with no
dependency on Vault already being up (everything else's terraform reads
Vault-sourced credentials for AWS/Proxmox both) — `service` belongs in this
set too, even though it's not "critical tier" in the OPNsense/Vault sense:
it's still just a plain VM shell created by the same Vault-dependent
config, so it needs the identical treatment.

**A first attempt at this (a `proxmox_bootstrap_mode` variable gating the
Proxmox provider's Vault-sourced data sources behind `count`, with direct
override vars used instead) was built, then reverted the same day it was
added.** Found live, via a real dry-run `terraform plan -destroy -target=...`
before ever running an actual destroy: gating those data sources behind
`count` changes their resource address (bare → indexed), which Terraform
treats as a "moved" resource. Any `-target` operation is then required to
include them — and since they feed the *shared* default provider block that
every host1 resource uses (including `service`), doing so pulled every
host1 resource into scope, silently defeating `rebuild_fleet.sh`'s core
safety property (confirmed: targeting just `vmwarebastion` alone was enough
to show `service` staged for destruction). Reverted rather than ship
something that could destroy `service` the first time anyone actually used
it. See the commit that reverted it in `terraform/proxmox/main.tf`'s
history for the full writeup.

**The actual fix: `terraform/proxmox-bootstrap/`, a genuinely separate
terraform configuration** — own directory, own provider block, own local
state, zero references to Vault or AWS anywhere in it. It creates exactly
the three VM shells (`vault`, `opnsense`, `service`), taking
Proxmox credentials as plain input variables supplied by hand from the
fresh Proxmox install's own UI/CLI. See that directory's `README.md` for
the apply command and, critically, the state-reconciliation step
afterward (`terraform import` these three into the real `terraform/proxmox`
state once Vault is back up, so future operations go through the normal
path again — this bootstrap config is meant to be used once per incident,
not kept as an ongoing parallel state).

Not yet exercised against a real fresh Proxmox install — the terraform
syntax validates, and the resource shapes are copied from the live
`proxmox/vms.tf`/`service.tf`/`opnsense.tf`, but a real `terraform apply`
against actual new hardware would be the first real test of this path,
same as Scenario A needed two live passes before its bugs surfaced.

### Stage 2 — manual + ansible

1. **`service`**: SSH in as `automation`, clone both repos, install
   ansible + the `community.hashi_vault` collection
   (see the ansible repo's own README for the exact package list). Every
   command in this stage runs from here.

3. **Vault**: install via ansible, then init/unseal by hand with the
   operator's retained keys (this repo never automates that step, on
   purpose):
   ```
   ansible-playbook -i inventories/production/production.ini \
     roles/applications/hashicorp_vault/configure_hvault_server.yml
   vault operator init    # only if this is genuinely a fresh Vault
   vault operator unseal  # x3, with the retained keys
   ```
   On a Vault that is not fresh but lost its data, prefer restoring the
   whole Raft snapshot (see the prerequisites) over steps 4-5. For steps
   4-5 you need a root token: the one `vault operator init` printed, or one
   from `vault operator generate-root` with the retained unseal keys.

4. **Restore Vault's secrets** from the latest encrypted backup in S3:
   ```
   aws s3 cp s3://prod-levantine-config-backups/vault/kv-secrets.json.vault .
   VAULT_ADDR=https://vault.levantine.io:8443 \
   VAULT_TOKEN=<root token, see step 3> \
   ANSIBLE_VAULT_PASSWORD_FILE=<file holding the backup passphrase> \
   roles/applications/vault_backup/files/restore_vault_secrets.py kv-secrets.json.vault
   ```
   (Older copies: `aws s3api list-object-versions` on that key; 30 days kept.)
   Uses the root token directly, not AppRole — AppRole auth itself is one of
   the things being restored, so it isn't available yet at this point. This
   restores secret *values* only — it does not touch the `approle` auth
   method, the `service-host` policy, or the AppRole role binding itself,
   none of which live under `kv/`. Step 5 below covers that.

5. **Configure Vault's own auth config** (the piece step 4 doesn't cover —
   enables `approle`, writes the `service-host` policy, creates the role,
   and mints `/etc/vault-approle.env` since it won't exist yet on a fresh
   `service`):
   ```
   ansible-playbook -i inventories/production/production.ini \
     roles/applications/hashicorp_vault/configure_vault_auth.yml \
     --extra-vars "vault_root_token=<root token, see step 3>"
   ```
   This creates every AppRole (service-host, automation, semaphore,
   vault-admin) and writes the missing `/etc/vault-*.env` files. Revoke the
   root token afterwards (`vault token revoke -self`); from then on the
   playbook runs without `vault_root_token`, using the vault-admin AppRole.
   Idempotent — only mints a fresh secret_id when a holder has none.

6. **OPNsense**: connect via Proxmox's console and complete the installer
   interactively (no unattended-install mechanism exists — see
   `proxmox/opnsense.tf`'s header comment for why). Once it has at least LAN
   connectivity and a temporary admin password:
   ```
   source /etc/vault-approle.env  # from step 5
   aws s3 cp s3://prod-levantine-config-backups/opnsense/config.xml.vault .
   ansible-vault decrypt --vault-password-file /etc/backup-passphrase \
     --output config.xml config.xml.vault
   roles/applications/opnsense/files/restore_opnsense_config.py config.xml
   ```
   This restores the fleet's actual firewall/interface/DHCP/Unbound-DNS
   config from the latest backup — the internal DNS
   overrides for every other hostname come back as part of this, since
   they're part of OPNsense's own config, not a separate step.

### Stage 3 — fully automated again

Vault now has its real secrets back, so every other credential lookup
resolves normally.

1. **VMs:** `cd terraform && terraform apply -var-file=vars/production.tfvars`
   (with a Vault token var-file). The S3 buckets are adopted, never
   recreated: `terraform/imports.tf` imports them if state was lost, and
   every important bucket has `prevent_destroy`.
2. **Everything Ansible owns, in order:**
   ```
   cd ansible
   ansible-playbook -i inventories/production/production.ini site.yml \
     --user automation --private-key ~/.ssh/automation.pem
   ```
   `site.yml` is the whole lab in dependency order (base OS, ops stack,
   Authentik, apps, backups, security, self-healing). Re-running it is safe.
3. **App containers** (from ECR, one at a time):
   ```
   for c in portfolio thisper processmining pet-care dental-care education-platform \
            real-estate booking-movie-ticket livecam; do
     ansible-playbook -i inventories/production/production.ini \
       roles/applications/nginx-proxyContainers/deployContainerWrapper.yml -e container_name=$c
   done
   ```
   (Home Assistant, the clipboard and filebrowser are installed by their
   own playbooks in `site.yml`, not from ECR.)
4. **Data:** "Restoring app data" below, in this order: Authentik (so people
   can sign in), Immich, Home Assistant, Zammad, Semaphore, Grafana.

### Verification

Same checklist as Scenario A, plus:
- OPNsense's Unbound Host Overrides resolve every internal hostname
  correctly (spot-check a few via `nslookup <host>.internal.levantine.io
  192.168.1.1` from any host).
- `vault status` shows unsealed, and a spot-check of a few known secret
  paths (e.g. `kv/data/immich/app`) returns the same values they had before
  the disaster.

## Scenario C: power outage / cold start — hardware and disks intact

**When to use:** both Proxmox hosts lost power (or were hard-reset) at
roughly the same time, and came back with their disks intact. Nothing needs
rebuilding — **do not run Scenario A or B here**; both destroy data that is
still perfectly good. This is a "bring it back up in the right order" job.

First run for real 2026-11-09. Timeline from that incident, for reference:
FX8200 came back ~02:56 UTC, 3800XT not until ~04:27 UTC, so for 1.5h the
database tier (since retired) was up with no router, DNS or Vault.

### Automatic since 2026-11-11: `fleet-recovery`

The steps below now run by themselves. `fleet-recovery` on `service`
(`roles/applications/fleet_recovery/`) starts 2 minutes after `service`
boots, and again every 15 minutes. It does steps 0–4 below, then waits for
Vault:

- **What you do:** unseal Vault (step 1 below) when the Zammad ticket
  **`[fleet-recovery] Recovery run …`** says *"Waiting for you: unseal
  Vault"*. That's all. Recovery notices within 30 seconds, re-runs any
  Vault-dependent job that failed meanwhile, checks Prometheus is clean,
  and closes the ticket with a timeline.
- **Watch it:** that ticket, or `journalctl -u fleet-recovery -f` on
  `service`. `sudo fleet-recover --dry-run` shows what it would do right
  now.
- **Stop it:** `sudo touch /etc/fleet-recovery/disabled` (remove the file to
  re-enable). Do this before any deliberate maintenance where you *want*
  a VM to stay down for more than 15 minutes.
- **What it decides by itself:**
  - **VMs:** starts `onboot` VMs that are still stopped 10–60 minutes after
    their host booted.
  - **Hypervisors:** sends Wake-on-LAN to a hypervisor that doesn't answer.
  - **Public DNS** (`dns` phase, since 2026-12-29). After the 2026-12-28 power cycle, OPNsense's Unbound came up before its WAN link: it answered the internal overrides but resolved nothing on the internet, which broke image pulls, CI and the edge tunnel. The internal-name precondition couldn't see that.
    - When `registry-1.docker.io` doesn't resolve but `https://1.1.1.1` answers, it restarts Unbound **once** through the OPNsense API. The key comes from Vault (`kv/opnsense/api`) via service's AppRole.
    - No internet at all (ISP or home router) is waited out, not "fixed".
  - **Cold array** (`cold_array` phase, report only). It checks that the 3800XT's array is mounted and its three clients are attached.
    - A client that lost its mounts gets one `systemctl restart remote-fs.target`.
    - A **quarantined** array is never touched; it waits for a person by design (docs/cold-array.md).
  - **Alerts:** silences them for at most 45 minutes, and lifts that as soon
    as everything not waiting on Vault is healthy.

Boot order within each host is now set too (`terraform/proxmox`, `startup`
blocks):
- **3800XT:** opnsense → vault → service → the rest.
- **FX8200:** no ordering needed since the database tier was retired (2026-12-31).

The manual steps below are the **fallback** if `fleet-recovery` itself is
broken, and the reference for what it does. `sudo fleet-recover --only
<phase>` runs one phase by hand: `preconditions`, `dns`, `hypervisors`,
`nginx`, `cold_array` or `vault`. (The `galera`, `kube` and `datagateway`
phases were removed with DataGateway's stack on 2026-12-31.)

**Also set up for a power loss (2026-12-29):**
- **FX8200's e1000e NIC hang:** `e1000e-offload-off.service` (from `roles/os_configs/hypervisor_nic_offload.yml`) turns TSO/GSO off at every boot. Before this, the fix was lost on each reboot.
- **The cold array (3800XT, USB enclosure):**
  - It needs the enclosure powered on.
  - `cold-array-mount.service` mounts and exports it at boot. The clients use systemd automounts, so their boot order doesn't matter.
  - A quarantine (`/etc/cold-array/QUARANTINED`) deliberately survives reboots: the disks stay off and nothing remounts them.
- **Immich's warm tier** is a disk on the 3800XT's WD Black 1 TB (Proxmox storage `WD1TB`). If that disk is missing, Immich still serves flash and cold.
- **Shutting down for maintenance:**
  1. Shut down the 3800XT **first**. It hosts `service`, and fleet-recovery would otherwise Wake-on-LAN FX8200 back up.
  2. Then shut down FX8200.

  Proxmox stops each host's VMs one at a time in reverse boot order, which takes 3–6 minutes per host.

**One thing software can't do:** start a hypervisor that stays off. Both
hosts' BIOS should have **"Restore on AC power loss = Power On"**; 3800XT
coming back 1.5h late on 11-09 suggests it doesn't. Wake-on-LAN
(`roles/os_configs/hypervisor_wol.yml`) is armed as a backstop, but after a
full AC loss many boards can't wake until the OS has run once.

### Manual procedure (fallback)

Every VM has `on_boot=1`, so they all start by themselves. The two hosts are
independent, so expect the hosts themselves to race. What does and does not
survive that:

| Comes back by itself | Needs a human |
|---|---|
| OPNsense, dockerhost1 + dockerhost2 and all app containers, Authentik, Immich, incident-agent, vmwarebastion, theia, frigate, `service`'s Docker stack (Semaphore, Prometheus, Grafana, Zammad, registry…) | **Vault** (sealed, by design; the unseal watchdog normally does it) · `service`'s home-LAN IP (see step 5) · the cold array if its enclosure is off |

### Steps

All of this runs from `service` unless stated. Get there from a home-LAN
machine by jumping through 3800XT, which has a leg on `vmbr1`
(`192.168.1.253`): `ssh -J root@10.69.69.40 -i automation.pem automation@192.168.1.50`.

0. **Confirm both hypervisors are up and every VM is `running`**
   (`qm list` on each). If a host hasn't come back, power it on — nothing
   below works without 3800XT (OPNsense, Vault, `service` all live there).

1. **Unseal Vault.** `curl -s https://vault.levantine.io:8443/v1/sys/seal-status`
   should show `"initialized":true,"sealed":true`. Unseal with 3 of the 5
   retained keys (`vault operator unseal` ×3, or `PUT /v1/sys/unseal` with
   `{"key": "..."}` — pipe the body over stdin, don't put keys on a command
   line). The Vault UI via the ops dashboard may be unreachable at this point
   — see steps 2 and 3 — so don't depend on it.

2. **Check nginx on `service`.** Before the 2026-11-09 fix, `nginx` lost a
   boot race against OPNsense: `livecam-lan.conf` proxies to
   `dockerhost1.internal.levantine.io`, nginx resolves that once at startup,
   DNS wasn't answering yet, config test failed, and systemd never retried —
   which takes the **ops dashboard and Vault UI down with it**. Now fixed by a
   systemd drop-in (`roles/applications/livecam/lan_proxy.yml`: waits up to
   5 min for internal DNS, then `Restart=on-failure`). If it's somehow failed
   anyway: `sudo systemctl restart nginx`.

3. **Check home-LAN addresses held.** The home LAN (`10.69.69.0/24`) is
   served by the **OpenWrt router at `10.69.69.1`** (not OPNsense — that
   subnet is OPNsense's WAN side), managed by `roles/applications/openwrt`. Its dynamic pool is `.100`–`.149`;
   everything the fleet depends on sits below it:

   | Address | What | How it's pinned |
   |---|---|---|
   | `10.69.69.40` | 3800XT (`vmbr0`) | static in `/etc/network/interfaces` (+ router lease, documentation only) |
   | `10.69.69.41` | FX8200 (`vmbr0`) | static in `/etc/network/interfaces` (+ router lease, documentation only) |
   | `10.69.69.50` | `service` `eth0` | static lease, MAC `bc:24:11:52:91:25` |
   | `10.69.69.60` | camera `the-boiz` | static lease, MAC `a0:60:32:09:23:01` |
   | `10.69.69.61` | camera `the-gurlz` | static lease, MAC `a0:60:32:09:2c:2e` |
   | `10.69.69.62` | camera `baby-ptz` (PTZ) | static lease, MAC `34:46:63:20:8c:d2` |
   | `10.69.69.70` | Midea portable AC (Home Assistant) | static lease, MAC `38:2f:b0:61:ae:60` |
   | `10.69.69.102` | OPNsense WAN | static lease, MAC `bc:24:11:b6:f3:04` |
   | `10.69.69.117` | the owner's PC | static lease, MAC `10:ff:e0:89:9f:54` |

   This is new as of 2026-11-09. Before that, `service`'s `eth0` was a
   floating lease, and the outage moved it `.133` → `.134`, which silently
   broke every LAN entrance (ops dashboard, Vault UI, livecam-lan) while
   nginx itself was fine. The hypervisors were static but *inside* the pool
   (`.139`/`.116`), so the router could have handed either address to
   something else. Check with `ip -br -4 a show eth0` on `service`. If it
   drifted anyway, `sudo networkctl reconfigure eth0` re-requests the lease.

   Things that must agree with `.50`: Route53 `livecam-lan.levantine.io`
   (`livecam/terraform/route53_records.tf`), `service.levantine.io` in
   `router_local_names` (its public record points at the AWS bastion since
   2026-12-31),
   `router_local_names` in `group_vars/Router`,
   OPNsense's Unbound override for `service.levantine.io`, and
   `livecam_lan_listen_address` in `roles/applications/livecam/lan_proxy.yml`.
   Things that must agree with `.40`/`.41`: `[ProxmoxHosts]` in the
   inventory, `monitored_hosts` in `group_vars/all`, the incident-agent's
   `fleet.yml`, `hardware_monitoring.yml`'s sensor map, both
   `proxmox_endpoint*` defaults in `terraform/proxmox/main.tf`, and the
   `3800xt`/`fx8200` Unbound overrides
   (`roles/applications/opnsense/files/add_dns_host_override.py`).

   The leases are in `inventories/production/group_vars/Router`. Edit them
   there, then run on `service`:
   ```
   ansible-playbook -i inventories/production/router.ini \
     roles/applications/openwrt/configure.yml --check --diff   # then without --check
   ```
   Changes made in LuCI (`http://10.69.69.1`) are overwritten by the next run.
   The router undoes a change by itself if Ansible can't reconnect. See
   "The home router" below.

   Cameras got static leases on 2026-11-10 (they were floating at
   `.107`/`.143`/`.144`, inside the pool). Their IPs are used in
   `group_vars/Frigate` (which also feeds the timelapse captures and
   monitoring's `blackbox_cameras` probes) and, for `baby-ptz`'s PTZ/talk,
   `roles/applications/livecam/files/cameras.yml`. After an outage, a camera
   that's down is almost always physical: `baby-ptz` dropped out on
   2026-11-09 because the power strip it shares with the AC tripped, and
   again on 2026-11-10 for ~17h before anyone noticed (`CameraOffline` now
   alerts on it). Power-cycle it; the lease brings it back on its address.

### Verification

Prometheus clean:
`probe_success==0` and `up==0` both empty, `ALERTS{alertstate="firing"}`
explained. Also `POST https://thisper.levantine.io/analytics` with
`{"request":"/dr-check","userAgent":"dr-check"}` returns 204 and the line
shows up in Loki (`{container="thisper"}`).

## Restoring app data

Where every piece of data that matters lives, and how it comes back. All the
backups below are in private, versioned S3 buckets; reading them needs the
owner's SSO admin role or the `terraform_admin` key from Vault
(`aws/static-creds/terraform_admin`). Encrypted ones decrypt with the backup
passphrase: `ansible-vault decrypt --vault-password-file <passphrase> --output out <file>`.

| Data | Backup | Kept |
|---|---|---|
| Immich photos and videos | `s3://prod-levantine-immich-archive/originals/` (Deep Archive, within ~15 min of upload) | forever; only the owner can delete |
| Immich database | `.../immich-archive/db/` (nightly dump, about a day behind) | forever |
| Authentik (accounts, passkeys, groups) | `config-backups/authentik/authentik.pgdump.vault`, nightly | 30 days of versions |
| Zammad (tickets) | `config-backups/zammad/zammad.pgdump.vault`, nightly | 30 days |
| Home Assistant (settings, AC pairing) | `config-backups/homeassistant/config.tar.gz.vault`, nightly | 30 days |
| Semaphore, Grafana | `config-backups/semaphore/…`, `config-backups/grafana/…`, nightly | 30 days |
| Vault, OPNsense | `config-backups/vault/…`, `config-backups/opnsense/…`, nightly | 30 days |
| Frigate exports | `s3://prod-levantine-frigate-archive/exports/` | forever |
| Timelapse | `s3://prod-levantine-timelapse-archive/` | forever |
| DataGateway's old page views (retired) | `config-backups/archive/datagateway-20261231.sql.vault` | forever |

Terraform can't delete any of these buckets (`prevent_destroy`), and a bucket
policy lets only the owner's SSO role delete versions or the bucket. Alerts
`SsoBackupStale`, `AppBackupStale`, `ImmichArchiveStale` and `FrigateArchiveStale`
open a ticket when a backup stops.

### Immich

- **The hypervisor survived, only the VM is broken:** don't restore from S3.
  The photo disks are separate Proxmox volumes (`SSD240GB`, `SSD1TB`,
  `WD1TB`); recreate the VM shell, reattach them, run
  `roles/applications/immich/install.yml`. Terraform can't destroy this VM
  (`vms_protected`), so this is a by-hand `qm` job.
- **The disks are gone ("Immich from S3"):** a new VM via Terraform, then
  `immich/install.yml` (an empty Immich), then on the Immich VM with read
  credentials in the AWS environment variables:
  ```
  immich-s3-restore plan                      # counts, size, cost
  immich-s3-restore request                   # Bulk thaw: up to ~48 h
  immich-s3-restore status                    # re-run until all ready
  immich-s3-restore download --dest /mnt/photos
  ```
  then load the database from the newest dump it put in `/mnt/photos/backups/`:
  ```
  ansible-playbook -i inventories/production/production.ini \
    roles/applications/immich/restore_from_s3.yml -e confirm=restore-immich
  ```
  It refuses to touch a database that already has photos, and prints the
  restored asset count (16,018 on 2026-12-31). Cost then: about $0.75 to
  thaw and $12 to download 133 GB. Photos uploaded after the newest dump come
  back as files; Immich picks them up when its library is rescanned.

### Authentik

On dockerhost2, with `authentik-server-1` and `authentik-worker-1` stopped:
`docker exec -i authentik-postgresql-1 pg_restore -U authentik -d authentik --clean --if-exists < dump`.
The secret key in Vault (`kv/authentik/app`) must be the same one.

### Zammad

On `service`, with Zammad's other containers stopped:
`docker exec -i zammad-zammad-postgresql-1 pg_restore -U zammad -d zammad_production --clean --if-exists < dump`.

### Home Assistant, Semaphore, Grafana

Each is a `.tar.gz`. With the app stopped, unpack it over its data:
- Home Assistant: `tar -xzf config.tar.gz -C /opt/homeassistant` on dockerhost1;
- Semaphore: into `/var/lib/docker/volumes/semaphore_semaphore-data/_data/` on `service`;
- Grafana: into `/var/lib/docker/volumes/monitoring_grafana-data/_data/` on `service`.

## The home router (OpenWrt on a Linksys WRT3200ACM)

Replaced DD-WRT on 2026-12-29. Login: `root`, password in Vault at
`kv/openwrt/admin`; SSH with the automation, break-glass or PC key. No Python
and no Wi-Fi drivers on it (a UniFi AP does Wi-Fi).

**Two boot slots.** OpenWrt runs from slot 2. Slot 1 still holds DD-WRT.

- **Back to DD-WRT, router reachable:** `ddwrt-rollback --check`, then
  `ddwrt-rollback --go`. It restores DD-WRT's settings, which live inside
  slot 2's area. `--check` is tested; `--go` has never been run.
- **Router doesn't boot:** switch it off a few seconds into startup, three
  times in a row. The bootloader then tries the other slot. (Documented
  behaviour, not tested here.)
- **DD-WRT comes up on factory settings** (`http://192.168.1.1`): restore
  `nvrambak.bin` under Administration → Backup.
- **Upgrading OpenWrt erases DD-WRT**: `sysupgrade` always writes to the slot
  that isn't running. After that, "the other slot" is the previous OpenWrt and
  `ddwrt-rollback` refuses to run.

**Backups of DD-WRT** (settings and all flash partitions):
`~/router-migration/` on `service` and on the owner's PC, and
`s3://prod-levantine-config-backups/ddwrt/ddwrt-20261229.tar.zst.enc`:
`openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass file:/etc/backup-passphrase`.

**Replacing the router's firmware.** `build_image.yml` builds an image that
boots fully configured. Don't use a stock OpenWrt image: its default address
is `192.168.1.1`, the lab's gateway. `tests/test_config.sh` boots the rendered
config between a fake internet and fake clients.

**It is the house's DNS server** (since 2026-12-29), and the only one devices
are given. It answers `immich.` and `livecam.levantine.io` with `service`
(`10.69.69.50`), so if `service` is down those two fail at home but still work
on mobile data. To send home devices through AWS again, set `router_dhcp_dns`
in `group_vars/Router` to `router_dns_servers`, run `configure.yml`, and
reconnect the devices to Wi-Fi. `service` and OPNsense get public DNS servers
instead (`public_dns: true`), so the lab doesn't depend on the router's DNS.

**Leave flow offloading off** (openwrt/openwrt#27765: wired clients stall) and
IPv6 too, or the TV gets around its DNS filter.

## Known gaps (not solved by either scenario)

- **TODO for the DR drill: settle the Terraform drift** (`terraform plan`
  is not clean on purpose; never run an unscoped `apply` until this is done).
  Both VMs were hand-built before Terraform described them:
  - `vault` (VM 104): real CPU type `qemu64`, declared `host`. Apply it as a
    scheduled stop/start (`qm set 104 --cpu host`, then stop and start); the
    unseal watchdog unseals Vault within a minute. Optional for Vault itself.
  - `opnsense` (VM 101): the boot disk is on `sata1`, declared `sata0`; the
    installer ISO, CD drive and boot order were removed after setup; agent,
    VGA and OS type differ only cosmetically. Fix the **declaration** in
    `terraform/proxmox/opnsense.tf` to match the running VM (don't move the
    router's disk), keeping the ISO as what a fresh rebuild needs.
- **No VM startup ordering across hosts.** Each host has a Proxmox
  `startup` order (3800XT: opnsense → vault → service → rest), but the two
  hosts boot independently. `fleet-recovery` covers the consequences (it
  waits for DNS). Anything that resolves an internal name only once at
  startup has the nginx failure mode.
- **Cold-start recovery is unrehearsed.** It's unit-tested against a fake
  fleet and dry-runs clean, but a full both-hosts cold start is still to do.
- **Immich from S3 is only half tested.** Listing, counting and thawing
  are tested (2026-12-31); the database load (`restore_from_s3.yml`) needs
  an empty Immich, so it runs for the first time in a real disaster or on
  a scratch VM.
- **No whole-VM backups (vzdump).** Each app's data is backed up on its
  own (table above); the VMs themselves are rebuilt by Terraform and
  Ansible.
- **`restore_opnsense_config.py`'s exact API contract is unverified**
  against a live install — written by mirroring the proven backup script's
  auth flow, but the restore endpoint/payload shape hasn't been exercised
  for real.
- **`configure_vault_auth.yml` has only been tested as a no-op re-run**
  against a live, already-configured Vault, never against a fresh one.
- **Scenario B is unrehearsed end-to-end.** Stage 1's terraform config
  (`terraform/proxmox-bootstrap/`) has never run against real hardware;
  Stage 2 has never been run start to finish. `site.yml` passes a syntax
  check and every playbook in it runs on its own, but never all in one go
  on empty VMs. Expect to find and fix something the first time.
