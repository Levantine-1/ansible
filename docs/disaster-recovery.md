# Disaster Recovery

> **pi-hole is retired (2026-12-30):** VM 102 is kept but stopped and doesn't start at boot (`retired` in terraform `proxmox/vms.tf`); it's out of the inventory and `all.yml`. Nothing used it -- OPNsense answers DNS in the lab, the router at home. Skip every pi-hole step below; to bring it back, drop `retired`, apply, and restore the `[PiHole]` inventory group.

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

## Scenario A: soft DR — partial rebuild, critical tier untouched

**When to use:** something in the non-critical tier is broken badly enough
that rebuilding from scratch is faster than debugging (or you're
deliberately testing that the IaC still works).

**Critical tier — never touched by this scenario:**

| Host | Why it's protected |
|---|---|
| `opnsense` | Router/DHCP/DNS for all of `192.168.1.0/24`. Losing it cuts off access to everything else, including the ability to fix anything else. |
| `vault` | Every other host's secrets come from here. No unattended-rebuild path — see Scenario B for why. |
| `pi-hole` | Lower stakes than the other two, but still deliberately excluded — no reason to churn it in a "just rebuild the broken stuff" pass. |
| `service` | Runs this rebuild — can't destroy itself mid-orchestration. Also hosts Semaphore, monitoring, the local Docker registry, and (as of 2026-08-22) the fleet's apt/Docker-Hub package cache (`roles/applications/apt_cache_mirror/`) — living here means the cache survives every soft-DR rebuild automatically, no separate exclusion-list entry needed. |

**Non-critical tier — fair game:** `dockerhost1`, `dockerhost2`, `pxdbc1`, `pxdbc2`,
`pxdbc3`, `proxysql`, `kube-c-00`, `theia`, `vmwarebastion`,
`incident-agent`.

`incident-agent` is deliberately in this tier rather than protected: it
responds to incidents but nothing else depends on it, so losing it degrades
the fleet to "tickets wait for a human" — which is exactly how things worked
before it existed. It rebuilds unattended (`roles/applications/incident-agent/`
is imported by `all.yml`, so step 1 restores it with no extra step), though
expect the rebuild to spend a few minutes pulling the local model.

**What is lost when it is rebuilt:** everything under
`/var/lib/incident-agent/` — the incident history database (`incidents.db`)
and `learned_notes.md`, the file successive escalations append fleet knowledge
to. This is accepted rather than backed up, for the same reason Frigate's
footage is: the half that matters is already elsewhere. Every RCA is posted to
Zammad, which runs on `service` and is untouched by soft DR, so the account of
each individual incident survives.

What genuinely does not survive is the accumulated `learned_notes.md` and the
incident statistics. **This is a real gap, not a solved problem** — anything in
those notes worth keeping permanently has to be promoted by hand into
`roles/applications/incident-agent/files/AGENT_CONTEXT.md`, which is in git and
therefore rebuilt with the host. Worth skimming
`/var/lib/incident-agent/learned_notes.md` occasionally and moving the durable
lines across, since nothing does it automatically.

### Steps

1. **Run the fleet rebuild.** On `service`, as `automation`:
   ```
   systemctl start rebuild-fleet.service
   journalctl -u rebuild-fleet.service -f
   ```
   This `terraform destroy`s then `terraform apply`s every VM in the
   non-critical tier (target list is dynamic, built from `terraform state
   list` at run time — critical-tier hosts are explicitly excluded by name
   in `roles/os_configs/files/rebuild_fleet.sh`, not just by omission), waits
   for SSH, then runs `roles/os_configs/all.yml --limit <rebuilt hosts>`.
   Expect it to take a while. **Data loss is expected and accepted** for
   `pxdbc1-3` and `kube-c-00` — there's no backup/restore step for either yet.

   The same applies to `frigate`: it is *not* in the exclusion list, so a
   soft DR destroys and rebuilds it, **and all recorded camera footage goes
   with it** (the 2TB disk is part of the VM). This is a deliberate choice,
   not an oversight — the footage is disposable and the alternative is
   carving the recording disk out of the VM's lifecycle for little benefit.
   Ansible rebuilds Frigate and its bundled go2rtc from scratch, so live
   view and recording resume automatically once the rebuild finishes; only
   the history is lost. The host-level `nvr-hdd` Proxmox storage pool
   survives, since it was created outside terraform.

   Note this takes **live view** down too, not just recordings: Frigate
   ships the only go2rtc in the fleet and livecam streams from it, so
   livecam's tiles stay blank until the rebuild finishes.

2. **Bootstrap the Percona/Galera cluster by hand.** Deliberately not
   automated (split-brain safety — see `configure_percona_wrapper.yml`'s own
   debug output). On `pxdbc1` (declared `bootstrap=yes` in
   `inventories/production/production.ini`):
   ```
   sudo systemctl start mysql@bootstrap.service
   ```
   Then on `pxdbc2` and `pxdbc3`, plain:
   ```
   sudo systemctl start mysql
   ```
   Verify on all three:
   ```
   mysql -uroot -p<root_password> -e "SHOW STATUS LIKE 'wsrep_cluster_size'; SHOW STATUS LIKE 'wsrep_local_state_comment'; SHOW STATUS LIKE 'wsrep_ready';"
   ```
   Expect `wsrep_cluster_size=3`, `Synced`, `wsrep_ready=ON` on every node.
   Root password is at Vault path `kv/data/percona_cluster/pxc-cluster`.

3. **Re-run ProxySQL config**, now that the cluster it depends on is
   actually up (the copy that ran inside step 1's `all.yml` will have timed
   out waiting ~10 minutes for a cluster that wasn't bootstrapped yet):
   ```
   ansible-playbook -i inventories/production/production.ini \
     roles/applications/perconaXtraDbCluster/configure_proxysql.yml \
     # (Vault token comes from the AppRole helper, group_vars/all)
   ```
   Verify backends are `ONLINE` (not `SHUNNED`) via the ProxySQL admin
   interface (`mysql -h127.0.0.1 -P6032 -uadmin -p<admin_password> -e
   "SELECT hostgroup,srv_host,status FROM stats_mysql_connection_pool;"`).
   Admin password is at Vault path `kv/data/percona_cluster/proxy_sql`
   (key `admin_password`).

4. **Re-deploy DataGateway** onto the fresh k8s cluster:
   ```
   ansible-playbook -i inventories/production/production.ini \
     roles/applications/dataGateway/dataGatewayK8Configs.yml \
     # (Vault token comes from the AppRole helper, group_vars/all)
   ```
   This now creates the `datagateway` database explicitly (an `mysql_db`
   task — the JDBC `createDatabaseIfNotExist=true` flag doesn't actually
   work through ProxySQL, confirmed by testing), then checks whether
   thisper's *existing* Vault-stored token still validates against the
   fresh DataGateway and only mints + stores a new one if it doesn't. When
   it mints one it also starts Semaphore's `Deploy Container` for thisper,
   so thisper picks the new token up. Safe to run repeatedly.

   Since 2026-12-18 tokens are random (no longer derived from an email),
   `auth_token.token_hash` is unique, and `/generateToken` and
   `/listTokens` need the `X-Admin-Token` header. Its value is at
   `kv/k8clusters/DataGatewayK8Cluster/adminToken`; the playbook creates
   it on first run and sets it on the pod.

5. **Re-register the GitHub self-hosted runners** on the fresh `dockerhost1`:
   ```
   ansible-playbook -i inventories/production/production.ini \
     roles/applications/github_runner/install.yml \
     # (Vault token comes from the AppRole helper, group_vars/all)
   ```

6. **Redeploy all 9 app containers.** Fastest path is triggering Semaphore's
   `Deploy Container` template directly (project `Homelab Ops`) for each of
   `portfolio`, `thisper`, `processMining`, `pet-care`, `dental-care`,
   `education-platform`, `real_estate`, `booking-movie-ticket`, plus `Deploy
   DataGateway` once — same API call each app's own CI workflow makes
   (`POST /api/project/{id}/tasks` with `template_id` resolved by name, see
   any app repo's `.github/workflows/deploy.yml` `deploy_container` job for
   the exact call). Doesn't require the runners from step 5 to be re-registered
   first, though step 5 still needs to happen for *future* CI-triggered
   deploys to work.

   `thisper` specifically must be redeployed *after* step 4, not before:
   step 4 writes a freshly-generated token to Vault (needed whenever
   Percona's `auth_token` table was wiped), but thisper's container only
   reads that value from its environment at container start — a redeploy
   is what picks up a changed value. If `thisper`'s deploy already ran
   earlier in this pass, trigger it again.

### Verification

- Percona: `wsrep_cluster_size=3`, all `Synced`.
- ProxySQL: all 3 backends `ONLINE`.
- `kubectl get pods`: DataGateway pods `Running`/`Ready`.
- GitHub: all 9 runners `online` (Actions API, or the repo's Settings →
  Actions → Runners page).
- `docker ps` on the docker hosts (one per hypervisor, see `docker_host` in
  `group_vars/DockerHosts`): `dockerhost1` runs livecam + nginx-proxy,
  `dockerhost2` the other 8 apps + nginx-proxy, all `Up`. The edge routing
  on `vmwarebastion` (`/etc/nginx/conf.d/00-docker-upstreams.conf`) maps
  each hostname to its host.
- Prometheus `probe_success` (`http://service.internal.levantine.io:9090/prometheus`):
  all blackbox HTTP targets green.
- `GET /amIAGoodMouse` against DataGateway's NodePort, with thisper's
  token from Vault as `Authorization`, returns `200`.
- `https://thisper.levantine.io/analytics` still works end-to-end.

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

Vault, OPNsense, pi-hole, and `service` are the four hosts with no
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
the four VM shells (`vault`, `opnsense`, `pi-hole`, `service`), taking
Proxmox credentials as plain input variables supplied by hand from the
fresh Proxmox install's own UI/CLI. See that directory's `README.md` for
the apply command and, critically, the state-reconciliation step
afterward (`terraform import` these four into the real `terraform/proxmox`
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
   ansible + the `community.hashi_vault`/`kubernetes.core` collections
   (see the ansible repo's own README for the exact package list). Every
   command in this stage runs from here.

2. **pi-hole**: fully unattended, nothing bootstrap-specific —
   `ansible-playbook -i inventories/production/production.ini
   roles/applications/pi-hole/configure_pi-hole.yml`.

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
(Proxmox, AWS, DB passwords, GitHub PATs) resolves normally. From here it's
the same mechanism as Scenario A, just covering the whole fleet instead of
the non-critical tier:

```
cd terraform
terraform apply -var-file=vars/production.tfvars
```
then
```
cd ansible
ansible-playbook -i inventories/production/production.ini roles/os_configs/all.yml \
  # (Vault token comes from the AppRole helper, group_vars/all)
```
then Scenario A's steps 2–6 (Percona bootstrap, ProxySQL, DataGateway,
GitHub runner, app container redeploys) in the same order.

### Verification

Same checklist as Scenario A, plus:
- OPNsense's Unbound Host Overrides resolve every internal hostname
  correctly (spot-check a few via `nslookup <host>.internal.levantine.io
  192.168.1.1` from any host).
- `vault status` shows unsealed, and a spot-check of a few known secret
  paths (e.g. `kv/data/percona_cluster/pxc-cluster`) returns the same
  values they had before the disaster.

## Scenario C: power outage / cold start — hardware and disks intact

**When to use:** both Proxmox hosts lost power (or were hard-reset) at
roughly the same time, and came back with their disks intact. Nothing needs
rebuilding — **do not run Scenario A or B here**; both destroy data that is
still perfectly good. This is a "bring it back up in the right order" job.

First run for real 2026-11-09. Timeline from that incident, for reference:
FX8200 came back ~02:56 UTC, 3800XT not until ~04:27 UTC, so for 1.5h the
database tier was up with no router, DNS or Vault.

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
  Galera or a VM to stay down for more than 15 minutes.
- **What it decides by itself:**
  - **Galera:** bootstraps from the most advanced node (highest recovered
    seqno, majority cluster UUID). If a node is missing, it waits 15 minutes,
    then bootstraps without it, unless that node still answers on 4567/3306
    (split-brain guard). Data loss is accepted (user decision, 2026-11-11:
    nothing revenue-bearing or sensitive).
  - **VMs:** starts `onboot` VMs that are still stopped 10–60 minutes after
    their host booted.
  - **Hypervisors:** sends Wake-on-LAN to a hypervisor that doesn't answer.
  - **DataGateway:** kicks it, then proxysql if that wasn't enough.
  - **Public DNS** (`dns` phase, since 2026-12-29). After the 2026-12-28 power cycle, OPNsense's Unbound came up before its WAN link: it answered the internal overrides but resolved nothing on the internet, which broke image pulls, CI and the edge tunnel. The internal-name precondition couldn't see that.
    - When `registry-1.docker.io` doesn't resolve but `https://1.1.1.1` answers, it restarts Unbound **once** through the OPNsense API. The key comes from Vault (`kv/opnsense/api`) via service's AppRole.
    - No internet at all (ISP or home router) is waited out, not "fixed".
  - **Kubernetes** (`kube` phase, since 2026-12-29). The same power cycle left kube-c-00's flannel pod in "Completed", so new pods got no network and DataGateway hung in ContainerCreating.
    - It recreates the flannel pods once, then CoreDNS's, and DataGateway waits for this.
  - **Cold array** (`cold_array` phase, report only). It checks that the 3800XT's array is mounted and its three clients are attached.
    - A client that lost its mounts gets one `systemctl restart remote-fs.target`.
    - A **quarantined** array is never touched; it waits for a person by design (docs/cold-array.md).
  - **Alerts:** silences them for at most 45 minutes, and lifts that as soon
    as everything not waiting on Vault is healthy.

Boot order within each host is now set too (`terraform/proxmox`, `startup`
blocks):
- **3800XT:** opnsense → pi-hole → vault → service → the rest.
- **FX8200:** pxdbc1-3 → proxysql → kube-c-00 → the rest.

The manual steps below are the **fallback** if `fleet-recovery` itself is
broken, and the reference for what it does. `sudo fleet-recover --only
<phase>` runs one phase by hand: `preconditions`, `dns`, `hypervisors`,
`nginx`, `galera`, `kube`, `datagateway`, `cold_array` or `vault`.

**Also set up for a power loss (2026-12-29):**
- **FX8200's e1000e NIC hang:** `e1000e-offload-off.service` (from `roles/os_configs/hypervisor_nic_offload.yml`) turns TSO/GSO off at every boot. Before this, the fix was lost on each reboot.
- **The cold array (3800XT, USB enclosure):**
  - It needs the enclosure powered on.
  - `cold-array-mount.service` mounts and exports it at boot. The clients use systemd automounts, so their boot order doesn't matter.
  - A quarantine (`/etc/cold-array/QUARANTINED`) deliberately survives reboots: the disks stay off and nothing remounts them.
- **Immich's warm tier** is a disk on the 3800XT's WD Black 1 TB (Proxmox storage `WD1TB`). If that disk is missing, Immich still serves flash and cold.
- **Shutting down for maintenance:**
  1. Stop the Galera nodes one at a time (pxdbc3, pxdbc2, then pxdbc1), so pxdbc1 restarts with `safe_to_bootstrap: 1`.
  2. Shut down the 3800XT **first**. It hosts `service`, and fleet-recovery would otherwise Wake-on-LAN FX8200 back up.
  3. Then shut down FX8200.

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
| OPNsense, pi-hole, dockerhost1 + dockerhost2 and all app containers, incident-agent, vmwarebastion, theia, frigate, proxysql, k8s control plane, `service`'s Docker stack (Semaphore, Prometheus, Grafana, Zammad, registry…) | **Vault** (sealed, by design) · **Percona/Galera** (all 3 nodes refuse to start) · DataGateway (crash-loops until Percona is up) · `service`'s home-LAN IP (see step 5) |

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
   — see steps 2 and 5 — so don't depend on it.

2. **Check nginx on `service`.** Before the 2026-11-09 fix, `nginx` lost a
   boot race against OPNsense: `livecam-lan.conf` proxies to
   `dockerhost1.internal.levantine.io`, nginx resolves that once at startup,
   DNS wasn't answering yet, config test failed, and systemd never retried —
   which takes the **ops dashboard and Vault UI down with it**. Now fixed by a
   systemd drop-in (`roles/applications/livecam/lan_proxy.yml`: waits up to
   5 min for internal DNS, then `Restart=on-failure`). If it's somehow failed
   anyway: `sudo systemctl restart nginx`.

3. **Recover Percona/Galera — find the most advanced node first.** After a
   simultaneous hard stop, every node's `/var/lib/mysql/grastate.dat` shows
   `seqno: -1` and `safe_to_bootstrap: 0`, and `mysql.service` is `failed` on
   all three. **Do not blindly bootstrap `pxdbc1`** the way Scenario A does —
   that's only safe there because the nodes are empty. Here they hold real
   data, and bootstrapping from a node that's behind silently discards
   whatever the others committed after it.

   On each of `pxdbc1-3`:
   ```
   sudo mysqld --wsrep-recover --user=mysql --log-error=/tmp/wsrep_recover.log
   sudo grep 'Recovered position' /tmp/wsrep_recover.log
   ```
   Pick the node with the **highest seqno** (same cluster UUID on all
   three). On ties, any of them — prefer `pxdbc1`, since inventory already
   marks it `bootstrap=yes`. On that node only:
   ```
   sudo sed -i 's/^safe_to_bootstrap: 0/safe_to_bootstrap: 1/' /var/lib/mysql/grastate.dat
   sudo systemctl start mysql@bootstrap.service
   ```
   Then plain `sudo systemctl start mysql` on the other two, one at a time.
   Confirm `Synchronized with group` in each node's `/var/log/mysql/error.log`.

   **Then move the bootstrap node back to the normal unit** — otherwise it's
   still running as `mysql@bootstrap` and the *next* reboot repeats this:
   ```
   sudo systemctl stop mysql@bootstrap.service && sudo systemctl start mysql
   ```
   (Safe once the other two are `Synced`: they hold quorum while it rejoins.)

   2026-11-09: all three recovered to `b3bd4c7c…:28`, bootstrapped from
   `pxdbc1`, no data lost.

4. **Nudge DataGateway.** ProxySQL un-shuns its backends on its own once
   Galera is back — no re-run of `configure_proxysql.yml` needed (unlike
   Scenario A, its config survived). But the DataGateway pods will be deep in
   `CrashLoopBackOff` (up to 5 min between attempts); skip the wait with
   `sudo kubectl delete pod -l app=datagateway` on `kube-c-00`.

5. **Check home-LAN addresses held.** The home LAN (`10.69.69.0/24`) is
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

   Things that must agree with `.50`: Route53 `service.levantine.io`
   (`terraform/route53/hosted_zones/levantine.io.tf`) and
   `livecam-lan.levantine.io` (`livecam/terraform/route53_records.tf`),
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

Use Scenario A's checklist — in particular Percona 3/3 `Synced`, ProxySQL 3
`ONLINE`, DataGateway pods `Ready`, and Prometheus clean:
`probe_success==0` and `up==0` both empty, `ALERTS{alertstate="firing"}`
explained. Also `POST https://thisper.levantine.io/analytics` with
`{"request":"/dr-check","userAgent":"dr-check"}` — not an empty body, which
500s regardless.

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

- **No VM startup ordering across hosts.** Within each host there is now a
  Proxmox `startup` order (opnsense → pi-hole → vault → service → rest;
  pxdbc → proxysql → kube-c-00 → rest), but the two hosts still boot
  independently. `fleet-recovery` covers the consequences (it waits for
  DNS, retries Galera and DataGateway). Anything else that resolves an
  internal name only once at startup has the nginx failure mode.
- **Galera recovery is automatic and accepts data loss.** `fleet-recovery`
  bootstraps from the most advanced node, and after 15 minutes without a
  node, from the best one present. That's right for this fleet (user
  decision 2026-11-11), but **revisit it if the cluster ever holds data
  that matters**: then the 15-minute fallback should become "wait for a
  human".
- **Cold-start recovery is unrehearsed.** It's unit-tested against a fake
  fleet and dry-runs clean against the real one, but a Galera-only
  rehearsal (`qm stop` all three pxdbc VMs) and a full both-hosts cold
  start are still to do.

- **Percona and Kubernetes have no data backup/restore at all.** Both
  scenarios above wipe and recreate them from empty. If the actual data in
  either ever needs to survive a rebuild, that's separate, unstarted work.
- **`restore_opnsense_config.py`'s exact API contract is unverified**
  against a live install — written by mirroring the proven backup script's
  auth flow, but the restore endpoint/payload shape hasn't been exercised
  for real (would require actually destroying/reinstalling OPNsense to
  test, which is out of scope until this DR plan is deliberately being
  rehearsed).
- **`configure_vault_auth.yml` has only been tested as a no-op re-run**
  against a live, already-configured Vault (confirmed it correctly skips
  re-minting `/etc/vault-approle.env`, and that the policy/role rewrite
  didn't disrupt anything live). It has never been exercised against a
  genuinely fresh Vault with `approle` not yet enabled and no existing
  credential file — the actual Stage 2 bootstrap path it's meant for.
- **Scenario B is entirely unrehearsed end-to-end.** Stage 1's terraform
  config (`terraform/proxmox-bootstrap/`) is syntax-validated but has never
  run against real hardware; Stage 2 has never been run start to finish.
  Scenario A, by contrast, has now been run for real twice (see below) —
  Scenario B needs the same treatment before it should be trusted. Treat
  this document as a strong starting point, not a
  guarantee — the next time either is actually needed for real, expect to
  find and fix something.
