# Single sign-on (Authentik)

One account per person, signed in with a passkey. Group membership decides which apps a person can open. The sign-in page is **https://auth.levantine.io**.

## Where it runs

| Piece | Where | Defined in |
|---|---|---|
| Authentik (server, worker, Postgres) | dockerhost2, `/opt/authentik`, lab address `:9000` | `roles/applications/authentik/install.yml` |
| Home and lab entrance | `service`, vhost `auth.levantine.io` | `roles/applications/authentik/templates/auth.conf.j2` |
| Entrance from outside | bastion, then vmwarebastion, then dockerhost2:9000 | `edge_routes` in `group_vars/Nginx` |
| DNS | Route 53 points to the bastion. The home router (`router_local_names`) and OPNsense (the lab) point to `service`. | `terraform route53/hosted_zones/auth_and_email.tf` |
| Groups, flows, emails | Blueprints, applied by the worker whenever a file changes | `roles/applications/authentik/files/blueprints/` |
| Secrets | Vault `kv/authentik/app`: secret key, database password, `akadmin` password, API token | created on the first run |
| Email | Amazon SES, sending as `no-reply@levantine.io` | the `ses_smtp` IAM user; its key is owned by Vault |
| Backup | daily, encrypted, to `s3://prod-levantine-config-backups/authentik/` | `authentik-backup.timer` on `service` |

People's accounts are data, not code. They live only in Authentik's database and its backup.

## Groups

| Group | Who | Gets |
|---|---|---|
| `admins` | the owner | everything, including Authentik's admin interface |
| `household` | the family at home | cameras, photos, Home Assistant, files, clipboard |
| `family` | extended family | photos, plus cameras if they're given `cam-*` groups |
| `guests` | friends and short-term helpers | only what's granted per app |
| `pending` | new sign-ups | nothing until approved |

Apps are attached to groups as each one moves to SSO (phases 2 and 3).

## Pages open on the home network without signing in

Some pages are deliberately open to anyone on the home Wi-Fi, without signing in. Most are read-only, and signing in still gives the full access; the clipboard is the exception (it is a shared scratch space, with no accounts at all). They are added one at a time, each by the owner's decision.

| Page | What's open at home | How "home" is decided | Off switch |
|---|---|---|---|
| livecam (2026-12-29) | live video of every camera: no audio, PTZ, talk, recordings or audit | `X-Homelab-Route: home`, set only by `service`'s nginx; the AWS route overwrites it with `external` | delete `_home_viewer` from `roles/applications/livecam/files/permissions.yml` |
| clipboard (2026-12-30) | the whole app: paste and drop text and files between devices. Plain HTTP too, for old smart TVs and e-readers that can't sign in (or do modern TLS) | nginx `allow 10.69.69.0/24` (minus OPNsense's NAT address `.102`) on `service`; the AWS bastion refuses the name (`lan_only_hosts`) | put `include /etc/nginx/snippets/authentik-gate.conf;` in `roles/applications/clipboard/templates/clipboard-lan.conf.j2` (old devices then lose access) |

## Signing in

- **Passkey first.** The browser offers the passkey as soon as the sign-in page opens: unlock the phone and you're in.
- **Password fallback.** Email address plus password.
- **Session length.** A sign-in lasts 90 days.
- **Admin apps** (Vault, Proxmox, OPNsense, Semaphore and others) use the `levantine-admin-authorization` flow. It asks for the passkey again if one hasn't been used in the last 12 hours.

## How each app signs in

| App | How | Who | Set up by |
|---|---|---|---|
| service.levantine.io (home page + admin tools under it) | Authentik gate (forward auth via `ak-gate`): the page for every approved person, everything else admins only | admins, household, family, guests | `ops_dashboard/install.yml`, blueprint `40-apps.yaml` |
| Grafana (`/grafana/`) | Signed in by the gate (auth proxy) | admins | `monitoring` |
| Vault (https://vault.levantine.io, home) | OIDC, role `admin` (leave Role blank) | admins | `hashicorp_vault/configure_vault_oidc.yml` |
| SSH | `vault-ssh.ps1` signs in to Vault with OIDC in the browser; `-BreakGlass` for userpass + TOTP | admins | `hashicorp_vault/files/vault-ssh.ps1` |
| Proxmox (both nodes) | Realm "Authentik" (OpenID); `admins` -> Administrator | admins | `authentik/proxmox_sso.yml` |
| Semaphore (:3000) | "Sign in with Levantine" (OIDC) | admins | `semaphore/install.yml` |
| Zammad (:8080) | "Levantine" (OpenID Connect) | admins | `zammad/install.yml` |
| OPNsense | **Sign-in proxy**: the OPNsense tile (`/__opnsense_login` on service.levantine.io, admins only through the gate) signs in to OPNsense as the local admin `sso-proxy` (password only in Vault, `kv/opnsense/sso-proxy`) and hands you that session. OPNsense's own log shows `sso-proxy`; Authentik and nginx show who. Direct https://192.168.1.1 keeps its normal login (root = break-glass) | admins | `opnsense/sso_proxy_user.yml`, `ops_dashboard` (`ak_gate.py`) |
| Home router (LuCI) | **Sign-in proxy**: "Home router" tile (`/__router_login`, admins only through the gate) signs in to LuCI as root (password in Vault `kv/openwrt/admin`); LuCI is proxied at `/cgi-bin/luci`, `/luci-static`, `/ubus` on service.levantine.io. The router's firewall allows its web ports only from service (IPv4) and not at all over IPv6. Break-glass: SSH to the router with the automation key from service | admins | `ops_dashboard`, `openwrt/templates/firewall.j2` |
| Files (files.levantine.io, home only) | Authentik gate (`/etc/nginx/snippets/authentik-gate.conf`); filebrowser proxy auth on `X-Authentik-Username`, one filebrowser user per person. Break-glass: `filebrowser config set --auth.method=json` then the `admin` login | admins, household | `filebrowser/install.yml` |
| Photos (Immich) | "Sign in with Levantine" (OIDC); linked to an existing account by email, else created; `immich_role` from the `immich` scope makes admins Immich admins. Password login stays (break-glass "Immich admin"). Each person's library is private; `immich-album-sync` (every minute) shares the **Public** album with every account as editor, and **KevinAndNhi** with only the partner in `kv/immich/album-sync` (`partner_email`; re-run the playbook after setting it) | admins, household, family | `immich/install.yml` |
| Live cameras (livecam) | "Sign in with Levantine" (OIDC); grants from `cam-<camera>`, `cam-audio`, `cam-ptz` (admins: everything). Home-network viewer needs no sign-in; at home on the AWS route the page moves to `livecam-lan` | admins, household, family, guests | livecam repo, `livecam/oidc_secret.yml` |
| Home Assistant | "Log in with Levantine" (hass-openid custom component) on HA's own login page, phone app included; people are created as ordinary users (promote admins by hand). No home-Wi-Fi bypass since 2026-12-30. Break-glass: HA owner `levantine` (Vault `kv/homeassistant/admin`) | admins, household | `homeassistant/install.yml` |
| Clipboard | **No sign-in, by decision**: open on the home network (old TVs/e-readers). See "Pages open on the home network" | anyone at home | -- |

Every admin app asks for a passkey again when the last one was over 12 hours ago (`levantine-admin-authorization`).

**Why OPNsense is different:** the Community Edition has no SSO (OpenID Connect is a Business Edition feature). Authentik's LDAP outpost accepted the password but OPNsense 26.1 never created the local user, so it was removed. A third-party OIDC plugin exists (os-openid-connect, beta in Dec 2026; worth revisiting once stable and reviewed); until then the sign-in proxy keeps code off the firewall.

## Adding a person

1. **Create an invitation.** Admin interface, then Directory, Invitations, Create. Set the flow to `levantine-enrollment`, leave single use **off**, and give it an expiry of a day or two. Send them the link, and delete the invitation once they've signed up.
   - **Why not single use:** a single-use invite is spent the moment the link is first opened, before any form is filled in. A chat app's link preview, a security scanner or an abandoned first attempt all use it up, and the person then sees "Invalid invite".
2. **They sign up.** They enter their name, email and a password, then create a passkey on their phone. Their email address becomes their username. The account lands in `pending` with no access.
3. **You approve.** You get a "[Levantine Home]" email. Add them to `household`, `family` or `guests`, and remove them from `pending`.

**Firefox + 1Password: "Error creating credential" after the PIN.** Don't accept the passkey from 1Password's notification banner. Choose "Use another passkey", pick the passkey for this site, then enter the PIN. The banner path returns an object Authentik's page rejects (console: "The returned assertion was not a PublicKeyCredential"); it is the same passkey either way. A 1Password extension update should fix the banner.

**Lost passkey or new phone:** "Forgot password?" on the sign-in page sends an email link. They then set a new password and create a new passkey.

## Break-glass

- **`akadmin`** is Authentik's built-in admin. Its password is `bootstrap_password` in Vault `kv/authentik/app`; keep a copy in 1Password. Use it only if your own account is locked out.
- **Each admin tool keeps a local admin login** (in 1Password) for when Authentik is down: Proxmox `root@pam`, OPNsense `root`, Vault userpass `admin`, and Grafana `admin`.
- **Home router when service or Authentik is down:** LuCI's web ports accept only service, but SSH from any home device still works (keys: this PC's `~/.ssh/vault_ed25519` -- the router trusts the key itself, so this works without Vault --, the 1Password break-glass key; or root's password from 1Password / Vault `kv/openwrt/admin`). Tunnel the web UI over it -- the firewall rule doesn't apply to the router's own loopback:
  `ssh -i ~/.ssh/vault_ed25519 -o CertificateFile=none -L 8080:127.0.0.1:80 root@10.69.69.1`, then open http://localhost:8080/cgi-bin/luci/ and sign in as root. Plain SSH (`uci`, `/etc/init.d/...`) works the same way. Last resort without the network: OpenWrt failsafe mode (reset button during boot) or a factory reset.
- **Raw ports (home-lan-guard, `roles/os_configs/home_lan_guard.yml`):** from the home network, `service` only accepts SSH, the web ports and Semaphore/Zammad, and the two Proxmox hosts only SSH and the Proxmox UI (8006). Trusted infrastructure (router, Proxmox hosts, service, OPNsense's outside address -- lab machines arrive NATed through it) is exempt; the lab network, WireGuard and localhost are untouched, and so is the 3800XT's lab bridge where the cold array's NFS shares live. The Proxmox hosts use the router for DNS (`roles/os_configs/proxmox_dns.yml`). On the lab side the same guard closes the login-free admin pages on `frigate` (API :5000, go2rtc :1984) and `incident-agent` (:9098, Ollama :11434) to every lab machine except the ones that use them (livecam's dockerhost1, service, incident-agent, the 3800XT's NFS bridge, OPNsense). If something on the home network needs another port: `sudo home-lan-guard remove` on that host (and `systemctl disable home-lan-guard` to keep it off after a reboot), then add it to the playbook.
- **Machine credentials never go through SSO:** `automation.pem`, the AppRoles, and the break-glass SSH key.

## Monitoring

- **Probe:** `https://auth.levantine.io/-/health/ready/` (blackbox, from `service`).
- **Loki rules** (`security-sso`): `SsoLoginFailures` (10 or more failures from one IP in 10 minutes) and `SsoImpersonation`.
- **Prometheus rule:** `SsoBackupStale` (no backup for 36 hours).
- **Emails from Authentik itself:** a new sign-up, and changes to the `admins` group.

## Restore

1. **Download** `authentik/authentik.pgdump.vault` with admin credentials.
2. **Decrypt** it: `ansible-vault decrypt --vault-password-file /etc/backup-passphrase --output dump`.
3. **Stop the server and worker** on dockerhost2: `docker compose -f /opt/authentik/docker-compose.yml stop server worker`.
4. **Restore** the dump: `docker exec -i authentik-postgresql-1 pg_restore -U authentik -d authentik --clean --if-exists < dump`.
5. **Start them again**, then run `install.yml`.

The secret key in Vault must be the same one the backup was made with.

## SES key rotation

Vault rotates the `ses_smtp` key every 30 days and deletes the old one. `authentik-ses-sync.timer` on `service` re-runs the docker-host play every day. That play derives the SMTP password from the current key (`files/ses_smtp_password.py`) and restarts only the worker, because only the worker sends email. The sign-in pages stay up.
