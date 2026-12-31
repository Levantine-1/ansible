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
| `admins` | Kevin and Nhi | everything, including Authentik's admin interface |
| `household` | (unused for now) | cameras, photos, Home Assistant, files, clipboard |
| `family` | everyone approved or invited | **Photos only**: the Public album plus their own private library. Cameras only with a `cam-*` group (any `cam-<camera>` also opens livecam) |
| `guests` | 24-hour guest codes | Photos, view-only on the Public album and any album of Kevin's with `#guests` in its description, no uploads (0 GB quota) |
| `pending` | access requests | nothing until approved |

## Pages open on the home network without signing in

Some pages are deliberately open to anyone on the home Wi-Fi, without signing in. Most are read-only, and signing in still gives the full access; the clipboard is the exception (it is a shared scratch space, with no accounts at all). They are added one at a time, each by the owner's decision.

| Page | What's open at home | How "home" is decided | Off switch |
|---|---|---|---|
| livecam (2026-12-29) | live video of every camera: no audio, PTZ, talk, recordings or audit | `X-Homelab-Route: home`, set only by `service`'s nginx; the AWS route overwrites it with `external` | delete `_home_viewer` from `roles/applications/livecam/files/permissions.yml` |
| clipboard (2026-12-30) | the open clipboard (`/`): paste and drop text and files between devices. Plain HTTP too, for old smart TVs and e-readers that can't sign in (or do modern TLS). `/private/` is not open (see below) | nginx `allow 10.69.69.0/24` (minus OPNsense's NAT address `.102`) on `service`; the AWS bastion refuses the name (`lan_only_hosts`) | remove `auth_request off;` from `location /` in `roles/applications/clipboard/templates/clipboard-lan.conf.j2` (old devices then lose access) |

## Signing in

Each person picks how they sign in when they set up (welcome email, invite code, or "Forgot?"):

- **Passkey (recommended).** The browser offers it as soon as the sign-in page opens: unlock the phone and you're in.
- **Password.**
- **Email link.** They type their email and get a sign-in link (valid 30 minutes). These accounts have no password.

Admins always end up with a passkey: admin apps (Vault, Proxmox, OPNsense, Semaphore and others) use `levantine-admin-authorization`, which asks for the passkey again if one hasn't been used in 12 hours. A sign-in lasts 90 days. No MFA for app users (admin MFA later). The choice is stored as the user attribute `signin_method`.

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
| Clipboard | **Open part, no sign-in, by decision** (`/`, old TVs/e-readers; see "Pages open on the home network"). **Private clipboard** (`/private/`, 2026-12-31): forward auth on that path only, each person's own items (owner = sha256 of the username, checked on every route; eviction stays within an owner). Only `/private/` passes `X-Authentik-Username`; a DOCKER-USER guard lets only `service` reach the container. Home network only | open: anyone at home; private: admins, household, family (not guests) | `clipboard/install.yml`, app `clipboard-private` |

Every admin app asks for a passkey again when the last one was over 12 hours ago (`levantine-admin-authorization`).

**Why OPNsense is different:** the Community Edition has no SSO (OpenID Connect is a Business Edition feature). Authentik's LDAP outpost accepted the password but OPNsense 26.1 never created the local user, so it was removed. A third-party OIDC plugin exists (os-openid-connect, beta in Dec 2026; worth revisiting once stable and reviewed); until then the sign-in proxy keeps code off the firewall.

## Trouble signing in

The "forgot" links on the sign-in page and the password step read **"Trouble signing in? Email me a one-time link."** (brand CSS in `20-flows.yaml`). The link (valid 30 minutes, once, only to the account's email) opens "How do you want to sign in?", where someone who already chose a way gets **"Just sign me in this time (keep how I sign in)"** pre-selected: signed in, nothing changed. People who have never set up don't see that option.

## Adding a person

Everything is on **service.levantine.io/__invite** ("Invite people" on the service page, admins only; `roles/applications/ops_dashboard/files/ak_onboard.py`). New people get Photos only.

| Way in | You do | They do |
|---|---|---|
| **Invite by email** | name, email, group, Send invite | open the welcome email (valid 7 days), pick passkey / password / email link |
| **Request access** | Approve (or Deny) their request on the Invite people page (no email: check the page) | ask at **auth.levantine.io/request** (name, email, a note; they confirm their email) and later get the welcome email |
| **Invite code** | Make a code (group, days valid), send it however you like | type it at **auth.levantine.io/code**, then name, email, confirm the email, pick how to sign in |
| **Guest code** | Make a guest code (1 hour to 7 days, default 24 hours) | type it at **auth.levantine.io/code**; they land in Photos, view-only |

- **Invite codes** are single use. Entering the code spends it, so someone who gives up halfway needs a new one. Codes are Authentik Invitations named after the code.
- **Guest codes** can be shared: anyone with the code (or link) gets in until it expires. Tick "lock to the first network" when making one to restrict it to the first public IP that uses it (codes made before 2026-12-31 aren't locked). Each sign-in's session stays bound to its own network. When the code expires (or you press Revoke) `ak-onboard-cleanup.timer` deletes the guest's Authentik user and their Immich account within 5 minutes. No email is sent for guests.
- **Albums for guests:** in Immich, put `#guests` in the album's description (Kevin's albums). `immich-album-sync` shares it view-only with every guest account within a minute of their first opening Photos. Remove the tag and the share stays until the guest expires; remove a guest by hand under the album's Share menu.
- **Requests** not approved within 30 days are deleted.
- **Cameras:** add the person to `cam-<camera>` (plus `cam-audio` / `cam-ptz`) in the Authentik admin interface.
- **One code box:** invite and guest codes both go in at **auth.levantine.io/code**; the page works out which it is. Every code also comes as a link, `auth.levantine.io/code?c=K7M-2QX`, which fills the box in: send whichever is easier.
- **After signing in** everyone lands on **service.levantine.io** (tiles by group), at home and away (`levantine-landing`, `levantine-guest-sign-in`). Since 2026-12-31 the page is published through the AWS edge, behind its Authentik gate; Vault's `/v1/` is not published, and Zammad/Semaphore (:8080/:3000) open only at home. A sign-in an app started returns to that app. The sign-in page's "Need an account? Sign up." leads to the code page, which links to "Ask for access".

**Firefox + 1Password: "Error creating credential" after the PIN.** Don't accept the passkey from 1Password's notification banner. Choose "Use another passkey", pick the passkey for this site, then enter the PIN. The banner path returns an object Authentik's page rejects (console: "The returned assertion was not a PublicKeyCredential"); it is the same passkey either way. A 1Password extension update should fix the banner.

**Lost passkey or new phone:** "Forgot?" on the sign-in page sends an email link, then the same "how do you want to sign in?" choice.

**Never bind two policies to a notification rule.** A rule passes when *any* bound policy passes; on 2026-12-31 a "not a guest" check bound beside the new-user matcher matched every event, including each `email_sent`, and mailed the admins in a loop (~800 emails in 17 minutes). Put all conditions in one expression policy (`levantine-new-person`). To stop a loop: `docker stop authentik-worker-1` on dockerhost2, delete the queued `send_mail` / `event_trigger_dispatch` rows (`authentik.tasks.models.Task`, state `queued`) from `ak shell` in the server container, fix, start the worker.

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

## Email

**No system emails, ever** (2026-12-31). Authentik emails only what a person's own sign-in needs: the welcome email, sign-in links, the email check, "Forgot?". There are no notification rules or email transports. Events stay in Authentik's log (Loki); problems are Loki alerts (`security-sso`: login failures, impersonation, admins-group changes) that the incident agent turns into Zammad tickets. Both Authentik containers load `email.env`: the server builds the emails it sends from the API (welcome), and without it they went out from `authentik@localhost`, which SES refuses.
