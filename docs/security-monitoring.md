# Security monitoring

Set up 2026-12-19, after a leaked AWS key was used from Sweden on 2026-12-17
and only AWS's own email told us. Everything here is free: open-source tools
on existing hosts, and free AWS APIs.

## Where to look

**Grafana → "Security: who's in"** (`service`, /grafana/). One page, default
last 24 hours:

- **At a glance:** AWS calls from unknown IPs, Bedrock calls, break-glass SSH
  logins and failed Vault logins. All four should read 0, and turn red
  otherwise. Edge scanner hits and CrowdSec bans are context only.
- **Who's in:** every SSH login (host, user, source), every Vault identity and
  the address it came from, and admin logins (Vault, Proxmox, OPNsense, Home
  Assistant, Immich).
- **AWS:** every principal that called the AWS API in both accounts, with a
  red "NO - unknown" for calls from anywhere that isn't the house, the
  bastion, AWS itself or GitHub OIDC; plus API errors.
- **Edge:** traffic by response class, top client IPs, the paths scanners
  probe, and what CrowdSec banned.

**Zammad** gets a ticket for every security alert, which the incident agent
investigates. Security tickets are tagged `security` and are **never
auto-closed**: close each one once you've read it.

## What is collected (Loki, on `service`)

| Stream | From | Kept |
|---|---|---|
| `{job="cloudtrail"}` | CloudTrail Event history of both AWS accounts, every region, polled every 5 min (`security_monitoring`) | 90 days |
| `{job="vault_audit"}` | Vault's audit log (requests, and responses with errors) | 90 days |
| `{job="journal", unit=~"ssh.*"}` | sshd on every host, the AWS bastion included | 90 days |
| `{job="opnsense"}` | OPNsense syslog: logins, auth failures, firewall blocks | 90 days |
| `{job="nginx", layer="edge"}` | the AWS bastion's access log, with real client IPs | 14 days |
| `{job="nginx", layer="downstream"}` | vmwarebastion's access log | 14 days |
| `{job="docker"}` | container logs on the docker hosts | 14 days |

The bastion's access history from 2024-10 to 2026-12 (5.6 M requests) is
archived on `service` at `~/edge-history/access-2024-10_to_2026-12.gz`.

## Alerts

Rules live in `roles/applications/monitoring/templates/loki_security_rules.yml.j2`
(plus `CrowdSecDown` in `alert_rules.yml`). All carry `category=security`.

| Alert | Means |
|---|---|
| AwsKeyUsedFromUnknownIp | A long-lived AWS key was used from somewhere that isn't us. **The 12-17 leak, exactly.** |
| AwsBedrockCall | Anything called Bedrock. Nothing of ours does. |
| AwsKeyUsedInUnusedRegion | A key used outside us-west-2. |
| AwsConsoleOrRootFromUnknownIp | Root or console sign-in from an unknown IP. |
| AwsIamChangeByUnexpectedPrincipal | IAM changed by something other than Terraform or Vault. |
| AwsAccessDeniedProbe | A key collecting AccessDenied errors: someone testing what a stolen key can do. |
| SshLoginUnexpectedSource | SSH login from anywhere but service, the incident agent, your PC or the house. |
| BreakGlassSshKeyUsed | The 1Password break-glass key was used. |
| VaultSensitiveOperation | Root-token use, rekey, root-token generation, raw storage, audit removal. |
| VaultRequestFromUnexpectedSource | Vault called from a host that never talks to it. |
| *AuthFailures, VaultLoginFailures | Bursts of failed logins. |
| SecurityLogMissing, CrowdSecDown | A security log stopped arriving, or the edge filter is down. |

Allowlists (expected SSH sources, Vault clients, the house IP, the
break-glass fingerprint) are in `inventories/production/group_vars/all`,
under `security_*`. **If your PC's IP (10.69.69.117) or the house IP
changes, update them there** and rerun `monitoring/install.yml` (and
`crowdsec/install.yml` for the house IP).

Test the whole path at any time, for the cost of one short Claude call. On
`service`:

    sudo bash -c 'set -a; . /etc/security-monitoring/poller.env; set +a; python3 /opt/security-monitoring/cloudtrail_poller.py --self-test'

## What the incident agent may do on its own

You granted this on 2026-12-19. For security incidents only, if Claude
judges the evidence shows a real compromise, it may:

| Action | Effect | Undo |
|---|---|---|
| `deactivate_aws_key` | The key stops working | `sudo /opt/security-monitoring/aws_key_containment.py activate --account main --key AKIA...` on `service`, or better, issue a fresh key: `vault write -f aws/rotate-role/<role>` |
| `ban_ip` | 24h ban at the edge | `sudo cscli decisions delete --ip <ip>` on the AWS bastion |
| `power_down` | Stops one container or VM | `sudo docker start <name>`, or `sudo qm start <vmid>` on the hypervisor |
| `take_edge_offline` | Every public site goes down | `sudo systemctl start nginx` on vmwarebastion and the AWS bastion |
| `seal_vault` | Vault stops; the watchdog is disabled | On the Vault VM `sudo systemctl start vault`, then on `service` `sudo systemctl enable --now vault-unseal-watchdog.timer` (or unseal by hand with 3 keys from 1Password) |

Every action posts a ticket note with its reason and these exact undo
steps **before** it runs. The ticket title then starts with
`[CONTAINED - needs you]`. Limits: one `seal_vault` and one
`take_edge_offline` per 24 hours; it never bans the house IP; it never
powers down `service`, the incident agent, the hypervisors or OPNsense.

## Edge filtering (CrowdSec on the AWS bastion)

- Free community blocklist: about 10,000 known-bad IPs are blocked before
  they ever reach us.
- Behaviour rules: scanners, CVE probes, brute force.
- Two rules of our own:
  - A request for `/.env`, `/.git`, `/wp-*`, `*.php` and similar bans on the
    first hit. Nothing we host uses those, and 17,000 IPs asked for them over
    the last two years.
  - Three requests that name none of our sites (bare IP) ban too.
- Bans last 4h, then 24h, then 7 days. The house IP is never banned.

Why an IP was banned: `sudo cscli alerts list --ip <ip>` on the bastion.

## Still to do (owner)

- **Turn on MFA for the main account's root user** (AWS console; free). The
  2026-12-19 check found it off. Root has a password and no access keys.
- **Zone account (361127977446):** create IAM users `security_reader` and
  `incident_containment` with no keys, give them the same policies as in
  `terraform/iam/policies/` (`security_reader_policy.tf`,
  `incident_containment_policy.tf`), and add both to the hand-made inline
  policy of that account's `vault_aws_engine`. Then set
  `aws_delegate_security_users: true` (`configure_aws_engines.yml`) and
  `security_reader_zone_ready: true` (`vault_agent/install.yml`), and rerun
  both plus `security_monitoring/install.yml`. Until then, only the main
  account is watched.
- **Cost guardrails** (`terraform/security/`, written, not yet applied):
  Cost Anomaly Detection, a monthly budget and IAM Access Analyzer. They
  need an email address in Vault at `kv/security/alert_contact` (key
  `email`), then `terraform apply`.
- **Deny guardrail** (plan phase 4.1): after a week of CloudTrail data,
  deny Bedrock and every region but us-west-2 to all IAM users.
