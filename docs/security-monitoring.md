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
| AwsKeyUsedInUnusedRegion | A key **changed** something outside us-west-2. Reads there are ours (the poller and inventory sweep every region) and are ignored. |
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

Test the whole path at any time, for free: it stops just before Claude and
closes its own ticket. Add `--with-claude` to include one short paid run. On
`service`:

    sudo bash -c 'set -a; . /etc/security-monitoring/poller.env; set +a; python3 /opt/security-monitoring/cloudtrail_poller.py --self-test'

## What reaches Claude

Security alerts go straight to Claude Sonnet, with no cheaper tier first
(`docs/incident-agent.md`). The rules are written so that our own activity
raises nothing, so an alert means "not provably us". The same alert from the
same actor within an hour shares one investigation; a new IP or user always
gets its own.

IAM Access Analyzer findings for roles that are meant to be shared are archived
by rule in `terraform/security/main.tf`. The rules match the role **and** who it
trusts, so new trust on those same roles still alerts.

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

## Cost alerts

AWS Budgets ($30/month, actual and forecast) and Cost Anomaly Detection
publish to the SNS topic `cost-alerts`. SNS posts to a secret path on
levantine.io; the bastion forwards it over WireGuard to `sns_receiver.py` on
`service`. The receiver checks AWS's signature and raises **AwsCostAlert**.
The incident agent then:

- lists every EC2 instance and Lambda function in every region;
- finds who created the spend in CloudTrail;
- if it's unauthorised: disables the key, stops instances and freezes
  functions. It **never deletes** anything and never touches S3.

You decide on deletion from the ticket. Change the budget with
`monthly_budget_usd` in `terraform/security/main.tf`. Test the whole path
(on `service`):

    sudo env HOME=/root aws --region us-west-2 sns publish --topic-arn arn:aws:sns:us-west-2:975050308029:cost-alerts --subject "[TEST] cost alert" --message "test"

## Protected S3 buckets (main account)

`prod-levantine-config-backups` (Vault), `prod-levantine-terraform-bucket`
(state) and `prod-levantine-timelapse-archive` are versioned. Their bucket
policy (`terraform/s3/buckets/s3_bucket_protection.tf`) denies every machine
key the ability to:

- permanently delete a version or the bucket;
- change versioning, lifecycle, replication or the policy;
- upload with a customer-supplied encryption key (the S3 ransomware trick).

Only your SSO admin role (`knguyen`, with OTP) can do those things. So a
Terraform change to these settings must be applied with your SSO
credentials, not `terraform_admin`.

## Still to do (owner)

### The main account's root user (975050308029)

You sign in there through SSO. That account is an AWS Organizations member,
and its own root user has never been used and has no MFA. The free fix: in
the **management** account, open IAM, then Root access management, enable
"Root credentials management", and remove the root credentials of
975050308029. Nobody can then sign in as that root at all. The alternative
is a password reset on that root's email, then adding MFA.

### Zone account (361127977446): console, about 10 minutes

No identity we can automate with may manage IAM or S3 there, so these steps
are by hand. They bring the zone account (`vhsbackup` and
`levantine-terraform-statefiles` live there) under the same watch.

1. **IAM → Users → Create user** `security_reader`: no console access, no
   access keys. Add an inline policy (JSON tab) with the policy document from
   `terraform/iam/policies/security_reader_policy.tf` (the part between
   `<<EOF2` and `EOF2`).
2. Same for `incident_containment`, with the document from
   `terraform/iam/policies/incident_containment_policy.tf`.
3. **IAM → Users → `vault_aws_engine` → its inline policy → Edit**: add these
   two lines to the `Resource` list beside the existing users:
   `"arn:aws:iam::361127977446:user/security_reader",`
   `"arn:aws:iam::361127977446:user/incident_containment"`
4. **S3 → `vhsbackup` → Properties → Bucket Versioning → Enable** (if it
   isn't already). Do the same for `levantine-terraform-statefiles`.
5. **S3 → each of those two buckets → Permissions → Bucket policy**, paste
   the policy below with `BUCKET` replaced. It exempts the account root and
   any SSO admin role, so it can't lock you out.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NoHistoryDestructionExceptOwner",
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["s3:DeleteObjectVersion", "s3:DeleteBucket", "s3:PutBucketVersioning",
                 "s3:PutLifecycleConfiguration", "s3:PutReplicationConfiguration",
                 "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketObjectLockConfiguration"],
      "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
      "Condition": {"ArnNotLike": {"aws:PrincipalArn": [
        "arn:aws:iam::361127977446:root",
        "arn:aws:iam::361127977446:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AdministratorAccess_*"]}}
    },
    {
      "Sid": "NoCustomerKeyEncryption",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::BUCKET/*",
      "Condition": {"Null": {"s3:x-amz-server-side-encryption-customer-algorithm": "false"}}
    }
  ]
}
```

6. Tell Claude it's done. It then sets `aws_delegate_security_users: true`
   (`configure_aws_engines.yml`) and `security_reader_zone_ready: true`
   (`vault_agent/install.yml`), reruns those and `security_monitoring`, and
   the zone account's activity appears in the dashboard and alerts.

### Later

- **Deny guardrail** (plan phase 4.1): after a week of CloudTrail data, deny
  Bedrock and every region but us-west-2 to all IAM users.
