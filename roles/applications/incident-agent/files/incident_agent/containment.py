"""Containment for security incidents: the escalation tier's `contain` tool.

Authority granted by the owner on 2026-12-19, after the 2026-12-17 AWS key
leak: if Claude can't fix a security incident, or the fix needs the owner,
it may seal Vault and power down services itself, because the owner may not
see the ticket for hours.

This is the ONE deliberate exception to fleet.yml's `critical` boundary.
Vault and service are critical, and this module acts on them anyway, but
only:
  - for incidents whose alert carries category=security (claude.py offers
    the tool only then);
  - through the fixed actions below, never arbitrary commands;
  - after posting a ticket note with what, why, and the exact recovery
    steps, so the owner can undo it from the ticket alone;
  - within per-action rate limits;
  - in dry-run for test alerts (label test=true).

Actions:
  seal_vault          stop the unseal watchdog on service (or it re-unseals
                      Vault within a minute), then stop Vault. Needs no Vault
                      token, so it works even if tokens are compromised.
  take_edge_offline   stop nginx on vmwarebastion and on the AWS bastion: every
                      public site goes down.
  power_down          stop one container on a docker host, or shut down a VM.
  ban_ip              CrowdSec ban at the edge for 24h.
  deactivate_aws_key  set an IAM access key Inactive (incident_containment
                      user, via a script on service whose credentials Vault
                      Agent keeps current, which still works with Vault sealed).
  stop_ec2_instances  stop (never terminate) EC2 instances; refuses the bastion.
  freeze_lambda       reserved concurrency 0 on a Lambda function (never delete).
The AWS actions only stop spend; deleting anything stays the owner's call
("stop, don't delete", 2026-12-20).
"""
import ipaddress
import os
import re
import shlex
import time

from . import config, remote, security, store, zammad

TOOL = {
    "name": "contain",
    "description": (
        "SECURITY INCIDENTS ONLY. Take a containment action. Each one is recorded on the ticket "
        "with recovery steps BEFORE it runs. Choose the narrowest action that stops the threat: "
        "deactivate_aws_key or ban_ip before power_down, power_down before take_edge_offline or "
        "seal_vault. Use it when the evidence shows a real compromise or active abuse, not merely "
        "an anomaly you can't explain; for those, investigate and hand the ticket to the owner."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["seal_vault", "take_edge_offline", "power_down", "ban_ip", "deactivate_aws_key",
                         "stop_ec2_instances", "freeze_lambda"],
            },
            "reason": {"type": "string", "description": "The evidence that justifies this action, for the ticket."},
            "host": {"type": "string", "description": "power_down: fleet host name, e.g. dockerhost2"},
            "container": {"type": "string", "description": "power_down: container name; omit to shut down the whole VM"},
            "ip": {"type": "string", "description": "ban_ip: the public IPv4/IPv6 address to ban"},
            "access_key_id": {"type": "string", "description": "deactivate_aws_key: the AKIA... key id"},
            "account": {"type": "string", "enum": ["main", "zone"], "description": "AWS actions: account, default main"},
            "region": {"type": "string", "description": "stop_ec2_instances / freeze_lambda: AWS region, e.g. us-east-1"},
            "instance_ids": {"type": "array", "items": {"type": "string"},
                             "description": "stop_ec2_instances: i-... ids, all in `region`"},
            "function_name": {"type": "string", "description": "freeze_lambda: Lambda function name"},
        },
        "required": ["action", "reason"],
    },
}

# Real attempts (succeeded or failed, not dry runs) allowed per rolling 24 hours.
RATE_LIMITS = {
    "seal_vault": 1,
    "take_edge_offline": 1,
    "power_down": 5,
    "ban_ip": 20,
    "deactivate_aws_key": 5,
    "stop_ec2_instances": 10,
    "freeze_lambda": 10,
}

# power_down never touches these: the agent itself, the monitoring/ops host
# whose loss blinds everything, the hypervisors and the firewall. Vault has
# its own action.
POWER_DOWN_REFUSED = {"incident-agent", "service", "3800xt", "fx8200", "opnsense", "vault"}

EDGE_HOSTS = {
    "vmwarebastion": "vmwarebastion.internal.levantine.io",
    "bastion": "bastion.prod.levantine.io",
}
SERVICE = "service.internal.levantine.io"
VAULT = "vault.internal.levantine.io"
AWS_KEY_SCRIPT = "/opt/security-monitoring/aws_key_containment.py"
# Never banned: the house (CrowdSec's own whitelist doesn't cover manual
# decisions). From group_vars/all's security_home_public_ip.
PROTECTED_IPS = {ip.strip() for ip in os.environ.get("IA_PROTECTED_IPS", "").split(",") if ip.strip()}

CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
AWS_KEY_RE = re.compile(r"^AKIA[A-Z0-9]{16}$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
INSTANCE_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
FUNCTION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class Refused(Exception):
    pass


# ------------------------------------------------------------------ plans ----
# Each plan returns (target, steps, recovery). steps are (address, command)
# pairs run in order; recovery is Markdown for the ticket.

def _plan_seal_vault(args):
    steps = [
        # Each step exits non-zero if its target is still running, so a
        # half-done containment is reported as such.
        (SERVICE, "sudo systemctl disable --now vault-unseal-watchdog.timer; "
                  "sudo systemctl stop vault-unseal-watchdog.service; "
                  "! systemctl is-active --quiet vault-unseal-watchdog.timer"),
        (VAULT, "sudo systemctl stop vault; ! systemctl is-active --quiet vault"),
    ]
    recovery = (
        "Vault is stopped and sealed, and the unseal watchdog on `service` is disabled so it stays "
        "that way. While it is down nothing breaks immediately: AWS keys, SSH certs and other "
        "credentials keep working; only rotation and new logins pause.\n\n"
        "**To bring it back** (after rotating whatever this incident exposed):\n"
        "1. On the Vault VM: `sudo systemctl start vault` (it starts sealed).\n"
        "2. Unseal: either `vault operator unseal` three times with keys from 1Password "
        "\"HashiCorp Vault Keys\", or on `service`: `sudo systemctl enable --now "
        "vault-unseal-watchdog.timer` (unseals within a minute).\n"
        "3. Check: `curl -s https://vault.levantine.io:8443/v1/sys/health` from `service`."
    )
    return "vault", steps, recovery


def _plan_take_edge_offline(args):
    steps = [(addr, "sudo systemctl stop nginx; ! systemctl is-active --quiet nginx")
             for addr in EDGE_HOSTS.values()]
    recovery = (
        "nginx is stopped on vmwarebastion and on the AWS bastion, so every public site "
        "(levantine.io and all subdomains) is offline.\n\n"
        "**To bring it back:** `sudo systemctl start nginx` on vmwarebastion, then on the AWS "
        "bastion (`ssh service`, then `ssh bastion.prod.levantine.io`)."
    )
    return "edge", steps, recovery


def _plan_power_down(args):
    host = (args.get("host") or "").strip()
    container = (args.get("container") or "").strip()
    if host in POWER_DOWN_REFUSED:
        raise Refused(f"power_down never targets '{host}' (protected: {', '.join(sorted(POWER_DOWN_REFUSED))}). "
                      f"For Vault use seal_vault.")
    pol = config.host_policy(host)
    if not pol["known"]:
        raise Refused(f"'{host}' is not in fleet.yml.")
    if container:
        if not CONTAINER_RE.match(container):
            raise Refused(f"'{container}' is not a valid container name.")
        steps = [(remote.host_address(host), f"sudo docker stop {shlex.quote(container)}")]
        recovery = (f"Container `{container}` on `{host}` is stopped.\n\n"
                    f"**To bring it back:** on {host}, `sudo docker start {container}` (or redeploy it "
                    f"with its Ansible role).")
        return f"{host}/{container}", steps, recovery
    vm_id, hv = pol.get("vm_id"), remote.hypervisor_address(host)
    if not vm_id or not hv:
        raise Refused(f"No hypervisor/vm_id recorded for '{host}' in fleet.yml.")
    steps = [(hv, f"sudo qm shutdown {int(vm_id)} --timeout 120 --forceStop 1")]
    recovery = (f"VM `{host}` (vmid {vm_id}) is shut down.\n\n"
                f"**To bring it back:** on its hypervisor ({pol.get('hypervisor')}), "
                f"`sudo qm start {vm_id}`.")
    return host, steps, recovery


def _plan_ban_ip(args):
    raw = (args.get("ip") or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise Refused(f"'{raw}' is not an IP address.")
    if not ip.is_global:
        raise Refused(f"{ip} is not a public address; bans are for internet sources only.")
    if str(ip) in PROTECTED_IPS:
        raise Refused(f"{ip} is the house's IP and is never banned.")
    steps = [(EDGE_HOSTS["bastion"],
              f"sudo cscli decisions add --ip {ip} --duration 24h --reason 'incident agent containment'")]
    recovery = (f"{ip} is banned at the edge (CrowdSec, 24h).\n\n"
                f"**To lift it early:** on the AWS bastion, `sudo cscli decisions delete --ip {ip}`.")
    return str(ip), steps, recovery


def _plan_deactivate_aws_key(args):
    key = (args.get("access_key_id") or "").strip()
    account = (args.get("account") or "main").strip()
    if key.startswith("ASIA"):
        raise Refused("ASIA... keys are temporary STS credentials and can't be deactivated; they expire on "
                      "their own. Deactivate the long-lived key or revoke the role's sessions instead.")
    if not AWS_KEY_RE.match(key):
        raise Refused(f"'{key}' is not an IAM access key id (AKIA + 16 characters).")
    if account not in ("main", "zone"):
        raise Refused("account must be main or zone.")
    steps = [(SERVICE, f"sudo {AWS_KEY_SCRIPT} deactivate --account {account} --key {key}")]
    recovery = (
        f"AWS access key `{key}` ({account} account) is set to **Inactive**. Calls made with it fail "
        f"from now on, for the attacker and for whatever legitimately used it.\n\n"
        f"**Next:** if the key belongs to a Vault static role (terraform_admin, timelapse_backup, "
        f"config_backup, ecr_reader, security_reader, vault_aws_engine), issue a fresh one with "
        f"`vault write -f aws{'-delegate' if account == 'zone' else ''}/rotate-role/<role>`; Vault "
        f"deletes the old key and its consumers pick up the new one within 5 minutes.\n"
        f"**To re-enable instead** (only if this was a false alarm): on `service`, "
        f"`sudo {AWS_KEY_SCRIPT} activate --account {account} --key {key}`."
    )
    return key, steps, recovery


def _aws_common(args):
    account = (args.get("account") or "main").strip()
    region = (args.get("region") or "").strip()
    if account not in ("main", "zone"):
        raise Refused("account must be main or zone.")
    if not REGION_RE.match(region):
        raise Refused(f"'{region}' is not an AWS region.")
    return account, region


def _plan_stop_ec2_instances(args):
    account, region = _aws_common(args)
    ids = [str(i).strip() for i in (args.get("instance_ids") or [])]
    if not ids or not all(INSTANCE_RE.match(i) for i in ids):
        raise Refused("instance_ids must be a list of i-... ids.")
    joined = ",".join(ids)
    steps = [(SERVICE, f"sudo {AWS_KEY_SCRIPT} stop-instances --account {account} --region {region} --ids {joined}")]
    recovery = (
        f"EC2 instance(s) `{joined}` in {region} ({account} account) are **stopped, not deleted**: "
        f"compute billing stops (their disks still cost a little).\n\n"
        f"**If they are not yours:** delete them in the console once you've looked (snapshot first if "
        f"you want evidence).\n**If they are yours:** on `service`, "
        f"`sudo {AWS_KEY_SCRIPT} start-instances --account {account} --region {region} --ids {joined}`."
    )
    return f"{region}/{joined}", steps, recovery


def _plan_freeze_lambda(args):
    account, region = _aws_common(args)
    fn = (args.get("function_name") or "").strip()
    if not FUNCTION_RE.match(fn):
        raise Refused(f"'{fn}' is not a Lambda function name.")
    steps = [(SERVICE, f"sudo {AWS_KEY_SCRIPT} freeze-lambda --account {account} --region {region} --function {fn}")]
    recovery = (
        f"Lambda `{fn}` in {region} ({account} account) is **frozen, not deleted**: reserved concurrency 0, "
        f"so every invocation is throttled and nothing runs or bills.\n\n"
        f"**If it is not yours:** delete it in the console.\n**If it is yours:** on `service`, "
        f"`sudo {AWS_KEY_SCRIPT} unfreeze-lambda --account {account} --region {region} --function {fn}`."
    )
    return f"{region}/{fn}", steps, recovery


PLANS = {
    "seal_vault": _plan_seal_vault,
    "take_edge_offline": _plan_take_edge_offline,
    "power_down": _plan_power_down,
    "ban_ip": _plan_ban_ip,
    "deactivate_aws_key": _plan_deactivate_aws_key,
    "stop_ec2_instances": _plan_stop_ec2_instances,
    "freeze_lambda": _plan_freeze_lambda,
}


# --------------------------------------------------------------- helpers ----

def recent_uses(action, window_seconds=86400):
    """Real attempts (succeeded or failed) in the window. Dry runs don't count:
    a self-test must never use up the one real seal_vault of the day."""
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM actions WHERE action=? AND ts>? AND result IN ('ok', 'failed')",
            (f"contain_{action}", time.time() - window_seconds),
        ).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def _mark_ticket(ticket_id):
    """Title prefix, high priority and a tag, so a contained incident stands out."""
    if not ticket_id:
        return
    try:
        ticket = zammad.get_ticket(ticket_id)
        title = ticket.get("title", "")
        update = {"priority_id": 3}
        if not title.startswith("[CONTAINED"):
            update["title"] = f"[CONTAINED - needs you] {title}"
        zammad.request("PUT", f"/api/v1/tickets/{ticket_id}", update)
        zammad.add_tag(ticket_id, "containment-taken")
    except Exception as e:  # noqa: BLE001 -- never block containment on Zammad
        print(f"[containment] could not mark ticket {ticket_id}: {e}", flush=True)


def _note(ticket_id, subject, body):
    try:
        zammad.add_article(ticket_id, subject, body, internal=False,
                           author=f"script: containment ({config.ANTHROPIC_MODEL})")
        return True
    except Exception as e:  # noqa: BLE001
        print(f"[containment] could not post note on {ticket_id}: {e}", flush=True)
        return False


# ------------------------------------------------------------------- run ----

def run(args, incident, ssh=None):
    """Execute (or dry-run) one containment action. Returns text for the model."""
    ssh = ssh or remote.ssh
    action = args.get("action", "")
    reason = (args.get("reason") or "").strip()
    alertname = incident.get("alertname", "")
    ticket_id = incident.get("ticket_id")

    if not security.is_security(incident):
        return "REFUSED: `contain` is only available for security incidents (label category=security)."
    if action not in PLANS:
        return f"REFUSED: unknown action '{action}'. Choose one of: {', '.join(PLANS)}."
    if not reason:
        return "REFUSED: give a reason (the evidence) for the ticket."

    dry_run = security.is_test(incident)
    try:
        target, steps, recovery = PLANS[action](args)
    except Refused as e:
        store.record_action(incident["id"], alertname, "", f"contain_{action}", "", "refused", str(e))
        return f"REFUSED: {e}"

    used = recent_uses(action)
    if used >= RATE_LIMITS[action]:
        msg = (f"rate limit: {action} already used {used} time(s) in the last 24h "
               f"(limit {RATE_LIMITS[action]}). Hand this to the owner instead.")
        store.record_action(incident["id"], alertname, "", f"contain_{action}", target, "refused", msg)
        return f"REFUSED: {msg}"

    plan_text = "\n".join(f"- on `{addr}`: `{cmd}`" for addr, cmd in steps)
    header = "DRY RUN (test alert): nothing was changed.\n\n" if dry_run else ""
    body = (
        f"{header}**Containment: {action}** on `{target}`\n\n"
        f"**Why:** {reason}\n\n"
        f"**Steps:**\n{plan_text}\n\n"
        f"### How to undo\n{recovery}\n\n"
        f"Authority: the owner's standing grant (2026-12-19) for security incidents; "
        f"decided by {config.ANTHROPIC_MODEL}."
    )
    # The record goes on the ticket BEFORE anything changes, so the owner can
    # always find out what happened and how to undo it, even if the run dies.
    _note(ticket_id, f"{'[DRY RUN] ' if dry_run else ''}Containment: {action} ({target})", body)

    if dry_run:
        store.record_action(incident["id"], alertname, target, f"contain_{action}", target, "dry_run", plan_text)
        return f"DRY RUN recorded on the ticket (test alert). Would have run:\n{plan_text}"

    _mark_ticket(ticket_id)
    outputs, all_ok = [], True
    for addr, cmd in steps:
        ok, out = ssh(addr, cmd, timeout=150)
        all_ok = all_ok and ok
        outputs.append(f"[{addr}] {'ok' if ok else 'FAILED'}: {out}")
    result_text = "\n".join(outputs)
    store.record_action(incident["id"], alertname, target, f"contain_{action}", target,
                        "ok" if all_ok else "failed", result_text)
    _note(ticket_id, f"Containment result: {action} {'succeeded' if all_ok else 'PARTLY FAILED'}",
          f"```\n{result_text[:6000]}\n```")
    return f"{'succeeded' if all_ok else 'PARTLY FAILED'}\n{result_text}"
