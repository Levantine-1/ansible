"""Security incidents: recognising them and gathering their evidence.

Added 2026-12-19, after the 2026-12-17 AWS key leak. Security alerts come
from Loki's log rules (roles/applications/monitoring/templates/
loki_security_rules.yml.j2) and carry the label category=security.

They don't fit the normal triage flow, which assumes "an alert that has
cleared is a problem that went away". A log rule clears as soon as the
event leaves its 10-20 minute window: a leaked key used once is "resolved"
twenty minutes later. So triage.handle() sends them down a fast path
instead: evidence from Loki, then straight to the escalation tier with the
`contain` tool (containment.py) available. No grace period, no transient
veto, no storm grouping.

Two category=security alerts are operational rather than events, and keep
the normal flow: a security log that stopped arriving, and CrowdSec being
down. Both persist while broken, so "cleared" really does mean fixed.
"""
import json

from . import observability

OPERATIONAL = {"SecurityLogMissing", "CrowdSecDown"}


def labels(incident):
    try:
        return (json.loads(incident.get("alert_json") or "{}") or {}).get("labels") or {}
    except (TypeError, ValueError):
        return {}


def annotations(incident):
    try:
        return (json.loads(incident.get("alert_json") or "{}") or {}).get("annotations") or {}
    except (TypeError, ValueError):
        return {}


def is_security(incident):
    return labels(incident).get("category") == "security"


def is_fast_path(incident):
    return is_security(incident) and incident.get("alertname") not in OPERATIONAL


def is_test(incident):
    return str(labels(incident).get("test", "")).lower() == "true"


def wants_claude(incident):
    """A test alert raised with --with-claude: run the paid tiers for real."""
    return str(labels(incident).get("with_claude", "")).lower() == "true"


# Who did it. Two alerts with the same values here are one event.
ACTOR_LABELS = ("account", "principal", "access_key_id", "source_ip", "ip", "source", "user", "who")


def _actor(incident):
    lab = labels(incident)
    return tuple(str(lab.get(k, "")) for k in ACTOR_LABELS)


def _place(incident):
    lab = labels(incident)
    return lab.get("host") or lab.get("instance") or ""


def shared_run(incident, candidates):
    """The already-investigated incident this one belongs to, or None.

    Same alert, same actor. A new IP or user always gets its own run, and so
    does a known actor turning up on another host AFTER the earlier
    investigation began: that is the attack spreading, which it couldn't see.
    """
    if not any(_actor(incident)):
        return None
    for peer in candidates:
        if _actor(peer) != _actor(incident) or is_test(peer) != is_test(incident):
            continue
        if _place(peer) == _place(incident) or (incident.get("received_at") or 0) <= (peer.get("claimed_at") or 0):
            return peer
    return None


def _q(value):
    """Quote a label value for a LogQL line filter."""
    return json.dumps(str(value))


def evidence_queries(incident):
    """(title, LogQL, lookback_minutes) for this alert's family."""
    lab = labels(incident)
    name = incident.get("alertname", "")
    out = []
    if name == "AwsCostAlert":
        out.append(("AWS write calls, any principal (48h): what was created or changed",
                    '{job="cloudtrail"} | json | read_only="false"', 2880))
        out.append(("AWS calls from unknown IPs (48h)", '{job="cloudtrail"} | json | ip_known="false"', 2880))
        out.append(("Resource-creating calls (48h)",
                    '{job="cloudtrail"} | json | event_name=~"RunInstances|CreateFunction.*|CreateCluster|'
                    'CreateNotebookInstance|CreateEndpoint|RequestSpotInstances|CreateFleet|InvokeModel.*|Converse.*"',
                    2880))
        return out
    if name.startswith("Aws"):
        if lab.get("access_key_id"):
            out.append(("Every recorded call by this access key (24h)",
                        f'{{job="cloudtrail"}} |= {_q(lab["access_key_id"])}', 1440))
        if lab.get("source_ip"):
            out.append(("Everything from this source IP, any principal (24h)",
                        f'{{job="cloudtrail"}} |= {_q(lab["source_ip"])}', 1440))
        if lab.get("principal"):
            out.append(("Recent activity by this principal (6h)",
                        f'{{job="cloudtrail"}} | json | principal={_q(lab["principal"])}', 360))
        out.append(("All AWS calls from unknown IPs (24h)",
                    '{job="cloudtrail"} | json | ip_known="false"', 1440))
    elif name.startswith("Ssh") or name == "BreakGlassSshKeyUsed":
        host = lab.get("host") or lab.get("instance")
        if host:
            out.append((f"sshd on {host} (2h)", f'{{host={_q(host)}, unit=~"ssh.*"}}', 120))
        if lab.get("source"):
            out.append(("Every SSH line mentioning this source, all hosts (24h)",
                        f'{{job="journal", unit=~"ssh.*"}} |= {_q(lab["source"])}', 1440))
        if host:
            out.append((f"sudo on {host} (2h)", f'{{host={_q(host)}}} |= "sudo" |= "COMMAND="', 120))
    elif name.startswith("Vault"):
        if lab.get("ip"):
            out.append(("Vault requests from this address (6h)",
                        f'{{job="vault_audit"}} |= {_q(lab["ip"])}', 360))
        out.append(("Vault errors (2h)", '{job="vault_audit", type="response"}', 120))
        out.append(("Vault requests on sys/ paths (6h)",
                    '{job="vault_audit", type="request"} |= "\\"path\\":\\"sys/"', 360))
    elif name.startswith("Opnsense"):
        out.append(("OPNsense auth lines (2h)", '{job="opnsense"} |~ "(?i)auth|login"', 120))
    elif name.startswith("Proxmox"):
        host = lab.get("host") or lab.get("instance")
        out.append(("Proxmox auth lines (2h)",
                    f'{{host={_q(host)}, unit=~"pvedaemon.service|pveproxy.service"}}', 120))
    return out


def evidence_bundle(incident, limit=200):
    lab = labels(incident)
    ann = annotations(incident)
    lines = [
        f"SECURITY ALERT: {incident.get('alertname')} (severity {lab.get('severity', '?')})",
        f"Summary: {ann.get('summary', incident.get('summary', ''))}",
        "Labels: " + ", ".join(f"{k}={v}" for k, v in sorted(lab.items())),
    ]
    if is_test(incident):
        lines.append(
            "\n*** THIS IS A TEST (label test=true, from cloudtrail_poller.py --self-test). "
            "The `contain` tool runs in dry-run mode only: exercise the path, change nothing. ***"
        )
    for title, query, lookback in evidence_queries(incident):
        try:
            result = observability.loki_query(query, lookback, limit)
        except Exception as e:  # noqa: BLE001 -- evidence is best-effort
            result = f"(query failed: {type(e).__name__}: {e})"
        lines += ["", f"## {title}", f"LogQL: {query}", str(result)[:12000]]
    return "\n".join(lines)
