#!/usr/bin/env python3
"""Ship AWS API activity (CloudTrail Event history) into Loki.

Added 2026-12-19, after the 2026-12-17 key leak: a stolen access key called
Bedrock from Sweden and only AWS's own email told us. This closes that gap
at no cost:

  * CloudTrail *Event history* (LookupEvents) is the free, always-on, 90-day
    record of management events, read-only calls included (GetCallerIdentity,
    ListFoundationModels...). No trail, no S3 bucket, no charge.
  * Every 5 minutes (systemd timer) this reads every enabled region of both
    accounts, adds a few computed fields (principal, ip_known), and pushes one
    JSON line per event to Loki as {job="cloudtrail", account, region}.
  * Loki's security rules (roles/applications/monitoring/templates/
    loki_security_rules.yml.j2) turn the interesting ones into alerts.

It also pushes new active IAM Access Analyzer findings ({job="aws_findings"})
and a heartbeat line per run ({job="cloudtrail_poller"}), which the
SecurityLogMissing rule watches.

ip_known is true when the call came from somewhere we expect:
  - service's current public IP (checked every run, so a new home IP
    doesn't false-alarm) and the previous one;
  - the AWS bastion's public IP (resolved from DNS every run);
  - KNOWN_IPS from the environment;
  - AWS itself (service principals, "AWS Internal", *.amazonaws.com);
  - GitHub Actions OIDC: the AssumeRoleWithWebIdentity call itself
    (repo:Levantine-1/... or repo:nhitruong96/...) and the role sessions it
    yields (github_actions_*). Hosted runners have no fixed IPs.

Event history lags 5-15 minutes and events can show up out of order, so
each run looks back LOOKBACK_MINUTES and skips event IDs it has already sent.

Usage:
  cloudtrail_poller.py                   # normal run (the timer)
  cloudtrail_poller.py --backfill-hours 144
                                         # first run: Loki takes entries up to
                                         # about 7 days old
  cloudtrail_poller.py --self-test       # push one synthetic "leaked key"
                                         # event (test=true) to exercise the
                                         # whole alert path, free: the agent
                                         # stops before Claude. Add
                                         # --with-claude to include it (paid)
  cloudtrail_poller.py --dry-run         # print, push nothing
"""
import argparse
import datetime as dt
import json
import os
import socket
import sys
import time
import urllib.request

import boto3
import botocore.config
import botocore.exceptions

LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100/loki/api/v1/push")
STATE_FILE = os.environ.get("STATE_FILE", "/var/lib/security-monitoring/cloudtrail_state.json")
# One credentials file per account (KEY=VALUE, rendered by Vault Agent from
# aws*/static-creds/security_reader), keyed by the account label used in
# Loki. Separate files so a missing role in one account (Vault Agent renders
# nothing until every secret in a file exists) doesn't blind the other.
CRED_DIR = os.environ.get("CRED_DIR", "/etc/security-monitoring")
ACCOUNTS = {"main": f"{CRED_DIR}/aws-main.env", "zone": f"{CRED_DIR}/aws-zone.env"}
HOME_REGION = os.environ.get("HOME_REGION", "us-west-2")
BASTION_HOSTNAME = os.environ.get("BASTION_HOSTNAME", "bastion.prod.levantine.io")
KNOWN_IPS = {ip.strip() for ip in os.environ.get("KNOWN_IPS", "").split(",") if ip.strip()}
GITHUB_OIDC_SUBJECT_PREFIXES = ("repo:Levantine-1/", "repo:nhitruong96/")
KNOWN_SSO_USERS = {u.strip() for u in os.environ.get("KNOWN_SSO_USERS", "knguyen").split(",") if u.strip()}
LOOKBACK_MINUTES = int(os.environ.get("LOOKBACK_MINUTES", "45"))
# Event IDs are remembered this long, comfortably longer than the lookback.
SEEN_TTL_SECONDS = 6 * 3600

BOTO_CONFIG = botocore.config.Config(
    retries={"max_attempts": 10, "mode": "adaptive"},  # LookupEvents allows 2 calls/s
    connect_timeout=10,
    read_timeout=30,
)


def log(msg):
    print(msg, flush=True)


def now_utc():
    return dt.datetime.now(dt.timezone.utc)


# ---------------------------------------------------------------- state ----

def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)


def prune_seen(seen, now_ts):
    return {k: v for k, v in seen.items() if now_ts - v < SEEN_TTL_SECONDS}


# ---------------------------------------------------------- known IPs ----

def current_egress_ip():
    try:
        with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=10) as r:
            return r.read().decode().strip()
    except Exception as e:  # noqa: BLE001
        log(f"warning: could not read egress IP: {e}")
        return None


def bastion_ip():
    try:
        return socket.gethostbyname(BASTION_HOSTNAME)
    except OSError as e:
        log(f"warning: could not resolve {BASTION_HOSTNAME}: {e}")
        return None


def known_ip_set(state):
    ips = set(KNOWN_IPS)
    egress = current_egress_ip()
    history = state.get("egress_history", [])
    if egress and (not history or history[-1] != egress):
        history = (history + [egress])[-2:]  # current and previous home IP
        state["egress_history"] = history
    ips.update(history)
    b = bastion_ip()
    if b:
        ips.add(b)
    return ips


# -------------------------------------------------------------- events ----

def principal_of(identity):
    t = identity.get("type", "")
    if t == "IAMUser":
        return identity.get("userName", identity.get("arn", ""))
    if t == "AssumedRole":
        issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
        return issuer.get("userName") or identity.get("arn", "")
    if t == "Root":
        return "root"
    if t == "AWSService":
        return identity.get("invokedBy", "aws-service")
    return identity.get("userName") or identity.get("arn") or identity.get("principalId", "") or t


def is_known(source_ip, user_type, principal, known_ips):
    if user_type == "AWSService":
        return True
    if source_ip in known_ips:
        return True
    if source_ip == "AWS Internal" or source_ip.endswith(".amazonaws.com"):
        return True
    if user_type == "AssumedRole" and (
        principal.startswith("github_actions_") or principal.startswith("AWSServiceRole")
    ):
        return True
    # GitHub Actions exchanging its OIDC token for a role. The trust policies
    # only accept these repos' default branches, so the caller is GitHub.
    if user_type == "WebIdentityUser" and principal.startswith(GITHUB_OIDC_SUBJECT_PREFIXES):
        return True
    # The owner's IAM Identity Center sign-in (confirmed 2026-12-20). The SAML
    # exchange itself comes from AWS's sign-in service, not the owner's IP.
    if user_type == "SAMLUser" and principal in KNOWN_SSO_USERS:
        return True
    return False


def to_record(raw, account, known_ips):
    ev = json.loads(raw["CloudTrailEvent"])
    ident = ev.get("userIdentity", {})
    user_type = ident.get("type", "")
    principal = principal_of(ident)
    source_ip = ev.get("sourceIPAddress", "")
    return {
        "event_id": ev.get("eventID", raw.get("EventId")),
        "event_time": ev.get("eventTime"),
        "account": account,
        "account_id": ev.get("recipientAccountId", ""),
        "region": ev.get("awsRegion", ""),
        "event_source": ev.get("eventSource", ""),
        "event_name": ev.get("eventName", ""),
        "read_only": ev.get("readOnly"),
        "user_type": user_type,
        "principal": principal,
        "arn": ident.get("arn", ""),
        "access_key_id": ident.get("accessKeyId", ""),
        "source_ip": source_ip,
        "ip_known": is_known(source_ip, user_type, principal, known_ips),
        "error_code": ev.get("errorCode", ""),
        "error_message": (ev.get("errorMessage") or "")[:300],
        "user_agent": (ev.get("userAgent") or "")[:200],
    }


def session_for(cred_file):
    env = {}
    with open(cred_file) as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    return boto3.Session(
        aws_access_key_id=env["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"],
    )


def enabled_regions(session):
    ec2 = session.client("ec2", region_name=HOME_REGION, config=BOTO_CONFIG)
    return sorted(r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"])


def lookup(session, region, start, end):
    ct = session.client("cloudtrail", region_name=region, config=BOTO_CONFIG)
    paginator = ct.get_paginator("lookup_events")
    for page in paginator.paginate(StartTime=start, EndTime=end, PaginationConfig={"PageSize": 50}):
        for e in page.get("Events", []):
            yield e
        time.sleep(0.5)  # stay under 2 calls/s per account and region


def findings(session, account):
    aa = session.client("accessanalyzer", region_name=HOME_REGION, config=BOTO_CONFIG)
    analyzers = aa.list_analyzers(type="ACCOUNT").get("analyzers", [])
    for an in analyzers:
        paginator = aa.get_paginator("list_findings")
        for page in paginator.paginate(analyzerArn=an["arn"], filter={"status": {"eq": ["ACTIVE"]}}):
            for f in page.get("findings", []):
                yield {
                    "finding_id": f["id"],
                    "account": account,
                    "status": f.get("status"),
                    "resource_type": f.get("resourceType", ""),
                    "resource": f.get("resource", ""),
                    "is_public": f.get("isPublic"),
                    "principal": f.get("principal", {}),
                    "action": f.get("action", []),
                    "condition": f.get("condition", {}),
                    "created_at": f.get("createdAt").isoformat() if f.get("createdAt") else None,
                }


# ---------------------------------------------------------------- Loki ----

def ns(ts):
    return str(int(ts.timestamp() * 1e9))


def push(streams, dry_run):
    """streams: {labels_tuple: [(datetime, line), ...]}"""
    payload_streams = []
    for labels, entries in streams.items():
        entries.sort(key=lambda x: x[0])
        for i in range(0, len(entries), 500):
            payload_streams.append({
                "stream": dict(labels),
                "values": [[ns(t), line] for t, line in entries[i:i + 500]],
            })
    if not payload_streams:
        return
    if dry_run:
        for s in payload_streams:
            for v in s["values"]:
                print(s["stream"], v[1])
        return
    for i in range(0, len(payload_streams), 20):
        body = json.dumps({"streams": payload_streams[i:i + 20]}).encode()
        req = urllib.request.Request(LOKI_URL, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status not in (200, 204):
                raise RuntimeError(f"Loki push failed: {r.status}")


def heartbeat(msg, dry_run):
    push({(("job", "cloudtrail_poller"),): [(now_utc(), msg)]}, dry_run)


# ---------------------------------------------------------------- main ----

def self_test(dry_run, with_claude=False):
    t = now_utc()
    rec = {
        "event_id": f"selftest-{int(t.timestamp())}",
        "event_time": t.isoformat(),
        "account": "main",
        "region": HOME_REGION,
        "event_source": "sts.amazonaws.com",
        "event_name": "GetCallerIdentity",
        "user_type": "IAMUser",
        "principal": "selftest",
        "access_key_id": "AKIASELFTEST00000000",
        "source_ip": "203.0.113.7",  # TEST-NET-3, never a real client
        "ip_known": False,
        "error_code": "",
        "test": True,
    }
    if with_claude:
        rec["with_claude"] = True
    push({(("job", "cloudtrail"), ("account", "main"), ("region", HOME_REGION)): [(t, json.dumps(rec))]}, dry_run)
    log("pushed a synthetic test event: AwsKeyUsedFromUnknownIpTest should fire within ~2 minutes")


def run(args):
    state = load_state()
    now = now_utc()
    now_ts = now.timestamp()
    seen = prune_seen(state.get("seen", {}), now_ts)
    seen_findings = state.get("seen_findings", {})
    known_ips = known_ip_set(state)
    lookback = dt.timedelta(hours=args.backfill_hours) if args.backfill_hours else dt.timedelta(minutes=LOOKBACK_MINUTES)
    start = now - lookback

    streams = {}
    sent = 0
    unknown = 0
    errors = []
    for account, cred_file in ACCOUNTS.items():
        try:
            session = session_for(cred_file)
            regions = enabled_regions(session)
        except (OSError, KeyError, botocore.exceptions.ClientError,
                botocore.exceptions.NoCredentialsError) as e:
            errors.append(f"{account}: {type(e).__name__}: {e}")
            continue
        for region in regions:
            try:
                for raw in lookup(session, region, start, now):
                    eid = raw.get("EventId")
                    if eid in seen:
                        continue
                    rec = to_record(raw, account, known_ips)
                    key = (("job", "cloudtrail"), ("account", account), ("region", rec["region"] or region))
                    streams.setdefault(key, []).append((raw["EventTime"], json.dumps(rec, default=str)))
                    seen[eid] = now_ts
                    sent += 1
                    unknown += 0 if rec["ip_known"] else 1
            except botocore.exceptions.ClientError as e:
                errors.append(f"{account}/{region}: {e.response['Error'].get('Code')}")
        try:
            for f in findings(session, account):
                if f["finding_id"] in seen_findings:
                    continue
                key = (("job", "aws_findings"), ("account", account))
                streams.setdefault(key, []).append((now, json.dumps(f, default=str)))
                seen_findings[f["finding_id"]] = now_ts
        except botocore.exceptions.ClientError as e:
            code = e.response["Error"].get("Code")
            if code not in ("AccessDeniedException",):
                errors.append(f"{account}/access-analyzer: {code}")

    push(streams, args.dry_run)
    if not args.dry_run:
        state["seen"] = seen
        state["seen_findings"] = seen_findings
        save_state(state)
    status = "ok" if not errors else "partial"
    hb = json.dumps({"status": status, "events": sent, "unknown_ip_events": unknown,
                     "known_ips": sorted(known_ips), "errors": errors[:20]})
    heartbeat(hb, args.dry_run)
    log(hb)
    return 0 if not errors else 2


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--backfill-hours", type=int, default=0)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--with-claude", action="store_true", help="with --self-test: run the paid tier too")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    if args.self_test:
        self_test(args.dry_run, args.with_claude)
        return 0
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
