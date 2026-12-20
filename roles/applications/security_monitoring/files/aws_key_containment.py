#!/usr/bin/env python3
"""AWS containment for security incidents: switch keys off, stop spend.

Called over SSH by the incident agent's `contain` tool (roles/applications/
incident-agent/files/incident_agent/containment.py), and usable by hand.
Every action is reversible ("stop, don't delete", the owner's choice on
2026-12-20); deleting anything stays a human decision.

  # keys
  sudo aws_key_containment.py lookup     --account main --key AKIA...   (read-only)
  sudo aws_key_containment.py deactivate --account main --key AKIA...
  sudo aws_key_containment.py activate   --account main --key AKIA...
  # what is running, every region (read-only; the agent's first stop for a cost alert)
  sudo aws_key_containment.py inventory  --account main
  # stop spend
  sudo aws_key_containment.py stop-instances  --account main --region R --ids i-1,i-2
  sudo aws_key_containment.py start-instances --account main --region R --ids i-1,i-2
  sudo aws_key_containment.py freeze-lambda   --account main --region R --function NAME
  sudo aws_key_containment.py unfreeze-lambda --account main --region R --function NAME

Runs as the IAM user incident_containment (terraform/iam/policies/
incident_containment_policy.tf). Its key is a Vault static role, rendered by
Vault Agent into /etc/security-monitoring/incident-containment-<account>.env.
The file stays on disk, so this works even after Vault has been sealed.

Refuses: its own key, and the AWS bastion (EC2 tag Name=Bastion), which is
the public edge.
"""
import argparse
import json
import re
import sys

import boto3
import botocore.config
import botocore.exceptions

CRED_DIR = "/etc/security-monitoring"
OWN_USER = "incident_containment"
PROTECTED_INSTANCE_NAMES = {"Bastion"}
CFG = botocore.config.Config(retries={"max_attempts": 6, "mode": "adaptive"}, connect_timeout=10, read_timeout=30)


def session(account):
    env = {}
    with open(f"{CRED_DIR}/incident-containment-{account}.env") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env[k] = v
    return boto3.Session(aws_access_key_id=env["AWS_ACCESS_KEY_ID"],
                         aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"])


def out(obj, code=0):
    print(json.dumps(obj, indent=1, default=str))
    return code


# ------------------------------------------------------------------ keys ----

def keys(s, a):
    iam = s.client("iam", config=CFG)
    owner = iam.get_access_key_last_used(AccessKeyId=a.key)
    user = owner.get("UserName")
    last = owner.get("AccessKeyLastUsed", {})
    if not user:
        return out({"ok": False, "error": "key not found in this account"}, 1)
    if a.verb == "lookup":
        ks = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
        return out({"ok": True, "account": a.account, "user": user, "key": a.key, "last_used": last,
                    "user_keys": [{"key": k["AccessKeyId"], "status": k["Status"]} for k in ks]})
    if user == OWN_USER:
        return out({"ok": False, "error": "refusing to change incident_containment's own key"}, 1)
    status = "Inactive" if a.verb == "deactivate" else "Active"
    iam.update_access_key(UserName=user, AccessKeyId=a.key, Status=status)
    ks = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    return out({"ok": True, "account": a.account, "user": user, "key": a.key, "status": status, "last_used": last,
                "user_keys_now": [{"key": k["AccessKeyId"], "status": k["Status"]} for k in ks]})


# ------------------------------------------------------------- inventory ----

def regions(s):
    return [r["RegionName"] for r in s.client("ec2", region_name="us-west-2", config=CFG)
            .describe_regions(AllRegions=False)["Regions"]]


def _name(tags):
    return next((t["Value"] for t in tags or [] if t["Key"] == "Name"), "")


def inventory(s, a):
    found, errors = [], []
    for region in regions(s):
        try:
            ec2 = s.client("ec2", region_name=region, config=CFG)
            for page in ec2.get_paginator("describe_instances").paginate(
                    Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]):
                for res in page["Reservations"]:
                    for i in res["Instances"]:
                        found.append({"type": "ec2", "region": region, "id": i["InstanceId"],
                                      "name": _name(i.get("Tags")), "state": i["State"]["Name"],
                                      "instance_type": i["InstanceType"], "launched": i["LaunchTime"],
                                      "key_name": i.get("KeyName", ""),
                                      "protected": _name(i.get("Tags")) in PROTECTED_INSTANCE_NAMES})
            lam = s.client("lambda", region_name=region, config=CFG)
            for page in lam.get_paginator("list_functions").paginate():
                for f in page["Functions"]:
                    found.append({"type": "lambda", "region": region, "id": f["FunctionName"],
                                  "runtime": f.get("Runtime", ""), "modified": f.get("LastModified")})
        except botocore.exceptions.ClientError as e:
            errors.append(f"{region}: {e.response['Error'].get('Code')}")
    return out({"ok": True, "account": a.account, "resources": found, "errors": errors,
                "note": "Known-good: the EC2 instance named Bastion in us-west-2. Nothing else of ours "
                        "runs on EC2 or Lambda; anything else is suspect. Check who launched it in Loki: "
                        "{job=\"cloudtrail\"} |= \"<id>\""})


# ------------------------------------------------------------- stop spend ----

INSTANCE_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
FUNCTION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def instances(s, a):
    ids = [i.strip() for i in (a.ids or "").split(",") if i.strip()]
    if not ids or not all(INSTANCE_RE.match(i) for i in ids):
        return out({"ok": False, "error": "give --ids i-...,i-..."}, 1)
    ec2 = s.client("ec2", region_name=a.region, config=CFG)
    desc = ec2.describe_instances(InstanceIds=ids)
    for res in desc["Reservations"]:
        for i in res["Instances"]:
            if _name(i.get("Tags")) in PROTECTED_INSTANCE_NAMES:
                return out({"ok": False, "error": f"{i['InstanceId']} is the bastion (the public edge); "
                                                  f"refusing. Use take_edge_offline instead."}, 1)
    if a.verb == "stop-instances":
        r = ec2.stop_instances(InstanceIds=ids)["StoppingInstances"]
    else:
        r = ec2.start_instances(InstanceIds=ids)["StartingInstances"]
    return out({"ok": True, "region": a.region,
                "instances": [{"id": x["InstanceId"], "now": x["CurrentState"]["Name"]} for x in r]})


def lambdas(s, a):
    if not FUNCTION_RE.match(a.function or ""):
        return out({"ok": False, "error": "give --function NAME"}, 1)
    lam = s.client("lambda", region_name=a.region, config=CFG)
    if a.verb == "freeze-lambda":
        lam.put_function_concurrency(FunctionName=a.function, ReservedConcurrentExecutions=0)
        state = "frozen (reserved concurrency 0: every invocation is throttled)"
    else:
        lam.delete_function_concurrency(FunctionName=a.function)
        state = "unfrozen (reserved concurrency removed)"
    return out({"ok": True, "region": a.region, "function": a.function, "state": state})


def main():
    p = argparse.ArgumentParser()
    p.add_argument("verb", choices=["lookup", "deactivate", "activate", "inventory", "stop-instances",
                                    "start-instances", "freeze-lambda", "unfreeze-lambda"])
    p.add_argument("--account", choices=["main", "zone"], default="main")
    p.add_argument("--key")
    p.add_argument("--region")
    p.add_argument("--ids")
    p.add_argument("--function")
    a = p.parse_args()
    try:
        s = session(a.account)
        if a.verb in ("lookup", "deactivate", "activate"):
            if not a.key:
                return out({"ok": False, "error": "give --key"}, 1)
            return keys(s, a)
        if a.verb == "inventory":
            return inventory(s, a)
        if not re.match(r"^[a-z]{2}(-[a-z]+)+-\d$", a.region or ""):
            return out({"ok": False, "error": "give --region, e.g. us-east-1"}, 1)
        if a.verb in ("stop-instances", "start-instances"):
            return instances(s, a)
        return lambdas(s, a)
    except (OSError, KeyError, botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        return out({"ok": False, "error": f"{type(e).__name__}: {e}"}, 1)


if __name__ == "__main__":
    sys.exit(main())
