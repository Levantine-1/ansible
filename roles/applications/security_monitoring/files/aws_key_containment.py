#!/usr/bin/env python3
"""Switch an IAM access key off (or back on): incident containment.

Called over SSH by the incident agent's `contain` tool (action
deactivate_aws_key; roles/applications/incident-agent/files/incident_agent/
containment.py), and usable by hand:

  sudo aws_key_containment.py deactivate --account main --key AKIA...
  sudo aws_key_containment.py activate   --account main --key AKIA...
  sudo aws_key_containment.py lookup     --account main --key AKIA...   (read-only)

Runs as the IAM user incident_containment, which may only list keys and set
them Active/Inactive. Its key is a Vault static role, rendered by Vault Agent
into /etc/security-monitoring/incident-containment-<account>.env. The file
stays on disk, so this works even after Vault has been sealed.

Refuses to touch its own key: switching that off would leave nothing able
to switch the leaked one back on or off again.
"""
import argparse
import json
import sys

import boto3
import botocore.exceptions

CRED_DIR = "/etc/security-monitoring"
OWN_USER = "incident_containment"


def session(account):
    env = {}
    with open(f"{CRED_DIR}/incident-containment-{account}.env") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env[k] = v
    return boto3.Session(aws_access_key_id=env["AWS_ACCESS_KEY_ID"],
                         aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("verb", choices=["deactivate", "activate", "lookup"])
    p.add_argument("--account", choices=["main", "zone"], default="main")
    p.add_argument("--key", required=True)
    a = p.parse_args()

    try:
        iam = session(a.account).client("iam")
        owner = iam.get_access_key_last_used(AccessKeyId=a.key)
        user = owner.get("UserName")
        last = owner.get("AccessKeyLastUsed", {})
        if not user:
            print(json.dumps({"ok": False, "error": "key not found in this account"}))
            return 1
        if a.verb == "lookup":
            keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
            print(json.dumps({"ok": True, "account": a.account, "user": user, "key": a.key,
                              "last_used": {k: str(v) for k, v in last.items()},
                              "user_keys": [{"key": k["AccessKeyId"], "status": k["Status"]} for k in keys]},
                             indent=1))
            return 0
        if user == OWN_USER:
            print(json.dumps({"ok": False, "error": "refusing to change incident_containment's own key"}))
            return 1
        status = "Inactive" if a.verb == "deactivate" else "Active"
        iam.update_access_key(UserName=user, AccessKeyId=a.key, Status=status)
        keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
        print(json.dumps({
            "ok": True, "account": a.account, "user": user, "key": a.key, "status": status,
            "last_used": {k: str(v) for k, v in last.items()},
            "user_keys_now": [{"key": k["AccessKeyId"], "status": k["Status"]} for k in keys],
        }, indent=1))
        return 0
    except (OSError, KeyError, botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
