#!/usr/bin/env python3
"""Print a short-lived Vault token, logging in with an AppRole.

Replaces the long-lived root token that used to sit in vault.yml (removed
2026-12-18: that file is in a public repo). inventories/production/
group_vars/all sets `hashicorp_vault_token` to this script's output, so
every existing `hashi_vault` lookup and `uri` call keeps working.

Usage: vault_token.py [role] [vault_addr]
  role: automation (default; KV read/write) or vault-admin (everything,
        for the playbooks that manage Vault itself)

Credentials, first match wins:
  1. env VAULT_<ROLE>_ROLE_ID / VAULT_<ROLE>_SECRET_ID (role upper-cased,
     '-' -> '_'): how Semaphore passes them, as environment secrets.
  2. /etc/vault-<role>.env (vault-admin -> /etc/vault-admin.env) with VAULT_ROLE_ID= / VAULT_SECRET_ID= lines
     (on `service`, written by configure_vault_auth.yml).

The token is cached in ~/.cache/vault-token-<role>.json and reused while it
has more than 5 minutes left, because Ansible evaluates the variable on
every use (dozens of times per run).
"""
import json
import os
import sys
import tempfile
import time
import urllib.request

role = sys.argv[1] if len(sys.argv) > 1 else "automation"
addr = (sys.argv[2] if len(sys.argv) > 2 else
        os.environ.get("VAULT_ADDR", "https://vault.levantine.io:8443")).rstrip("/")


def credentials():
    prefix = "VAULT_" + role.upper().replace("-", "_")
    rid, sid = os.environ.get(prefix + "_ROLE_ID"), os.environ.get(prefix + "_SECRET_ID")
    if rid and sid:
        return rid, sid
    values = {}
    # /etc/vault-automation.env, /etc/vault-admin.env (not vault-vault-admin)
    name = role[len("vault-"):] if role.startswith("vault-") else role
    with open(f"/etc/vault-{name}.env") as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                values[k] = v
    return values["VAULT_ROLE_ID"], values["VAULT_SECRET_ID"]


def main():
    role_id, secret_id = credentials()
    cache = os.path.expanduser(f"~/.cache/vault-token-{role}.json")
    try:
        with open(cache) as f:
            c = json.load(f)
        if c["role_id"] == role_id and c["addr"] == addr and c["expires"] - time.time() > 300:
            print(c["token"])
            return
    except (OSError, ValueError, KeyError):
        pass

    req = urllib.request.Request(
        f"{addr}/v1/auth/approle/login",
        data=json.dumps({"role_id": role_id, "secret_id": secret_id}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        auth = json.load(r)["auth"]

    try:  # best effort: a read-only home just means no cache
        os.makedirs(os.path.dirname(cache), mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(cache))
        with os.fdopen(fd, "w") as f:
            json.dump({"role_id": role_id, "addr": addr, "token": auth["client_token"],
                       "expires": time.time() + auth["lease_duration"]}, f)
        os.replace(tmp, cache)
    except OSError:
        pass
    print(auth["client_token"])


if __name__ == "__main__":
    main()
