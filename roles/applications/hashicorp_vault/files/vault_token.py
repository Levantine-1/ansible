#!/usr/bin/env python3
"""Print a short-lived Vault token, logging in with an AppRole.

Replaces the long-lived root token that used to sit in vault.yml (removed
2026-12-18: that file is in a public repo). inventories/production/
group_vars/all sets `hashicorp_vault_token` to this script's output, so
every existing `hashi_vault` lookup and `uri` call keeps working.

Usage: vault_token.py [--file] [role] [vault_addr]
  --file: print the path of a plain file holding the token instead of the
          token itself. hashi_vault lookups read it via token_path/token_file
          (group_vars/all: vault_lookup_auth), because a token passed inline
          reaches requests as Ansible's str subclass, which requests 2.28
          rejects as a header value.
  role: automation (default; KV read/write) or vault-admin (everything,
        for the playbooks that manage Vault itself)

Credentials, first match wins:
  1. env VAULT_<ROLE>_ROLE_ID / VAULT_<ROLE>_SECRET_ID (role upper-cased,
     '-' -> '_'): how Semaphore passes them, as environment secrets.
  2. /etc/vault-<role>.env (vault-admin -> /etc/vault-admin.env) with VAULT_ROLE_ID= / VAULT_SECRET_ID= lines
     (on `service`, written by configure_vault_auth.yml).

The token is cached in ~/.cache/vault-token-<role>.json (or a private
directory under /tmp if the home directory is read-only) and reused while it
has more than 5 minutes left, because Ansible evaluates the variable on
every use (dozens of times per run).
"""
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

args = sys.argv[1:]
want_file = bool(args) and args[0] == "--file"
if want_file:
    args = args[1:]
role = args[0] if args else "automation"
addr = (args[1] if len(args) > 1 else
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


def cache_dir():
    for d in (os.path.expanduser("~/.cache"), os.path.join(tempfile.gettempdir(), f"vault-token-{os.getuid()}")):
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            if os.access(d, os.W_OK):
                return d
        except OSError:
            continue
    raise SystemExit("no writable cache directory for the Vault token")


def write_atomic(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def emit(token, directory):
    if want_file:
        path = os.path.join(directory, f"vault-token-{role}")
        try:
            with open(path) as f:
                current = f.read()
        except OSError:
            current = None
        if current != token:
            write_atomic(path, token)
        print(path)
    else:
        print(token)


def still_valid(token):
    req = urllib.request.Request(f"{addr}/v1/auth/token/lookup-self",
                                 headers={"X-Vault-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except urllib.error.HTTPError:
        return False


def main():
    role_id, secret_id = credentials()
    directory = cache_dir()
    cache = os.path.join(directory, f"vault-token-{role}.json")
    try:
        with open(cache) as f:
            c = json.load(f)
        if c["role_id"] == role_id and c["addr"] == addr and c["expires"] - time.time() > 300:
            # Re-check a cached token at most every 5 minutes, so a revoked
            # one (sys/leases/revoke-prefix, token revoke) is replaced
            # instead of failing every lookup until it expires.
            if time.time() - c.get("checked", 0) < 300 or still_valid(c["token"]):
                if time.time() - c.get("checked", 0) >= 300:
                    c["checked"] = time.time()
                    write_atomic(cache, json.dumps(c))
                emit(c["token"], directory)
                return
    except (OSError, ValueError, KeyError):
        pass

    req = urllib.request.Request(
        f"{addr}/v1/auth/approle/login",
        data=json.dumps({"role_id": role_id, "secret_id": secret_id}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        auth = json.load(r)["auth"]

    write_atomic(cache, json.dumps({"role_id": role_id, "addr": addr, "token": auth["client_token"],
                                    "expires": time.time() + auth["lease_duration"],
                                    "checked": time.time()}))
    emit(auth["client_token"], directory)


if __name__ == "__main__":
    main()
