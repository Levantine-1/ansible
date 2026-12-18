#!/usr/bin/env python3
"""Give Semaphore its own Vault AppRole credentials, if it has none yet.

Stores VAULT_SEMAPHORE_ROLE_ID / VAULT_SEMAPHORE_SECRET_ID as environment
secrets ("env" type) of Semaphore's "default" environment, where
files/vault_token.py reads them during a task. Secret values are encrypted
by Semaphore and never shown in its UI or task logs.

Env: VAULT_ADDR, VAULT_TOKEN (admin). Prints "set" when it changed
something, "present" when Semaphore already had them.
"""
import json
import os
import urllib.request

VAULT_ADDR = os.environ["VAULT_ADDR"].rstrip("/")
VAULT_TOKEN = os.environ["VAULT_TOKEN"]
SEMAPHORE = "http://127.0.0.1:13000/api"
ROLE = "semaphore"
NAMES = ("VAULT_SEMAPHORE_ROLE_ID", "VAULT_SEMAPHORE_SECRET_ID")


def vault(path, method="GET"):
    req = urllib.request.Request(f"{VAULT_ADDR}/v1/{path}", method=method,
                                 data=b"{}" if method == "POST" else None,
                                 headers={"X-Vault-Token": VAULT_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


password = vault("kv/data/semaphore/admin")["data"]["data"]["admin_password"]
login = urllib.request.urlopen(urllib.request.Request(
    f"{SEMAPHORE}/auth/login", method="POST",
    data=json.dumps({"auth": "admin", "password": password}).encode(),
    headers={"Content-Type": "application/json"}))
cookie = login.headers.get("Set-Cookie").split(";")[0]


def sem(path, method="GET", body=None):
    req = urllib.request.Request(f"{SEMAPHORE}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Cookie": cookie, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


pid = next(p["id"] for p in sem("/projects") if p["name"] == "Homelab Ops")
env = next(e for e in sem(f"/project/{pid}/environment") if e["name"] == "default")
env = sem(f"/project/{pid}/environment/{env['id']}")
have = {s["name"] for s in (env.get("secrets") or [])}
if all(n in have for n in NAMES):
    print("present")
    raise SystemExit(0)

role_id = vault(f"auth/approle/role/{ROLE}/role-id")["data"]["role_id"]
secret_id = vault(f"auth/approle/role/{ROLE}/secret-id", method="POST")["data"]["secret_id"]
env["secrets"] = [
    {"name": NAMES[0], "secret": role_id, "type": "env", "operation": "create"},
    {"name": NAMES[1], "secret": secret_id, "type": "env", "operation": "create"},
]
sem(f"/project/{pid}/environment/{env['id']}", method="PUT", body=env)
print("set")
