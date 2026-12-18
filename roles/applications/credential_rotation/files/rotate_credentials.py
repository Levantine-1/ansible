#!/usr/bin/env python3
"""Rotate credentials that have an API but no Vault secrets engine
(Vault plan, phase 5).

Runs weekly from credential-rotation.timer on `service`. Each handler owns
one credential stored in Vault KV, rotates it when its `rotated_at` field is
older than its interval (or when named with --force), and always follows the
same order:

    create the new credential -> prove it works -> write it to Vault
    -> remove the old one

so a failure at any step leaves the old credential working. If Vault is
sealed or down, the run does nothing (rotation pauses; nothing expires).
The CredentialRotationOverdue alert fires when `rotated_at` gets older than
1.5x the interval (metrics in /var/lib/node_exporter/textfile/).

Usage:
    rotate_credentials.py                 rotate whatever is due
    rotate_credentials.py --list          show each credential's age
    rotate_credentials.py --force NAME..  rotate these now
"""
import argparse
import base64
import datetime as dt
import json
import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

VAULT = os.environ.get("VAULT_ADDR", "https://vault.levantine.io:8443")
TOKEN_HELPER = "/home/automation/ansible/roles/applications/hashicorp_vault/files/vault_token.py"
SSH_KEY = "/home/automation/.ssh/automation.pem"
PROXMOX_ENV = "/etc/proxmox-token.env"
METRICS = "/var/lib/node_exporter/textfile/credential_rotation.prom"
INSECURE = ssl._create_unverified_context()  # appliance self-signed certs (OPNsense)
NOW = dt.datetime.now(dt.timezone.utc)


# --- Vault -------------------------------------------------------------------
def vault_up():
    try:
        with urllib.request.urlopen(f"{VAULT}/v1/sys/health", timeout=10) as r:
            return not json.load(r).get("sealed", True)
    except Exception:
        return False


_token = None
def vtoken():
    global _token
    if not _token:
        _token = subprocess.check_output(["python3", TOKEN_HELPER, "automation", VAULT], text=True).strip()
    return _token


def kv_read(path):
    r = urllib.request.Request(f"{VAULT}/v1/kv/data/{path}", headers={"X-Vault-Token": vtoken()})
    with urllib.request.urlopen(r, timeout=15) as x:
        return json.load(x)["data"]["data"]


def kv_write(path, data):
    data = dict(data, rotated_at=NOW.isoformat(timespec="seconds"), rotated_by="credential-rotation")
    r = urllib.request.Request(f"{VAULT}/v1/kv/data/{path}", method="POST",
                               data=json.dumps({"data": data}).encode(),
                               headers={"X-Vault-Token": vtoken(), "Content-Type": "application/json"})
    urllib.request.urlopen(r, timeout=15).read()


def age_days(data):
    ts = data.get("rotated_at")
    if not ts:
        return None
    return (NOW - dt.datetime.fromisoformat(ts)).total_seconds() / 86400


# --- helpers -------------------------------------------------------------------
def ssh(host, command, stdin=None):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-i", SSH_KEY,
                           f"automation@{host}", command],
                          input=stdin, capture_output=True, text=True, check=True).stdout


# --- handlers --------------------------------------------------------------------
class ProxmoxToken:
    """API token of terraform@pve on one Proxmox node (privsep 0, so it has
    the user's rights). A new token gets a dated id; the old one is removed
    once the new one has answered an API call and is in Vault."""
    interval = 90

    def __init__(self, name, host, kv_path, env_file=None):
        self.name, self.host, self.kv_path, self.env_file = name, host, kv_path, env_file

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        old = self.current()
        user, old_id = old["token_id"].split("!")
        new_id = "terraform-" + NOW.strftime("%Y%m%d%H%M")
        out = ssh(self.host, f"sudo pveum user token add {user} {new_id} --privsep 0 --output-format json")
        secret = json.loads(out)["value"]
        full_id = f"{user}!{new_id}"
        # prove it
        r = urllib.request.Request(f"https://{self.host}:8006/api2/json/version",
                                   headers={"Authorization": f"PVEAPIToken={full_id}={secret}"})
        with urllib.request.urlopen(r, context=INSECURE, timeout=15) as x:
            assert json.load(x)["data"]["version"]
        kv_write(self.kv_path, {"token_id": full_id, "token_secret": secret})
        if self.env_file:
            tmp = self.env_file + ".new"
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(f"PROXMOX_VE_API_TOKEN={full_id}={secret}\n")
            os.replace(tmp, self.env_file)
        if old_id != new_id:
            ssh(self.host, f"sudo pveum user token remove {user} {old_id}")
        return f"{full_id} (old {old_id} removed)"


class OpnsenseApiKey:
    """API key of OPNsense's root user."""
    name, kv_path, interval = "opnsense-api-key", "opnsense/api", 90
    base = "https://192.168.1.1/api/"

    def current(self):
        return kv_read(self.kv_path)

    def call(self, auth, path, body=None):
        h = {"Authorization": "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()}
        if body is not None:
            h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, headers=h, method="POST" if body is not None else "GET",
                                   data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(r, context=INSECURE, timeout=20) as x:
            return json.load(x)

    def rotate(self):
        old = self.current()
        oauth = (old["api_key"], old["api_secret"])
        # addApiKey takes the user NAME (not its uuid); delApiKey the key's id.
        new = self.call(oauth, "auth/user/addApiKey/root", {})
        if "key" not in new or "secret" not in new:
            raise RuntimeError(f"addApiKey returned {new}")
        nauth = (new["key"], new["secret"])
        assert self.call(nauth, "core/firmware/info").get("product_version")
        kv_write(self.kv_path, {"api_key": nauth[0], "api_secret": nauth[1]})
        rows = self.call(nauth, "auth/user/searchApiKey").get("rows", [])
        old_ids = [k["id"] for k in rows if k.get("key") == oauth[0]]
        for kid in old_ids:
            self.call(nauth, f"auth/user/delApiKey/{kid}", {})
        return f"new key ...{nauth[0][-6:]} (removed {len(old_ids)} old)"


HANDLERS = [
    ProxmoxToken("proxmox-token-3800xt", "10.69.69.40", "proxmox/api_token", env_file=PROXMOX_ENV),
    ProxmoxToken("proxmox-token-fx8200", "10.69.69.41", "proxmox/host2/api_token"),
    OpnsenseApiKey(),
]


def write_metrics(ages):
    lines = ["# HELP credential_rotation_age_days Days since each credential was last rotated.",
             "# TYPE credential_rotation_age_days gauge",
             "# HELP credential_rotation_interval_days Intended rotation interval.",
             "# TYPE credential_rotation_interval_days gauge"]
    for h in HANDLERS:
        a = ages.get(h.name)
        if a is not None:
            lines.append(f'credential_rotation_age_days{{credential="{h.name}"}} {a:.2f}')
        lines.append(f'credential_rotation_interval_days{{credential="{h.name}"}} {h.interval}')
    os.makedirs(os.path.dirname(METRICS), exist_ok=True)
    tmp = METRICS + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, METRICS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--force", nargs="*", default=[])
    args = ap.parse_args()

    if not vault_up():
        print("Vault is sealed or unreachable: rotation paused, nothing changed.")
        return 0

    failed, ages = 0, {}
    for h in HANDLERS:
        try:
            age = age_days(h.current())
        except Exception as e:
            print(f"{h.name}: cannot read current credential: {e}")
            failed += 1
            continue
        ages[h.name] = age
        due = age is None or age >= h.interval
        if args.list:
            print(f"{h.name:24} age {'never' if age is None else f'{age:.1f}d'} / {h.interval}d{'  DUE' if due else ''}")
            continue
        if h.name in args.force or (due and not args.force):
            try:
                print(f"{h.name}: rotated -> {h.rotate()}")
                ages[h.name] = 0.0
            except Exception as e:
                print(f"{h.name}: ROTATION FAILED, old credential left in place: {e!r}")
                failed += 1
    write_metrics(ages)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
