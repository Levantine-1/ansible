#!/usr/bin/env python3
"""Pull OPNsense's live config.xml, encrypt it, and upload it to the private
config-backups S3 bucket.

Until 2026-12-17 this committed config.xml in plain text into the public
ansible repo (it holds a password hash and a private key).

OPNsense is intentionally excluded from the terraform destroy/rebuild cycle
(it's a firewall appliance, not a disposable cloud-init VM) -- this is its
backup path instead: if it's ever lost, restore by hand from the latest
s3://prod-levantine-config-backups/opnsense/config.xml.vault (decrypt with ansible-vault and /etc/backup-passphrase).

Auth note: OPNsense's API rejects plain HTTP Basic Auth with the admin
username/password (confirmed empirically -- returns 401), so this logs in
through the same session-cookie flow the web UI uses, then calls the
authenticated backup-download API endpoint with that session.
"""
import os
import re
import subprocess
import sys
import datetime
import requests
import urllib3

urllib3.disable_warnings()

VAULT_ADDR = os.environ["VAULT_ADDR"]
ROLE_ID = os.environ["VAULT_ROLE_ID"]
SECRET_ID = os.environ["VAULT_SECRET_ID"]
OPNSENSE_BASE = "https://192.168.1.1"


BACKUP_BUCKET = "prod-levantine-config-backups"
PASSPHRASE_FILE = "/etc/backup-passphrase"


def encrypt_and_upload(token, plaintext, s3_key):
    """ansible-vault encrypt with the long backup passphrase, then upload to
    the private, versioned config-backups bucket with the write-only
    config_backup key. The plaintext only exists in memory and pipes."""
    enc = subprocess.run(
        ["ansible-vault", "encrypt", "--vault-password-file", PASSPHRASE_FILE,
         "--output", "-", "-"],
        input=plaintext, capture_output=True, check=True,
    ).stdout
    # Owned and rotated by Vault (aws/ engine static role) since 2026-12-18.
    creds = vault_read_raw(token, "aws/static-creds/config_backup")
    env = dict(os.environ, AWS_ACCESS_KEY_ID=creds["access_key"],
               AWS_SECRET_ACCESS_KEY=creds["secret_key"], AWS_DEFAULT_REGION="us-west-2")
    subprocess.run(["aws", "s3", "cp", "-", f"s3://{BACKUP_BUCKET}/{s3_key}", "--only-show-errors"],
                   input=enc, env=env, check=True)
    print(f"uploaded {len(enc)} encrypted bytes to s3://{BACKUP_BUCKET}/{s3_key}")


def vault_read_raw(token, path):
    """Read a non-KV path (e.g. aws/static-creds/...): the data is not nested."""
    r = requests.get(f"{VAULT_ADDR}/v1/{path}", headers={"X-Vault-Token": token}, timeout=10)
    r.raise_for_status()
    return r.json()["data"]


def vault_login():
    r = requests.post(
        f"{VAULT_ADDR}/v1/auth/approle/login",
        json={"role_id": ROLE_ID, "secret_id": SECRET_ID},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["auth"]["client_token"]


def vault_read(token, path):
    r = requests.get(
        f"{VAULT_ADDR}/v1/{path}", headers={"X-Vault-Token": token}, timeout=10
    )
    r.raise_for_status()
    return r.json()["data"]["data"]


def opnsense_login(session, username, password):
    r = session.get(OPNSENSE_BASE + "/", timeout=10, verify=False)
    # This OPNsense version randomizes the CSRF hidden field's NAME (not
    # just its value) on every request, so it has to be parsed fresh each
    # time rather than assumed to be "csrf_magic".
    m = re.search(
        r'<input type="hidden" name="([^"]+)" value="([^"]+)" autocomplete="new-password"',
        r.text,
    )
    if not m:
        raise RuntimeError("could not find OPNsense login CSRF field")
    csrf_name, csrf_value = m.group(1), m.group(2)
    r2 = session.post(
        OPNSENSE_BASE + "/",
        data={
            "usernamefld": username,
            "passwordfld": password,
            csrf_name: csrf_value,
            "login": "1",
        },
        timeout=10,
        verify=False,
    )
    if "usernamefld" in r2.text:
        raise RuntimeError("OPNsense login failed")


def main():
    vault_token = vault_login()
    creds = vault_read(vault_token, "kv/data/opnsense/admin")

    session = requests.Session()
    opnsense_login(session, creds["username"], creds["password"])

    r = session.get(
        OPNSENSE_BASE + "/api/core/backup/download/this", timeout=20, verify=False
    )
    r.raise_for_status()
    if r.content[:5] != b"<?xml":
        print("unexpected response, not an XML config export", file=sys.stderr)
        sys.exit(1)

    encrypt_and_upload(vault_token, r.content, "opnsense/config.xml.vault")


if __name__ == "__main__":
    main()
