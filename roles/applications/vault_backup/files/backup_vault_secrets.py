#!/usr/bin/env python3
"""Dump every secret in Vault's kv/ mount and take a Raft snapshot, encrypt
both, and upload them to the private config-backups S3 bucket.

Until 2026-12-17 this committed the encrypted dump into the ansible repo --
which is public, and the ansible-vault password was 8 characters. It now
uses a 64-character passphrase (/etc/backup-passphrase, also in 1Password)
and a private, versioned bucket the uploader can't read or delete from.

Vault's own storage is local `file` backend on a single VM with no
snapshot/replication -- losing that VM loses every secret in the fleet
permanently (DB passwords, AWS keys, GitHub PATs), not just "needs
re-unsealing". This is that VM's safety net.

The dump is piped straight into `ansible-vault encrypt` via stdin -- it
never touches disk in plaintext. Restoring: download the object with admin credentials, then
`restore_vault_secrets.py <file>` with ANSIBLE_VAULT_PASSWORD_FILE pointing
at the backup passphrase.
"""
import json
import os
import subprocess
import sys
import datetime
import requests

VAULT_ADDR = os.environ["VAULT_ADDR"]
ROLE_ID = os.environ["VAULT_ROLE_ID"]
SECRET_ID = os.environ["VAULT_SECRET_ID"]
KV_MOUNT = "kv"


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


def vault_list(token, path):
    r = requests.request(
        "LIST", f"{VAULT_ADDR}/v1/{KV_MOUNT}/metadata/{path}",
        headers={"X-Vault-Token": token}, timeout=10,
    )
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return r.json()["data"]["keys"]


def vault_read(token, path):
    r = requests.get(
        f"{VAULT_ADDR}/v1/{KV_MOUNT}/data/{path}",
        headers={"X-Vault-Token": token}, timeout=10,
    )
    r.raise_for_status()
    return r.json()["data"]["data"]


def walk(token, path=""):
    """Recursively walk every KV path, returning {full_path: secret_dict}."""
    secrets = {}
    for key in vault_list(token, path):
        full_path = f"{path}{key}"
        if key.endswith("/"):
            secrets.update(walk(token, full_path))
        else:
            secrets[full_path] = vault_read(token, full_path)
    return secrets


def main():
    token = vault_login()
    print("walking kv/ ...", file=sys.stderr)
    secrets = walk(token)
    print(f"found {len(secrets)} secret paths", file=sys.stderr)

    dump = json.dumps(
        {
            "exported_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kv_mount": KV_MOUNT,
            "secrets": secrets,
        },
        indent=2,
        sort_keys=True,
    )
    encrypt_and_upload(token, dump.encode(), "vault/kv-secrets.json.vault")

    # Full Raft snapshot as well (integrated storage, since 2026-12-18):
    # unlike the KV dump it also covers policies, auth methods and every
    # other engine. Restore with `vault operator raft snapshot restore`
    # plus the unseal keys (1Password, Homelab vault).
    r = requests.get(f"{VAULT_ADDR}/v1/sys/storage/raft/snapshot",
                     headers={"X-Vault-Token": token}, timeout=120)
    r.raise_for_status()
    encrypt_and_upload(token, r.content, "vault/raft.snap.vault")


if __name__ == "__main__":
    main()
