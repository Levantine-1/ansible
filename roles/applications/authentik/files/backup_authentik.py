#!/usr/bin/env python3
"""Back up Authentik's database (every account, passkey, group and setting)
to the private, versioned config-backups bucket. Runs daily on `service`
(authentik-backup.timer, roles/applications/authentik/install.yml).

The dump (pg_dump custom format) is streamed over SSH from dockerhost2,
piped straight into `ansible-vault encrypt` with the backup passphrase
(/etc/backup-passphrase, also in 1Password) and uploaded with the
write-only config_backup key -- same as the Vault and OPNsense backups. It
never touches disk in plaintext. The bucket is versioned, so one fixed key
keeps every day's copy.

Restore (docs/sso.md): download with admin credentials,
`ansible-vault decrypt --vault-password-file <passphrase> --output dump`,
then on dockerhost2, with Authentik's server and worker stopped:
`docker exec -i authentik-postgresql-1 pg_restore -U authentik -d authentik
--clean --if-exists < dump`. The secret key (Vault kv/authentik/app) must be
the same one, or sessions and stored secrets won't decrypt.
"""
import os
import subprocess
import sys
import time

import requests

VAULT_ADDR = os.environ["VAULT_ADDR"]
ROLE_ID = os.environ["VAULT_ROLE_ID"]
SECRET_ID = os.environ["VAULT_SECRET_ID"]

BACKUP_BUCKET = "prod-levantine-config-backups"
S3_KEY = "authentik/authentik.pgdump.vault"
PASSPHRASE_FILE = "/etc/backup-passphrase"
DOCKER_HOST = "dockerhost2.internal.levantine.io"
SSH_KEY = "/home/automation/.ssh/automation.pem"
# A real dump is several hundred KB; anything tiny means pg_dump failed.
MIN_DUMP_BYTES = 50_000
# For AuthentikBackupStale (monitoring alert_rules.yml). Pre-created by the
# playbook, owned by automation (the textfile directory itself is root's).
METRIC_FILE = "/var/lib/node_exporter/textfile/authentik_backup.prom"


def vault_login():
    r = requests.post(f"{VAULT_ADDR}/v1/auth/approle/login",
                      json={"role_id": ROLE_ID, "secret_id": SECRET_ID}, timeout=10)
    r.raise_for_status()
    return r.json()["auth"]["client_token"]


def vault_read_raw(token, path):
    r = requests.get(f"{VAULT_ADDR}/v1/{path}", headers={"X-Vault-Token": token}, timeout=10)
    r.raise_for_status()
    return r.json()["data"]


def main():
    dump = subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", f"automation@{DOCKER_HOST}",
         "sudo docker exec authentik-postgresql-1 pg_dump -U authentik -Fc authentik"],
        capture_output=True, check=True, timeout=600,
    ).stdout
    if len(dump) < MIN_DUMP_BYTES:
        sys.exit(f"dump is only {len(dump)} bytes; refusing to upload")

    enc = subprocess.run(
        ["ansible-vault", "encrypt", "--vault-password-file", PASSPHRASE_FILE,
         "--output", "-", "-"],
        input=dump, capture_output=True, check=True,
    ).stdout

    token = vault_login()
    creds = vault_read_raw(token, "aws/static-creds/config_backup")
    env = dict(os.environ, AWS_ACCESS_KEY_ID=creds["access_key"],
               AWS_SECRET_ACCESS_KEY=creds["secret_key"], AWS_DEFAULT_REGION="us-west-2")
    subprocess.run(["aws", "s3", "cp", "-", f"s3://{BACKUP_BUCKET}/{S3_KEY}", "--only-show-errors"],
                   input=enc, env=env, check=True)
    print(f"uploaded {len(enc)} encrypted bytes ({len(dump)} dump bytes) "
          f"to s3://{BACKUP_BUCKET}/{S3_KEY}")

    with open(METRIC_FILE, "w") as f:
        f.write("# HELP authentik_backup_last_success_timestamp Last successful Authentik DB backup to S3.\n"
                "# TYPE authentik_backup_last_success_timestamp gauge\n"
                f"authentik_backup_last_success_timestamp {int(time.time())}\n"
                "# HELP authentik_backup_bytes Size of the last Authentik DB dump.\n"
                "# TYPE authentik_backup_bytes gauge\n"
                f"authentik_backup_bytes {len(dump)}\n")


if __name__ == "__main__":
    main()
