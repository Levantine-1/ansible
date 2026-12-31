#!/usr/bin/env python3
"""Nightly backups of the app state nothing else backs up (2026-12-31):
Zammad's tickets, Home Assistant's settings, Semaphore and Grafana.
Managed by ansible (roles/applications/app_backup). Runs on `service`
(app-backup.timer) as automation.

Same pattern as backup_authentik.py: each app's data is streamed, piped
straight into `ansible-vault encrypt` with the backup passphrase
(/etc/backup-passphrase, also in 1Password) and uploaded with the write-only
config_backup key to ONE fixed key per app in the private, versioned bucket
prod-levantine-config-backups. The bucket keeps the current copy plus 30
days of older versions, then deletes them, so the backups never grow.
Nothing is written to disk in plaintext except a short-lived SQLite
snapshot in a root-only temp directory.

Restore (docs/disaster-recovery.md): download with admin credentials,
`ansible-vault decrypt --vault-password-file <passphrase> --output out <file>`,
then per app:
  zammad         pg_restore -U zammad -d zammad_production --clean --if-exists
                 (inside zammad-zammad-postgresql-1, Zammad's other containers stopped)
  homeassistant  tar -xzf into /opt/homeassistant on dockerhost1, HA stopped
  semaphore      tar -xzf into the semaphore_semaphore-data volume, Semaphore stopped
  grafana        tar -xzf into the monitoring_grafana-data volume, Grafana stopped

    app_backup                 every app
    app_backup zammad grafana  just those
"""
import os
import subprocess
import sys
import time

import requests

VAULT_ADDR = os.environ["VAULT_ADDR"]
ROLE_ID = os.environ["VAULT_ROLE_ID"]
SECRET_ID = os.environ["VAULT_SECRET_ID"]

BUCKET = "prod-levantine-config-backups"
PASSPHRASE_FILE = "/etc/backup-passphrase"
SSH_KEY = "/home/automation/.ssh/automation.pem"
METRIC_DIR = "/var/lib/node_exporter/textfile"


def sqlite_tar(db, extra=(), base=None):
    """Shell (run as root) printing a .tar.gz of a consistent snapshot of the
    SQLite file `db` (SQLite's online backup, safe while the app runs) plus
    `extra` files from the same directory."""
    base = base or os.path.dirname(db)
    name = os.path.basename(db)
    extras = " ".join(f"'{e}'" for e in extra)
    return (
        "set -e; d=$(mktemp -d); trap 'rm -rf \"$d\"' EXIT; "
        f"python3 -c 'import sqlite3,sys; s=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\", uri=True); "
        f"t=sqlite3.connect(sys.argv[2]); s.backup(t); t.close()' '{db}' \"$d/{name}\"; "
        f"cd '{base}'; for f in {extras}; do [ -e \"$f\" ] && cp -a \"$f\" \"$d/\"; done; "
        "tar -C \"$d\" -czf - ."
    )


# name: (where, command, s3 key, minimum bytes). where = "local" or a host.
JOBS = {
    "zammad": ("local",
               "docker exec zammad-zammad-postgresql-1 pg_dump -U zammad -Fc zammad_production",
               "zammad/zammad.pgdump.vault", 500_000),
    "homeassistant": ("dockerhost1.internal.levantine.io",
                      # Settings, integrations (the Midea pairing), users and
                      # the YAML. Not the history database: HA purges it at 30
                      # days anyway and it is the bulk of the disk.
                      "tar -C /opt/homeassistant -czf - --exclude='config/home-assistant_v2.db*' "
                      "--exclude='config/*.log*' --exclude='config/backups' config",
                      "homeassistant/config.tar.gz.vault", 50_000),
    "semaphore": ("local",
                  sqlite_tar("/var/lib/docker/volumes/semaphore_semaphore-data/_data/semaphore.sqlite",
                             extra=("config.json",)),
                  "semaphore/semaphore.tar.gz.vault", 10_000),
    "grafana": ("local",
                sqlite_tar("/var/lib/docker/volumes/monitoring_grafana-data/_data/grafana.db"),
                "grafana/grafana.tar.gz.vault", 10_000),
}


def vault_login():
    r = requests.post(f"{VAULT_ADDR}/v1/auth/approle/login",
                      json={"role_id": ROLE_ID, "secret_id": SECRET_ID}, timeout=10)
    r.raise_for_status()
    return r.json()["auth"]["client_token"]


def aws_env():
    token = vault_login()
    r = requests.get(f"{VAULT_ADDR}/v1/aws/static-creds/config_backup",
                     headers={"X-Vault-Token": token}, timeout=10)
    r.raise_for_status()
    c = r.json()["data"]
    return dict(os.environ, AWS_ACCESS_KEY_ID=c["access_key"],
                AWS_SECRET_ACCESS_KEY=c["secret_key"], AWS_DEFAULT_REGION="us-west-2")


def dump(where, command):
    if where == "local":
        argv = ["sudo", "bash", "-c", command]
    else:
        argv = ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", f"automation@{where}",
                "sudo bash -c " + "'" + command.replace("'", "'\\''") + "'"]
    return subprocess.run(argv, capture_output=True, check=True, timeout=1800).stdout


def write_metric(name, size):
    path = os.path.join(METRIC_DIR, f"app_backup_{name}.prom")
    # Rewritten in place: the textfile directory is root's, and the playbook
    # pre-creates this file for automation.
    with open(path, "w") as f:
        f.write("# HELP app_backup_last_success_timestamp Last successful nightly backup to S3.\n"
                "# TYPE app_backup_last_success_timestamp gauge\n"
                f'app_backup_last_success_timestamp{{app="{name}"}} {int(time.time())}\n'
                "# HELP app_backup_bytes Size of the last backup before encryption.\n"
                "# TYPE app_backup_bytes gauge\n"
                f'app_backup_bytes{{app="{name}"}} {size}\n')


def main(names):
    env = aws_env()
    failed = []
    for name in names:
        where, command, key, minimum = JOBS[name]
        try:
            data = dump(where, command)
            if len(data) < minimum:
                raise RuntimeError(f"only {len(data)} bytes (expected at least {minimum})")
            enc = subprocess.run(["ansible-vault", "encrypt", "--vault-password-file", PASSPHRASE_FILE,
                                  "--output", "-", "-"], input=data, capture_output=True, check=True).stdout
            subprocess.run(["aws", "s3", "cp", "-", f"s3://{BUCKET}/{key}", "--only-show-errors"],
                           input=enc, env=env, check=True)
            write_metric(name, len(data))
            print(f"{name}: uploaded {len(data)} bytes ({len(enc)} encrypted) to s3://{BUCKET}/{key}", flush=True)
        except (subprocess.CalledProcessError, RuntimeError, OSError) as e:
            err = getattr(e, "stderr", b"") or b""
            print(f"{name}: FAILED: {e} {err[-300:]!r}", file=sys.stderr, flush=True)
            failed.append(name)
    if failed:
        sys.exit(f"failed: {', '.join(failed)}")


if __name__ == "__main__":
    wanted = sys.argv[1:] or list(JOBS)
    unknown = [n for n in wanted if n not in JOBS]
    if unknown:
        sys.exit(f"unknown app(s): {unknown}; known: {list(JOBS)}")
    main(wanted)
