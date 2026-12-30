#!/usr/bin/env python3
"""Frigate exports -> S3 Glacier Deep Archive, shortly after each export.

Managed by ansible (roles/applications/frigate). Runs every 15 minutes
(frigate-s3-archive.timer).

Frigate's media disk is being run until it fails, and the cold array copies
exports only once a night (frigate-export-sync), so a fresh export used to
exist on that disk alone for hours. This uploads every finished export in
/media/frigate/exports that isn't in the local manifest yet to
s3://prod-levantine-frigate-archive/exports/<name>, storage class
DEEP_ARCHIVE (~$0.001/GB/month). Same pattern as Immich's archive
(roles/applications/immich/files/immich-s3-archive.py):

  * Files still being written (Frigate's *.part, or changed in the last
    SETTLE_S seconds) wait for the next run.
  * Append-only: deleting an export in Frigate deletes nothing in S3.
  * The key is the upload-only Vault static role frigate_archive, fetched at
    each run through the frigate-archive AppRole
    (/etc/frigate-archive-approle.env).
  * The manifest (sqlite) avoids listing the bucket each run; if it's lost
    (VM rebuilt) it's rebuilt from one bucket listing instead of re-uploading.

    frigate-s3-archive            normal run
    frigate-s3-archive --dry-run  show what would upload
"""

import argparse
import fcntl
import json
import os
import sqlite3
import ssl
import sys
import time
import urllib.request

import boto3
from boto3.s3.transfer import TransferConfig

EXPORTS = "/media/frigate/exports"
BUCKET = "prod-levantine-frigate-archive"
REGION = "us-west-2"
PREFIX = "exports/"
MANIFEST = "/var/lib/frigate-archive/manifest.db"
APPROLE_ENV = "/etc/frigate-archive-approle.env"
TEXTFILE = "/var/lib/node_exporter/textfile/frigate_archive.prom"
SETTLE_S = 300  # an export still growing isn't finished


def log(msg):
    print(msg, flush=True)


def env_file(path):
    out = {}
    with open(path) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                out[k] = v
    return out


def aws_creds():
    e = env_file(APPROLE_ENV)
    ctx = ssl.create_default_context()

    def call(path, data=None, token=None):
        req = urllib.request.Request(e["VAULT_ADDR"] + path,
                                     data=json.dumps(data).encode() if data else None,
                                     headers={"X-Vault-Token": token} if token else {})
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            return json.load(r)

    token = call("/v1/auth/approle/login",
                 {"role_id": e["VAULT_ROLE_ID"], "secret_id": e["VAULT_SECRET_ID"]})["auth"]["client_token"]
    d = call("/v1/aws/static-creds/frigate_archive", token=token)["data"]
    return d["access_key"], d["secret_key"]


def open_manifest():
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    db = sqlite3.connect(MANIFEST)
    db.execute("CREATE TABLE IF NOT EXISTS up (key TEXT PRIMARY KEY, size INTEGER, mtime REAL, at REAL)")
    return db


def local_files():
    """(key, path, size, mtime) for every export that should be in S3."""
    out = []
    if not os.path.isdir(EXPORTS):
        return out
    for root, _dirs, files in os.walk(EXPORTS):
        for f in files:
            if f.startswith(".") or f.endswith(".part"):
                continue
            p = os.path.join(root, f)
            try:
                st = os.stat(p)
            except OSError:
                continue
            out.append((PREFIX + os.path.relpath(p, EXPORTS), p, st.st_size, st.st_mtime))
    return out


def write_metrics(ok, backlog_files, backlog_bytes, uploaded, objects):
    try:
        prev = 0
        if os.path.exists(TEXTFILE):
            for line in open(TEXTFILE):
                if line.startswith("frigate_archive_last_success_timestamp "):
                    prev = int(float(line.split()[1]))
        tmp = TEXTFILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("# HELP frigate_archive_last_success_timestamp Last run that left nothing behind\n"
                    f"frigate_archive_last_success_timestamp {int(time.time()) if ok and backlog_files == 0 else prev}\n"
                    f"frigate_archive_last_run_timestamp {int(time.time())}\n"
                    f"frigate_archive_backlog_files {backlog_files}\n"
                    f"frigate_archive_backlog_bytes {backlog_bytes}\n"
                    f"frigate_archive_uploaded_last_run {uploaded}\n"
                    f"frigate_archive_objects {objects}\n")
        os.replace(tmp, TEXTFILE)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    lock = open("/run/frigate-s3-archive.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another run is in progress")
        return 0

    db = open_manifest()
    known = {k: (s, m) for k, s, m in db.execute("SELECT key, size, mtime FROM up")}
    s3 = None

    def client():
        nonlocal s3
        if s3 is None:
            ak, sk = aws_creds()
            s3 = boto3.client("s3", region_name=REGION, aws_access_key_id=ak, aws_secret_access_key=sk)
        return s3

    files = local_files()
    if not known and files and not a.dry_run:
        # Manifest missing (rebuilt VM?): learn what's already in the bucket.
        listed = {}
        for page in client().get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=PREFIX):
            for o in page.get("Contents", []):
                listed[o["Key"]] = o["Size"]
        for k, p, s, m in files:
            if listed.get(k) == s:
                db.execute("INSERT OR REPLACE INTO up VALUES (?,?,?,?)", (k, s, m, time.time()))
                known[k] = (s, m)
        db.commit()
        if known:
            log(f"manifest rebuilt from the bucket: {len(known)} files already archived")

    now = time.time()
    todo = [(k, p, s, m) for k, p, s, m in files
            if known.get(k, (None, None))[0] != s and now - m > SETTLE_S]
    log(f"{len(files)} exports, {len(todo)} to upload ({sum(t[2] for t in todo) / 1e6:.1f} MB)")
    uploaded, ok = 0, True
    cfg = TransferConfig(multipart_threshold=64 * 1024 * 1024, multipart_chunksize=64 * 1024 * 1024)
    for k, p, s, m in todo:
        if a.dry_run:
            log(f"would upload {k} ({s / 1e6:.1f} MB)")
            continue
        try:
            client().upload_file(p, BUCKET, k, Config=cfg,
                                 ExtraArgs={"StorageClass": "DEEP_ARCHIVE"})
        except Exception as e:  # noqa: BLE001 -- keep going, retry next run
            log(f"upload failed: {k}: {e}")
            ok = False
            continue
        db.execute("INSERT OR REPLACE INTO up VALUES (?,?,?,?)", (k, s, m, time.time()))
        db.commit()
        uploaded += 1
    if a.dry_run:
        log(f"dry run: {len(todo)} would upload")
        return 0
    left = [t for t in todo if db.execute("SELECT 1 FROM up WHERE key=? AND size=?", (t[0], t[2])).fetchone() is None]
    # Exports younger than SETTLE_S aren't counted as backlog yet.
    write_metrics(ok, len(left), sum(t[2] for t in left), uploaded,
                  db.execute("SELECT COUNT(*) FROM up").fetchone()[0])
    log(f"uploaded {uploaded}, {len(left)} left")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
