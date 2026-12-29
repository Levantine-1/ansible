#!/usr/bin/env python3
"""Immich -> S3 Glacier Deep Archive, shortly after every upload.

Managed by ansible (roles/applications/immich). Runs every 15 minutes
(immich-s3-archive.timer).

Uploads every original photo/video in upload/ and library/ that isn't in the
local manifest yet, plus Immich's newest nightly database dump from
backups/ (albums, faces, metadata: without it the originals can't be
restored AS an Immich library), to s3://prod-levantine-immich-archive with
storage class DEEP_ARCHIVE (~$0.001/GB/month).

  * Reads the flash and warm branches directly every run, never the mergerfs
    pool, so it never wakes the cold array. Files can reach the array before
    S3 only by spilling over during a huge upload; `--include-cold` (its own
    timer, inside the array's nightly window) reads the array too and
    catches those up.
  * Files still in upload/ wait a day: with Immich's storage template on,
    Immich moves each upload to library/<user>/<date>/... (a new path, so a
    new S3 name) once its metadata is read, which can lag hours behind a
    bulk import. Archiving it under both names would store it twice.
  * One object per file, no compression: photos and videos are already
    compressed, and single files restore individually.
  * Append-only: deleting a photo in Immich deletes nothing in S3.
  * The key is the upload-only Vault static role immich_archive, fetched at
    each run through the immich-archive AppRole (/etc/immich-archive-approle.env).
  * The manifest (sqlite) avoids listing the bucket each run. If it's lost
    (VM rebuilt), it's rebuilt from one bucket listing instead of re-uploading.

    immich-s3-archive            normal run
    immich-s3-archive --dry-run  show what would upload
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

FLASH = ["/mnt/disk1", "/mnt/disk2"]
WARM = "/mnt/warm"
COLD = "/mnt/photos-cold"
QUARANTINE_FLAG = "/etc/cold-array-quarantined"
AREAS = ("upload", "library")
BUCKET = "prod-levantine-immich-archive"
REGION = "us-west-2"
MANIFEST = "/var/lib/immich-archive/manifest.db"
APPROLE_ENV = "/etc/immich-archive-approle.env"
TEXTFILE = "/var/lib/node_exporter/textfile/immich_archive.prom"
SETTLE_S = 120          # skip files changed in the last 2 min (still uploading)
UPLOAD_SETTLE_S = 86400  # upload/ files wait a day (Immich moves them to library/)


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
    d = call("/v1/aws/static-creds/immich_archive", token=token)["data"]
    return d["access_key"], d["secret_key"]


def open_manifest():
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    db = sqlite3.connect(MANIFEST)
    db.execute("CREATE TABLE IF NOT EXISTS up (key TEXT PRIMARY KEY, size INTEGER, mtime REAL, at REAL)")
    return db


def local_files(include_cold=False):
    """(key, path, size, mtime) for everything that should be in S3."""
    out = []
    branches = FLASH + ([WARM] if os.path.ismount(WARM) else [])
    if include_cold and os.path.ismount(COLD) and not os.path.exists(QUARANTINE_FLAG):
        branches.append(COLD)
    seen = set()
    for b in branches:
        for area in AREAS:
            for root, dirs, files in os.walk(os.path.join(b, area)):
                for f in files:
                    if f.startswith(".") or f.endswith(".part"):
                        continue
                    p = os.path.join(root, f)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    key = "originals/" + os.path.relpath(p, b)
                    if key not in seen:
                        seen.add(key)
                        out.append((key, p, st.st_size, st.st_mtime))
    dumps = []
    for b in FLASH:
        d = os.path.join(b, "backups")
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".sql.gz"):
                    p = os.path.join(d, f)
                    st = os.stat(p)
                    dumps.append((st.st_mtime, "db/" + f, p, st.st_size))
    if dumps:
        m, k, p, s = max(dumps)
        out.append((k, p, s, m))
    return out


def write_metrics(ok, backlog_files, backlog_bytes, uploaded, objects):
    try:
        prev = 0
        if os.path.exists(TEXTFILE):
            for line in open(TEXTFILE):
                if line.startswith("immich_archive_last_success_timestamp "):
                    prev = int(float(line.split()[1]))
        tmp = TEXTFILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("# HELP immich_archive_last_success_timestamp Last run that left nothing behind\n"
                    f"immich_archive_last_success_timestamp {int(time.time()) if ok and backlog_files == 0 else prev}\n"
                    f"immich_archive_last_run_timestamp {int(time.time())}\n"
                    f"immich_archive_backlog_files {backlog_files}\n"
                    f"immich_archive_backlog_bytes {backlog_bytes}\n"
                    f"immich_archive_uploaded_last_run {uploaded}\n"
                    f"immich_archive_objects {objects}\n")
        os.replace(tmp, TEXTFILE)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--include-cold", action="store_true",
                    help="also read the cold array (only inside its nightly window)")
    a = ap.parse_args()

    lock = open("/run/immich-s3-archive.lock", "w")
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

    files = local_files(a.include_cold)
    if not known and files and not a.dry_run:
        # Manifest missing (rebuilt VM?): learn what's already in the bucket.
        listed = {}
        for page in client().get_paginator("list_objects_v2").paginate(Bucket=BUCKET):
            for o in page.get("Contents", []):
                listed[o["Key"]] = o["Size"]
        for k, p, s, m in files:
            if listed.get(k) == s:
                db.execute("INSERT OR REPLACE INTO up VALUES (?,?,?,?)", (k, s, m, time.time()))
                known[k] = (s, m)
        db.commit()
        log(f"manifest rebuilt from the bucket: {len(known)} files already archived")

    now = time.time()
    todo = [(k, p, s, m) for k, p, s, m in files
            if known.get(k, (None, None))[0] != s
            and now - m > (UPLOAD_SETTLE_S if k.startswith("originals/upload/") else SETTLE_S)]
    log(f"{len(files)} files, {len(todo)} to upload ({sum(t[2] for t in todo) / 1e6:.1f} MB)")
    uploaded, ok = 0, True
    cfg = TransferConfig(multipart_threshold=64 * 1024 * 1024, multipart_chunksize=64 * 1024 * 1024)
    for k, p, s, m in todo:
        if a.dry_run:
            log(f"would upload {k} ({s / 1e6:.1f} MB)")
            continue
        try:
            client().upload_file(p, BUCKET, k, Config=cfg,
                                 ExtraArgs={"StorageClass": "DEEP_ARCHIVE"})
        except Exception as e:
            log(f"upload failed: {k}: {e}")
            ok = False
            continue
        db.execute("INSERT OR REPLACE INTO up VALUES (?,?,?,?)", (k, s, m, time.time()))
        db.commit()
        uploaded += 1
    left = [t for t in todo if known.get(t[0], (None,))[0] != t[2]] if a.dry_run else \
           [t for t in todo if db.execute("SELECT 1 FROM up WHERE key=? AND size=?", (t[0], t[2])).fetchone() is None]
    if not a.dry_run:
        write_metrics(ok, len(left), sum(t[2] for t in left), uploaded,
                      db.execute("SELECT COUNT(*) FROM up").fetchone()[0])
    log(f"uploaded {uploaded}, {len(left)} left")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
