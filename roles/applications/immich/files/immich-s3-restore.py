#!/usr/bin/env python3
"""Rebuild Immich's files from its S3 Deep Archive copy (2026-12-31).

Managed by ansible (roles/applications/immich). The disaster path for when
Immich's own disks are gone: the off-site copy made by immich-s3-archive
(every original under originals/<upload|library>/..., plus Immich's nightly
database dumps under db/) is restored back into the photo pool, then the
database dump is loaded (docs/disaster-recovery.md, "Immich from S3").

Deep Archive objects must be restored (thawed) before they can be read:
Bulk takes up to ~48 hours and costs ~$0.0025/GB; downloading costs
~$0.09/GB. Every step can be stopped and re-run; nothing is ever deleted,
in S3 or locally.

Needs credentials that can read the bucket: the uploader key can't, on
purpose. Use the owner's SSO admin role or the terraform_admin key from
Vault, in the usual AWS environment variables or profile.

    immich-s3-restore plan                     what's there: counts, sizes, newest DB dump
    immich-s3-restore request [--limit N]      ask S3 to thaw everything not yet thawed
    immich-s3-restore status                   thawed / thawing / not requested
    immich-s3-restore download --dest DIR      fetch every thawed object not yet in DIR
                                               (originals -> DIR/upload|library/...,
                                                newest DB dump -> DIR/backups/)
    --keys FILE    limit any step to the keys listed in FILE (one per line),
                   e.g. to test with a handful of photos
"""
import argparse
import os
import sys

import boto3
from botocore.exceptions import ClientError

BUCKET = "prod-levantine-immich-archive"
REGION = "us-west-2"
RESTORE_DAYS = 14  # how long a thawed copy stays readable


def s3():
    return boto3.client("s3", region_name=REGION)


def objects(client, only=None):
    """Current objects (key, size, storage class); the newest DB dump only."""
    out, dumps = [], []
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=BUCKET):
        for o in page.get("Contents", []):
            item = (o["Key"], o["Size"], o.get("StorageClass", "STANDARD"))
            if o["Key"].startswith("db/"):
                dumps.append((o["LastModified"], item))
            elif o["Key"].startswith("originals/"):
                out.append(item)
    if dumps:
        out.append(max(dumps)[1])
    if only is not None:
        out = [o for o in out if o[0] in only]
    return out


def thaw_state(client, key, storage_class):
    """'ready', 'thawing' or 'frozen'."""
    if storage_class not in ("DEEP_ARCHIVE", "GLACIER"):
        return "ready"
    h = client.head_object(Bucket=BUCKET, Key=key)
    r = h.get("Restore")
    if not r:
        return "frozen"
    return "thawing" if 'ongoing-request="true"' in r else "ready"


def gb(n):
    return f"{n / 1e9:.2f} GB"


def local_path(dest, key):
    if key.startswith("db/"):
        return os.path.join(dest, "backups", key[3:])
    return os.path.join(dest, key[len("originals/"):])


def cmd_plan(client, objs, args):
    originals = [o for o in objs if o[0].startswith("originals/")]
    db = [o for o in objs if o[0].startswith("db/")]
    total = sum(o[1] for o in objs)
    print(f"originals: {len(originals)} files, {gb(sum(o[1] for o in originals))}")
    print(f"newest DB dump: {db[0][0] if db else 'NONE'} ({gb(db[0][1]) if db else '-'})")
    print(f"total to restore: {gb(total)}; Bulk thaw ~${total / 1e9 * 0.0025:.2f} "
          f"+ requests ~${len(objs) / 1000 * 0.025:.2f}, download ~${total / 1e9 * 0.09:.2f}")


def cmd_request(client, objs, args):
    asked = already = 0
    for key, size, sc in objs:
        if args.limit and asked >= args.limit:
            break
        if sc not in ("DEEP_ARCHIVE", "GLACIER"):
            continue
        try:
            client.restore_object(Bucket=BUCKET, Key=key, RestoreRequest={
                "Days": RESTORE_DAYS, "GlacierJobParameters": {"Tier": args.tier}})
            asked += 1
        except ClientError as e:
            if e.response["Error"]["Code"] == "RestoreAlreadyInProgress":
                already += 1
            else:
                raise
    print(f"thaw requested for {asked} object(s) ({args.tier}); {already} already in progress")


def cmd_status(client, objs, args):
    counts = {"ready": 0, "thawing": 0, "frozen": 0}
    for key, size, sc in objs:
        counts[thaw_state(client, key, sc)] += 1
    print(", ".join(f"{k}: {v}" for k, v in counts.items()))


def cmd_download(client, objs, args):
    got = skipped = waiting = 0
    for key, size, sc in objs:
        path = local_path(args.dest, key)
        if os.path.exists(path) and os.path.getsize(path) == size:
            skipped += 1
            continue
        if thaw_state(client, key, sc) != "ready":
            waiting += 1
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".part"
        client.download_file(BUCKET, key, tmp)
        os.replace(tmp, path)
        got += 1
    print(f"downloaded {got}, already there {skipped}, still thawing/not requested {waiting}")
    if waiting:
        print("Re-run once `status` shows them ready.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["plan", "request", "status", "download"])
    ap.add_argument("--keys", help="file listing the keys to limit this step to")
    ap.add_argument("--limit", type=int, default=0, help="request: at most N thaws this run")
    ap.add_argument("--tier", default="Bulk", choices=["Bulk", "Standard"],
                    help="request: Bulk (~48h, cheapest) or Standard (~12h)")
    ap.add_argument("--dest", help="download: the photo pool root, e.g. /mnt/photos")
    args = ap.parse_args()
    if args.step == "download" and not args.dest:
        ap.error("download needs --dest")
    only = None
    if args.keys:
        with open(args.keys) as f:
            only = {line.strip() for line in f if line.strip()}
    client = s3()
    objs = objects(client, only)
    if not objs:
        sys.exit("nothing found in the bucket (or none of --keys)")
    {"plan": cmd_plan, "request": cmd_request, "status": cmd_status, "download": cmd_download}[args.step](client, objs, args)


if __name__ == "__main__":
    main()
