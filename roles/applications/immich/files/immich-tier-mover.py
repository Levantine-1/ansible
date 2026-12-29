#!/usr/bin/env python3
"""Immich tier mover: hot (flash) -> warm (HDD) -> cold (the array).

Managed by ansible (roles/applications/immich). Runs nightly at 04:00
(immich-tier-mover.timer), inside the cold array's once-a-day window.

Immich's pool /mnt/photos is mergerfs over, in order: two SSD branches (hot,
where every upload lands), the WD Black 1 TB HDD (/mnt/warm, no-create) and
the cold array's NFS share (/mnt/photos-cold, no-create). Two stages, both by
fullness: when a tier passes HIGH full, its OLDEST originals (upload/ and
library/ only, by mtime) move to the next tier until it's under LOW.
  1. hot -> warm
  2. warm -> cold   (only while the array is mounted and not quarantined)
Paths stay identical, so Immich keeps finding every file through the pool;
warm originals open at HDD speed, cold ones after an array disk spin-up.

Never moved: thumbs/, encoded-video/, profile/, backups/ (browsing, previews
and transcoded video never touch the array), directories (lookups resolve on
flash), and any original not yet safely in the S3 Deep Archive copy
(immich-s3-archive's manifest) -- nothing may exist only on the cold array.

Each move: copy to <dst>.part while hashing, fsync, rename, re-read and
compare the hash, copy the timestamps, then delete the flash copy.

Always ends by writing the done-marker the array host waits for.

    immich-tier-mover            normal run
    immich-tier-mover --dry-run  report what would move
    immich-tier-mover --high 0.5 --low 0.4   (testing)
"""

import argparse
import datetime
import hashlib
import os
import sqlite3
import sys
import time

FLASH = ["/mnt/disk1", "/mnt/disk2"]
WARM = "/mnt/warm"
COLD = "/mnt/photos-cold"
FLAG = "/etc/cold-array-quarantined"
AREAS = ("upload", "library")
MANIFEST = "/var/lib/immich-archive/manifest.db"
TEXTFILE = "/var/lib/node_exporter/textfile/immich_tier.prom"
CHUNK = 1024 * 1024


def log(msg):
    print(msg, flush=True)


def usage(branches=FLASH):
    used = total = 0
    for b in branches:
        st = os.statvfs(b)
        total += st.f_blocks * st.f_frsize
        used += (st.f_blocks - st.f_bfree) * st.f_frsize
    return used, total


def archived_keys():
    """Originals already in S3 (relative paths). Empty set if no manifest yet."""
    if not os.path.exists(MANIFEST):
        return set()
    db = sqlite3.connect(f"file:{MANIFEST}?mode=ro", uri=True)
    try:
        return {k[len("originals/"):] for (k,) in db.execute("SELECT key FROM up WHERE key LIKE 'originals/%'")}
    finally:
        db.close()


def candidates(branches=FLASH):
    out = []
    for b in branches:
        for area in AREAS:
            top = os.path.join(b, area)
            for root, dirs, files in os.walk(top):
                for f in files:
                    if f.startswith(".") or f.endswith(".part"):
                        continue
                    p = os.path.join(root, f)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    out.append((st.st_mtime, b, os.path.relpath(p, b), st.st_size))
    out.sort()
    return out


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def move(branch, rel, target):
    src = os.path.join(branch, rel)
    dst = os.path.join(target, rel)
    tmp = dst + ".part"
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    h = hashlib.sha256()
    with open(src, "rb") as fi, open(tmp, "wb") as fo:
        for chunk in iter(lambda: fi.read(CHUNK), b""):
            h.update(chunk)
            fo.write(chunk)
        fo.flush()
        os.fsync(fo.fileno())
    os.replace(tmp, dst)
    if os.path.getsize(dst) != os.path.getsize(src) or sha256_of(dst) != h.hexdigest():
        os.remove(dst)
        raise RuntimeError(f"verify failed for {rel}")
    st = os.stat(src)
    os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
    os.remove(src)


def write_metrics(ratio, files, nbytes, ok):
    try:
        wu, wt = usage([WARM]) if os.path.ismount(WARM) else (0, 1)
        tmp = TEXTFILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("# HELP immich_flash_used_ratio Fraction of Immich's flash branches in use\n"
                    f"immich_flash_used_ratio {ratio:.4f}\n"
                    f"immich_warm_used_ratio {wu / wt:.4f}\n"
                    f"immich_tier_last_run_timestamp {int(time.time())}\n"
                    f"immich_tier_last_run_ok {1 if ok else 0}\n"
                    f"immich_tier_moved_files {files}\n"
                    f"immich_tier_moved_bytes {nbytes}\n")
        os.replace(tmp, TEXTFILE)
    except OSError:
        pass


def stage(name, sources, target, high, low, dry, safe=None):
    """Move the oldest originals from `sources` to `target` until `sources`
    are under `low` full (only if they're over `high`). Returns (files,
    bytes, ok)."""
    used, total = usage(sources)
    log(f"{name}: {used / 1e9:.1f} of {total / 1e9:.1f} GB ({used / total:.0%}); "
        f"moves above {high:.0%} down to {low:.0%}")
    moved = moved_bytes = 0
    ok = True
    if used / total <= high:
        return 0, 0, True
    target_free = os.statvfs(target)
    room = target_free.f_bavail * target_free.f_frsize
    for mtime, branch, rel, size in candidates(sources):
        if used <= low * total:
            break
        if safe is not None and rel not in safe:
            continue  # not in S3 yet: stays where it is until it is
        if size > room - 20e9:
            log(f"{name}: {target} is nearly full; stopping")
            ok = False
            break
        if dry:
            log(f"would move {rel} ({size / 1e6:.1f} MB, {datetime.date.fromtimestamp(mtime)})")
        else:
            try:
                move(branch, rel, target)
            except Exception as e:  # keep going; the file stays where it was
                log(f"move failed: {rel}: {e}")
                ok = False
                continue
        moved += 1
        moved_bytes += size
        used -= size
        room -= size
    log(f"{name}: {'would move' if dry else 'moved'} {moved} files, {moved_bytes / 1e9:.2f} GB")
    return moved, moved_bytes, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--high", type=float, default=0.80)
    ap.add_argument("--low", type=float, default=0.70)
    a = ap.parse_args()

    files = nbytes = 0
    ok = True

    # 1. hot -> warm. Only originals already safe in S3 leave flash.
    if os.path.ismount(WARM):
        f, b_, o = stage("hot->warm", FLASH, WARM, a.high, a.low, a.dry_run, safe=archived_keys())
        files, nbytes, ok = files + f, nbytes + b_, ok and o
    else:
        log(f"{WARM} is not mounted: hot->warm skipped")
        ok = False

    # 2. warm -> cold, while the array is in service.
    if os.path.exists(FLAG):
        log("cold array quarantined: warm->cold skipped")
    elif not os.path.ismount(COLD):
        log(f"{COLD} is not mounted: warm->cold skipped")
    elif os.path.ismount(WARM):
        f, b_, o = stage("warm->cold", [WARM], COLD, a.high, a.low, a.dry_run)
        files, nbytes, ok = files + f, nbytes + b_, ok and o
        if not a.dry_run:
            # The array host waits for this marker before its nightly sync.
            with open(os.path.join(COLD, ".mover-done"), "w") as fh:
                fh.write(datetime.date.today().isoformat())

    if not a.dry_run:
        u, t = usage()
        write_metrics(u / t, files, nbytes, ok)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
