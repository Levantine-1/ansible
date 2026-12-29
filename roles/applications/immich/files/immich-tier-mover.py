#!/usr/bin/env python3
"""Immich tier mover: keep Immich's flash pool from filling up.

Managed by ansible (roles/applications/immich). Runs nightly at 04:00
(immich-tier-mover.timer), inside the cold array's once-a-day window.

Immich's pool /mnt/photos is mergerfs over two SSD branches plus the cold
array's NFS share (/mnt/photos-cold, no-create: new files always land on
flash). When the flash branches together pass HIGH full, this moves the
OLDEST originals (upload/ and library/ only, by mtime) from flash to the cold
branch until they're under LOW. Paths stay identical, so Immich keeps finding
every file through the pool; old originals just open after a disk spin-up.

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
COLD = "/mnt/photos-cold"
FLAG = "/etc/cold-array-quarantined"
AREAS = ("upload", "library")
MANIFEST = "/var/lib/immich-archive/manifest.db"
TEXTFILE = "/var/lib/node_exporter/textfile/immich_tier.prom"
CHUNK = 1024 * 1024


def log(msg):
    print(msg, flush=True)


def usage():
    used = total = 0
    for b in FLASH:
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


def candidates():
    out = []
    for b in FLASH:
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


def move(branch, rel):
    src = os.path.join(branch, rel)
    dst = os.path.join(COLD, rel)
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
        tmp = TEXTFILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("# HELP immich_flash_used_ratio Fraction of Immich's flash branches in use\n"
                    f"immich_flash_used_ratio {ratio:.4f}\n"
                    f"immich_tier_last_run_timestamp {int(time.time())}\n"
                    f"immich_tier_last_run_ok {1 if ok else 0}\n"
                    f"immich_tier_moved_files {files}\n"
                    f"immich_tier_moved_bytes {nbytes}\n")
        os.replace(tmp, TEXTFILE)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--high", type=float, default=0.80)
    ap.add_argument("--low", type=float, default=0.70)
    a = ap.parse_args()

    if os.path.exists(FLAG):
        log("cold array quarantined: not moving anything")
        return 0
    if not os.path.ismount(COLD):
        log(f"{COLD} is not mounted: not moving anything")
        return 1

    used, total = usage()
    log(f"flash {used / 1e9:.1f} of {total / 1e9:.1f} GB ({used / total:.0%}); move above {a.high:.0%} down to {a.low:.0%}")
    moved = moved_bytes = 0
    ok = True
    if used / total > a.high:
        safe = archived_keys()
        target = a.low * total
        for mtime, branch, rel, size in candidates():
            if used <= target:
                break
            if rel not in safe:
                continue  # not in S3 yet: stays on flash until it is
            if a.dry_run:
                log(f"would move {rel} ({size / 1e6:.1f} MB, {datetime.date.fromtimestamp(mtime)})")
            else:
                try:
                    move(branch, rel)
                except Exception as e:  # keep going; the file stays on flash
                    log(f"move failed: {rel}: {e}")
                    ok = False
                    continue
            moved += 1
            moved_bytes += size
            used -= size
        log(f"{'would move' if a.dry_run else 'moved'} {moved} files, {moved_bytes / 1e9:.2f} GB")

    if not a.dry_run:
        with open(os.path.join(COLD, ".mover-done"), "w") as f:
            f.write(datetime.date.today().isoformat())
        write_metrics(usage()[0] / total, moved, moved_bytes, ok)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
