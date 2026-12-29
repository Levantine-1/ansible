#!/usr/bin/env python3
"""Immich tier mover: keep hot (flash) -> warm (HDD) -> cold (array) sorted.

Managed by ansible (roles/applications/immich). Runs nightly at 04:00
Pacific (immich-tier-mover.timer), inside the cold array's once-a-day window.

Immich's pool /mnt/photos is mergerfs over, in order: two SSD branches (hot),
the WD Black 1 TB HDD (/mnt/warm) and the cold array's NFS share
(/mnt/photos-cold). New files go to the FIRST branch with room
(category.create=ff, minfreespace=20G), so a bulk upload that fills flash
spills onto warm, and then onto the array, by itself -- it never fails for
lack of space while any tier has room.

Each night this puts things back in order, newest first:
  hot   holds the newest originals, up to LOW (70%) full
  warm  the next newest, up to LOW full
  cold  everything older
It only acts when a tier is over HIGH (80%) or the order is broken (a lower
tier holds files newer than the oldest file in a higher tier, i.e. after a
spill). Moves free space first (demotions), then fill it (promotions).

Paths never change, so Immich keeps finding every file through the pool, and
the S3 copy (keyed by path) is never duplicated by a move.

Rules:
  * upload/ and library/ only (originals); thumbs/, encoded-video/,
    profile/ and backups/ stay where Immich put them (on flash).
  * Nothing is MOVED onto the cold array unless it's already in S3 (the
    archiver's manifest). Spill-over writes from Immich itself are the one
    way a file can reach the array before S3; the archiver catches up on
    those during the window.
  * The cold tier is skipped entirely while the array is quarantined.
  * Each move: copy to <dst>.part while hashing, fsync, rename, re-read and
    compare, copy timestamps, then delete the source.
Always ends by writing the done-marker the array host waits for.

    immich-tier-mover            normal run
    immich-tier-mover --dry-run  show the moves without making them
"""

import argparse
import datetime
import hashlib
import os
import sqlite3
import sys
import time

HOT = ["/mnt/disk1", "/mnt/disk2"]
WARM = "/mnt/warm"
COLD = "/mnt/photos-cold"
FLAG = "/etc/cold-array-quarantined"
AREAS = ("upload", "library")
MANIFEST = "/var/lib/immich-archive/manifest.db"
TEXTFILE = "/var/lib/node_exporter/textfile/immich_tier.prom"
CHUNK = 1024 * 1024
KEEP_FREE = 25e9          # never fill a branch past this (mergerfs stops at 20G)


def log(msg):
    print(msg, flush=True)


def usage(branches):
    used = total = 0
    for b in branches:
        st = os.statvfs(b)
        total += st.f_blocks * st.f_frsize
        used += (st.f_blocks - st.f_bfree) * st.f_frsize
    return used, total


def free_bytes(branch):
    st = os.statvfs(branch)
    return st.f_bavail * st.f_frsize


def archived_keys():
    """Originals already in S3 (relative paths). Empty set if no manifest yet."""
    if not os.path.exists(MANIFEST):
        return set()
    db = sqlite3.connect(f"file:{MANIFEST}?mode=ro", uri=True)
    try:
        return {k[len("originals/"):] for (k,) in db.execute("SELECT key FROM up WHERE key LIKE 'originals/%'")}
    finally:
        db.close()


def originals(branches):
    """[(mtime, branch, rel, size)] of every original on these branches."""
    out = []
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
                    out.append((st.st_mtime, b, os.path.relpath(p, b), st.st_size))
    return out


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def move(src_branch, rel, dst_branch):
    src = os.path.join(src_branch, rel)
    dst = os.path.join(dst_branch, rel)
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
        raise RuntimeError("verify failed")
    st = os.stat(src)
    os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
    os.remove(src)


def write_metrics(files, nbytes, ok):
    try:
        hu, ht = usage(HOT)
        wu, wt = usage([WARM]) if os.path.ismount(WARM) else (0, 1)
        tmp = TEXTFILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("# HELP immich_flash_used_ratio Fraction of Immich's flash branches in use\n"
                    f"immich_flash_used_ratio {hu / ht:.4f}\n"
                    f"immich_warm_used_ratio {wu / wt:.4f}\n"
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

    # Which tiers take part tonight.
    tiers = [("hot", HOT)]
    if os.path.ismount(WARM):
        tiers.append(("warm", [WARM]))
    else:
        log(f"{WARM} is not mounted: warm tier left out tonight")
    cold_ok = not os.path.exists(FLAG) and os.path.ismount(COLD)
    if cold_ok:
        tiers.append(("cold", [COLD]))
    else:
        log("cold array quarantined or not mounted: cold tier left out tonight")

    # Every original, where it is now, newest first.
    where = {}
    files = []
    for name, branches in tiers:
        for mtime, branch, rel, size in originals(branches):
            if rel in where:
                continue  # same path on two branches: leave it to Immich/mergerfs
            where[rel] = (name, branch)
            files.append((mtime, rel, size))
    files.sort(reverse=True)

    # Should we act? A tier over HIGH, or the newest-first order broken.
    over = []
    for name, branches in tiers[:-1]:      # the last tier simply holds the rest
        u, t = usage(branches)
        log(f"{name}: {u / 1e9:.1f} of {t / 1e9:.1f} GB ({u / t:.0%})")
        if u / t > a.high:
            over.append(name)
    order = [n for n, _ in tiers]
    oldest_in, newest_in = {}, {}
    for mtime, rel, size in files:
        n = where[rel][0]
        oldest_in[n] = min(oldest_in.get(n, mtime), mtime)
        newest_in[n] = max(newest_in.get(n, mtime), mtime)
    broken = any(newest_in.get(order[i + 1], 0) > oldest_in.get(order[i], float("inf"))
                 for i in range(len(order) - 1))
    if not over and not broken:
        log("tiers in order and under their limits: nothing to move")
        moved = moved_bytes = 0
        ok = True
    else:
        log(f"sorting: over {a.high:.0%}: {over or 'none'}; order broken by a spill: {broken}")

        # Target: fill tiers newest first, each non-last tier to LOW of its size
        # (minus what isn't an original, e.g. thumbnails on flash).
        budget = {}
        for name, branches in tiers[:-1]:
            u, t = usage(branches)
            orig_here = sum(s for m, r, s in files if where[r][0] == name)
            budget[name] = a.low * t - (u - orig_here)
        target = {}
        i = 0
        for name, _ in tiers[:-1]:
            room = budget[name]
            while i < len(files) and files[i][2] <= room:
                target[files[i][1]] = name
                room -= files[i][2]
                i += 1
        for _, rel, _ in files[i:]:
            target[rel] = order[-1]

        safe = archived_keys()
        branch_of = {n: b for n, b in tiers}
        rank = {n: k for k, n in enumerate(order)}
        down = [(m, r, s) for m, r, s in files if rank[target[r]] > rank[where[r][0]]]
        up = [(m, r, s) for m, r, s in files if rank[target[r]] < rank[where[r][0]]]
        down.sort()                     # oldest first: free space soonest where it matters
        up.sort(reverse=True)           # newest first: most likely to be opened
        moved = moved_bytes = 0
        ok = True

        def dst_for(tier_name, size):
            for b in branch_of[tier_name]:
                if free_bytes(b) - size > KEEP_FREE:
                    return b
            return None

        for mtime, rel, size in down + up:
            src_tier, src_branch = where[rel]
            dst_tier = target[rel]
            if dst_tier == "cold" and rel not in safe:
                continue  # not in S3 yet: never moved onto the array
            dst = dst_for(dst_tier, size)
            if dst is None:
                continue  # no room there tonight; it stays where it is
            if a.dry_run:
                log(f"would move {rel} ({size / 1e6:.1f} MB, {datetime.date.fromtimestamp(mtime)}) "
                    f"{src_tier} -> {dst_tier}")
            else:
                try:
                    move(src_branch, rel, dst)
                except Exception as e:  # keep going; the file stays where it was
                    log(f"move failed: {rel}: {e}")
                    ok = False
                    continue
                where[rel] = (dst_tier, dst)
            moved += 1
            moved_bytes += size
        log(f"{'would move' if a.dry_run else 'moved'} {moved} files, {moved_bytes / 1e9:.2f} GB")

    if not a.dry_run:
        if cold_ok:
            # The array host waits for this marker before its nightly sync.
            with open(os.path.join(COLD, ".mover-done"), "w") as fh:
                fh.write(datetime.date.today().isoformat())
        write_metrics(moved, moved_bytes, ok)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
