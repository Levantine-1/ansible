# Cold array (3800XT)

Five Seagate ST8000AS0002 drives (8 TB, SMR "Archive v2") in an Orico 5-bay
USB enclosure (JMicron JMS567 bridge, UAS, 5 Gbps), plugged into the 3800XT.
All five came from **one purchase batch** and can't be replaced right now.

Built by `roles/applications/cold_array/install.yml` on 2026-12-28.
Settings for all the pieces live in `roles/applications/cold_array/vars/cold_array.yml`.

## Layout

| Disk | Serial | Role | Mount |
|---|---|---|---|
| disk1 | Z840S4C8 | data | `/mnt/disk1` |
| disk2 | Z840RZPP | data | `/mnt/disk2` |
| disk3 | Z840SFPY | data | `/mnt/disk3` |
| disk4 | Z840QPY2 | data | `/mnt/disk4` |
| parity1 | Z840RNH7 | SnapRAID parity | `/mnt/parity1`, mounted **only** during the nightly window |

- **Filesystems:** each disk is plain ext4.
- **Pool:** mergerfs joins the data disks as `/mnt/array` (about 29 TiB). New files go to the disk with the most free space, and no disk is filled past its last 100 GB.
- **Redundancy:** SnapRAID 4+1. Any one disk can be rebuilt from the others, as of the last nightly sync.
- **Why not ZFS or RAID:** with ZFS every read wakes every disk. Rebuilding RAIDZ on SMR drives takes days and often fails. SnapRAID wakes only the disk that holds a file.

Clients mount these with **systemd automounts** (`TimeoutIdleSec=0`), so a client that boots before the 3800XT's exports simply mounts on first access.

**Immich's tiers:**
- **hot:** two SSD branches;
- **warm:** `/mnt/warm`, the WD Black 1 TB HDD in the 3800XT (Proxmox storage `WD1TB`, the VM's `scsi3`);
- **cold:** this array.

They're one mergerfs pool, in that order, all writable. New files go to the **first branch with 20 GB free** (`category.create=ff`, `moveonenospc=ff`). Uploads land on flash, and a bulk upload that fills flash **spills onto warm, then onto the array**, instead of failing.

**Nightly at 04:00 Pacific, `immich-tier-mover` re-sorts everything newest first:**
- flash holds the newest originals up to 70%;
- warm the next newest up to 70%;
- the array the rest.

It acts only when a tier is over 80% or a spill broke the order. Originals are moved onto the array only once they're in S3.

**S3:**
- `immich-s3-archive` reads flash and warm every 15 minutes. A second run at 04:20 (`immich-s3-archive-cold`, inside the window) also reads the array, to catch up anything that spilled there.
- Moving between tiers never re-uploads: S3 names are the library path.
- Files still in `upload/` wait a day before archiving: Immich renames them into `library/<user>/<date>/`, and archiving both names would store them twice.

The mounts are deliberately **not in `/etc/fstab`**. `cold-array-mount.service` mounts and exports them, and it skips itself while the array is quarantined.

NFS areas (from 192.168.1.253, the 3800XT's lab bridge). Each area has one owner on the array; every client write is squashed to it:

| Area | Client | Used for |
|---|---|---|
| `immich/` | immich VM (rw), at `/mnt/photos-cold` | Immich's cold originals (the tier after warm) |
| `frigate-exports/` | frigate VM (rw), dockerhost1 (ro) | nightly copy of Frigate's exports |
| `files/` | dockerhost1 (rw) | the file browser at https://files.levantine.io |

## Keeping the drives asleep

The drives spin up at most once a day for the nightly window, plus whenever someone actually asks for cold data.

**How spin-down works (important):** the USB bridge doesn't implement ATA CHECK POWER MODE, so there's no way to ask a disk whether it's asleep. Worse, **any `smartctl` call wakes the disks, even with `-n standby`**. The bridge also ignores SCSI STOP UNIT; only ATA standby (`hdparm -y`) really stops them. So:
- `array-wake-watch` (every 2 minutes) only reads `/proc/diskstats`. After 15 minutes without I/O it sends `hdparm -y` and records the disk as asleep. The next I/O counts as a wake-up.
- **Wake causes:**
  - `window`: the nightly job, expected.
  - `requested`: NFS moved data; Immich or the file browser asked for cold data. Fine.
  - `reattached`: the disk's I/O counter went back down, so it was re-enumerated (re-plug, re-authorize, reboot). Not alerted on.
  - `maintenance`: within 30 minutes of a `cold_array/install.yml` run, which reads the disks on purpose. Not alerted on.
  - `unexplained`: the **ArrayWokeUnexplained** alert fires. The journal line `WAKE <disk> ... cause=unexplained` (tag `cold-array`) lists the top I/O processes and open files.
- **Metrics:** `array_disk_active`, `array_spinups_total{cause}`, `array_disk_idle_seconds`. **ArraySpinupsHigh** fires at more than 6 a day.
- **Health (SMART) is read only while a disk is already spinning:**
  - in the nightly window;
  - whenever the wake watcher sees a disk do I/O in the last 5 minutes, at most every 6 hours per disk.

  The shared check is `smart_check` in `/etc/cold-array/config`. It covers health, reallocated/pending/uncorrectable growth (which quarantines the array), temperature, hours, start/stops and load cycles. Metrics: `array_smart_*`; alerts: **ArrayDiskHot** (> 50 °C), **ArraySmartStale** (36 h).
- **disk1 (Z840S4C8) refuses the SMART data read** through the bridge ("aborted command") while the other four answer. Its health is therefore **unknown** (`array_smart_readable 0`, **ArraySmartUnreadable**); kernel I/O errors still quarantine it. **Next step:** swap disk1 into another bay. If the problem follows the drive, its SMART is failing; if it stays with the bay, it's the enclosure.
- **Kept away from the disks:**
  - **smartctl_exporter:** excluded (`array-smart-exporter` wrapper). SMART is read by `smart_check` instead.
  - **LVM:** `global_filter` rejects them, so `pvestatd` never probes them.
  - **Proxmox storage:** they aren't one.
  - **hd-idle:** off.
- **What does wake the array:**
  - opening the original of an old photo in Immich;
  - downloading one;
  - playing an old video that has no transcode;
  - browsing the file browser.

  Thumbnails, previews, transcoded video and the timeline all stay on flash.
- Immich admin jobs that re-run over **all** assets read every original and keep the array up for hours: thumbnails, smart search, faces, transcoding, metadata. Run them on purpose only.

## The nightly window (Pacific time)

| Time | Where | What |
|---|---|---|
| 04:00 | immich VM | `immich-tier-mover`: when flash is over 80% full, move the oldest originals (only ones already in S3) to the array until it's under 70% |
| 04:00 | frigate VM | `frigate-export-sync`: copy new exports (copy only; Frigate's retention is unchanged) |
| 04:45 | 3800XT | `array-nightly`, in order: wait for both clients' done-markers (at most 1 h), mount parity, `snapraid sync`, `snapraid scrub -p 10 -o 30` every 3rd day, a SMART check, unmount parity, `hdparm -y` on all disks |

**ArraySyncStale** fires if there's no successful sync for 36 hours.

## Immich in S3 Deep Archive

`immich-s3-archive` (immich VM, every 15 minutes) uploads every new original plus the newest DB dump to `s3://prod-levantine-immich-archive`, as `DEEP_ARCHIVE` objects.
- One object per file, no compression: photos and videos are already compressed.
- Append-only: deleting a photo in Immich deletes nothing in S3.
- It reads flash only, never the array.
- **Cost:** about $0.001/GB/month (~$0.03 today).
- **Credentials:** the upload-only `immich_archive` key comes from Vault (`aws/static-creds/immich_archive`) through the `immich-archive` AppRole (`/etc/immich-archive-approle.env` on the VM).
- **Alert:** **ImmichArchiveStale** fires if it's 6 hours behind or over 1 GB is waiting.

**Restore:** use the owner's SSO admin role.
1. `aws s3api restore-object --bucket prod-levantine-immich-archive --key <key> --restore-request '{"Days":7,"GlacierJobParameters":{"Tier":"Bulk"}}'`. Bulk restores take about 48 hours and cost about $0.0025/GB.
2. Download once restored. Internet egress is about $0.09/GB.
3. Restore the `db/immich-db-backup-*.sql.gz` dump into Immich's Postgres, and put `originals/upload/...` and `originals/library/...` back under `/mnt/photos`.

**One-time owner step (pending): versioning and lifecycle on the bucket.** `terraform_admin` can't set them: the bucket's protection policy denies those changes to every key except your SSO admin role, as designed.
1. Sign in to the AWS console through SSO (account 975050308029).
2. Open **CloudShell**: the `>_` icon in the top bar. It's free and already signed in as your SSO role.
3. Paste:

       aws s3api put-bucket-versioning --region us-west-2 --bucket prod-levantine-immich-archive --versioning-configuration Status=Enabled
       aws s3api put-bucket-lifecycle-configuration --region us-west-2 --bucket prod-levantine-immich-archive --lifecycle-configuration '{"Rules":[{"ID":"abort-incomplete-uploads","Status":"Enabled","Filter":{},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":1}}]}'

Then on `service`, import both into Terraform. This needs only read access, which `terraform_admin` has:

    cd ~/terraform
    sudo env HOME=/root terraform import -var-file=vars/production.tfvars -var-file=<vault token tfvars> \
      module.s3_resources.module.s3_buckets.aws_s3_bucket_versioning.s3_bucket_immich_archive_versioning prod-levantine-immich-archive
    sudo env HOME=/root terraform import ... \
      module.s3_resources.module.s3_buckets.aws_s3_bucket_lifecycle_configuration.s3_bucket_immich_archive_lifecycle prod-levantine-immich-archive

## When a disk fails: quarantine

**Policy (owner, 2026-12-28):** same batch, so one failing disk means all five are at risk. There's no automatic rebuild and no evacuation: Immich is already in S3, and the file-browser area is only a redundant local copy. The array takes itself out of service and **waits for a person**.

**Triggers:**
- a kernel I/O or medium error on an array disk, at any time (`cold-array-ioerror-watch`);
- a missing disk, or one that won't mount;
- SMART health not PASSED;
- growth in reallocated (5), reported-uncorrect (187), pending (197) or offline-uncorrectable (198) sector counts;
- SnapRAID reporting disk errors.

USB resets alone only alert (**ArrayUsbResets**): that's the enclosure, not a disk.

**Known gap (found 2026-12-29), still open:** a whole-enclosure USB *disconnect*
is not caught. On 2026-12-28 at 22:52:56 PST the enclosure dropped off USB for
48 seconds and came back as new devices (sdh-sdl instead of sdd-sdh). The
kernel shut the four data ext4s down ("shut down requested", then error -5 on
every read), but `/mnt/array` stayed mounted on the dead devices. The wake
watcher logged it only as `cause=reattached`. `cold-array-ioerror-watch`
didn't fire, for two reasons:
- its patterns don't include "shut down requested", "Synchronize Cache failed"
  or the EXT4 "error -5" warnings;
- it maps kernel names through the disks' current serial links, which pointed
  at the new names by then.

The Immich VM's cold branch then hung over NFS and took Immich down with it
(found ~2 hours later). The array was quarantined by hand at 00:43:40 PST with
that reason. A fix would quarantine on a "USB disconnect" of the enclosure, or
on EXT4 shutdown of an array filesystem; not applied yet (owner: leave the
array alone for now).

**`array-quarantine` does, in order:**
1. writes `/etc/cold-array/QUARANTINED` (with the reason);
2. detaches the clients over SSH, using a key that can run only `array-detach`. Each client removes the Immich cold branch from mergerfs, stops the file browser and the nightly units, unmounts, and writes its own `/etc/cold-array-quarantined`;
3. unexports and unmounts everything;
4. spins every disk down;
5. **takes the enclosure off USB** (`authorized=0`);
6. fires **ArrayQuarantined** (critical ticket).

**It stays down:**
- A udev rule re-stops the disks and re-deauthorizes the enclosure if it reappears (reboot, re-plug).
- Every mount unit and nightly job is gated on the flags.
- The client mount points are immutable while empty, so nothing writes to a VM's own disk.
- Alertmanager holds back the follow-on alerts.
- The incident agent is told never to touch any of it.

**Coming back (you):**
1. Investigate on the 3800XT:
   - `journalctl -t cold-array` and `-t cold-array-snapraid`;
   - `cat /etc/cold-array/QUARANTINED`.
   - Re-plug or re-authorize the enclosure only to read SMART deliberately (`smartctl -a -d sat /dev/disk/by-id/ata-ST8000AS0002-1NA17Z_<serial>`).
2. To use the array again: `rm /etc/cold-array/QUARANTINED`, then run `roles/applications/cold_array/install.yml`. It re-authorizes the enclosure, mounts, exports and clears the client flags. Then check `snapraid -c /etc/snapraid.conf status`.
3. **To rebuild a dead disk:**
   - **With a replacement:** format it like the others (label `cold-diskN`), then `snapraid fix -d diskN`.
   - **Without one:** recover its files onto free space on the other disks, with `snapraid fix -d diskN` pointed at a new data path (see the SnapRAID manual, "Recovering"). Nothing is lost as long as only one disk died.

**Drill:** `array-quarantine --test "drill"` runs the full procedure with the reason marked TEST.
