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

## Parked: the normal resting state (since 2026-12-29)

**Why parked, not "spun down":** the ORICO 9558RU3's firmware has a fixed sleep timer.
- **What it does:** about **11.5 minutes after the last command reaches the drives, once they've been put in standby**, the enclosure drops off USB. ~47 s later it re-enumerates under **new device names with all five drives spun up**. Measured three times (Dec 28 20:08 and 22:52, and a controlled test).
- **Consequences:** the old design (`hdparm -y` after 15 min idle) turned into a spin-up every ~25 minutes, and left the array "mounted" on dead devices, which hung Immich's cold branch.
- **Workarounds tested:**
  - an INQUIRY keep-alive (answered by the USB bridge itself) doesn't reset the timer;
  - an ATA IDENTIFY keep-alive does, but its first command spins every drive up and they stay spinning;
  - the DIP switches only set the RAID mode, and the firmware timer can't be changed from Linux;
  - with the enclosure **deauthorized** (`authorized=0`), it stays quiet.

**Parked** = drives in standby, enclosure off USB, clients detached, `/etc/cold-array/PARKED` (clients: `/etc/cold-array-parked`). It's routine and silent, unlike quarantine.

| State | Drives | When |
|---|---|---|
| parked | stopped, enclosure off USB | normally |
| online | spinning; IDENTIFY keep-alive every 2 min | the nightly window (from 03:50 Pacific), or on request from Immich, until 30 min idle (15 after the window's sync) |
| quarantined | stopped, enclosure off USB | a disk showed signs of failing: waits for a person |

**Pieces** (all on the 3800XT, tag `cold-array` in the journal):
- **`array-wake <reason>`:**
  1. enclosure on USB;
  2. 5 drives present;
  3. after an unclean drop, `e2fsck -p` (journal replay plus safe fixes; anything worse quarantines);
  4. `cold-array-mount.service`;
  5. `array-client attach` on each client (Immich gets its cold branch back live, the file browser starts).

  Reasons: `window`, `user`, `app`, `maintenance`, `boot`. User/app wakes are capped at 12 a day. A wake takes ~80 s.
- **`array-park <reason>`:** clients `park`, unexport, unmount, standby, `authorized=0`, `PARKED`. The udev guard keeps a parked (or quarantined) enclosure off USB across reboots and re-plugs.
- **`array-wake-watch`** (every 2 min, while online):
  - sends the IDENTIFY keep-alive;
  - tracks activity (NFS bytes, disk I/O);
  - parks when idle (never inside the window before its sync);
  - reads SMART at most every 6 h;
  - an **enclosure reset** while online (USB devnum changed or a drive gone) parks cleanly, marks the filesystems for a check at the next wake, and fires **ArrayEnclosureReset**. It is not a quarantine.
- **`array-client`** on each client (forced-command key, user `arraydetach`): `quarantine <reason>` | `park` | `attach`.
- **`array-ioerror-watch`** ignores the I/O errors a USB disconnect causes (2 min), and anything while parked or mid-transition. It maps renamed devices through `/run/cold-array/devmap`.
- **Metrics:** `array_state_info{state}`, `array_parked`, `array_wakes_total{reason}`, `array_wakes_today`, `array_enclosure_resets_total`, `array_disk_active`.
- **Alerts:** **ArrayEnclosureReset**, **ArrayWakesHigh** (>12 a day). While parked, the file browser's probe is excused.
- **By hand:** `sudo array-wake maintenance`, then `sudo array-park "done"`. Playbook runs while parked deploy scripts only and leave the drives alone; to format or check labels, wake first.

### Immich: the cold-storage prompt
Thumbnails, previews, 720p playback copies and the database never leave flash, so browsing works while parked. Only an **original** on the array (Download, deep zoom, a video with no playback copy) fails.
- **The proxies:** both Immich names (`edge_routes.j2` `cold_archive:` for `immich.levantine.io`, `immich-lan.conf.j2` on service) hand asset-file errors to the wake API (`array-wake-api`, `192.168.1.253:8790`, only vmwarebastion and service may call it). It answers 503 + `X-Cold-Archive: parked|waking` + `Retry-After: 60`, or passes a real error through when the array is online.
- **Web:** `cold-archive.js` (injected into Immich's pages) asks: *"This is in cold storage... Power them on to get it? This can take a few seconds to 1-2 minutes."*
  - Yes → `POST /__cold/wake` → progress → "Ready" → reload.
  - No → not asked again this session.
  - `/__cold/status|wake` need a valid Immich login (nginx `auth_request` to `/api/users/me`).
- **Phone app:** a request with the `Immich_*`/`Dart` user agent wakes the array by itself; the app's retry a minute later works.
- **Tested 2026-12-29:** both names returned 503 `parked`; the preview loaded; the app request woke the array (online in 79 s); then the original came back byte-identical.

### Health (SMART), read only while the drives spin
- **The bridge:** it doesn't implement ATA CHECK POWER MODE, and **any `smartctl` call wakes the disks**, even with `-n standby`. So SMART is read only while the array is online: in the nightly window, and by the wake watcher at most every 6 h per disk.
- **The check:** `smart_check` in `/etc/cold-array/config` covers health, growth in reallocated/pending/uncorrectable counts (which quarantines the array), temperature, hours, start/stops and load cycles. Alerts: **ArrayDiskHot** (> 50 °C), **ArraySmartStale** (36 h).
- **disk1 (Z840S4C8) refuses the SMART data read** through the bridge ("aborted command"), so its health is **unknown** (**ArraySmartUnreadable**). Kernel I/O errors still quarantine it. **Next step:** swap it into another bay. If the problem follows the drive, its SMART is failing; if it stays with the bay, it's the enclosure.
- **Kept away from the drives:**
  - smartctl_exporter (it includes only the internal disks, so renamed array disks are never picked up);
  - LVM (`global_filter`);
  - hd-idle (off).
- **Immich admin jobs** that re-run over **all** assets read every original and need the array online for hours. Run them on purpose, with the array woken first.

## The nightly window (Pacific time)

| Time | Where | What |
|---|---|---|
| 04:00 | immich VM | `immich-tier-mover`: when flash is over 80% full, move the oldest originals (only ones already in S3) to the array until it's under 70% |
| 04:00 | frigate VM | `frigate-export-sync`: copy new exports (copy only; Frigate's retention is unchanged) |
| 03:50 | 3800XT | `cold-array-window.timer`: `array-wake window` (the array is parked the rest of the day) |
| 04:45 | 3800XT | `array-nightly`, in order: wait for both clients' done-markers (at most 1 h), mount parity, `snapraid sync`, `snapraid scrub -p 10 -o 30` every 3rd day, a SMART check, unmount parity, `array-park` |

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

**Enclosure drops (found 2026-12-29, resolved):** the drops on 2026-12-28 (20:08, 22:52) were the enclosure's own firmware sleep, not a disk. They left dead mounts that hung Immich, and the I/O-error watcher didn't match them (renamed devices). Now an enclosure reset while online parks the array cleanly (**ArrayEnclosureReset**) instead of hanging or quarantining, and normally the enclosure is parked anyway. See "Parked" above.

**`array-quarantine` does, in order:**
1. writes `/etc/cold-array/QUARANTINED` (with the reason);
2. detaches the clients over SSH, using a key that can run only `array-client`. Each client removes the Immich cold branch from mergerfs, stops the file browser and the nightly units, unmounts, and writes its own `/etc/cold-array-quarantined`;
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
