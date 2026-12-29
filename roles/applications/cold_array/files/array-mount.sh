#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# The ONLY thing that mounts or exports the cold array: run by
# cold-array-mount.service, which systemd skips while the quarantine flag
# exists. The disks are deliberately not in /etc/fstab, so nothing else
# (boot, `mount -a`, an admin) brings them up behind the quarantine's back.
#
#   array-mount start   mount data disks + mergerfs pool, then export areas
#   array-mount stop    unexport, unmount (parity is mounted only by the
#                       nightly sync and never here)
set -u
. /etc/cold-array/config

start() {
    if [ -e "$FLAG" ]; then log "quarantined, not mounting: $(head -1 "$FLAG")"; exit 0; fi
    branches=""
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        [ "$role" = data ] || continue
        part=$(part_of "$serial"); mnt=$(mnt_of "$name")
        if [ ! -e "$part" ]; then
            /usr/local/sbin/array-quarantine "disk $name ($serial) missing at mount time"
            exit 1
        fi
        if ! mountpoint -q "$mnt"; then
            if ! mount -t ext4 -o noatime,nodev,nosuid,noexec,errors=remount-ro "$part" "$mnt"; then
                /usr/local/sbin/array-quarantine "disk $name ($serial) failed to mount"
                exit 1
            fi
        fi
        branches="${branches:+$branches:}$mnt"
    done
    if ! mountpoint -q "$POOL"; then
        # noforget + inodecalc=path-hash: required to export a FUSE fs over NFS.
        # mfs + minfreespace: spread new files, never fill a disk (SnapRAID's
        # parity must stay larger than the fullest data disk).
        mergerfs -o allow_other,noforget,inodecalc=path-hash,cache.files=off,dropcacheonclose=true,category.create=mfs,minfreespace=100G,moveonenospc=true,fsname=coldarray \
            "$branches" "$POOL" || { log "mergerfs failed"; exit 1; }
    fi
    for e in $EXPORTS; do
        IFS=: read -r area client mode fsid <<<"$e"
        # Every client write lands as one owner per area (uid 3000+fsid-100),
        # whatever user wrote it on the client: no uid mapping to keep in
        # sync across VMs and containers, and no client root on the host.
        owner=$(( 2900 + fsid ))
        mkdir -p "$POOL/$area"
        [ "$(stat -c %u "$POOL/$area")" = "$owner" ] || chown "$owner:$owner" "$POOL/$area"
        exportfs -o "$mode,sync,no_subtree_check,all_squash,anonuid=$owner,anongid=$owner,fsid=$fsid" "$client:$POOL/$area"
    done
    # smartctl_exporter must skip the array's disks (any SMART read wakes them
    # through this USB bridge); its wrapper works out their current names.
    systemctl try-restart smartctl_exporter.service
    log "array mounted and exported"
}

stop() {
    for e in $EXPORTS; do
        IFS=: read -r area client mode fsid <<<"$e"
        exportfs -u "$client:$POOL/$area" 2>/dev/null
    done
    mountpoint -q "$POOL" && umount "$POOL"
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        mnt=$(mnt_of "$name"); mountpoint -q "$mnt" && umount "$mnt"
    done
    log "array unexported and unmounted"
}

case "${1:-}" in
    start) start ;;
    stop) stop ;;
    *) echo "usage: array-mount start|stop" >&2; exit 2 ;;
esac
