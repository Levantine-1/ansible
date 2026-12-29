#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Park the cold array: the normal resting state (since 2026-12-29).
#   clients detach (array-client park) -> unexport + unmount -> drives to
#   standby -> enclosure off USB (authorized=0) -> $PARKED.
# Same steps as array-quarantine, but routine: no alert, and the next
# array-wake undoes it. Why the enclosure goes off the bus rather than just
# spinning the drives down: the ORICO 9558RU3's firmware drops off USB and
# comes back with every drive spun up ~11.5 min after the drives are put to
# sleep while it's connected. Deauthorized, it stays quiet.
#
#   array-park [reason]
set -u
. /etc/cold-array/config
reason="${1:-idle}"
mkdir -p "$RUNDIR"
exec 8>/run/cold-array-transition.lock
flock 8
if [ -e "$FLAG" ]; then log "park: quarantined, nothing to do"; exit 0; fi
if [ -e "$PARKED" ] && ! mountpoint -q "$POOL" && ! { u=$(find_usb) && [ "$(cat "$u/authorized" 2>/dev/null)" = 1 ]; }; then
    set_state parked; exit 0
fi
touch "$RUNDIR/transition"
log "parking ($reason)"

# 1. Clients first, so nothing hangs on an export that is about to go.
for c in $CLIENTS; do
    ( client_call "$c" park >/dev/null 2>&1 || log "park: could not reach client $c (its mounts are soft and time out)" ) &
done
wait

# 2. Unexport and unmount (the pool, the data disks, and parity if the
#    nightly left it mounted), forcing past anything still busy.
/usr/local/sbin/array-mount stop >/dev/null 2>&1
for m in "$POOL" $(for d in $DISKS; do IFS=: read -r n s r <<<"$d"; mnt_of "$n"; done); do
    if mountpoint -q "$m"; then
        fuser -km "$m" >/dev/null 2>&1
        umount "$m" 2>/dev/null || umount -l "$m"
    fi
done
systemctl stop cold-array-mount.service 2>/dev/null

# 3. Drives to standby, 4. enclosure off the bus. $PARKED first: the udev
#    guard keeps a parked enclosure off USB across a reboot or re-plug.
touch "$PARKED"
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial"); [ -e "$dev" ] && standby "$dev"
done
sleep 2
if u=$(find_usb); then
    echo 0 > "$u/authorized" 2>/dev/null
fi
rm -f "$RUNDIR/transition" "$RUNDIR/devnum"
set_state parked
log "parked ($reason): drives stopped, enclosure off USB"
