#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Run (via systemd-run, from a udev rule) whenever one of the array's disks
# appears -- at boot, after a USB reset, after a re-plug. If the array is
# quarantined, stop the disks and take the enclosure off the bus again, so a
# reboot or a re-plug can never bring a quarantined array back by itself.
set -u
. /etc/cold-array/config
[ -e "$FLAG" ] || exit 0
exec 9>/run/cold-array-guard.lock
flock -n 9 || exit 0
sleep 5   # let the other disks of the enclosure appear too
usbdev=""
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial"); [ -e "$dev" ] || continue
    sg_start --stop "$dev" >/dev/null 2>&1
    if [ -z "$usbdev" ]; then
        sys=$(readlink -f "/sys/block/$(basename "$(readlink -f "$dev")")/device")
        while [ "$sys" != "/" ] && [ ! -e "$sys/idVendor" ]; do sys=$(dirname "$sys"); done
        [ -e "$sys/idVendor" ] && usbdev="$sys"
    fi
done
[ -n "$usbdev" ] && echo 0 > "$usbdev/authorized"
log "quarantined: the enclosure appeared and was stopped and taken off the bus again ($(head -1 "$FLAG"))"
