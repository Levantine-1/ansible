#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Run (via systemd-run, from a udev rule) whenever one of the array's disks
# appears -- at boot, after a USB reset, after a re-plug. If the array is
# quarantined or parked, stop the disks and take the enclosure off the bus
# again, so a reboot or a re-plug can never bring it back by itself (only
# array-wake, which clears $PARKED first, or a person clearing a quarantine).
set -u
. /etc/cold-array/config
[ -e "$FLAG" ] || [ -e "$PARKED" ] || exit 0
exec 9>/run/cold-array-guard.lock
flock -n 9 || exit 0
sleep 5   # let the other disks of the enclosure appear too
usbdev=""
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    [ -e "$FLAG" ] || [ -e "$PARKED" ] || exit 0   # an array-wake started meanwhile
    dev=$(dev_of "$serial"); [ -e "$dev" ] || continue
    standby "$dev"
    if [ -z "$usbdev" ]; then
        sys=$(readlink -f "/sys/block/$(basename "$(readlink -f "$dev")")/device")
        while [ "$sys" != "/" ] && [ ! -e "$sys/idVendor" ]; do sys=$(dirname "$sys"); done
        [ -e "$sys/idVendor" ] && usbdev="$sys"
    fi
done
{ [ -e "$FLAG" ] || [ -e "$PARKED" ]; } || exit 0
[ -n "$usbdev" ] && echo 0 > "$usbdev/authorized"
if [ -e "$FLAG" ]; then
    log "quarantined: the enclosure appeared and was stopped and taken off the bus again ($(head -1 "$FLAG"))"
else
    log "parked: the enclosure appeared and was stopped and taken off the bus again"
fi
