#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Follows the kernel log and quarantines the array on the first I/O or medium
# error from one of its disks: a failing disk, the case quarantine is for.
#
# NOT a disk failure, so never a quarantine:
#   - the enclosure dropping off USB (its firmware reset, a cable): the kernel
#     then logs "USB disconnect" / "device offline error" followed by Buffer
#     I/O errors on every disk at once. Errors within 2 minutes of such a
#     line are ignored; array-wake-watch notices the reset and parks.
#   - anything while the array is parked or mid park/wake.
# Kernel names come from $RUNDIR/devmap (written by array-wake), so a disk is
# still recognised after a re-enumeration has given it a new name.
set -u
. /etc/cold-array/config

array_dev() {   # kernel name (sdd) -> "name serial" if it is one of ours
    local k n s
    if [ -e "$RUNDIR/devmap" ]; then
        while read -r k n s; do [ "$k" = "$1" ] && { echo "$n $s"; return 0; }; done < "$RUNDIR/devmap"
    fi
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        dev=$(dev_of "$serial")
        [ -e "$dev" ] && [ "$(basename "$(readlink -f "$dev")")" = "$1" ] && { echo "$name $serial"; return 0; }
    done
    return 1
}

last_disconnect=0
journalctl -k -f -n 0 -o cat | while read -r line; do
    case "$line" in
        *"USB disconnect"*|*"device offline error"*)
            last_disconnect=$(date +%s); continue ;;
        *"I/O error, dev sd"*|*"critical medium error, dev sd"*|*"Medium Error"*|*"Unrecovered read error"*|*"Buffer I/O error on dev sd"*) ;;
        *) continue ;;
    esac
    [ -e "$FLAG" ] && continue
    [ -e "$PARKED" ] && continue
    [ -e "$RUNDIR/transition" ] && continue
    [ $(( $(date +%s) - last_disconnect )) -lt 120 ] && continue
    kdev=$(grep -oE '\bsd[a-z]+' <<<"$line" | head -1)
    [ -n "$kdev" ] || continue
    if who=$(array_dev "$kdev"); then
        /usr/local/sbin/array-quarantine "kernel error on $who ($kdev): $line"
    fi
done
