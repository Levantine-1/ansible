#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Follows the kernel log and quarantines the array on the first I/O or medium
# error from one of its disks. USB bridge resets alone are left to the
# ArrayUsbResets alert: they are the enclosure, not a failing disk.
set -u
. /etc/cold-array/config

array_dev() {   # kernel name (sdd) -> "name serial" if it is one of ours
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        dev=$(dev_of "$serial")
        [ -e "$dev" ] && [ "$(basename "$(readlink -f "$dev")")" = "$1" ] && { echo "$name $serial"; return 0; }
    done
    return 1
}

journalctl -k -f -n 0 -o cat | while read -r line; do
    case "$line" in
        *"I/O error, dev sd"*|*"critical medium error, dev sd"*|*"Medium Error"*|*"Unrecovered read error"*|*"Buffer I/O error on dev sd"*) ;;
        *) continue ;;
    esac
    [ -e "$FLAG" ] && continue
    kdev=$(grep -oE '\bsd[a-z]+' <<<"$line" | head -1)
    [ -n "$kdev" ] || continue
    if who=$(array_dev "$kdev"); then
        /usr/local/sbin/array-quarantine "kernel error on $who ($kdev): $line"
    fi
done
