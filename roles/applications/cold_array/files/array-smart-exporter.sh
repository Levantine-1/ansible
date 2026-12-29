#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# ExecStart wrapper for smartctl_exporter on the 3800XT: watch the host's
# internal disks only, never the cold array's. The enclosure's USB bridge
# doesn't implement ATA CHECK POWER MODE, so the exporter's "skip disks in
# standby" check can't work and every poll would read SMART and spin the
# array up. The array's SMART is read by the wake watcher while the disks are
# awake anyway (smart_check in /etc/cold-array/config).
#
# An INCLUDE list of non-USB disks, not an exclude list of the array's names:
# the enclosure re-enumerates under new names whenever it drops off USB (its
# firmware sleep, 2026-12-28/29), and an exclude list built at start then
# stops matching -- the exporter polled four array disks every minute for 1.5
# hours that way. New names are simply never included. Internal disks only
# change names across a reboot, which restarts this anyway.
names=""
for b in /sys/block/sd*; do
    [ -e "$b" ] || continue
    case "$(readlink -f "$b")" in */usb*) continue ;; esac
    names="${names:+$names|}$(basename "$b")"
done
# NVMe can't be in the USB enclosure; the exporter names them nvme0, nvme1...
names="${names:+$names|}nvme[0-9]+"
exec /usr/local/bin/smartctl_exporter --smartctl.device-include="(^|/)(${names})\$"
