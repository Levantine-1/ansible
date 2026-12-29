#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# ExecStart wrapper for smartctl_exporter on the 3800XT: exclude the cold
# array's disks. The enclosure's USB bridge doesn't implement ATA CHECK POWER
# MODE, so the exporter's "skip disks in standby" check can't work and every
# poll (each minute) would read SMART and keep the array spinning. Their
# SMART is read in the nightly window instead (array-nightly). Kernel names
# (sdd...) can change between boots, so they're looked up each start;
# array-mount restarts the exporter once the disks are up.
. /etc/cold-array/config
names=""
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial")
    [ -e "$dev" ] && names="${names:+$names|}$(basename "$(readlink -f "$dev")")"
done
exec /usr/local/bin/smartctl_exporter --smartctl.device-exclude="(^|/)(${names:-NO_ARRAY_DISKS})\$"
