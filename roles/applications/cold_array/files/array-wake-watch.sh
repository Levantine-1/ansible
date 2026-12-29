#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Every 2 minutes (cold-array-wake-watch.timer): spin idle disks down, and
# count every wake-up by cause.
#
# Why it works this way: the enclosure's USB bridge (JMicron JMS567) does not
# implement ATA CHECK POWER MODE, so nothing can ASK a disk whether it is
# asleep -- and any smartctl call, even `-n standby`, then reads SMART and
# wakes it. SCSI START STOP UNIT is accepted but doesn't really stop the
# disks either (verified 2026-12-28: a read right after took 0.7 s; after
# `hdparm -y` it took 10.2 s, a real spin-up). So this script never asks the
# disks anything. It watches their I/O counters in /proc/diskstats (which
# never touch the disk), puts a disk to sleep itself with ATA STANDBY
# IMMEDIATE (`hdparm -y`) after IDLE seconds without I/O, and treats any I/O
# after that as the disk having spun up.
#
# Wake causes:
#   window       the nightly window (03:55-07:00): expected, once a day
#   requested    the NFS server moved data meanwhile: an app asked for cold
#                data (an old Immich original, the file browser) -- fine
#   reattached   the disk was re-enumerated (re-plug, re-authorize, reboot):
#                its I/O counter went back down. Not alerted on.
#   maintenance  within 30 min of a cold_array/install.yml run, which reads
#                the disks on purpose. Not alerted on.
#   unexplained  none of the above: something on this host touched the disks.
#                Logged with evidence and alerted on (ArrayWokeUnexplained).
set -u
. /etc/cold-array/config
mkdir -p "$STATE"
now=$(date +%s)

if [ -e "$FLAG" ]; then
    # Quarantined: hands off (the enclosure is off the bus anyway).
    write_metric_file cold_array_power.prom "array_watch_last_run_timestamp $now"
    exit 0
fi

hhmm=$(( 10#$(date +%H%M) ))   # 10#: "0355" is not octal
in_window=0
{ [ "$hhmm" -ge 355 ] && [ "$hhmm" -lt 700 ]; } && in_window=1
systemctl is-active --quiet cold-array-nightly.service && in_window=1

# NFS data movement since the last run (bytes read+written by nfsd).
nfs_now=$(awk '/^io /{print $2 + $3}' /proc/net/rpc/nfsd 2>/dev/null || echo 0)
nfs_prev=$(cat "$STATE/nfs_io" 2>/dev/null || echo "$nfs_now")
echo "$nfs_now" > "$STATE/nfs_io"
nfs_moved=$(( nfs_now - nfs_prev ))

# Per-process I/O totals, for blaming an unexplained wake.
snap_now="$STATE/procio.now"; snap_prev="$STATE/procio.prev"
[ -e "$snap_now" ] && mv -f "$snap_now" "$snap_prev"
for p in /proc/[0-9]*; do
    io=$(awk '/^read_bytes|^write_bytes/{s+=$2} END{print s+0}' "$p/io" 2>/dev/null) || continue
    echo "${p#/proc/} $io $(tr -d ' \n' < "$p/comm" 2>/dev/null)"
done > "$snap_now"

metrics="# HELP array_disk_active 1 spinning, 0 asleep (put to sleep by this watcher), -1 absent
# TYPE array_disk_active gauge
# HELP array_spinups_total Disk wake-ups by cause (window|requested|unexplained)
# TYPE array_spinups_total counter
# HELP array_disk_idle_seconds Seconds since the disk last did any I/O
# TYPE array_disk_idle_seconds gauge
array_watch_last_run_timestamp $now"

for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial")
    if [ ! -e "$dev" ]; then
        metrics="$metrics
array_disk_active{disk=\"$name\",serial=\"$serial\"} -1"
        continue
    fi
    kname=$(basename "$(readlink -f "$dev")")
    io=$(awk -v k="$kname" '$3==k {print $4 + $8}' /proc/diskstats)
    io_prev=$(cat "$STATE/io.$name" 2>/dev/null || echo "$io")
    last_io=$(cat "$STATE/lastio.$name" 2>/dev/null || echo "$now")
    [ "$io" != "$io_prev" ] && last_io=$now
    echo "$io" > "$STATE/io.$name"; echo "$last_io" > "$STATE/lastio.$name"

    if [ -e "$STATE/asleep.$name" ]; then
        slept_at=$(cat "$STATE/asleep.$name")
        if [ "$io" != "$slept_at" ]; then
            # I/O since we put it to sleep: it spun up. A counter that went
            # DOWN means the disk was re-enumerated (enclosure re-plugged or
            # re-authorized, host rebooted): "reattached", not a wake-up to
            # chase -- the kernel's partition scan is what touched it.
            rm -f "$STATE/asleep.$name"
            maint=$(stat -c %Y "$STATE/maintenance" 2>/dev/null || echo 0)
            if [ "$io" -lt "$slept_at" ]; then cause=reattached
            elif [ $(( now - maint )) -lt 1800 ]; then cause=maintenance
            elif [ "$in_window" = 1 ]; then cause=window
            elif [ "$nfs_moved" -gt 0 ]; then cause=requested
            else cause=unexplained
            fi
            n=$(( $(cat "$STATE/spinups.$name.$cause" 2>/dev/null || echo 0) + 1 ))
            echo "$n" > "$STATE/spinups.$name.$cause"
            msg="WAKE $name ($serial) cause=$cause nfs_bytes=$nfs_moved"
            if [ "$cause" = unexplained ]; then
                top=$( [ -e "$snap_prev" ] && join <(sort "$snap_prev") <(sort "$snap_now") \
                       | awk '{d=$4-$2; if (d>0) print d, $1, $NF}' | sort -rn | head -5 | tr '\n' ';')
                files=$(fuser -vm "$POOL" "$(mnt_of "$name")" 2>&1 | tr -s ' \n' ' ' | cut -c1-400)
                clients=$(ss -Htn state established '( sport = :2049 )' 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' ')
                msg="$msg top_io_procs=[$top] open=[$files] nfs_clients=[$clients]"
            fi
            log "$msg"
        fi
    elif [ $(( now - last_io )) -ge "$IDLE" ]; then
        # Idle long enough: spin it down and remember the I/O count it slept at.
        if hdparm -y "$dev" >/dev/null 2>&1 || true; then
            echo "$io" > "$STATE/asleep.$name"
            log "spun down $name ($serial) after $(( now - last_io ))s idle"
        fi
    fi

    # Health while it's awake anyway: a disk that did I/O in the last 5
    # minutes is certainly spinning, so a SMART read can't wake it. At most
    # every 6 hours per disk (the nightly window reads it too).
    if [ ! -e "$STATE/asleep.$name" ] && [ $(( now - last_io )) -lt 300 ]; then
        last_smart=$(sed -n 's/^array_smart_last_read_timestamp{[^}]*} //p' "$STATE/smart.$name.prom" 2>/dev/null)
        if [ $(( now - ${last_smart:-0} )) -ge 21600 ]; then
            if ! reason=$(smart_check "$name" "$serial"); then
                /usr/local/sbin/array-quarantine "$reason"
                exit 0
            fi
            log "SMART read for $name ($serial) while awake: ok"
        fi
    fi

    state=1; [ -e "$STATE/asleep.$name" ] && state=0
    metrics="$metrics
array_disk_active{disk=\"$name\",serial=\"$serial\"} $state
array_disk_idle_seconds{disk=\"$name\"} $(( now - last_io ))"
    for cause in window requested reattached maintenance unexplained; do
        metrics="$metrics
array_spinups_total{disk=\"$name\",cause=\"$cause\"} $(cat "$STATE/spinups.$name.$cause" 2>/dev/null || echo 0)"
    done
done

write_metric_file cold_array_power.prom "$metrics"
