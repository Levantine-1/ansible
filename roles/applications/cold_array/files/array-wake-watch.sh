#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Every 2 minutes (cold-array-wake-watch.timer): which disks are spinning,
# and why each one woke up. `smartctl -n standby` reads the power state
# without waking a sleeping disk -- the one SMART call that's safe here.
#
# Each standby -> active change is counted by cause:
#   window       the nightly window (03:55-07:00): expected, once a day
#   requested    the NFS server moved data meanwhile: an app asked for cold
#                data (an old Immich original, the file browser) -- fine
#   unexplained  neither: something on this host touched the disks. Logged
#                with evidence (disk I/O, top I/O processes, open files) and
#                alerted on (ArrayWokeUnexplained), so it gets found and fixed.
set -u
. /etc/cold-array/config
mkdir -p "$STATE"

if [ -e "$FLAG" ]; then
    # Quarantined: don't touch the disks at all (they're off the bus anyway).
    write_metric_file cold_array_power.prom "# HELP array_disk_active 1 spinning, 0 standby, -1 absent
# TYPE array_disk_active gauge
array_watch_last_run_timestamp $(date +%s)"
    exit 0
fi

hour=$(( 10#$(date +%H%M) ))   # 10#: "0355" is not octal
in_window=0
{ [ "$hour" -ge 355 ] && [ "$hour" -lt 700 ]; } && in_window=1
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
    echo "${p#/proc/} $io $(tr -d '\n' < "$p/comm" 2>/dev/null)"
done > "$snap_now"

metrics="# HELP array_disk_active 1 spinning, 0 standby, -1 absent
# TYPE array_disk_active gauge
# HELP array_spinups_total Disk wake-ups by cause (window|requested|unexplained)
# TYPE array_spinups_total counter
array_watch_last_run_timestamp $(date +%s)"

for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial")
    if [ ! -e "$dev" ]; then
        state=-1
    else
        smartctl -n standby,99 -i -d sat "$dev" >/dev/null 2>&1
        rc=$?
        if [ "$rc" = 99 ]; then state=0; else state=1; fi
    fi
    prev=$(cat "$STATE/power.$name" 2>/dev/null || echo "$state")
    echo "$state" > "$STATE/power.$name"

    if [ "$prev" = 0 ] && [ "$state" = 1 ]; then
        if [ "$in_window" = 1 ]; then cause=window
        elif [ "$nfs_moved" -gt 0 ]; then cause=requested
        else cause=unexplained
        fi
        n=$(( $(cat "$STATE/spinups.$name.$cause" 2>/dev/null || echo 0) + 1 ))
        echo "$n" > "$STATE/spinups.$name.$cause"
        msg="WAKE $name ($serial) cause=$cause nfs_bytes=$nfs_moved"
        if [ "$cause" = unexplained ]; then
            top=$( [ -e "$snap_prev" ] && join <(sort "$snap_prev") <(sort "$snap_now") \
                   | awk '{d=$4-$2; if (d>0) print d, $1, $NF}' | sort -rn | head -5 | tr '\n' ';')
            files=$(fuser -vm "$POOL" $(for x in $DISKS; do IFS=: read -r n s r <<<"$x"; mnt_of "$n"; done) 2>&1 | tr -s ' \n' ' ' | cut -c1-400)
            clients=$(ss -Htn state established '( sport = :2049 )' 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' ')
            msg="$msg top_io_procs=[$top] open=[$files] nfs_clients=[$clients]"
        fi
        log "$msg"
    fi

    metrics="$metrics
array_disk_active{disk=\"$name\",serial=\"$serial\"} $state"
    for cause in window requested unexplained; do
        metrics="$metrics
array_spinups_total{disk=\"$name\",cause=\"$cause\"} $(cat "$STATE/spinups.$name.$cause" 2>/dev/null || echo 0)"
    done
done

write_metric_file cold_array_power.prom "$metrics"
