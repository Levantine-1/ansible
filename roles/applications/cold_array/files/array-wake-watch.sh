#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Every 2 minutes (cold-array-wake-watch.timer): look after the array while
# it's ONLINE, and park it when it's no longer needed.
#
# Why it works this way (measured 2026-12-28/29, ORICO 9558RU3):
#   - The enclosure's firmware drops off USB ~11.5 min after the last command
#     reaches the drives once they've been put to standby, and comes back ~47 s
#     later under new device names with every drive spun up. So this no longer
#     spins drives down while the enclosure is connected (that is what arms the
#     reset). Resting state is PARKED instead (array-park: drives stopped,
#     enclosure off USB), which it tolerates indefinitely.
#   - While online, an ATA IDENTIFY to each drive every run keeps the firmware
#     from resetting (36 min verified). The drives are spinning then anyway.
#   - The USB bridge can't answer ATA CHECK POWER MODE, so nothing asks the
#     drives anything else; activity is read from /proc/diskstats and nfsd.
#
# While online:
#   - activity (NFS data moved, or disk I/O) refreshes $RUNDIR/last_activity;
#   - park after IDLE_USER s without activity (user/app/boot/maintenance
#     wakes), or IDLE_WINDOW s for the nightly window once its sync is done;
#   - the enclosure re-enumerating behind our back (USB devnum changed, a
#     drive gone) is an "enclosure reset": park (cleans up the dead mounts),
#     mark the filesystems for a check at the next wake, count it;
#   - SMART is read while the drives are spinning (at most every 6 h).
set -u
. /etc/cold-array/config
mkdir -p "$STATE" "$RUNDIR"
now=$(date +%s)
state=$(current_state)

wakes="# HELP array_wakes_total Times the array was brought online, by reason
# TYPE array_wakes_total counter"
for r in window user app maintenance boot; do
    wakes="$wakes
array_wakes_total{reason=\"$r\"} $(cat "$STATE/wakes_total.$r" 2>/dev/null || echo 0)"
done
common="array_watch_last_run_timestamp $now
# HELP array_enclosure_resets_total Times the enclosure dropped off USB while online
# TYPE array_enclosure_resets_total counter
array_enclosure_resets_total $(cat "$STATE/resets_total" 2>/dev/null || echo 0)
array_wakes_today $(cat "$STATE/wakes.$(date +%F)" 2>/dev/null || echo 0)
$wakes"

disks_metric() {   # $1 = value for every disk
    local m="" d name serial role
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        m="$m
array_disk_active{disk=\"$name\",serial=\"$serial\"} $1"
    done
    printf '%s' "$m"
}

if [ "$state" != online ]; then
    # Parked, quarantined or mid-transition: hands off.
    [ "$state" = waking ] || set_state "$state"
    write_metric_file cold_array_power.prom "# HELP array_disk_active 1 spinning (online), 0 stopped (parked/quarantined)
# TYPE array_disk_active gauge$(disks_metric 0)
$common"
    exit 0
fi

# Online without a record of why (host rebooted with the array mounted, or a
# manual mount): treat as a maintenance wake so it parks when idle.
[ -e "$RUNDIR/wake_reason" ] || { echo boot > "$RUNDIR/wake_reason"; echo "$now" > "$RUNDIR/last_activity"; }
[ "$(cat "$RUNDIR/state" 2>/dev/null)" = online ] || set_state online
reason=$(cat "$RUNDIR/wake_reason")

# 1. Enclosure reset behind our back?
u=$(find_usb) || u=""
devnum=$(cat "$u/devnum" 2>/dev/null || echo gone)
missing=0
for d in $DISKS; do IFS=: read -r n s r <<<"$d"; [ -e "$(dev_of "$s")" ] || missing=$((missing+1)); done
if [ -e "$RUNDIR/devnum" ] && { [ "$devnum" != "$(cat "$RUNDIR/devnum")" ] || [ "$missing" -gt 0 ]; }; then
    echo $(( $(cat "$STATE/resets_total" 2>/dev/null || echo 0) + 1 )) > "$STATE/resets_total"
    touch "$STATE/needs-fsck"
    log "ENCLOSURE RESET while online (devnum $(cat "$RUNDIR/devnum") -> $devnum, $missing drive(s) missing): parking; filesystems get checked at the next wake"
    /usr/local/sbin/array-park "enclosure reset"
    exit 0
fi
[ -e "$RUNDIR/devnum" ] || echo "$devnum" > "$RUNDIR/devnum"

# 2. Keep the enclosure's firmware from resetting. --readonly matters: opened
#    read-write, closing the unmounted parity disk made udev re-read its
#    partition table every run -- real I/O, counted as activity, so the array
#    never looked idle and never parked (found 2026-12-29, first night).
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    sg_sat_identify --readonly "$(dev_of "$serial")" >/dev/null 2>&1 || log "keep-alive IDENTIFY failed on $name ($serial)"
done

# 3. Activity: NFS data moved, or any disk I/O.
nfs_now=$(awk '/^io /{print $2 + $3}' /proc/net/rpc/nfsd 2>/dev/null || echo 0)
nfs_prev=$(cat "$STATE/nfs_io" 2>/dev/null || echo "$nfs_now")
echo "$nfs_now" > "$STATE/nfs_io"
active=0; [ "$nfs_now" != "$nfs_prev" ] && active=1
metrics="# HELP array_disk_active 1 spinning (online), 0 stopped (parked/quarantined)
# TYPE array_disk_active gauge
# HELP array_disk_idle_seconds Seconds since the disk last did any I/O
# TYPE array_disk_idle_seconds gauge"
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    kname=$(basename "$(readlink -f "$(dev_of "$serial")")")
    io=$(awk -v k="$kname" '$3==k {print $4 + $8}' /proc/diskstats)
    io_prev=$(cat "$STATE/io.$name" 2>/dev/null || echo "$io")
    last_io=$(cat "$STATE/lastio.$name" 2>/dev/null || echo "$now")
    if [ "$io" != "$io_prev" ]; then last_io=$now; active=1; fi
    echo "$io" > "$STATE/io.$name"; echo "$last_io" > "$STATE/lastio.$name"

    # 4. Health while spinning anyway: at most every 6 h per disk.
    last_smart=$(sed -n 's/^array_smart_last_read_timestamp{[^}]*} //p' "$STATE/smart.$name.prom" 2>/dev/null)
    if [ $(( now - ${last_smart:-0} )) -ge 21600 ]; then
        if ! why=$(smart_check "$name" "$serial"); then
            /usr/local/sbin/array-quarantine "$why"
            exit 0
        fi
        log "SMART read for $name ($serial) while online: ok"
    fi
    metrics="$metrics
array_disk_active{disk=\"$name\",serial=\"$serial\"} 1
array_disk_idle_seconds{disk=\"$name\"} $(( now - last_io ))"
done
[ "$active" = 1 ] && echo "$now" > "$RUNDIR/last_activity"
write_metric_file cold_array_power.prom "$metrics
$common"

# 5. Park when no longer needed. Never during the nightly job, and never
#    inside the window (03:50-07:00) before tonight's sync has run -- the
#    clients' jobs and the sync would only wake it again.
systemctl is-active --quiet cold-array-nightly.service && exit 0
hhmm=$(( 10#$(date +%H%M) ))
done_today=$([ "$(cat "$STATE/last_nightly_date" 2>/dev/null)" = "$(date +%F)" ] && echo 1 || echo 0)
[ "$hhmm" -ge 350 ] && [ "$hhmm" -lt 700 ] && [ "$done_today" = 0 ] && exit 0
idle=$(( now - $(cat "$RUNDIR/last_activity" 2>/dev/null || echo "$now") ))
if [ "$reason" = window ]; then
    # The window ends with the nightly sync, which parks the array itself;
    # this is the fallback if it didn't (skipped, failed).
    if { [ "$done_today" = 1 ] || [ "$hhmm" -ge 730 ]; } && [ "$idle" -ge "$IDLE_WINDOW" ]; then
        /usr/local/sbin/array-park "window over, idle ${idle}s"
    fi
elif [ "$idle" -ge "$IDLE_USER" ]; then
    /usr/local/sbin/array-park "idle ${idle}s after a $reason wake"
fi
