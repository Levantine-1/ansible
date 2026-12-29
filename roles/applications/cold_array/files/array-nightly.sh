#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# The array's once-a-day window (cold-array-nightly.timer, 04:45). The
# clients run their own jobs from 04:00 (Immich's tier mover, Frigate's
# export copy) and leave a done-marker; this waits for them (at most an
# hour), then:
#   mount parity -> snapraid sync -> (every 3rd day) partial scrub ->
#   SMART check -> unmount parity -> park the array (array-park).
# The array is brought online for the window by cold-array-window.timer
# (03:50); if it isn't online by now, this wakes it.
# Any sign of a failing disk (missing disk, SnapRAID read errors, SMART
# health FAILED or growing reallocated/pending/uncorrectable counts) hands
# over to array-quarantine, which stops everything and waits for a person.
set -u
. /etc/cold-array/config
mkdir -p "$STATE"
CONF=/etc/snapraid.conf
# Real disk trouble in SnapRAID's output: a non-zero error count, a DANGER
# notice, or a read/write failure. Plain words like "No error detected" or
# "0 data errors" must not match.
BAD='(^|[^0-9])[1-9][0-9]* (file|io|data) errors?|DANGER|Error (reading|writing)|Input/output error|unrecoverable error'

[ -e "$FLAG" ] && { log "nightly: quarantined, skipped"; exit 0; }
mountpoint -q "$POOL" || /usr/local/sbin/array-wake window
mountpoint -q "$POOL" || { log "nightly: pool not mounted, skipped"; exit 0; }

finish() {   # write the result metrics; $1 = 1 ok, 0 failed
    write_metric_file cold_array_sync.prom "# HELP array_last_sync_timestamp Last successful nightly SnapRAID sync
# TYPE array_last_sync_timestamp gauge
array_last_sync_timestamp $(cat "$STATE/last_sync_ok" 2>/dev/null || echo 0)
array_last_nightly_ok $1
array_last_nightly_timestamp $(date +%s)"
}
quarantine() { /usr/local/sbin/array-quarantine "$1"; finish 0; exit 1; }

# 1. Wait for the clients' jobs (markers hold the date they finished).
today=$(date +%F)
for i in $(seq 1 60); do
    m=$(cat "$POOL/immich/.mover-done" 2>/dev/null); f=$(cat "$POOL/frigate-exports/.sync-done" 2>/dev/null)
    [ "$m" = "$today" ] && [ "$f" = "$today" ] && break
    sleep 60
done
log "nightly: clients done (immich=${m:-none} frigate=${f:-none}), syncing"

# 2. Parity is mounted only for the sync, so nothing can wake it otherwise.
pname=""; pserial=""
for d in $DISKS; do IFS=: read -r name serial role <<<"$d"; [ "$role" = parity ] && { pname=$name; pserial=$serial; }; done
ppart=$(part_of "$pserial"); pmnt=$(mnt_of "$pname")
[ -e "$ppart" ] || quarantine "parity disk $pname ($pserial) missing at nightly sync"
mountpoint -q "$pmnt" || mount -t ext4 -o noatime,nodev,nosuid,noexec "$ppart" "$pmnt" \
    || quarantine "parity disk $pname ($pserial) failed to mount"

# 3. Sync. Read/write errors from a data disk end the night in quarantine.
out=$(snapraid -c "$CONF" sync 2>&1); rc=$?
printf '%s\n' "$out" | tail -n 30 | logger -t cold-array-snapraid
if printf '%s' "$out" | grep -qE "$BAD"; then
    quarantine "snapraid sync reported disk errors: $(printf '%s' "$out" | grep -E "$BAD" | head -3 | tr '\n' ' ')"
fi
[ "$rc" = 0 ] && date +%s > "$STATE/last_sync_ok" || log "nightly: snapraid sync exit $rc (see journal cold-array-snapraid)"

# 4. Scrub ~10% of the oldest-checked blocks every 3rd day: everything is
#    re-read and verified about once a month.
if [ "$rc" = 0 ] && [ $(( 10#$(date +%j) % 3 )) = 0 ]; then
    out=$(snapraid -c "$CONF" scrub -p 10 -o 30 2>&1); src=$?
    printf '%s\n' "$out" | tail -n 15 | logger -t cold-array-snapraid
    if printf '%s' "$out" | grep -qE "$BAD"; then
        quarantine "snapraid scrub found errors: $(printf '%s' "$out" | grep -E "$BAD" | head -3 | tr '\n' ' ')"
    elif [ "$src" != 0 ]; then
        log "nightly: snapraid scrub exit $src without disk errors (see journal cold-array-snapraid)"
    fi
fi

# 5. SMART, while the disks are awake anyway (smart_check in the config).
#    A failed health check, or any growth of the counters that precede a
#    failure, quarantines the array.
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    reason=$(smart_check "$name" "$serial") || quarantine "$reason"
done

# 6. Done: parity off, then park (drives stopped, enclosure off USB) --
#    unless someone woke the array for themselves meanwhile, in which case
#    the wake watcher parks it once they're done.
umount "$pmnt"
date +%F > "$STATE/last_nightly_date"
finish 1
if [ "$(cat "$RUNDIR/wake_reason" 2>/dev/null)" = window ] || \
   [ $(( $(date +%s) - $(cat "$RUNDIR/last_activity" 2>/dev/null || echo 0) )) -ge "$IDLE_USER" ]; then
    /usr/local/sbin/array-park "nightly window done"
else
    log "nightly: done; left online for a $(cat "$RUNDIR/wake_reason" 2>/dev/null) wake"
fi
