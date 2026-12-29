#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Take the cold array out of service and leave it out until a person says
# otherwise. The five drives are one purchase batch, so any sign of one
# failing means all of them are at risk: no rebuild, no evacuation (Immich's
# originals are already in S3 Deep Archive; the file-browser area is only a
# redundant local copy). Just stop everything touching the drives.
#
#   array-quarantine "<reason>"         the real thing
#   array-quarantine --test "<reason>"  a drill: same steps, reason marked TEST
#
# Steps: flag -> detach every client -> unexport + unmount -> stop the disks
# -> cut the enclosure off USB. The ArrayQuarantined alert (from the metric
# written here) opens the critical ticket. Coming back is manual: remove the
# flag and re-run roles/applications/cold_array/install.yml.
set -u
. /etc/cold-array/config

test=""
if [ "${1:-}" = "--test" ]; then test="TEST: "; shift; fi
reason="${test}${1:-no reason given}"

exec 9>/run/cold-array-quarantine.lock
flock -n 9 || { log "quarantine already running; ignoring: $reason"; exit 0; }
if [ -e "$FLAG" ]; then
    # Once quarantined, later triggers (e.g. the I/O errors that unmounting
    # a failing disk itself causes) change nothing.
    log "already quarantined; ignoring: $reason"
    exit 0
fi

# A drill's side effects shouldn't open tickets. Best effort, and short: a
# real quarantine has no --test and is never silenced.
if [ -n "$test" ]; then
    curl -fsS -m 10 -H 'Content-Type: application/json' -o /dev/null \
        -d "{\"matchers\":[{\"name\":\"alertname\",\"value\":\"Array.*\",\"isRegex\":true}],\"startsAt\":\"$(date -u +%FT%TZ)\",\"endsAt\":\"$(date -u -d '+30 min' +%FT%TZ)\",\"createdBy\":\"array-quarantine\",\"comment\":\"quarantine drill\"}" \
        "${ALERTMANAGER_URL:-http://10.69.69.50:9093/alertmanager}/api/v2/silences" \
        || log "could not silence the drill's alerts; expect tickets"
fi

mkdir -p "$(dirname "$FLAG")"
printf '%s\n%s\n' "$reason" "$(date -Is)" > "$FLAG"
esc=$(printf '%s' "$reason" | tr -d '"\\' | cut -c1-200)
write_metric_file cold_array_state.prom "# HELP array_quarantined 1 while the cold array is quarantined (see /etc/cold-array/QUARANTINED)
# TYPE array_quarantined gauge
array_quarantined 1
array_quarantine_info{reason=\"$esc\"} $(date +%s)"
log "QUARANTINE: $reason"

# 1. Host-side jobs that use the array.
systemctl stop cold-array-nightly.service cold-array-nightly.timer 2>/dev/null

# 2. Clients first, so nothing hangs on an export that is about to vanish.
#    Each client's key can run exactly one command (array-detach).
for c in $CLIENTS; do
    (
        if timeout 120 ssh -i "$DETACH_KEY" -o BatchMode=yes -o ConnectTimeout=10 \
                -o StrictHostKeyChecking=accept-new "arraydetach@$c" "$reason" >/dev/null 2>&1; then
            log "detached client $c"
        else
            log "could NOT detach client $c (unreachable?) -- its mounts are soft and time out"
        fi
    ) &
done
wait

# 3. Unexport and unmount everything, forcing past anything still busy.
for e in $EXPORTS; do
    IFS=: read -r area client mode fsid <<<"$e"
    exportfs -u "$client:$POOL/$area" 2>/dev/null
done
for m in "$POOL" $(for d in $DISKS; do IFS=: read -r n s r <<<"$d"; mnt_of "$n"; done); do
    if mountpoint -q "$m"; then
        fuser -km "$m" >/dev/null 2>&1
        umount "$m" 2>/dev/null || umount -l "$m"
    fi
done
# Mark the mount unit stopped too (it's RemainAfterExit; left "active" it
# would make the later restore's start a no-op). Everything is already
# unmounted, so its ExecStop has nothing left to do.
systemctl stop cold-array-mount.service 2>/dev/null
log "array unexported and unmounted"

# 4. Stop every disk, then 5. take the enclosure off the bus so nothing on
#    this host can reach the drives until someone re-plugs it or re-runs the
#    playbook. The udev guard keeps it off after a reboot or re-plug too.
usbdev=""
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    dev=$(dev_of "$serial")
    [ -e "$dev" ] || continue
    standby "$dev" && log "stopped $name ($serial)"
    if [ -z "$usbdev" ]; then
        sys=$(readlink -f "/sys/block/$(basename "$(readlink -f "$dev")")/device")
        # climb from the SCSI device to the USB device that owns it
        while [ "$sys" != "/" ] && [ ! -e "$sys/idVendor" ]; do sys=$(dirname "$sys"); done
        [ -e "$sys/idVendor" ] && usbdev="$sys"
    fi
done
if [ -n "$usbdev" ]; then
    echo 0 > "$usbdev/authorized" && log "enclosure deauthorized ($usbdev)"
else
    log "enclosure not found on USB (already gone?)"
fi

log "quarantine complete. To bring the array back: investigate, remove $FLAG, re-run roles/applications/cold_array/install.yml"
