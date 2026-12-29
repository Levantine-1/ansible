#!/bin/bash
# Managed by ansible (roles/applications/cold_array). Do not edit.
#
# Bring the parked cold array online:
#   enclosure on USB -> wait for the 5 drives -> (after an unclean drop: fsck)
#   -> mount + export (array-mount) -> clients attach (array-client attach).
# Never while quarantined. Concurrent callers wait for the one wake.
#
#   array-wake window|user|app|maintenance|boot
# user/app wakes (Immich's cold-storage prompt, the phone app) are capped at
# $WAKE_CAP a day, so nobody can wear the drives out through the button.
set -u
. /etc/cold-array/config
reason="${1:-user}"
mkdir -p "$RUNDIR" "$STATE"
if [ -e "$FLAG" ]; then log "wake ($reason) refused: quarantined: $(head -1 "$FLAG")"; exit 3; fi
exec 8>/run/cold-array-transition.lock
flock 8
[ -e "$FLAG" ] && exit 3

if mountpoint -q "$POOL" && [ ! -e "$PARKED" ]; then
    date +%s > "$RUNDIR/last_activity"
    # Already online. A person asking for it keeps it up for their idle
    # period even if the nightly window brought it up (the nightly only
    # parks a window wake).
    case "$reason" in user|app) echo "$reason" > "$RUNDIR/wake_reason" ;; esac
    set_state online
    exit 0
fi

today=$(date +%F)
if [ "$reason" = user ] || [ "$reason" = app ]; then
    n=$(cat "$STATE/wakes.$today" 2>/dev/null || echo 0)
    if [ "$n" -ge "$WAKE_CAP" ]; then
        log "wake ($reason) refused: $n user/app wakes today (cap $WAKE_CAP)"
        exit 4
    fi
    echo $(( n + 1 )) > "$STATE/wakes.$today"
fi

touch "$RUNDIR/transition"
set_state waking
log "waking ($reason)"
fail() {   # leave it parked, not half up
    log "wake ($reason) failed: $1"
    rm -f "$RUNDIR/transition"
    flock -u 8   # array-park takes the same lock
    /usr/local/sbin/array-park "wake failed" >/dev/null 2>&1
    exit 1
}

# 1. Enclosure on the bus. $PARKED goes first, or the udev guard would take
#    it straight back off.
rm -f "$PARKED"
u=$(find_usb) || fail "enclosure not on USB (power? cable?)"
[ "$(cat "$u/authorized")" = 1 ] || echo 1 > "$u/authorized"
for i in $(seq 1 90); do
    n=0
    for d in $DISKS; do IFS=: read -r a s r <<<"$d"; [ -e "$(part_of "$s")" ] && n=$((n+1)); done
    [ "$n" -eq 5 ] && break
    sleep 1
done
[ "$n" -eq 5 ] || fail "only $n of 5 drives appeared"
cat "$u/devnum" > "$RUNDIR/devnum"

# 2. Kernel name -> disk map, so the I/O-error watcher can still name a disk
#    after a re-enumeration has renamed it.
for d in $DISKS; do
    IFS=: read -r name serial role <<<"$d"
    echo "$(basename "$(readlink -f "$(dev_of "$serial")")") $name $serial"
done > "$RUNDIR/devmap"

# 3. After an unclean drop (enclosure reset, power loss): the standard
#    boot-time check -- journal replay and safe automatic fixes only. Anything
#    that needs a person is a disk problem: quarantine.
if [ -e "$STATE/needs-fsck" ]; then
    for d in $DISKS; do
        IFS=: read -r name serial role <<<"$d"
        out=$(e2fsck -p "$(part_of "$serial")" 2>&1); rc=$?
        log "fsck $name ($serial): exit $rc $(printf '%s' "$out" | tail -1)"
        if [ "$rc" -ge 4 ]; then
            rm -f "$RUNDIR/transition"
            /usr/local/sbin/array-quarantine "fsck of $name ($serial) needs a person (exit $rc): $(printf '%s' "$out" | tail -3 | tr '\n' ' ')"
            exit 1
        fi
    done
    rm -f "$STATE/needs-fsck"
fi

# 4. Mount and export, through cold-array-mount.service and never by calling
#    array-mount here: the mergerfs daemon must live in that long-running
#    unit's cgroup. Started from a short-lived unit (the window timer, the
#    wake API's systemd-run), it was killed the moment that unit finished and
#    the pool died under the clients (found 2026-12-29 on the first wake).
#    array-mount quarantines on a missing/unmountable disk.
systemctl restart cold-array-mount.service || true
[ -e "$FLAG" ] && { rm -f "$RUNDIR/transition"; exit 1; }
mountpoint -q "$POOL" || fail "pool did not mount"

# 5. Clients.
for c in $CLIENTS; do
    ( out=$(client_call "$c" attach 2>&1) || log "wake: client $c did not attach: $out" ) &
done
wait

echo "$reason" > "$RUNDIR/wake_reason"
date +%s > "$RUNDIR/last_activity"
n=$(( $(cat "$STATE/wakes_total.$reason" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$STATE/wakes_total.$reason"
rm -f "$RUNDIR/transition"
set_state online
log "online ($reason)"
