#!/bin/bash
# Managed by ansible (roles/applications/cold_array). One-off experiment, not a
# service: does a bridge-only SCSI command keep the ORICO 9558RU3 from its
# firmware sleep (which drops it off USB ~10 min after the last command and
# brings it back ~47 s later with every drive spun up), while the drives
# themselves stay in standby?
#
#   array-sleep-test [inq|tur|ident] [minutes]      (default: inq 50)
#
# ident sends ATA IDENTIFY DEVICE (SAT pass-through), which reaches the drive
# but which a drive in standby answers from its electronics. Each keep-alive
# is timed: ~10 s means it spun the drive up. At the end a timed O_DIRECT read
# of one random sector per drive tells asleep (~10 s) from spinning (fast).
#
# Runs only from quarantine: sets the flag aside, re-authorizes the enclosure,
# never mounts or exports anything (clients keep their own flags), and always
# ends by stopping the drives, taking the enclosure off USB and restoring the
# flag. Verdict from (a) whether the enclosure dropped off USB and (b) the
# drives' own Start_Stop_Count (4) / Load_Cycle_Count (193) before and after.
set -u
. /etc/cold-array/config
MODE=${1:-inq}
MINUTES=${2:-50}
INTERVAL=240
HELD="$FLAG.held-for-sleep-test"
LOGF=/var/log/cold-array-sleep-test.log
find_usb() {   # sysfs path of the enclosure (152d:0567), authorized or not
    for u in /sys/bus/usb/devices/*; do
        [ "$(cat "$u/idVendor" 2>/dev/null):$(cat "$u/idProduct" 2>/dev/null)" = "$USB_ID" ] && { echo "$u"; return 0; }
    done
    return 1
}
say() { echo "$(date -Is) $*" | tee -a "$LOGF"; logger -t cold-array-sleep-test -- "$*"; }

[ -e "$FLAG" ] || { echo "only runs while quarantined (no $FLAG)"; exit 1; }
usbdev=$(find_usb) || { echo "enclosure not found on USB"; exit 1; }

probe_spin() {   # timed uncached read of one random sector: ~10 s = was asleep
    for d in $DISKS; do
        IFS=: read -r n s r <<<"$d"; dev=$(readlink -f "$(dev_of "$s")"); [ -b "$dev" ] || continue
        sec=$(( (RANDOM * 32768 + RANDOM) % 15000000000 ))
        t0=$(date +%s.%N)
        dd if="$dev" of=/dev/null bs=4096 count=1 skip=$((sec / 8)) iflag=direct status=none 2>/dev/null
        say "spin probe $n: $(echo "$(date +%s.%N) - $t0" | bc | cut -c1-5)s"
    done
}

finish() {
    [ "$result" = PASS ] && probe_spin
    say "finishing: reading counters once more, then drives to standby and the enclosure off USB"
    counters after
    for d in $DISKS; do IFS=: read -r n s r <<<"$d"; dev=$(dev_of "$s"); [ -e "$dev" ] && standby "$dev"; done
    sleep 2
    echo 0 > "$usbdev/authorized" && say "enclosure deauthorized"
    mv -f "$HELD" "$FLAG" && say "quarantine flag restored"
    systemctl start cold-array-wake-watch.timer && say "wake watcher resumed"
    say "done. log: $LOGF"
}

counters() {   # $1 = label; SMART read wakes a sleeping drive: only at start/end
    for d in $DISKS; do
        IFS=: read -r n s r <<<"$d"
        dev=$(dev_of "$s"); [ -e "$dev" ] || { say "$1 $n: absent"; continue; }
        # disk1 aborts the SMART data read through this bridge: skip it.
        [ "$n" = disk1 ] && { say "$1 $n: skipped (SMART unreadable)"; continue; }
        out=$(smartctl -A -d sat "$dev" 2>/dev/null)
        ss=$(awk '$1==4 {print $10+0}' <<<"$out"); lc=$(awk '$1==193 {print $10+0}' <<<"$out")
        say "$1 $n ($s): start_stop=${ss:-unreadable} load_cycles=${lc:-unreadable}"
    done
}

mv "$FLAG" "$HELD"
# The wake watcher's own spin-down (hdparm -y) would count as activity and
# reset the enclosure's timer, spoiling the result: pause it for the test.
systemctl stop cold-array-wake-watch.timer
say "=== sleep test: mode=$MODE, $MINUTES min, keep-alive every ${INTERVAL}s; enclosure $usbdev"
echo 1 > "$usbdev/authorized"
for i in $(seq 1 60); do
    n=0; for d in $DISKS; do IFS=: read -r a s r <<<"$d"; [ -e "$(dev_of "$s")" ] && n=$((n+1)); done
    [ "$n" -eq 5 ] && break; sleep 2
done
say "enclosure authorized, $n/5 drives present"
sleep 5
counters before
for d in $DISKS; do IFS=: read -r n s r <<<"$d"; standby "$(dev_of "$s")"; done
say "all drives sent to standby; keep-alive starts"
start_usbnum=$(cat "$usbdev/devnum")
end=$(( $(date +%s) + MINUTES * 60 ))
result="PASS"
while [ "$(date +%s)" -lt "$end" ]; do
    sleep "$INTERVAL"
    if [ ! -e "$usbdev/devnum" ] || [ "$(cat "$usbdev/devnum" 2>/dev/null)" != "$start_usbnum" ]; then
        result="FAIL (enclosure re-enumerated)"; say "enclosure dropped off USB / re-enumerated"; break
    fi
    for d in $DISKS; do
        IFS=: read -r n s r <<<"$d"; dev=$(readlink -f "$(dev_of "$s")")
        case "$MODE" in
            inq) sg_inq "$dev" >/dev/null 2>&1; rc=$? ;;
            tur) sg_turs "$dev" >/dev/null 2>&1; rc=$? ;;
            ident)
                t0=$(date +%s.%N); sg_sat_identify "$dev" >/dev/null 2>&1; rc=$?
                say "  ident $n: rc=$rc $(echo "$(date +%s.%N) - $t0" | bc | cut -c1-5)s" ;;
        esac
        [ "$rc" -eq 0 ] || say "keep-alive $MODE on $n ($dev) rc=$rc"
    done
    say "keep-alive $MODE sent to 5 drives ($(( (end - $(date +%s)) / 60 )) min left)"
done
if [ "$result" != "PASS" ]; then
    # Re-enumerated: wait for the drives to come back so they can be stopped.
    for i in $(seq 1 60); do usbdev=$(find_usb) && [ -e "$usbdev/devnum" ] && break; sleep 2; done
    sleep 20
fi
say "RESULT: $result"
finish
