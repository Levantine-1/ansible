#!/bin/sh
# Managed by ansible (roles/applications/clipboard). Do not edit.
#
# Runs queued clipboard conversions one at a time, each in a throwaway
# clipboard-convert container, then exits when the queue is empty. Started by
# clipboard-convert.path whenever /opt/clipboard/jobs has a file in it.
#
# The clipboard web app only ever writes an empty file named <id>.<target>
# here; it has no Docker access. Everything about the job is taken from that
# name and validated before use, since the web app accepts uploads from anyone
# on the home network.
#
# Runs as the `clipboard` user (uid 10001, in the docker group), so the
# failure note it may write into an item's directory is written with the same
# rights the web app already has there, never as root.
set -u

DATA=/opt/clipboard
QUEUE=$DATA/jobs
ITEMS=$DATA/items
IMAGE=clipboard-convert:latest
LIMIT=3600   # seconds; a long 4K video on 3 cores finishes well inside this

fail_note() {
    # $1 item dir, $2 target, $3 message (fixed strings only)
    tmp="$1/job-$2.json.tmp"
    printf '{"state": "failed", "progress": 0, "t": %s, "error": "%s"}\n' "$(date +%s)" "$3" > "$tmp" \
        && mv -f "$tmp" "$1/job-$2.json"
}

while :; do
    job=$(ls -1tr "$QUEUE" 2>/dev/null | head -n 1)
    [ -n "$job" ] || exit 0
    rm -f -- "$QUEUE/$job"

    id=${job%.*}
    target=${job##*.}
    printf '%s' "$id" | grep -Eqx '[0-9a-f]{32}' || { echo "skipping bad job name: $job"; continue; }
    case "$target" in inspect|jpg|mp4|mp3) ;; *) echo "skipping bad target: $job"; continue ;; esac
    dir=$ITEMS/$id
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue

    name=clipboard-convert-$id-$target
    echo "converting $id to $target"
    timeout -k 30 "$LIMIT" docker run --rm --name "$name" \
        --network none --read-only --tmpfs /tmp:size=512m \
        --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 \
        --cpus 3 --memory 1g --memory-swap 1g \
        --user 10001:10001 \
        -v "$dir:/work" \
        "$IMAGE" "$target"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        docker rm -f "$name" >/dev/null 2>&1
        # convert.py records its own failures; only cover the cases where it
        # was killed before it could (time limit, out of memory).
        if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            if [ "$rc" -eq 124 ]; then msg="Took longer than an hour; gave up."
            else msg="Ran out of memory converting this file."; fi
            [ -d "$dir" ] && fail_note "$dir" "$target" "$msg"
        fi
        echo "job $job ended with exit code $rc"
    fi
done
