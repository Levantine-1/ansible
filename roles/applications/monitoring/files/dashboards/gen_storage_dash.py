# Generator for storage.json: python3 gen_storage_dash.py storage.json
import json, sys
PROM = {"type": "prometheus", "uid": "prometheus"}
HOST = 'instance="10.69.69.40:9100"'
IMM = 'instance=~"immich.*"'
panels, y, pid = [], 0, 0

def nid():
    global pid
    pid += 1
    return pid

def row(title):
    global y
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": False,
                   "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []})
    y += 1

def place(p, x, w, h):
    p["gridPos"] = {"x": x, "y": y, "w": w, "h": h}
    p["id"] = nid()
    p["datasource"] = PROM
    panels.append(p)

def target(expr, legend="", instant=False, fmt=None, ref="A", interval=None):
    t = {"datasource": PROM, "expr": expr, "legendFormat": legend, "refId": ref}
    if instant:
        t.update(instant=True, range=False)
    if fmt:
        t["format"] = fmt
    if interval:
        t["interval"] = interval
    return t

def stat(title, expr, desc, unit="short", steps=None, mappings=None, decimals=None):
    d = {"noValue": "-", "unit": unit,
         "thresholds": {"mode": "absolute", "steps": steps or [{"color": "text", "value": None}]}}
    if mappings:
        d["mappings"] = mappings
    if decimals is not None:
        d["decimals"] = decimals
    return {"type": "stat", "title": title, "description": desc,
            "targets": [target(expr, instant=True)],
            "fieldConfig": {"defaults": d, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background",
                        "graphMode": "none", "textMode": "value", "justifyMode": "center"}}

# ---------------------------------------------------------------- glance
row("At a glance")
place(stat("Cold array", "max(array_quarantined)",
           "QUARANTINED means a disk showed signs of failing and the array took itself offline, waiting for you (docs/cold-array.md).",
           steps=[{"color": "green", "value": None}, {"color": "red", "value": 1}],
           mappings=[{"type": "value", "options": {"0": {"text": "In service"}, "1": {"text": "QUARANTINED"}}}]), 0, 4, 4)
place(stat("Array state", 'max by (state) (array_state_info == 1)',
           "Parked (the normal resting state): drives stopped and the enclosure off USB -- the only state the ORICO enclosure stays quiet in. Online for the nightly window (03:50 Pacific) and when someone asks for an archived original in Immich (the cold-storage prompt), then parked again after 30 min idle.",
           steps=[{"color": "text", "value": None}]), 4, 4, 4)
panels[-1]["options"]["textMode"] = "name"
panels[-1]["targets"][0]["legendFormat"] = "{{state}}"
place(stat("Hours since last parity sync", "(time() - max(array_last_sync_timestamp)) / 3600",
           "Files written since the last nightly SnapRAID sync aren't parity-protected yet. Alerts past 36 h.",
           unit="h", decimals=1,
           steps=[{"color": "text", "value": None}, {"color": "orange", "value": 30}, {"color": "red", "value": 36}]), 8, 4, 4)
place(stat("Enclosure resets", 'sum(increase(array_enclosure_resets_total[$__range]))',
           "Times the enclosure dropped off USB while the array was online (its firmware, a cable, power). The array is parked cleanly and checked at the next wake.",
           decimals=0, steps=[{"color": "text", "value": None}, {"color": "orange", "value": 1}]), 12, 4, 4)
place(stat("Disks with unreadable SMART", "count(array_smart_readable == 0) or vector(0)",
           "Health unknown for these: the drive refuses the SMART data read through the enclosure's bridge. Try the drive in another bay.",
           decimals=0, steps=[{"color": "text", "value": None}, {"color": "orange", "value": 1}]), 16, 4, 4)
place(stat("Photos waiting for S3", "max(immich_archive_backlog_files)",
           "Immich originals not yet in S3 Deep Archive. Normally 0 within 15 minutes of an upload.",
           decimals=0, steps=[{"color": "text", "value": None}, {"color": "orange", "value": 1}]), 20, 4, 4)
y += 4

# ---------------------------------------------------------------- disks
row("Array disks: parked and woken")
place({"type": "state-timeline", "title": "Disk state",
       "description": "Spinning (array online) or stopped (parked or quarantined), per disk.",
       "targets": [target("max by (disk) (array_disk_active)", "{{disk}}")],
       "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {
           "1": {"text": "Spinning", "color": "orange"}, "0": {"text": "Stopped", "color": "blue"},
           "-1": {"text": "Absent", "color": "red"}}}], "color": {"mode": "thresholds"},
           "thresholds": {"mode": "absolute", "steps": [{"color": "blue", "value": None}]}}, "overrides": []},
       "options": {"showValue": "never", "mergeValues": True, "rowHeight": 0.8,
                   "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"}}}, 0, 14, 8)
place({"type": "barchart", "title": "Wakes per day by reason",
       "description": "window = the nightly job; user = someone said Yes to the cold-storage prompt in Immich's web page; app = the Immich phone app asked for an archived original; maintenance = by hand; boot = the host came up with the array mounted. Each wake spins all five drives up once.",
       "targets": [target('sum by (reason) (increase(array_wakes_total[1d]))', "{{reason}}", interval="1d")],
       "fieldConfig": {"defaults": {"unit": "short", "decimals": 0, "custom": {"fillOpacity": 85, "lineWidth": 0}},
                       "overrides": [{"matcher": {"id": "byName", "options": n},
                                      "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
                                     for n, c in (("window", "blue"), ("user", "green"), ("app", "purple"),
                                                  ("maintenance", "yellow"), ("boot", "orange"))]},
       "options": {"stacking": "normal", "xTickLabelSpacing": 100, "showValue": "never", "barWidth": 0.7,
                   "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                   "tooltip": {"mode": "multi"}},
       "interval": "1d"}, 14, 10, 8)
y += 8

# ---------------------------------------------------------------- health
row("Array disk health (SMART, read only while a disk is awake)")
attrs = [("194", "Temp C"), ("5", "Reallocated"), ("197", "Pending"), ("198", "Offline uncorrectable"),
         ("187", "Reported uncorrectable"), ("9", "Power-on hours"), ("4", "Start/stops"), ("193", "Load cycles")]
tg = [target(f'max by (disk) (array_smart_attribute{{id="{i}"}})', instant=True, fmt="table", ref=chr(65 + n))
      for n, (i, _) in enumerate(attrs)]
tg.append(target('max by (disk) ((time() - array_smart_last_read_timestamp) / 3600)', instant=True, fmt="table", ref="Z"))
rename = {f"Value #{chr(65 + n)}": name for n, (_, name) in enumerate(attrs)}
rename["Value #Z"] = "Hours since read"
place({"type": "table", "title": "SMART by disk",
       "description": "Reallocated / pending / uncorrectable growing on any disk quarantines the whole array (same batch). disk1 can't be read (health unknown).",
       "targets": tg,
       "transformations": [{"id": "merge", "options": {}},
                           {"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": rename,
                                                          "indexByName": {"disk": 0}}}],
       "fieldConfig": {"defaults": {"custom": {"align": "auto"}, "decimals": 0}, "overrides": [
           {"matcher": {"id": "byRegexp", "options": "Reallocated|Pending|uncorrectable"},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                           {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                               {"color": "transparent", "value": None}, {"color": "red", "value": 1}]}}]},
           {"matcher": {"id": "byName", "options": "Temp C"},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                               {"color": "text", "value": None}, {"color": "orange", "value": 45}, {"color": "red", "value": 50}]}}]},
           {"matcher": {"id": "byName", "options": "Hours since read"}, "properties": [{"id": "decimals", "value": 1}]}]},
       "options": {"showHeader": True, "cellHeight": "sm"}}, 0, 14, 7)
place({"type": "timeseries", "title": "Disk temperature",
       "description": "Read while each disk was awake (nightly window, cold reads). Alerts above 50 C.",
       "targets": [target('max by (disk) (array_smart_temp_celsius > 0)', "{{disk}}")],
       "fieldConfig": {"defaults": {"unit": "celsius", "custom": {"lineWidth": 2, "fillOpacity": 0, "showPoints": "always",
                                                                   "pointSize": 8, "spanNulls": True}}, "overrides": []},
       "options": {"legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                   "tooltip": {"mode": "multi"}}}, 14, 10, 7)
y += 7

# ---------------------------------------------------------------- tiers
row("Immich tiers and capacity")
def used(sel):
    return f"1 - sum(node_filesystem_avail_bytes{{{sel}}}) / sum(node_filesystem_size_bytes{{{sel}}})"
tiers = [
    (used(f'{IMM}, mountpoint=~"/mnt/disk[12]"'), "Hot: flash (Immich)"),
    (used(f'{IMM}, mountpoint="/mnt/warm"'), "Warm: WD Black 1 TB"),
    (used(f'{HOST}, mountpoint="/mnt/array"'), "Cold: array pool"),
] + [(used(f'{HOST}, mountpoint="/mnt/disk{i}"'), f"array disk{i}") for i in range(1, 5)]
place({"type": "bargauge", "title": "How full each tier is",
       "description": "The mover shifts the oldest originals down a tier when one passes 80% (to 70%), nightly at 04:00 Pacific. Array disks stop taking new files with 100 GB left.",
       "targets": [target(e, l, instant=True, ref=chr(65 + n)) for n, (e, l) in enumerate(tiers)],
       "fieldConfig": {"defaults": {"unit": "percentunit", "min": 0, "max": 1, "decimals": 1,
                                    "thresholds": {"mode": "absolute", "steps": [
                                        {"color": "blue", "value": None}, {"color": "orange", "value": 0.8},
                                        {"color": "red", "value": 0.95}]}}, "overrides": []},
       "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                   "reduceOptions": {"calcs": ["lastNotNull"]}, "valueMode": "text"}}, 0, 10, 8)
place({"type": "timeseries", "title": "Cold array NFS traffic",
       "description": "Data the 3800XT's NFS server read from or wrote to the array: cold reads, the nightly mover and the Frigate export copy.",
       "targets": [target(f'rate(node_nfsd_disk_bytes_read_total{{{HOST}}}[5m])', "read", ref="A"),
                   target(f'rate(node_nfsd_disk_bytes_written_total{{{HOST}}}[5m])', "written", ref="B")],
       "fieldConfig": {"defaults": {"unit": "Bps", "custom": {"lineWidth": 2, "fillOpacity": 0}}, "overrides": [
           {"matcher": {"id": "byName", "options": "read"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "blue"}}]},
           {"matcher": {"id": "byName", "options": "written"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "purple"}}]}]},
       "options": {"legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                   "tooltip": {"mode": "multi"}}}, 10, 7, 8)
place({"type": "timeseries", "title": "Immich originals in S3 Deep Archive",
       "description": "Objects uploaded (append-only; deleting a photo in Immich keeps it in S3).",
       "targets": [target('max(immich_archive_objects)', "objects in S3")],
       "fieldConfig": {"defaults": {"unit": "short", "decimals": 0, "color": {"mode": "fixed", "fixedColor": "green"},
                                    "custom": {"lineWidth": 2, "fillOpacity": 0}}, "overrides": []},
       "options": {"legend": {"showLegend": False}, "tooltip": {"mode": "single"}}}, 17, 7, 8)
y += 8

dash = {"uid": "storage", "title": "Storage & cold array", "tags": ["fleet", "storage"],
        "schemaVersion": 39, "refresh": "1m", "time": {"from": "now-7d", "to": "now"},
        "timezone": "browser", "editable": True, "graphTooltip": 1, "panels": panels,
        "description": "Immich hot/warm/cold tiers, the 3800XT's cold array (sleep, wake-ups, SMART) and the S3 archive. Runbook: ansible/docs/cold-array.md"}
json.dump(dash, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1)
print(len(panels), "panels")
