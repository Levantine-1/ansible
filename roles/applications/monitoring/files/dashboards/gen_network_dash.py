# Generator for network.json: python3 gen_network_dash.py network.json
import json, sys
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}
GIB = 1024 ** 3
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

def place(p, x, w, h, ds=PROM):
    p["gridPos"] = {"x": x, "y": y, "w": w, "h": h}
    p["id"] = nid()
    p["datasource"] = ds
    panels.append(p)

def target(expr, legend="", instant=False, ref="A", interval=None, ds=PROM):
    t = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref}
    if instant:
        t.update(instant=True, range=False)
        if ds is LOKI:
            t["queryType"] = "instant"
    elif ds is LOKI:
        t["queryType"] = "range"
    if interval:
        t["interval"] = interval
    return t

def stat(title, expr, desc, unit="bytes", steps=None, decimals=1):
    return {"type": "stat", "title": title, "description": desc,
            "targets": [target(expr, instant=True)],
            "fieldConfig": {"defaults": {"noValue": "-", "unit": unit, "decimals": decimals,
                                         "thresholds": {"mode": "absolute",
                                                        "steps": steps or [{"color": "text", "value": None}]}},
                            "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value",
                        "graphMode": "none", "textMode": "value", "justifyMode": "center"}}

def fixed(name, color):
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}

def series(title, desc, targets, unit, overrides=(), stack=False, ds=PROM, bars=False):
    custom = {"lineWidth": 2, "fillOpacity": 0, "showPoints": "never", "spanNulls": False}
    if stack:
        custom.update(stacking={"mode": "normal"}, fillOpacity=70, lineWidth=0 if bars else 1)
    if bars:
        custom.update(drawStyle="bars", fillOpacity=85, barAlignment=0)
    return {"type": "timeseries", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "custom": custom}, "overrides": list(overrides)},
            "options": {"legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}

# ---------------------------------------------------------------- AWS month
row("AWS egress this month (first 100 GiB free, then about $0.09/GB)")
place({"type": "gauge", "title": "AWS data out this month",
       "description": "Everything the AWS bastion sent to the internet this UTC month: every site, livecam and Immich viewing from outside, and uploads it forwards into the house. From egress-tracker on service (bastion ens5 counter). The month the tracker started in (Dec 2026) was partly estimated from nginx logs.",
       "targets": [target("max(aws_egress_month_bytes)", instant=True)],
       "fieldConfig": {"defaults": {"unit": "bytes", "decimals": 1, "min": 0, "max": 100 * GIB,
                                    "thresholds": {"mode": "absolute", "steps": [
                                        {"color": "green", "value": None}, {"color": "orange", "value": 70 * GIB},
                                        {"color": "red", "value": 100 * GIB}]}}, "overrides": []},
       "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "showThresholdMarkers": True,
                   "showThresholdLabels": False}}, 0, 5, 6)
place(stat("Projected month end", "max(aws_egress_projected_bytes)",
           "This month's total so far, extrapolated at its average daily rate. Alerts past 100 GiB (after day 5).",
           steps=[{"color": "text", "value": None}, {"color": "orange", "value": 70 * GIB},
                  {"color": "red", "value": 100 * GIB}]), 5, 4, 6)
place(stat("Projected cost", "clamp_min(max(aws_egress_projected_bytes) - max(aws_egress_free_bytes), 0) / 1024^3 * 0.09",
           "Only what the projection goes past the free 100 GiB, at $0.09/GB. Doesn't include ECR pulls or S3 reads by the house, which the bastion never sees.",
           unit="currencyUSD", decimals=2,
           steps=[{"color": "text", "value": None}, {"color": "red", "value": 0.01}]), 9, 4, 6)
place(stat("Uploads forwarded into the house", "max(aws_egress_month_upload_bytes)",
           "Bytes the bastion sent down the WireGuard tunnel this month: mostly phone uploads to Immich from outside, plus requests. They count as egress, so backing up at home (immich-lan) is free.",
           steps=[{"color": "text", "value": None}]), 13, 4, 6)
place(stat("House download now", "sum(rate(home_wan_receive_bytes_total[2m])) * 8",
           "The whole house's internet download right now (the router's WAN port).", unit="bps"), 17, 3, 3)
place(stat("House upload now", "sum(rate(home_wan_transmit_bytes_total[2m])) * 8",
           "The whole house's internet upload right now. Remote camera and Immich viewing uses this.", unit="bps"), 17, 3, 3)
panels[-1]["gridPos"]["y"] = y + 3
place(stat("Media pulled from the house", "max(aws_month_from_house_bytes)",
           "Bytes the house sent up the tunnel to the bastion this month: pages, photos and video served to people outside. Free on the AWS side, but it uses the house's upload.",
           steps=[{"color": "text", "value": None}]), 20, 4, 6)
y += 6

# ---------------------------------------------------------------- live traffic
row("Traffic right now")
place(series("House internet (router WAN)",
             "Everything in and out of the house's internet connection, lab and home together.",
             [target("sum(rate(home_wan_receive_bytes_total[2m])) * 8", "download", ref="A"),
              target("sum(rate(home_wan_transmit_bytes_total[2m])) * 8", "upload", ref="B")],
             "bps", [fixed("download", "blue"), fixed("upload", "orange")]), 0, 12, 8)
B = 'instance="bastion"'
place(series("AWS bastion",
             "To internet = billed egress. Pulled from house = media and pages the tunnel brought up to serve. Sent into house = uploads and requests forwarded down (also billed, inside 'to internet').",
             [target(f'rate(node_network_transmit_bytes_total{{{B},device="ens5"}}[2m]) * 8', "to internet (billed)", ref="A"),
              target(f'rate(node_network_receive_bytes_total{{{B},device="ens5"}}[2m]) * 8', "from internet", ref="B"),
              target(f'rate(node_network_receive_bytes_total{{{B},device="wg0"}}[2m]) * 8', "pulled from house", ref="C"),
              target(f'rate(node_network_transmit_bytes_total{{{B},device="wg0"}}[2m]) * 8', "sent into house", ref="D")],
             "bps", [fixed("to internet (billed)", "red"), fixed("from internet", "green"),
                     fixed("pulled from house", "purple"), fixed("sent into house", "yellow")]), 12, 12, 8)
y += 8

# ---------------------------------------------------------------- by site
row("What's using the AWS edge (bytes served per site)")
SITE = ('{job="nginx", layer="edge"} | json vhost="host", bytes="bytes" '
        '| vhost=~"([a-z0-9-]+\\\\.)?levantine\\\\.io"')
place({"type": "bargauge", "title": "By site, for the selected time range",
       "description": "Response bytes the public edge served per site (nginx logs; excludes headers, TLS and tunnel overhead, so slightly under the billed figure). Loki keeps about two weeks.",
       "targets": [target(f"topk(12, sum by (vhost) (sum_over_time({SITE} | unwrap bytes [$__range])))",
                          "{{vhost}}", instant=True, ds=LOKI)],
       "fieldConfig": {"defaults": {"unit": "bytes", "decimals": 1, "min": 0, "color": {"mode": "fixed", "fixedColor": "blue"}},
                       "overrides": []},
       "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": False,
                   "reduceOptions": {"calcs": ["lastNotNull"]}, "valueMode": "text"}}, 0, 9, 9, ds=LOKI)
place(series("By site over time",
             "Bytes served per site per interval, stacked.",
             [target(f"topk(8, sum by (vhost) (sum_over_time({SITE} | unwrap bytes [$__interval])))",
                     "{{vhost}}", ds=LOKI, interval="1h")],
             "bytes", stack=True, ds=LOKI, bars=True), 9, 15, 9, ds=LOKI)
y += 9

# ---------------------------------------------------------------- lab
row("Inside the lab (which machine is busy)")
DEV = 'device!~"lo|veth.*|docker.*|br-.*|tap.*|fw.*|vmbr.*|wg.*|cali.*|flannel.*|cni.*",instance!="bastion"'
def lab(metric):
    return (f'topk(8, label_replace(sum by (instance) (rate({metric}{{{DEV}}}[5m])) * 8, '
            f'"host", "$1", "instance", "([^.:]+).*"))')
place(series("Sending", "Network transmit per machine (physical and VM NICs; a hypervisor's NIC also carries its VMs' traffic).",
             [target(lab("node_network_transmit_bytes_total"), "{{host}}")], "bps"), 0, 12, 8)
place(series("Receiving", "Network receive per machine.",
             [target(lab("node_network_receive_bytes_total"), "{{host}}")], "bps"), 12, 12, 8)
y += 8

dash = {"uid": "network", "title": "Network & egress", "tags": ["fleet", "network"],
        "schemaVersion": 39, "refresh": "1m", "time": {"from": "now-24h", "to": "now"},
        "timezone": "browser", "editable": True, "graphTooltip": 1, "panels": panels,
        "description": "AWS egress against the free 100 GiB, the house's internet connection, what each public site serves, and which lab machine is busy."}
json.dump(dash, open(sys.argv[1], "w", encoding="utf-8", newline="\n"), indent=1)
print(len(panels), "panels")
