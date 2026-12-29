#!/usr/bin/env python3
"""Month-to-date AWS egress and house internet counters, for Prometheus.

Runs once a minute on `service` (egress-tracker.timer) and writes
/var/lib/node_exporter/textfile/egress.prom.

AWS egress
    Everything the public edge sends to the internet leaves through the AWS
    bastion's ens5, so its transmit counter is the billed EC2 egress: media to
    viewers *and* uploads forwarded into the house over WireGuard (a phone's
    upload enters AWS free, then leaves again down the tunnel). Prometheus
    scrapes the bastion's node_exporter over wg0, but keeps only 15 days, so a
    calendar-month total has to be accumulated here. AWS bills by UTC month.

    Not counted: egress that never touches the bastion -- ECR image pulls and
    S3 reads by the house. AWS's Free Tier API (GetFreeTierUsage) lists nothing
    for this account, so there is no free account-wide number to add.

House internet
    The home router's WAN counters, from the node exporter OpenWrt runs
    (roles/applications/openwrt), exported as plain counters for rate().
"""

import calendar
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request

PROM_URL = os.environ.get("PROM_URL", "http://localhost:9090/prometheus")
LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100")
OUT = os.environ.get("OUT", "/var/lib/node_exporter/textfile/egress.prom")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/egress-tracker")
ROUTER_URL = os.environ.get("ROUTER_URL", "http://10.69.69.1:9100/metrics")
ROUTER_WAN_IF = os.environ.get("ROUTER_WAN_IF", "wan")
# AWS's "100 GB" is GiB, the same figure livecam's meter uses.
FREE_BYTES = int(os.environ.get("FREE_BYTES", str(100 * 1024 ** 3)))

# Counter name -> (metric, device) on the bastion.
COUNTERS = {
    "ens5_tx": ("node_network_transmit_bytes_total", "ens5"),
    "ens5_rx": ("node_network_receive_bytes_total", "ens5"),
    "wg0_tx": ("node_network_transmit_bytes_total", "wg0"),
    "wg0_rx": ("node_network_receive_bytes_total", "wg0"),
}


# --- pure logic (tested) -----------------------------------------------------

def month_key(now):
    return now.strftime("%Y-%m")


def month_start(now):
    return dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc)


def month_fraction(now):
    days = calendar.monthrange(now.year, now.month)[1]
    return (now - month_start(now)).total_seconds() / (days * 86400)


def accumulate(state, readings, now):
    """Fold the latest counter readings into the month-to-date totals.

    A reading lower than the last one means the counter restarted (bastion
    reboot), so the whole new value is the delta. A new UTC month starts the
    totals from zero; the delta since the last reading goes to the new month.
    """
    key = month_key(now)
    if state.get("month") != key:
        state["month"] = key
        state["totals"] = {k: 0 for k in COUNTERS}
        state["seeded"] = False
    last = state.setdefault("last", {})
    totals = state.setdefault("totals", {k: 0 for k in COUNTERS})
    for name, value in readings.items():
        prev = last.get(name)
        if prev is not None:
            delta = value - prev if value >= prev else value
            totals[name] = totals.get(name, 0) + delta
        last[name] = value
    return state


def projected(total, now):
    """Linear projection to the month's end; unprojected in the first day."""
    frac = month_fraction(now)
    days_in = frac * calendar.monthrange(now.year, now.month)[1]
    if days_in < 1:
        return total
    return total / frac


def parse_node_exporter(text, iface):
    """node_exporter metrics page -> (rx_bytes, tx_bytes) of iface."""
    out = []
    for way in ("receive", "transmit"):
        prefix = f'node_network_{way}_bytes_total{{device="{iface}"}} '
        for line in text.splitlines():
            if line.startswith(prefix):
                out.append(int(float(line[len(prefix):])))
                break
        else:
            raise ValueError(f"{iface} not in router reply")
    return tuple(out)


# --- I/O ---------------------------------------------------------------------

def http_json(url, data=None, headers=None, timeout=10):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return json.load(r)


def prom_query(q):
    url = f"{PROM_URL}/api/v1/query?" + urllib.parse.urlencode({"query": q})
    d = http_json(url)
    if d.get("status") != "success":
        raise RuntimeError(f"prometheus: {d}")
    return d["data"]["result"]


def bastion_readings():
    readings = {}
    for name, (metric, dev) in COUNTERS.items():
        res = prom_query(f'{metric}{{instance="bastion",device="{dev}"}}')
        if not res:
            raise RuntimeError(f"no {metric} for {dev}")
        readings[name] = int(float(res[0]["value"][1]))
    return readings


def loki_seed(now):
    """Edge-nginx body bytes since the month started -- a first-run estimate
    for the days before this tracker existed (a slight undercount: no headers,
    TLS or tunnel overhead)."""
    secs = int((now - month_start(now)).total_seconds())
    if secs < 3600:
        return 0
    q = (f'sum(sum_over_time({{job="nginx", layer="edge"}} | json bytes="bytes" '
         f'| unwrap bytes [{secs}s]))')
    url = f"{LOKI_URL}/loki/api/v1/query?" + urllib.parse.urlencode({"query": q, "time": int(now.timestamp())})
    d = http_json(url, timeout=120)
    res = d.get("data", {}).get("result", [])
    return int(float(res[0]["value"][1])) if res else 0


def router_counters():
    with urllib.request.urlopen(ROUTER_URL, timeout=10) as r:
        return parse_node_exporter(r.read().decode(errors="replace"), ROUTER_WAN_IF)


def load_state():
    try:
        with open(os.path.join(STATE_DIR, "state.json")) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def save_state(state):
    path = os.path.join(STATE_DIR, "state.json")
    with open(path + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)


def main():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    state = load_state()
    lines = []

    aws_up = 1
    try:
        readings = bastion_readings()
        accumulate(state, readings, now)
        if not state.get("seeded") and not state.get("seed_done_" + state["month"]):
            # First run in a month that started before the tracker did.
            if state["totals"]["ens5_tx"] == 0 and now.day > 1:
                try:
                    state["totals"]["ens5_tx"] = loki_seed(now)
                    state["seeded"] = True
                except Exception as e:
                    print(f"seed from Loki failed: {e}", file=sys.stderr)
            state["seed_done_" + state["month"]] = True
        save_state(state)
    except Exception as e:
        aws_up = 0
        print(f"bastion counters unavailable: {e}", file=sys.stderr)

    if state.get("month") == month_key(now):
        t = state["totals"]
        lines += [
            "# HELP aws_egress_month_bytes Bytes the AWS bastion sent to the internet this UTC month (billed egress).",
            "# TYPE aws_egress_month_bytes gauge",
            f'aws_egress_month_bytes{{source="bastion"}} {t["ens5_tx"]}',
            "# HELP aws_ingress_month_bytes Bytes the AWS bastion received this UTC month (free).",
            "# TYPE aws_ingress_month_bytes gauge",
            f"aws_ingress_month_bytes {t['ens5_rx']}",
            "# HELP aws_egress_month_upload_bytes Bytes forwarded from the bastion into the house this month (uploads and requests); part of the egress.",
            "# TYPE aws_egress_month_upload_bytes gauge",
            f"aws_egress_month_upload_bytes {t['wg0_tx']}",
            "# HELP aws_month_from_house_bytes Bytes pulled up from the house through the tunnel this month (media served out).",
            "# TYPE aws_month_from_house_bytes gauge",
            f"aws_month_from_house_bytes {t['wg0_rx']}",
            "# HELP aws_egress_projected_bytes Month-end egress if the month continues at its average rate so far.",
            "# TYPE aws_egress_projected_bytes gauge",
            f"aws_egress_projected_bytes {int(projected(t['ens5_tx'], now))}",
            "# HELP aws_egress_month_seeded 1 if part of this month's total was estimated from nginx logs (tracker started mid-month).",
            "# TYPE aws_egress_month_seeded gauge",
            f"aws_egress_month_seeded {1 if state.get('seeded') else 0}",
        ]
    lines += [
        "# HELP aws_egress_free_bytes Monthly free internet egress allowance.",
        "# TYPE aws_egress_free_bytes gauge",
        f"aws_egress_free_bytes {FREE_BYTES}",
        "# HELP aws_egress_tracker_up 1 if the bastion's counters were read this run.",
        "# TYPE aws_egress_tracker_up gauge",
        f"aws_egress_tracker_up {aws_up}",
    ]

    try:
        rx, tx = router_counters()
        lines += [
            "# HELP home_wan_receive_bytes_total Bytes the house received from the internet (router WAN).",
            "# TYPE home_wan_receive_bytes_total counter",
            f"home_wan_receive_bytes_total {rx}",
            "# HELP home_wan_transmit_bytes_total Bytes the house sent to the internet (router WAN).",
            "# TYPE home_wan_transmit_bytes_total counter",
            f"home_wan_transmit_bytes_total {tx}",
            "home_wan_up 1",
        ]
    except Exception as e:
        print(f"router counters unavailable: {e}", file=sys.stderr)
        lines.append("home_wan_up 0")

    lines.append(f"egress_tracker_last_run_timestamp {int(now.timestamp())}")
    tmp = OUT + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)


if __name__ == "__main__":
    main()
