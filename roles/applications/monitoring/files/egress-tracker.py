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
    The DD-WRT home router's WAN counters (fetchif.cgi, a read-only page its
    own bandwidth graph uses), exported as plain counters for rate().
"""

import base64
import calendar
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PROM_URL = os.environ.get("PROM_URL", "http://localhost:9090/prometheus")
LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100")
OUT = os.environ.get("OUT", "/var/lib/node_exporter/textfile/egress.prom")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/egress-tracker")
APPROLE_ENV = os.environ.get("APPROLE_ENV", "/etc/vault-approle.env")
ROUTER_URL = os.environ.get("ROUTER_URL", "http://10.69.69.1")
ROUTER_WAN_IF = os.environ.get("ROUTER_WAN_IF", "eth0")
ROUTER_KV = os.environ.get("ROUTER_KV", "kv/data/ddwrt/admin")
# AWS's "100 GB" is GiB, the same figure livecam's meter uses.
FREE_BYTES = int(os.environ.get("FREE_BYTES", str(100 * 1024 ** 3)))
CRED_MAX_AGE = 24 * 3600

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


def parse_fetchif(text, iface):
    """`/proc/net/dev`-style line for iface -> (rx_bytes, tx_bytes)."""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(iface + ":"):
            fields = line.split(":", 1)[1].split()
            return int(fields[0]), int(fields[8])
    raise ValueError(f"{iface} not in router reply")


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


def read_env(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def router_credentials(force=False):
    path = os.path.join(STATE_DIR, "router.cred")
    if not force and os.path.exists(path) and time.time() - os.path.getmtime(path) < CRED_MAX_AGE:
        with open(path) as f:
            return f.read().strip()
    env = read_env(APPROLE_ENV)
    vault = env.get("VAULT_ADDR", "https://vault.levantine.io:8443").rstrip("/")
    login = http_json(f"{vault}/v1/auth/approle/login",
                      data=json.dumps({"role_id": env["VAULT_ROLE_ID"],
                                       "secret_id": env["VAULT_SECRET_ID"]}).encode(),
                      headers={"Content-Type": "application/json"})
    token = login["auth"]["client_token"]
    try:
        d = http_json(f"{vault}/v1/{ROUTER_KV}", headers={"X-Vault-Token": token})["data"]["data"]
    finally:
        try:
            urllib.request.urlopen(urllib.request.Request(
                f"{vault}/v1/auth/token/revoke-self", data=b"", headers={"X-Vault-Token": token}),
                timeout=10, context=ssl.create_default_context())
        except Exception:
            pass
    cred = f"{d.get('username', 'admin')}:{d['password']}"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(cred)
    return cred


def router_counters():
    for attempt in (0, 1):
        cred = router_credentials(force=attempt == 1)
        req = urllib.request.Request(
            f"{ROUTER_URL}/fetchif.cgi?{ROUTER_WAN_IF}",
            headers={"Authorization": "Basic " + base64.b64encode(cred.encode()).decode()})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return parse_fetchif(r.read().decode(errors="replace"), ROUTER_WAN_IF)
        except urllib.error.HTTPError as e:
            if e.code == 401 and attempt == 0:
                continue
            raise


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
            "# HELP home_wan_receive_bytes_total Bytes the house received from the internet (DD-WRT WAN).",
            "# TYPE home_wan_receive_bytes_total counter",
            f"home_wan_receive_bytes_total {rx}",
            "# HELP home_wan_transmit_bytes_total Bytes the house sent to the internet (DD-WRT WAN).",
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
