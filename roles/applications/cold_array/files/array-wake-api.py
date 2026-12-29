#!/usr/bin/env python3
"""Cold array wake API, on the 3800XT (cold-array-wake-api.service).

The array rests PARKED (drives stopped, enclosure off USB; see array-park).
Immich's proxies ask here when a cold-stored original is requested:

  GET  /status            {"state": parked|waking|online|quarantined, ...}
  POST /wake?reason=user  start array-wake (user = the web prompt's "Yes")
  GET  /miss              nginx's error_page for asset-file requests: is this
                          failure "it's in cold storage"? Headers from nginx:
                          X-Upstream-Status, X-Original-URI, X-Original-UA.
                          The phone app can't show the web prompt, so an app
                          request wakes the array by itself (reason=app).

Only the two Immich proxies may call it (vmwarebastion for
immich.levantine.io, service for immich-lan.levantine.io); they check the
Immich login first (auth_request), so only logged-in family can wake the
drives. array-wake caps user/app wakes per day as well.
"""
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BIND = os.environ.get("BIND", "192.168.1.253")
PORT = int(os.environ.get("PORT", "8790"))
ALLOWED = set(os.environ.get("ALLOWED", "192.168.1.10 192.168.1.50").split())
CONFIG = os.environ.get("CONFIG", "/etc/cold-array/config")
WAKE_CMD = os.environ.get("WAKE_CMD", "/usr/local/sbin/array-wake")
APP_UA = re.compile(r"^(Immich_|Dart/)", re.I)
# Asset requests whose failure can mean "the file is on the parked array".
COLD_URI = re.compile(r"^/api/assets/[^/?]+/(original|video/playback)(\?|$)")
THUMB_URI = re.compile(r"^/api/assets/[^/?]+/thumbnail\?(.*&)?size=(fullsize|original)(&|$)")
ETA_S = 90


def read_config(path=CONFIG):
    cfg = {}
    try:
        with open(path) as f:
            for line in f:
                m = re.match(r'^([A-Z_]+)="?([^"#\n]*)"?', line)
                if m:
                    cfg[m.group(1)] = m.group(2).strip()
    except OSError:
        pass
    return cfg


class Array:
    """The array's state, read the same way the shell helpers do."""

    def __init__(self, cfg):
        self.flag = cfg.get("FLAG", "/etc/cold-array/QUARANTINED")
        self.pool = cfg.get("POOL", "/mnt/array")
        self.rundir = cfg.get("RUNDIR", "/run/cold-array")
        self.state_dir = cfg.get("STATE", "/var/lib/cold-array")
        self.cap = int(cfg.get("WAKE_CAP", "12") or 12)

    def _read(self, name, default=""):
        try:
            with open(os.path.join(self.rundir, name)) as f:
                return f.read().strip()
        except OSError:
            return default

    def state(self):
        if os.path.exists(self.flag):
            return "quarantined"
        if os.path.exists(os.path.join(self.rundir, "transition")):
            return "waking"
        if os.path.ismount(self.pool):
            return "online"
        return "parked"

    def wakes_today(self):
        try:
            with open(os.path.join(self.state_dir, f"wakes.{dt.date.today():%Y-%m-%d}")) as f:
                return int(f.read().strip() or 0)
        except (OSError, ValueError):
            return 0

    def status(self):
        st = self.state()
        out = {"state": st, "since": int(self._read("since", "0") or 0),
               "reason": self._read("wake_reason") if st == "online" else None,
               "wakes_today": self.wakes_today(), "wake_cap": self.cap}
        if st == "waking":
            out["eta_s"] = max(5, ETA_S - (int(time.time()) - out["since"]))
        return out

    def wake(self, reason, runner=subprocess.run):
        """Start a wake in the background. Returns (http_status, body)."""
        st = self.state()
        if st == "quarantined":
            return 409, {"state": st, "message": "The archive disks are offline for maintenance."}
        if st in ("online", "waking"):
            return 200, self.status()
        if self.wakes_today() >= self.cap:
            return 429, {"state": st, "message": "The archive disks have been woken too often today; "
                                                 "they come online automatically overnight."}
        runner(["systemd-run", "--no-block", "--collect", f"--unit=cold-array-wake-{int(time.time())}",
                WAKE_CMD, reason], check=False, capture_output=True)
        # array-wake marks the transition within milliseconds.
        for _ in range(20):
            if self.state() != "parked":
                break
            time.sleep(0.1)
        return 202, {"state": "waking", "eta_s": ETA_S}

    def miss(self, upstream_status, uri, ua, runner=subprocess.run):
        """nginx's error_page for an asset-file request. Returns (status, headers, body)."""
        try:
            code = int((upstream_status or "404").split(",")[-1].strip())
        except ValueError:
            code = 404
        if not (COLD_URI.match(uri or "") or THUMB_URI.match(uri or "")):
            return code, {}, {"message": "Not found"}
        st = self.state()
        if st == "online":
            return code, {}, {"message": "Not found"}
        if st == "parked" and APP_UA.match(ua or ""):
            status, _ = self.wake("app", runner=runner)
            st = "waking" if status == 202 else self.state()
        if st == "quarantined":
            return 503, {"X-Cold-Archive": "unavailable"}, {
                "message": "This item is in cold storage, which is offline for maintenance."}
        return 503, {"X-Cold-Archive": st, "Retry-After": "60"}, {
            "message": "This item is in cold storage. The archive disks take a few seconds to "
                       "1-2 minutes to come online; please try again shortly."}


class Handler(BaseHTTPRequestHandler):
    array = None
    server_version = "cold-array-wake/1"

    def _send(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _allowed(self):
        if self.client_address[0] in ALLOWED:
            return True
        self._send(403, {"message": "forbidden"})
        return False

    def do_GET(self):
        if not self._allowed():
            return
        path = urlparse(self.path).path
        if path == "/status":
            self._send(200, self.array.status())
        elif path == "/miss":
            status, headers, body = self.array.miss(self.headers.get("X-Upstream-Status"),
                                                    self.headers.get("X-Original-URI"),
                                                    self.headers.get("X-Original-UA"))
            self._send(status, body, headers)
        else:
            self._send(404, {"message": "not found"})

    def do_POST(self):
        if not self._allowed():
            return
        u = urlparse(self.path)
        if u.path != "/wake":
            self._send(404, {"message": "not found"})
            return
        reason = parse_qs(u.query).get("reason", ["user"])[0]
        if reason not in ("user", "app"):
            reason = "user"
        status, body = self.array.wake(reason)
        self._send(status, body)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))


def main():
    Handler.array = Array(read_config())
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
