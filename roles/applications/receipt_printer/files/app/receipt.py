#!/usr/bin/env python3
"""Receipt log: the home lab printed like an old computer room teletype.

Managed by ansible (roles/applications/receipt_printer). Runs in a container
on dockerhost2. Stdlib only.

Every day starts with a few status lines; every Zammad ticket event (opened,
updates, closed) is one line; at the summary time (00:00 by default) a short
end-of-day block, a cut, and the next day's header. Lines are facts only,
truncated to the paper width (56 cols Font B, or 42 Font A), never wrapped.

Everything goes to the log (SQLite, 60 days), which the web console previews
as a receipt with live data. The printer (Epson TM-T88V, raw ESC/POS over
TCP 9100) only ever gets lines produced while it is enabled -- never
retroactively. From the console, past lines, the header, the summary, a
ticket recap or custom text can be printed on demand.

    receipt.py                 run (loop + console on :8080)
    receipt.py --header        append (and print, if enabled) a header now
    receipt.py --eod           append a summary now
    receipt.py --sample        print a header + summary to stdout, change nothing
"""
import copy
import datetime as dt
import html
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "receipt.db")
PROM = os.environ.get("PROMETHEUS_URL", "http://service.internal.levantine.io:9090/prometheus").rstrip("/")
LOKI = os.environ.get("LOKI_URL", "http://service.internal.levantine.io:3100").rstrip("/")
ZAMMAD = os.environ.get("ZAMMAD_URL", "http://service.internal.levantine.io:8080").rstrip("/")
ZAMMAD_TOKEN = os.environ.get("ZAMMAD_API_TOKEN", "")
LISTEN = os.environ.get("LISTEN", "0.0.0.0:8080")
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "https://service.levantine.io")
ADMIN_GROUP = os.environ.get("ADMIN_GROUP", "admins")
KEEP_DAYS = 60
POLL_SECONDS = 60
HERE = os.path.dirname(os.path.abspath(__file__))

# Hypervisors by node_exporter instance, shown in this order.
HOSTS = [("3800XT", "10.69.69.40:9100"), ("FX8200", "10.69.69.41:9100")]
HOST_ALIASES = {"10.69.69.40": "3800XT", "10.69.69.41": "FX8200"}
ROUTER = "10.69.69.1:9100"

DEFAULT_CONFIG = {
    "width": 56,                        # 56 = Font B, 42 = Font A
    "lines": {
        "host":    {"on": True, "up": True, "ld": True, "pve": True, "k": True, "vm": True},
        "faults":  {"on": True, "max_names": 6},
        "tickets": {"open": True, "close": True,
                    "rca": True, "esc": True, "human": True, "other": True,
                    "diag": False, "model": False, "flap": False},
        "tkt":     {"on": True, "tickets": True, "wan": True, "aws": True},
        "bkp":     {"on": True},
        "sec":     {"on": True, "ban": True, "auth": True, "ssh": True, "unexp": True},
        "hw":      {"on": True, "temp": True, "smart": True, "wear": True, "array": True},
        "fun":     {"on": True, "photo": True, "cam": True, "tl": True},
    },
    "filters": {"skip_alerts": [], "min_sev": "I"},  # C > W > I; "-" (unknown) always passes
    "schedule": {"summary_at": "00:00", "cut": True, "header_after_cut": True},
    "printer": {"address": os.environ.get("PRINTER_HOST", ""), "enabled": False},
}
SEV_RANK = {"C": 3, "W": 2, "I": 1}


# ----------------------------------------------------------------- helpers --
def now():
    return time.time()


def local(ts):
    return dt.datetime.fromtimestamp(ts)


def fit(s, width):
    """One line, hard limit, truncated with ~ (never wrapped)."""
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= width else s[:width - 1] + "~"


def rule(prefix, width, ch):
    return (prefix + ch * width)[:width]


def fmt_dur(sec):
    sec = max(0, int(sec))
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    if d:
        return f"{d}d{h:02d}h"
    if h:
        return f"{h}h{m:02d}m"
    return f"{m}m"


def fmt_load(x):
    if x < 1:
        return f"{x:.2f}"[1:]
    if x < 10:
        return f"{x:.1f}"
    return f"{x:.0f}"


def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("", "K", "M", "G", "T"):
        if n < 1000 or unit == "T":
            if unit == "":
                return f"{n:.0f}"
            return f"{n:.1f}{unit}" if n < 100 else f"{n:.0f}{unit}"
        n /= 1000
    return f"{n:.0f}T"


def abbrev(name, cap):
    """CamelCase name with each word cut to `cap` letters (None: as is)."""
    if not cap:
        return name
    return "".join(w[:cap] for w in re.findall(r"[A-Z0-9][a-z0-9]*|[a-z0-9]+", name)) or name


def tz_abbr(ts):
    z = time.localtime(ts).tm_zone or ""
    return z if len(z) <= 5 else "".join(w[0] for w in z.split())


def short_host(instance):
    h = (instance or "").split(":")[0].replace(".internal.levantine.io", "")
    return HOST_ALIASES.get(h, h)


def deep_merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


# --------------------------------------------------------------- data I/O --
def http_json(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"null")


def prom(query):
    """[(labels, float)] for an instant query; [] on any error."""
    try:
        d = http_json(f"{PROM}/api/v1/query?" + urllib.parse.urlencode({"query": query}))
        return [(r["metric"], float(r["value"][1])) for r in d["data"]["result"]]
    except Exception:
        return []


def prom1(query, default=None):
    r = prom(query)
    return r[0][1] if r else default


def loki(query):
    """[(labels, float)] for a Loki metric (instant) query; [] on error."""
    try:
        d = http_json(f"{LOKI}/loki/api/v1/query?" + urllib.parse.urlencode(
            {"query": query, "time": str(int(now() * 1e9))}))
        return [(r["metric"], float(r["value"][1])) for r in d["data"]["result"]]
    except Exception:
        return []


def zammad(path):
    return http_json(f"{ZAMMAD}/api/v1/{path}", {"Authorization": f"Token token={ZAMMAD_TOKEN}",
                                                 "Accept": "application/json"})


# ------------------------------------------------------- status snapshots --
def collect_header():
    hosts = []
    t = now()
    for name, inst in HOSTS:
        boot = prom1(f'node_boot_time_seconds{{instance="{inst}"}}')
        loads = [prom1(f'node_load{n}{{instance="{inst}"}}') for n in (1, 5, 15)]
        rel = prom(f'node_uname_info{{instance="{inst}"}}')
        pve = prom(f'pve_version_info{{instance="{inst}"}}')
        run = prom1(f'pve_guests{{instance="{inst}",state="running"}}')
        stop = prom1(f'pve_guests{{instance="{inst}",state="stopped"}}')
        hosts.append({
            "name": name,
            "up": (t - boot) if boot else None,
            "ld": loads if all(x is not None for x in loads) else None,
            "k": rel[0][0].get("release", "").replace("-pve", "") if rel else None,
            "pve": pve[0][0].get("version") if pve else None,
            "vm": [int(run), int(stop or 0)] if run is not None else None,
        })
    faults = {}
    for m, _ in prom('ALERTS{alertstate="firing"}'):
        faults[m.get("alertname", "?")] = faults.get(m.get("alertname", "?"), 0) + 1
    return {"hosts": hosts, "faults": faults}


BACKUPS = [
    ("authentik", "authentik_backup_last_success_timestamp"),
    ("immichS3", "immich_archive_last_success_timestamp"),
    ("frigateS3", "frigate_archive_last_success_timestamp"),
    ("timelapse", "timelapse_last_backup_success_timestamp"),
]


def collect_eod(start, end, zstats):
    """Totals for the roll day [start, end)."""
    w = max(60, int(end - start))
    rng = f"[{w}s]"
    snap = collect_header()
    wan_in = prom1(f'increase(node_network_receive_bytes_total{{instance="{ROUTER}",device="wan"}}{rng})')
    wan_out = prom1(f'increase(node_network_transmit_bytes_total{{instance="{ROUTER}",device="wan"}}{rng})')
    aws_mo = prom1("max(aws_egress_month_bytes)")
    aws_day = prom1(f"max(delta(aws_egress_month_bytes{rng}))")
    # Backups: each must have succeeded within 36 h; the two git/S3 jobs on
    # service count as failed while their unit is in "failed".
    bk_total, bk_stale = 0, []
    for name, metric in BACKUPS:
        v = prom1(f"max({metric})")
        if v is None:
            continue
        bk_total += 1
        if end - v > 36 * 3600:
            bk_stale.append(name)
    for m, v in prom("app_backup_last_success_timestamp"):
        bk_total += 1
        if end - v > 36 * 3600:
            bk_stale.append(m.get("app", "?"))
    for unit, name in (("vault-secrets-backup.service", "vault"), ("opnsense-config-backup.service", "opnsense")):
        r = prom(f'node_systemd_unit_state{{name="{unit}",state="failed"}}')
        if r:
            bk_total += 1
            if r[0][1] == 1:
                bk_stale.append(name)
    auth = {}
    for m, v in loki(f'sum by (user) (count_over_time({{container=~"authentik-server.*"}} |= "\\"action\\": \\"login\\"" | json user="user.username" {rng}))'):
        u = m.get("user", "?").split("@")[0]
        if u.startswith("guest-"):
            u = "guest"
        auth[u] = auth.get(u, 0) + int(v)
    ssh = loki(f'sum(count_over_time({{job="journal", unit=~"ssh.service|sshd.service"}} |= "Accepted" |= "CERT" {rng}))')
    cam = loki(f'sum(count_over_time({{container="livecam"}} |= "player-stats user=" {rng}))')
    hot = prom(f"topk(1, max_over_time(node_hwmon_temp_celsius{rng}))")
    smart_bad = (prom1("count(smartctl_device_smart_status == 0)", 0) or 0) + (prom1("count(array_smart_healthy == 0)", 0) or 0)
    return dict(snap, **{
        "tkt": zstats,
        "wan": [wan_in, wan_out] if wan_in is not None else None,
        "aws": [aws_day, aws_mo] if aws_mo is not None else None,
        "bkp": [bk_total - len(bk_stale), bk_total, bk_stale] if bk_total else None,
        # Our own bans only: the community blocklist (origin CAPI) is ~15k.
        "ban": prom1('sum(cs_active_decisions{origin!="CAPI"})'),
        "auth": auth,
        "ssh": int(ssh[0][1]) if ssh else None,
        "unexp": zstats.get("unexp") if zstats else None,
        "temp": [hot[0][1], short_host(hot[0][0].get("instance"))] if hot else None,
        "smart": int(smart_bad) if prom("smartctl_device_smart_status") else None,
        "wear": prom1("max(smartctl_device_percentage_used)"),
        "array": [prom1("max(array_wakes_today)"), prom1("max(array_parked)")],
        "photo": prom1(f"sum(increase(immich_archive_objects{rng}))"),
        "cam": (cam[0][1] / 60.0) if cam else None,
        "tl": prom1("sum(timelapse_frames_yesterday)"),
    })


# ------------------------------------------------------------- formatters --
def fmt_host_lines(snap, cfg):
    W, H = cfg["width"], cfg["lines"]["host"]
    out = []
    if H.get("on"):
        for h in snap.get("hosts", []):
            parts = [h["name"]]
            if H.get("up") and h.get("up") is not None:
                parts.append("up" + fmt_dur(h["up"]))
            if H.get("ld") and h.get("ld"):
                parts.append("ld" + "/".join(fmt_load(x) for x in h["ld"]))
            if H.get("pve") and h.get("pve"):
                parts.append("pve" + h["pve"])
            if H.get("k") and h.get("k"):
                parts.append("k" + h["k"])
            if H.get("vm") and h.get("vm"):
                parts.append(f"vm{h['vm'][0]}/{h['vm'][1]}")
            out.append(fit(" ".join(parts), W))
    F = cfg["lines"]["faults"]
    if F.get("on"):
        f = snap.get("faults", {})
        names = sorted(f.items(), key=lambda kv: (-kv[1], kv[0]))[:max(0, int(F.get("max_names", 6)))]
        # Shorten the names before truncating the line: words lose their
        # tails (HighChipTemperature -> HighChipTemp), then harder.
        for cap in (None, 5, 4, 3):
            line = f"FLT{sum(f.values())} " + " ".join(f"{abbrev(n, cap)}{c}" for n, c in names)
            if len(line) <= W:
                break
        out.append(fit(line, W))
    return out


def fmt_header(ev, cfg):
    W = cfg["width"]
    t = local(ev["ts"])
    tz = tz_abbr(ev["ts"])
    return [rule(f"={t:%Y-%m-%d} {t:%a}".upper() + f" {t:%H:%M} {tz}=", W, "=")] + fmt_host_lines(ev["snap"], cfg)


def fmt_eod(ev, cfg):
    W, L = cfg["width"], cfg["lines"]
    s = ev["snap"]
    out = [rule(f"-END {ev['day']} {ev.get('at', '23:59')}-", W, "-")] + fmt_host_lines(s, cfg)
    T = L["tkt"]
    if T.get("on"):
        p = []
        z = s.get("tkt") or {}
        if T.get("tickets") and z:
            p.append(f"TKT+{z.get('opened', 0)}-{z.get('closed', 0)} open{z.get('open', 0)}")
        if T.get("wan") and s.get("wan"):
            p.append(f"WAN in{fmt_bytes(s['wan'][0])} out{fmt_bytes(s['wan'][1])}")
        if T.get("aws") and s.get("aws"):
            d, mo = s["aws"]
            p.append(f"AWS{fmt_bytes(d or 0)}/mo{fmt_bytes(mo)}")
        if p:
            out.append(fit(" ".join(p), W))
    p = []
    if L["bkp"].get("on") and s.get("bkp"):
        ok, tot, stale = s["bkp"]
        p.append(f"BKP ok{ok}/{tot}" + (" stale:" + ",".join(stale) if stale else ""))
    S = L["sec"]
    if S.get("on"):
        sec = []
        if S.get("ban") and s.get("ban") is not None:
            sec.append(f"ban{int(s['ban'])}")
        if S.get("auth") and s.get("auth"):
            sec.append("auth " + " ".join(f"{u}{n}" for u, n in sorted(s["auth"].items(), key=lambda kv: -kv[1])))
        if S.get("ssh") and s.get("ssh") is not None:
            sec.append(f"ssh{s['ssh']}")
        if S.get("unexp") and s.get("unexp") is not None:
            sec.append(f"unexp{s['unexp']}")
        if sec:
            p.append("SEC " + " ".join(sec))
    if p:
        out.append(fit(" ".join(p), W))
    Hw = L["hw"]
    if Hw.get("on"):
        hw = []
        if Hw.get("temp") and s.get("temp"):
            hw.append(f"{s['temp'][0]:.0f}C {s['temp'][1]}")
        if Hw.get("smart") and s.get("smart") is not None:
            hw.append("SMART ok" if not s["smart"] else f"SMART {s['smart']}bad")
        if Hw.get("wear") and s.get("wear") is not None:
            hw.append(f"wear{s['wear']:.0f}%")
        if Hw.get("array") and s.get("array") and s["array"][0] is not None:
            hw.append(f"arr wake{int(s['array'][0])}" + (" park" if s["array"][1] == 1 else ""))
        if hw:
            out.append(fit("HW " + " ".join(hw), W))
    Fu = L["fun"]
    if Fu.get("on"):
        fun = []
        if Fu.get("photo") and s.get("photo") is not None:
            fun.append(f"photo+{s['photo']:.0f}")
        if Fu.get("cam") and s.get("cam") is not None:
            fun.append(f"cam{s['cam']:.1f}h")
        if Fu.get("tl") and s.get("tl") is not None:
            fun.append(f"tl{s['tl']:.0f}")
        if fun:
            out.append(fit("FUN " + " ".join(fun), W))
    return out


def ticket_passes(ev, cfg):
    f = cfg["filters"]
    if ev.get("alert") and ev["alert"] in (f.get("skip_alerts") or []):
        return False
    sev = ev.get("sev", "-")
    return sev not in SEV_RANK or SEV_RANK[sev] >= SEV_RANK.get(f.get("min_sev", "I"), 1)


def fmt_event(ev, cfg):
    """Lines for one logged event under `cfg` ([] if filtered out)."""
    W = cfg["width"]
    t = ev["t"]
    T = cfg["lines"]["tickets"]
    hhmm = f"{local(ev['ts']):%H%M}"
    if t == "header":
        return fmt_header(ev, cfg)
    if t == "eod":
        return fmt_eod(ev, cfg)
    if t == "cut":
        return []
    if t == "text":
        return list(ev["lines"])
    if t in ("open", "upd", "close"):
        if not ticket_passes(ev, cfg):
            return []
        pre = f"{hhmm}#{ev['num']}"
        if t == "open":
            return [fit(f"{pre} OPEN {ev.get('sev', '-')} {ev.get('alert', '')} {ev.get('host', '')}", W)] if T.get("open") else []
        if t == "upd":
            return [fit(f"{pre} {ev['text']}", W)] if T.get(ev.get("cat", "other")) else []
        flap = f" flap{ev['flap']}" if ev.get("flap") else ""
        return [fit(f"{pre} CLOSED {fmt_dur(ev.get('dur', 0))} {ev.get('who', '')}{flap}", W)] if T.get("close") else []
    return []


def wrap_custom(text, width, stamp=None, max_lines=10):
    """Custom text is the one place wrapping is allowed."""
    out = []
    first = True
    for para in text.splitlines() or [""]:
        words = para.split()
        line = (stamp + " ") if (first and stamp) else ""
        first = False
        for w in words:
            while len(w) > width:
                if line.strip():
                    out.append(line.rstrip())
                    line = ""
                out.append(w[:width])
                w = w[width:]
            if len(line) + len(w) > width:
                out.append(line.rstrip())
                line = ""
            line += w + " "
        if line.strip():
            out.append(line.rstrip())
    return out[:max_lines]


# ------------------------------------------------------ Zammad classifiers --
_TITLE = re.compile(r"^\[([^\]]+)\]\s*(.*?)(?:\s+-\s+(\S+))?$")
_GEN = re.compile(r"Comment generated by:\s*([^*\n]+)")


def parse_title(title):
    m = _TITLE.match(title or "")
    if not m:
        return None, (title or "")[:40], ""
    tag, name, inst = m.groups()
    if not re.fullmatch(r"[0-9a-f]{8,}", tag):     # e.g. [fleet-recovery] Recovery run ...
        return None, tag, ""
    return tag, name, short_host(inst)


def plain(body):
    b = re.sub(r"<[^>]+>", " ", body or "")
    return html.unescape(re.sub(r"\s+", " ", b)).strip()


def classify(article):
    """(category, short text) for one Zammad article, or (None, None) to drop."""
    body = plain(article.get("body"))
    subj = (article.get("subject") or "").strip()
    gm = _GEN.search(body)
    gen = gm.group(1).strip().lower() if gm else ""
    text = _GEN.sub("", body).replace("*", "").strip()
    if "ticket created" in gen:
        return None, None
    if "zammad_relay" in gen and ("re-fired" in gen or "resolved" in gen):
        return "flap", "refire" if "re-fired" in gen else "clear"
    if "diagnostic" in gen or "evidence collector" in gen:
        return "diag", "diag " + subj.split("--")[0].strip()
    if "escalation decision" in gen or subj.lower().startswith("escalating"):
        to = "sonnet" if "sonnet" in subj.lower() else ("claude" if "claude" in subj.lower() else "up")
        r = re.search(r"Reason:\s*`?([a-z_]+)`?", text)
        return "esc", f"ESC {to}" + (f" {r.group(1)}" if r else "")
    if gen.startswith("claude") or subj.lower().startswith("ai investigation"):
        m = re.search(r"Verdict:\s*([^.]+)", text) or re.search(r"#+\s*([^#]+?)(?:\s#|$)", text)
        line = m.group(1) if m else text
        line = re.sub(r"^#+\s*", "", line)
        return "rca", "RCA " + line.split(" ## ")[0][:120]
    if "phi" in gen or "local model" in subj.lower() or "model" in gen:
        c = re.search(r"Classification:\s*(\w+)", text)
        return "model", "model " + (c.group(1) if c else subj)
    if not gm:  # written by a person
        frm = (article.get("from") or "").split("<")[0].strip()
        who = "agent" if frm.startswith("Incident Agent") else (frm.split(" ")[0].lower() or "note")
        return "human", f"{who}: {text.split('. ')[0]}"
    return "other", subj or text.split(". ")[0]


def closer(ticket, articles):
    by = (ticket.get("updated_by") or "")
    last = articles[-1] if articles else {}
    gm = _GEN.search(plain(last.get("body")))
    g = gm.group(1).strip().lower() if gm else ""
    if g.startswith("claude") or "containment" in g or "agent" in g:
        return "agent"
    if "fleet-recovery" in g:
        return "recovery"
    if last and not gm and last.get("from") and "Incident Agent" not in last.get("from", ""):
        return (last["from"].split("<")[0].strip().split(" ") or ["note"])[0].lower()
    if by.startswith("zammad-admin") or not by:
        return "auto"
    return by.split("@")[0]


SEV_FROM_LABEL = {"critical": "C", "warning": "W", "info": "I"}


# ------------------------------------------------------------------- store --
class Store:
    def __init__(self, path=DB_PATH):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.RLock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY, day TEXT, ts REAL, kind TEXT,
                                            ev TEXT, printed INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS tickets (id INTEGER PRIMARY KEY, number TEXT, state TEXT, updated TEXT,
                                                last_article INTEGER, flap INTEGER DEFAULT 0, closed INTEGER DEFAULT 0);
            CREATE INDEX IF NOT EXISTS log_day ON log(day);
        """)

    def get(self, k, default=None):
        with self.lock:
            r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return json.loads(r[0]) if r else default

    def put(self, k, v):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES (?,?)", (k, json.dumps(v)))

    def config(self):
        return deep_merge(DEFAULT_CONFIG, self.get("config", {}))

    def add(self, day, ev, kind="auto", printed=False):
        with self.lock:
            cur = self.db.execute("INSERT INTO log (day, ts, kind, ev, printed) VALUES (?,?,?,?,?)",
                                  (day, ev["ts"], kind, json.dumps(ev), int(printed)))
            return cur.lastrowid

    def mark_printed(self, ids):
        with self.lock:
            self.db.executemany("UPDATE log SET printed=1 WHERE id=?", [(i,) for i in ids])

    def day(self, day):
        with self.lock:
            rows = self.db.execute("SELECT id, ts, kind, ev, printed FROM log WHERE day=? ORDER BY id", (day,)).fetchall()
        return [{"id": r[0], "ts": r[1], "kind": r[2], "ev": json.loads(r[3]), "printed": bool(r[4])} for r in rows]

    def rows(self, ids):
        with self.lock:
            q = ",".join("?" * len(ids))
            rows = self.db.execute(f"SELECT id, ev FROM log WHERE id IN ({q}) ORDER BY id", ids).fetchall()
        return [(r[0], json.loads(r[1])) for r in rows]

    def days(self):
        with self.lock:
            return [r[0] for r in self.db.execute("SELECT DISTINCT day FROM log ORDER BY day DESC").fetchall()]

    def prune(self, today):
        cutoff = (dt.date.fromisoformat(today) - dt.timedelta(days=KEEP_DAYS)).isoformat()
        with self.lock:
            self.db.execute("DELETE FROM log WHERE day < ?", (cutoff,))

    def ticket(self, tid):
        with self.lock:
            r = self.db.execute("SELECT number, state, updated, last_article, flap, closed FROM tickets WHERE id=?",
                                (tid,)).fetchone()
        return None if not r else {"number": r[0], "state": r[1], "updated": r[2], "last_article": r[3],
                                   "flap": r[4], "closed": r[5]}

    def save_ticket(self, tid, number, state, updated, last_article, flap, closed):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO tickets VALUES (?,?,?,?,?,?,?)",
                            (tid, number, state, updated, last_article, flap, int(closed)))


# ----------------------------------------------------------------- printer --
ESC_INIT = b"\x1b@"
FONT = {56: b"\x1bM\x01", 42: b"\x1bM\x00"}
CUT = b"\x1bd\x03" + b"\x1dVB\x00"   # feed 3 lines, then partial cut (GS V 66 0)


def escpos(lines, width, cut=False):
    data = ESC_INIT + FONT.get(width, FONT[56])
    for ln in lines:
        data += ln.encode("cp437", "replace") + b"\n"
    if cut:
        data += CUT
    return data


def send_to_printer(address, payload, timeout=5):
    host, _, port = address.partition(":")
    with socket.create_connection((host, int(port or 9100)), timeout=timeout) as s:
        s.sendall(payload)


# ------------------------------------------------------------------- engine --
class Receipt:
    def __init__(self, store, fetch_header=collect_header, fetch_eod=collect_eod, zam=zammad,
                 sender=send_to_printer, clock=now):
        self.s = store
        self.fetch_header, self.fetch_eod, self.zam, self.sender, self.clock = \
            fetch_header, fetch_eod, zam, sender, clock
        self.sev_map = {}
        self.sev_at = 0

    # roll day: lines before today's summary time belong to the previous day
    def roll_day(self, ts=None):
        cfg = self.s.config()
        h, m = (int(x) for x in cfg["schedule"]["summary_at"].split(":"))
        return (local(ts or self.clock()) - dt.timedelta(hours=h, minutes=m)).date().isoformat()

    def day_bounds(self, day):
        cfg = self.s.config()
        h, m = (int(x) for x in cfg["schedule"]["summary_at"].split(":"))
        start = dt.datetime.combine(dt.date.fromisoformat(day), dt.time(h, m))
        return start.timestamp(), (start + dt.timedelta(days=1)).timestamp()

    def emit(self, ev, kind="auto", day=None, cut=False):
        """Log one event; print it if the printer is enabled (live only)."""
        cfg = self.s.config()
        day = day or self.roll_day(ev["ts"])
        rid = self.s.add(day, ev, kind)
        lines = fmt_event(ev, cfg)
        p = cfg["printer"]
        if p.get("enabled") and p.get("address") and (lines or cut):
            try:
                self.sender(p["address"], escpos(lines, cfg["width"], cut=cut))
                self.s.mark_printed([rid])
            except OSError as e:
                print(f"printer unreachable ({p['address']}): {e}", flush=True)
        return rid

    def header(self, kind="auto", day=None):
        return self.emit({"t": "header", "ts": self.clock(), "snap": self.fetch_header()}, kind, day)

    def ticket_stats(self, start, end):
        stats = {"opened": 0, "closed": 0, "open": 0, "unexp": 0}
        try:
            for t in self.recent_tickets(pages=4):
                c = _iso(t.get("created_at"))
                k = _iso(t.get("close_at"))
                if c and start <= c < end:
                    stats["opened"] += 1
                    if "Unexpected" in (t.get("title") or ""):
                        stats["unexp"] += 1
                if k and start <= k < end:
                    stats["closed"] += 1
                if t.get("state") in ("new", "open", "pending reminder", "pending close"):
                    stats["open"] += 1
        except Exception:
            return None
        return stats

    def summary(self, day, at, kind="auto"):
        start, end = self.day_bounds(day)
        end = min(end, self.clock())
        snap = self.fetch_eod(start, end, self.ticket_stats(start, end))
        return self.emit({"t": "eod", "ts": self.clock(), "day": day, "at": at, "snap": snap}, kind, day)

    def cut(self, kind="auto", day=None):
        return self.emit({"t": "cut", "ts": self.clock()}, kind, day, cut=True)

    def schedule_tick(self):
        """At the summary time: summary for the day that ended, cut, header.
        Runs exactly once per day, also catching up once after downtime."""
        cfg = self.s.config()
        today = self.roll_day()
        last = self.s.get("last_header_day")
        if last == today:
            return
        if last:  # a day ended since the last header
            self.summary(last, "23:59" if cfg["schedule"]["summary_at"] == "00:00" else cfg["schedule"]["summary_at"])
            if cfg["schedule"]["cut"]:
                self.cut(day=last)
        if cfg["schedule"]["header_after_cut"] or not last:
            self.header(day=today)
        self.s.put("last_header_day", today)
        self.s.prune(today)

    # ---- Zammad ---------------------------------------------------------
    def recent_tickets(self, pages=1):
        out = []
        for page in range(1, pages + 1):
            # The search endpoint, not /tickets: the plain list ignores
            # sort_by and returns the oldest tickets first.
            batch = self.zam(f"tickets/search?query=*&expand=true&sort_by=updated_at&order_by=desc&limit=50&page={page}")
            out += batch or []
            if not batch or len(batch) < 50:
                break
        return out

    def severity(self, alert):
        if self.clock() - self.sev_at > 3600:
            try:
                d = http_json(f"{PROM}/api/v1/rules")
                self.sev_map = {r["name"]: SEV_FROM_LABEL.get(r.get("labels", {}).get("severity", ""), "-")
                                for g in d["data"]["groups"] for r in g["rules"] if r.get("type") == "alerting"}
                self.sev_at = self.clock()
            except Exception:
                pass
        return self.sev_map.get(alert, "-")

    def poll_zammad(self):
        """New tickets, articles and closes since the last poll, in order."""
        # 2: rebaseline once after the sort fix (the first baseline saw the
        # oldest tickets, not the newest).
        baseline = self.s.get("zammad_baseline") != 2
        for t in reversed(self.recent_tickets(pages=10 if baseline else 1)):
            tid = t["id"]
            st = self.s.ticket(tid)
            closed = t.get("state") in ("closed", "merged")
            if st and st["updated"] == t.get("updated_at"):
                continue
            arts = self.zam(f"ticket_articles/by_ticket/{tid}") or []
            last_seen = st["last_article"] if st else 0
            flap = st["flap"] if st else 0
            fp, alert, host = parse_title(t.get("title"))
            sev = self.severity(alert) if fp else "-"
            if baseline:
                self.s.save_ticket(tid, t.get("number"), t.get("state"), t.get("updated_at"),
                                   max([a["id"] for a in arts] or [0]), 0, closed)
                continue
            if not st:
                self.emit({"t": "open", "ts": _iso(t.get("created_at")) or self.clock(), "num": t.get("number"),
                           "sev": sev, "alert": alert, "host": host})
            for a in arts:
                if a["id"] <= last_seen:
                    continue
                cat, text = classify(a)
                if cat == "flap":
                    flap += 1
                if cat:
                    self.emit({"t": "upd", "ts": _iso(a.get("created_at")) or self.clock(), "num": t.get("number"),
                               "cat": cat, "text": text, "alert": alert, "sev": sev})
            if closed and not (st and st["closed"]):
                start = _iso(t.get("created_at")) or self.clock()
                end = _iso(t.get("close_at")) or self.clock()
                self.emit({"t": "close", "ts": end, "num": t.get("number"), "dur": end - start,
                           "who": closer(t, arts), "flap": flap, "alert": alert, "sev": sev})
            self.s.save_ticket(tid, t.get("number"), t.get("state"), t.get("updated_at"),
                               max([a["id"] for a in arts] or [last_seen]), flap, closed)
        if baseline:
            self.s.put("zammad_baseline", 2)

    def recap(self, number):
        """OPEN/updates/CLOSED lines for one ticket, fetched fresh (not logged state)."""
        found = None
        for page in range(1, 20):
            batch = self.zam(f"tickets?expand=true&per_page=100&page={page}") or []
            found = next((t for t in batch if str(t.get("number")) == str(number)), None)
            if found or len(batch) < 100:
                break
        if not found:
            return []
        arts = self.zam(f"ticket_articles/by_ticket/{found['id']}") or []
        fp, alert, host = parse_title(found.get("title"))
        sev = self.severity(alert) if fp else "-"
        evs = [{"t": "open", "ts": _iso(found.get("created_at")), "num": found.get("number"), "sev": sev,
                "alert": alert, "host": host}]
        flap = 0
        for a in arts:
            cat, text = classify(a)
            flap += cat == "flap"
            if cat:
                evs.append({"t": "upd", "ts": _iso(a.get("created_at")), "num": found.get("number"),
                            "cat": cat, "text": text, "alert": alert, "sev": sev})
        if found.get("state") in ("closed", "merged"):
            s, e = _iso(found.get("created_at")), _iso(found.get("close_at")) or self.clock()
            evs.append({"t": "close", "ts": e, "num": found.get("number"), "dur": e - s,
                        "who": closer(found, arts), "flap": flap, "alert": alert, "sev": sev})
        return evs

    # ---- rendering for the console ------------------------------------------
    def render_day(self, day, cfg):
        out = []
        for row in self.s.day(day):
            ev = row["ev"]
            lines = fmt_event(ev, cfg)
            if ev["t"] == "cut":
                out.append({"id": row["id"], "cut": True, "printed": row["printed"]})
            for ln in lines:
                out.append({"id": row["id"], "text": ln, "printed": row["printed"], "kind": row["kind"]})
        return out

    def print_rows(self, ids):
        cfg = self.s.config()
        p = cfg["printer"]
        lines = []
        for _, ev in self.s.rows(ids):
            lines += fmt_event(ev, cfg)
        if not (p.get("enabled") and p.get("address")):
            return False, "printer is off or has no address"
        try:
            self.sender(p["address"], escpos(lines, cfg["width"]))
        except OSError as e:
            return False, f"printer unreachable: {e}"
        self.s.mark_printed(ids)
        return True, f"printed {len(lines)} line(s)"


def _iso(s):
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# --------------------------------------------------------------- web console --
class Console(BaseHTTPRequestHandler):
    app = None

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "json" in ctype or "html" in ctype else ""))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _admin(self):
        groups = [g.strip() for g in re.split(r"[|,]", self.headers.get("X-AK-Groups", "")) if g.strip()]
        return ADMIN_GROUP in groups

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            return self._send(200, {"ok": True})
        if not self._admin():
            return self._send(403, {"error": "admins only"})
        app = self.app
        if path in ("/", ""):
            with open(os.path.join(HERE, "templates", "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html")
        if path == "/api/state":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            day = (q.get("day") or [app.roll_day()])[0]
            cfg = app.s.config()
            return self._send(200, {"config": cfg, "defaults": DEFAULT_CONFIG, "day": day,
                                    "today": app.roll_day(), "days": app.s.days(),
                                    "lines": app.render_day(day, cfg)})
        m = re.fullmatch(r"/roll/(\d{4}-\d{2}-\d{2})\.txt", path)
        if m:
            cfg = app.s.config()
            txt = "\n".join("-" * 8 + " cut " + "-" * 8 if r.get("cut") else r["text"]
                            for r in app.render_day(m.group(1), cfg)) + "\n"
            return self._send(200, txt, "text/plain")
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._admin():
            return self._send(403, {"error": "admins only"})
        origin = self.headers.get("Origin", "")
        if origin and origin != ALLOWED_ORIGIN:
            return self._send(403, {"error": "bad origin"})
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(min(n, 200_000)) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        app = self.app
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/preview":
            cfg = deep_merge(DEFAULT_CONFIG, body.get("config") or {})
            day = body.get("day") or app.roll_day()
            lines = app.render_day(day, cfg)
            extra = []
            if body.get("now") and day == app.roll_day():
                start, end = app.day_bounds(day)
                snap = app.fetch_eod(start, min(end, app.clock()), app.ticket_stats(start, min(end, app.clock())))
                extra = fmt_eod({"t": "eod", "ts": app.clock(), "day": day,
                                 "at": f"{local(app.clock()):%H:%M}", "snap": snap}, cfg)
            return self._send(200, {"lines": lines, "now": extra})
        if path == "/api/config":
            cfg = deep_merge(DEFAULT_CONFIG, body.get("config") or {})
            cfg["width"] = 42 if int(cfg.get("width", 56)) == 42 else 56
            app.s.put("config", cfg)
            return self._send(200, {"ok": True, "config": cfg})
        if path == "/api/reset":
            app.s.put("config", {})
            return self._send(200, {"ok": True, "config": app.s.config()})
        if path == "/api/print":
            return self._send(200, self.print_action(app, body))
        return self._send(404, {"error": "not found"})

    @staticmethod
    def print_action(app, body):
        what = body.get("what")
        cfg = app.s.config()
        if what == "header":
            app.header(kind="manual")
        elif what == "summary":
            app.summary(app.roll_day(), f"{local(app.clock()):%H:%M}", kind="manual")
        elif what == "cut":
            app.cut(kind="manual")
        elif what == "text":
            stamp = f"{local(app.clock()):%H%M}" if body.get("stamp", True) else None
            lines = wrap_custom(str(body.get("text", ""))[:2000], cfg["width"], stamp)
            if not lines:
                return {"ok": False, "msg": "nothing to print"}
            app.emit({"t": "text", "ts": app.clock(), "lines": lines}, kind="manual")
        elif what == "recap":
            evs = app.recap(str(body.get("number", "")).strip().lstrip("#"))
            if not evs:
                return {"ok": False, "msg": "no such ticket"}
            for ev in evs:
                ev = dict(ev, ts=ev["ts"] or app.clock())
                app.emit(ev, kind="manual")
        elif what == "lines":
            ids = [int(i) for i in body.get("ids", [])][:500]
            ok, msg = app.print_rows(ids)
            return {"ok": ok, "msg": msg}
        elif what == "test":
            # The console sends its (maybe unsaved) address and width.
            p = dict(cfg["printer"], address=body.get("address") or cfg["printer"].get("address"))
            cfg = dict(cfg, width=42 if int(body.get("width", cfg["width"])) == 42 else 56)
            if not p.get("address"):
                return {"ok": False, "msg": "no printer address"}
            try:
                app.sender(p["address"], escpos([fit(f"TEST {local(app.clock()):%Y-%m-%d %H:%M} {cfg['width']}col", cfg["width"]),
                                                 "0123456789" * (cfg["width"] // 10) + "0123456789"[:cfg["width"] % 10]],
                                                cfg["width"], cut=True))
            except OSError as e:
                return {"ok": False, "msg": f"printer unreachable: {e}"}
            return {"ok": True, "msg": "test page sent"}
        else:
            return {"ok": False, "msg": "unknown action"}
        p = cfg["printer"]
        return {"ok": True, "msg": "logged" + (" and printed" if p.get("enabled") and p.get("address") else " (printer off)")}


# --------------------------------------------------------------------- main --
def loop(app):
    while True:
        try:
            app.schedule_tick()
        except Exception as e:
            print(f"schedule: {e}", flush=True)
        try:
            app.poll_zammad()
        except Exception as e:
            print(f"zammad: {e}", flush=True)
        time.sleep(POLL_SECONDS)


def main(argv):
    app = Receipt(Store())
    if "--sample" in argv:
        cfg = app.s.config()
        t = app.clock()
        for ln in fmt_header({"t": "header", "ts": t, "snap": collect_header()}, cfg):
            print(ln)
        s, e = app.day_bounds(app.roll_day())
        for ln in fmt_eod({"t": "eod", "ts": t, "day": app.roll_day(), "at": f"{local(t):%H:%M}",
                           "snap": collect_eod(s, min(e, t), app.ticket_stats(s, min(e, t)))}, cfg):
            print(ln)
        return
    if "--header" in argv:
        app.header(kind="manual")
        return
    if "--eod" in argv:
        app.summary(app.roll_day(), f"{local(app.clock()):%H:%M}", kind="manual")
        return
    Console.app = app
    threading.Thread(target=loop, args=(app,), daemon=True).start()
    host, _, port = LISTEN.rpartition(":")
    ThreadingHTTPServer((host or "0.0.0.0", int(port)), Console).serve_forever()


if __name__ == "__main__":
    main(sys.argv[1:])
