"""Durable state: the work queue, the action history, and API spend.

SQLite rather than JSON files on disk. Three reasons, all of which bit the
obvious alternative: the listener and multiple workers write concurrently
(JSON read-modify-write races and silently loses actions); the flap guard and
storm detector are *queries* over recent history, not lookups; and asking what
actually happened over the last week is a reporting question, not a lookup.

Everything here is stdlib -- sqlite3 ships with Python.

`incidents_since()` / `actions_since()` are not called by the agent itself.
They are the query surface for retrospective reporting, kept here so that
tooling reads history through the same schema the agent writes it with. The
database is also perfectly readable with plain `sqlite3` at
/var/lib/incident-agent/incidents.db.
"""
import json
import os
import sqlite3
import time

from . import config

_DB_PATH = os.path.join(config.STATE_DIR, "incidents.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint       TEXT,
    ticket_id         INTEGER,
    ticket_number     TEXT,
    alertname         TEXT,
    instance          TEXT,
    host              TEXT,
    service           TEXT,
    severity          TEXT,
    summary           TEXT,
    alert_json        TEXT,
    received_at       REAL,
    not_before        REAL,
    state             TEXT DEFAULT 'queued',
    outcome           TEXT,
    detail            TEXT,
    claimed_at        REAL,
    finished_at       REAL,
    parent_ticket_id  INTEGER,
    escalated         INTEGER DEFAULT 0,
    retry_count       INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_state ON incidents(state, not_before);
CREATE INDEX IF NOT EXISTS idx_incidents_recent ON incidents(received_at);
CREATE INDEX IF NOT EXISTS idx_incidents_ticket ON incidents(ticket_id);

CREATE TABLE IF NOT EXISTS actions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id  INTEGER,
    ts           REAL,
    alertname    TEXT,
    host         TEXT,
    action       TEXT,
    target       TEXT,
    result       TEXT,
    detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_flap ON actions(alertname, host, ts);

CREATE TABLE IF NOT EXISTS api_usage (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  REAL,
    kind                TEXT,
    incident_id         INTEGER,
    input_tokens        INTEGER DEFAULT 0,
    output_tokens       INTEGER DEFAULT 0,
    cache_write_tokens  INTEGER DEFAULT 0,
    cache_read_tokens   INTEGER DEFAULT 0,
    cost_usd            REAL DEFAULT 0,
    model               TEXT DEFAULT '',
    reason_code         TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_usage_ts ON api_usage(ts);

-- Tier on/off switches (2026-08-24), written by the ops-dashboard control
-- panel on `service` -- an unprivileged process on a DIFFERENT host, which
-- is exactly why this lives in the DB the listener already owns and already
-- handles concurrent access to, rather than a YAML file under
-- /etc/incident-agent (root-owned, Ansible-deployed, meant to be edited by
-- someone with repo access -- see claude.py's CONFIG_EDIT_PATTERNS comment
-- for why config changes otherwise always go through Ansible, not a live
-- write from a web click).
CREATE TABLE IF NOT EXISTS toggles (
    name     TEXT PRIMARY KEY,
    enabled  INTEGER NOT NULL
);

-- One-off facts the worker must remember across restarts: the open "refill
-- credits" ticket, and which months already got a spend notice.
CREATE TABLE IF NOT EXISTS flags (
    name   TEXT PRIMARY KEY,
    value  TEXT
);
"""

_DEFAULT_TOGGLES = {"claude_enabled": 1, "local_llm_enabled": 1}


def connect():
    os.makedirs(config.STATE_DIR, exist_ok=True)
    conn = sqlite3.connect(_DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    # WAL so the listener can enqueue while a worker holds a read -- the
    # default rollback journal blocks writers behind readers, which with a
    # multi-minute triage in flight would reject incoming alerts.
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init():
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
        # CREATE TABLE IF NOT EXISTS does not retroactively add columns to an
        # already-existing table -- this fleet's incident-agent already has a
        # live incidents.db predating retry_count, so it needs an explicit
        # migration. SQLite has no ADD COLUMN IF NOT EXISTS; catching the
        # "duplicate column" error is the idiomatic way to make this
        # re-runnable against both a fresh and an already-migrated database.
        try:
            conn.execute("ALTER TABLE incidents ADD COLUMN retry_count INTEGER DEFAULT 0")
            conn.commit()
        except sqlite3.OperationalError as e:
            if "duplicate column" not in str(e).lower():
                raise
        try:
            conn.execute("ALTER TABLE api_usage ADD COLUMN model TEXT DEFAULT ''")
            conn.execute("ALTER TABLE api_usage ADD COLUMN reason_code TEXT DEFAULT ''")
            # Rows from before the ladder were all claude-sonnet-5, costed at
            # 1.5x its real price. Runs once: only when the column is new.
            for row in conn.execute("SELECT * FROM api_usage").fetchall():
                cost = config.estimate_cost({
                    "input_tokens": row["input_tokens"], "output_tokens": row["output_tokens"],
                    "cache_creation_input_tokens": row["cache_write_tokens"],
                    "cache_read_input_tokens": row["cache_read_tokens"],
                }, "claude-sonnet-5")
                conn.execute("UPDATE api_usage SET model='claude-sonnet-5', cost_usd=? WHERE id=?", (cost, row["id"]))
            conn.commit()
        except sqlite3.OperationalError as e:
            if "duplicate column" not in str(e).lower():
                raise
        # INSERT OR IGNORE rather than a blanket seed: re-running init() (every
        # process start) must not clobber a toggle someone already flipped via
        # the dashboard.
        conn.executemany(
            "INSERT OR IGNORE INTO toggles (name, enabled) VALUES (?, ?)",
            list(_DEFAULT_TOGGLES.items()),
        )
        conn.commit()
    finally:
        conn.close()


def get_toggles():
    conn = connect()
    try:
        rows = conn.execute("SELECT name, enabled FROM toggles").fetchall()
        toggles = {r["name"]: bool(r["enabled"]) for r in rows}
        # Fall back to defaults for any toggle not yet in the table (e.g. a
        # brand-new toggle added after this DB was first created, before its
        # own INSERT OR IGNORE default has ever run) -- fails open the same
        # direction the tiers already fail when genuinely unreachable.
        for name, default in _DEFAULT_TOGGLES.items():
            toggles.setdefault(name, bool(default))
        return toggles
    finally:
        conn.close()


def set_toggle(name, enabled):
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO toggles (name, enabled) VALUES (?, ?) "
            "ON CONFLICT(name) DO UPDATE SET enabled=excluded.enabled",
            (name, 1 if enabled else 0),
        )
        conn.commit()
    finally:
        conn.close()


def enqueue(alert, ticket_id, ticket_number, host, service, not_before):
    """Record a new incident. Returns (incident_id, created).

    Deduplicated on fingerprint against anything still open: Alertmanager
    re-notifies every `repeat_interval` (4h) for an alert that is still
    firing, and the relay correctly reuses one ticket for those -- so without
    this the agent would re-triage and potentially re-restart the same
    unresolved problem every four hours.
    """
    labels = alert.get("labels", {})
    conn = connect()
    try:
        fingerprint = alert.get("fingerprint", "")
        if fingerprint:
            row = conn.execute(
                "SELECT id FROM incidents WHERE fingerprint = ? AND state IN ('queued','running') LIMIT 1",
                (fingerprint,),
            ).fetchone()
            if row:
                return row["id"], False

        cur = conn.execute(
            """INSERT INTO incidents
               (fingerprint, ticket_id, ticket_number, alertname, instance, host, service,
                severity, summary, alert_json, received_at, not_before, state)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'queued')""",
            (
                fingerprint,
                ticket_id,
                ticket_number,
                labels.get("alertname", "UnknownAlert"),
                labels.get("instance", ""),
                host,
                service,
                labels.get("severity", ""),
                alert.get("annotations", {}).get("summary", ""),
                json.dumps(alert),
                time.time(),
                not_before,

            ),
        )
        conn.commit()
        return cur.lastrowid, True
    finally:
        conn.close()


def claim_next(limit_running):
    """Atomically take the next incident whose grace period has expired.

    The UPDATE...WHERE state='queued' is the lock: two workers racing for the
    same row means one of them updates zero rows and moves on. Doing this with
    a SELECT followed by an UPDATE would let both claim it and restart the same
    service twice.
    """
    conn = connect()
    try:
        running = conn.execute("SELECT COUNT(*) c FROM incidents WHERE state='running'").fetchone()["c"]
        if running >= limit_running:
            return None
        now = time.time()
        row = conn.execute(
            "SELECT * FROM incidents WHERE state='queued' AND not_before <= ? ORDER BY received_at LIMIT 1",
            (now,),
        ).fetchone()
        if not row:
            return None
        updated = conn.execute(
            "UPDATE incidents SET state='running', claimed_at=? WHERE id=? AND state='queued'",
            (now, row["id"]),
        ).rowcount
        conn.commit()
        if not updated:
            return None
        return dict(row)
    finally:
        conn.close()


def finish(incident_id, outcome, detail="", escalated=False, parent_ticket_id=None):
    conn = connect()
    try:
        conn.execute(
            """UPDATE incidents SET state='done', outcome=?, detail=?, finished_at=?,
               escalated=?, parent_ticket_id=? WHERE id=?""",
            (outcome, detail[:8000], time.time(), 1 if escalated else 0, parent_ticket_id, incident_id),
        )
        conn.commit()
    finally:
        conn.close()


def requeue_for_retry(incident_id, delay_seconds, max_retries):
    """Push a still-blocked incident back onto the queue for another look
    later, instead of giving up on it immediately.

    For the case a host's hypervisor is briefly unreachable but the rest of
    the fleet and incident-agent's own connectivity are fine -- routine, not
    a disaster, so worth checking again rather than escalating (or worse,
    silently giving up) the moment it's first seen. Reuses claim_next()'s
    existing not_before gate rather than building a second scheduling
    mechanism; the requeued row is re-processed from scratch next time it's
    claimed -- fresh diagnostics, fresh reachability check, fresh model call.

    Returns True if requeued, False if retry_count is already at max_retries
    (caller should stop retrying and escalate instead -- a single host still
    unreachable after the full retry window is worth Claude's attention).
    """
    conn = connect()
    try:
        row = conn.execute("SELECT retry_count FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None or row["retry_count"] >= max_retries:
            return False
        conn.execute(
            """UPDATE incidents SET state='queued', not_before=?, claimed_at=NULL,
               retry_count=retry_count+1 WHERE id=?""",
            (time.time() + delay_seconds, incident_id),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def requeue_stale(older_than_seconds=3600):
    """Recover incidents abandoned by a crashed or restarted worker.

    Without this a kill -9 mid-triage leaves a row stuck in 'running' forever,
    which both loses that incident and permanently consumes one of the two
    concurrency slots.
    """
    conn = connect()
    try:
        cutoff = time.time() - older_than_seconds
        n = conn.execute(
            "UPDATE incidents SET state='queued', claimed_at=NULL WHERE state='running' AND claimed_at < ?",
            (cutoff,),
        ).rowcount
        conn.commit()
        return n
    finally:
        conn.close()


def requeue_by_ticket_id(ticket_id):
    """Re-queue the most recent incident for a given Zammad ticket, for a
    fresh look from scratch (2026-08-25) -- used when a human hands a
    genuinely-unfixable incident back to the incident-agent account (see
    listener.py's /resume route). retry_count resets to 0: a human-triggered
    resume is a fresh look, not a continuation of the old retry budget the
    hypervisor-retry loop was tracking. Picks the most recent row rather than
    requiring a specific id, since a caller (a Zammad webhook) only knows the
    ticket, not incident-agent's own internal row id.

    Returns the re-queued incident's id, or None if no incident exists for
    this ticket at all.
    """
    conn = connect()
    try:
        row = conn.execute(
            "SELECT id FROM incidents WHERE ticket_id=? ORDER BY id DESC LIMIT 1",
            (ticket_id,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            """UPDATE incidents SET state='queued', not_before=?, claimed_at=NULL, retry_count=0
               WHERE id=?""",
            (time.time(), row["id"]),
        )
        conn.commit()
        return row["id"]
    finally:
        conn.close()


def connectivity_parked_ticket_ids():
    """Tickets parked with outcome=escalation_unavailable specifically
    because the Anthropic API call itself failed (2026-09-13) -- e.g. a WAN
    outage that took out both the deterministic restart AND the escalation
    tier at once, per claude.py's `escalate()` "error" branch. That detail
    string ("Anthropic API call failed on turn...") is what distinguishes a
    real connectivity casualty from the other three escalation_unavailable
    causes (disabled via the dashboard toggle, no API key configured, budget
    exhausted) -- those are deliberate/config states, not connectivity, and
    must NOT be auto-requeued just because the network happens to recover.

    Used by triage.py's periodic connectivity-recovery check to resume these
    on its own once the network is back, instead of leaving them for a human
    to notice and hit /resume by hand.

    Not every failed API call is connectivity, though (2026-10-26): an
    invalid/revoked API key fails the same way -- "Anthropic API call failed
    on turn 1: AuthenticationError: ... 401" -- and the connectivity check
    always passes, so two tickets were re-queued every 5 minutes for ~22
    hours, each pass re-running diagnostics and the local model (pinning
    3.7GB on incident-agent) and adding a note to the ticket. Errors no
    retry can fix -- bad key, no permission, malformed request, unknown
    model -- are excluded; connection errors, timeouts and Anthropic
    overload/5xx still resume automatically.
    """
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT ticket_id FROM incidents
               WHERE state='done' AND outcome='escalation_unavailable'
                 AND detail LIKE 'Anthropic API call failed on turn%'
                 AND detail NOT LIKE '%AuthenticationError%'
                 AND detail NOT LIKE '%PermissionDeniedError%'
                 AND detail NOT LIKE '%BadRequestError%'
                 AND detail NOT LIKE '%NotFoundError%'"""
        ).fetchall()
        return [r["ticket_id"] for r in rows if r["ticket_id"]]
    finally:
        conn.close()


def currently_processing(stale_after_seconds=3600):
    """The incident currently claimed and being worked, if any -- backs the
    dashboard's "actively processing" status (2026-08-24). Reuses
    requeue_stale()'s own staleness threshold so a claim abandoned by a
    crashed worker (which only gets cleaned up at the next main() startup,
    not on a timer while running) doesn't get reported as in-flight."""
    conn = connect()
    try:
        cutoff = time.time() - stale_after_seconds
        row = conn.execute(
            """SELECT id, ticket_id, ticket_number, alertname, host, service, claimed_at
               FROM incidents WHERE state='running' AND claimed_at >= ?
               ORDER BY claimed_at LIMIT 1""",
            (cutoff,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def record_action(incident_id, alertname, host, action, target, result, detail=""):
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO actions (incident_id, ts, alertname, host, action, target, result, detail) VALUES (?,?,?,?,?,?,?,?)",
            (incident_id, time.time(), alertname, host, action, target, result, detail[:4000]),
        )
        conn.commit()
    finally:
        conn.close()


def recent_action_count(alertname, host, window_seconds):
    """How many times this (alert, host) has already been auto-actioned.

    Counts attempts, not successes -- a restart that failed twice is at least
    as strong a signal that restarting is the wrong answer as one that
    "worked" and did not stick.
    """
    conn = connect()
    try:
        row = conn.execute(
            "SELECT COUNT(*) c FROM actions WHERE alertname=? AND host=? AND ts >= ?",
            (alertname, host, time.time() - window_seconds),
        ).fetchone()
        return row["c"]
    finally:
        conn.close()


def distinct_hosts_alerting(window_seconds):
    """Hosts with an incident raised inside the window -- the storm signal."""
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT DISTINCT host FROM incidents WHERE received_at >= ? AND host IS NOT NULL",
            (time.time() - window_seconds,),
        ).fetchall()
        return [r["host"] for r in rows]
    finally:
        conn.close()


def storm_peers(window_seconds, exclude_incident_id):
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT id, ticket_id, ticket_number, alertname, host, summary, received_at
               FROM incidents WHERE received_at >= ? AND id != ? ORDER BY received_at""",
            (time.time() - window_seconds, exclude_incident_id),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def host_history(host, seconds, exclude_incident_id=None):
    """Everything this host has done recently, for the escalation bundle.

    Front-loaded rather than left for the escalation tier to discover: "has
    this happened before, and what was tried" is one of the first questions any
    investigation asks, and answering it from local SQLite costs nothing while
    making Claude rediscover it costs API turns.
    """
    conn = connect()
    try:
        incidents = conn.execute(
            """SELECT id, alertname, ticket_number, outcome, received_at, detail
               FROM incidents WHERE host=? AND received_at >= ? AND id != COALESCE(?, -1)
               ORDER BY received_at DESC LIMIT 20""",
            (host, time.time() - seconds, exclude_incident_id),
        ).fetchall()
        actions = conn.execute(
            """SELECT ts, alertname, action, target, result FROM actions
               WHERE host=? AND ts >= ? ORDER BY ts DESC LIMIT 20""",
            (host, time.time() - seconds),
        ).fetchall()
        return [dict(r) for r in incidents], [dict(r) for r in actions]
    finally:
        conn.close()


_RESOLVED_OUTCOMES = ("llm_auto_resolved", "auto_resolved", "escalated_resolved")


def similar_incidents_other_hosts(alertname, exclude_host, seconds, limit=3):
    """Same-alertname incidents resolved on OTHER hosts recently -- the
    fleet-wide fallback for history_notes() when nothing on THIS host
    matches (2026-08-24). A weaker precedent than a same-host repeat
    (different hardware/config), so callers must present it as needing
    independent corroboration from the current evidence, not blind reuse.

    Longer lookback than host_history()'s 7 days -- fleet-wide repeats of
    the same alert type are rarer than same-host repeats, so a shorter
    window would too often find nothing worth surfacing.
    """
    conn = connect()
    try:
        rows = conn.execute(
            f"""SELECT id, host, ticket_number, outcome, received_at, detail
               FROM incidents
               WHERE alertname=? AND host IS NOT NULL AND host != ? AND received_at >= ?
                 AND outcome IN ({",".join("?" * len(_RESOLVED_OUTCOMES))})
               ORDER BY received_at DESC LIMIT ?""",
            (alertname, exclude_host, time.time() - seconds, *_RESOLVED_OUTCOMES, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def recent_incidents_for_host(host, window_seconds, exclude_incident_id):
    """Other recent incidents on the same host -- candidates for linking.

    Regardless of state (open or already closed) -- deliberately, as of
    2026-08-24; see triage.py's _link_related() for why linking only open
    peers was missing the common case of one outage tripping several
    distinct Prometheus targets in quick succession."""
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT id, ticket_id, ticket_number, alertname, host, summary
               FROM incidents WHERE host=? AND received_at >= ? AND id != ?""",
            (host, time.time() - window_seconds, exclude_incident_id),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_flag(name):
    conn = connect()
    try:
        row = conn.execute("SELECT value FROM flags WHERE name=?", (name,)).fetchone()
        return row["value"] if row else None
    finally:
        conn.close()


def set_flag(name, value):
    """Set a flag, or clear it with value=None."""
    conn = connect()
    try:
        if value is None:
            conn.execute("DELETE FROM flags WHERE name=?", (name,))
        else:
            conn.execute("INSERT INTO flags (name, value) VALUES (?, ?) "
                         "ON CONFLICT(name) DO UPDATE SET value=excluded.value", (name, str(value)))
        conn.commit()
    finally:
        conn.close()


def blocked_ticket_ids():
    """Tickets whose latest incident is parked because the Anthropic account
    refused us (empty credits, dead key), oldest first."""
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT ticket_id FROM incidents i WHERE state='done' AND outcome='escalation_blocked'
               AND ticket_id IS NOT NULL
               AND id=(SELECT MAX(id) FROM incidents WHERE ticket_id=i.ticket_id) ORDER BY id"""
        ).fetchall()
        return [r["ticket_id"] for r in rows]
    finally:
        conn.close()


def actions_for_incident(incident_id):
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM actions WHERE incident_id=? ORDER BY ts", (incident_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# Outcomes where nothing was really wrong, or another ticket carried the work.
_NOT_AN_OCCURRENCE = ("self_resolved", "transient", "storm_child", "host_cluster_child", "self_excluded",
                      "security_test", "security_grouped", "test_stopped", "superseded")


def earlier_occurrences(alertname, instance, seconds, exclude_incident_id):
    """Earlier real incidents of this same alert on this same instance, newest first."""
    conn = connect()
    try:
        rows = conn.execute(
            f"""SELECT * FROM incidents WHERE alertname=? AND COALESCE(instance,'')=? AND received_at >= ?
                AND id != COALESCE(?, -1) AND state='done'
                AND COALESCE(outcome,'') NOT IN ({",".join("?" * len(_NOT_AN_OCCURRENCE))})
                ORDER BY received_at DESC""",
            (alertname, instance or "", time.time() - seconds, exclude_incident_id, *_NOT_AN_OCCURRENCE),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def escalated_security_since(alertname, seconds, exclude_incident_id):
    """Security incidents of this alert that Claude investigated recently, newest first."""
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT * FROM incidents WHERE alertname=? AND outcome='security_escalated' AND state='done'
               AND received_at >= ? AND id != ? ORDER BY received_at DESC""",
            (alertname, time.time() - seconds, exclude_incident_id),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def escalation_report(since):
    """Paid runs since a timestamp by alert, model and reason, costliest first.
    The query that shows which alert to fix next."""
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT COALESCE(i.alertname, '(manual)') alertname, u.model, u.reason_code,
                      COUNT(DISTINCT u.incident_id) incidents, SUM(u.cost_usd) cost
               FROM api_usage u LEFT JOIN incidents i ON i.id=u.incident_id
               WHERE u.ts >= ? GROUP BY 1, 2, 3 ORDER BY cost DESC""", (since,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def month_start():
    now = time.localtime()
    return time.mktime((now.tm_year, now.tm_mon, 1, 0, 0, 0, 0, 0, -1))


def record_usage(kind, incident_id, usage, cost, model="", reason_code=""):
    conn = connect()
    try:
        conn.execute(
            """INSERT INTO api_usage (ts, kind, incident_id, input_tokens, output_tokens,
               cache_write_tokens, cache_read_tokens, cost_usd, model, reason_code)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                time.time(),
                kind,
                incident_id,
                usage.get("input_tokens", 0),
                usage.get("output_tokens", 0),
                usage.get("cache_creation_input_tokens", 0),
                usage.get("cache_read_input_tokens", 0),
                cost,
                model,
                reason_code,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def month_spend():
    """Estimated spend in the current calendar month.

    Calendar month, matching how the Anthropic Console's own spend limit
    resets -- a rolling 30-day window here would drift out of step with the
    hard cap and could refuse to work while real budget remained.
    """
    conn = connect()
    try:
        row = conn.execute("SELECT COALESCE(SUM(cost_usd), 0) s FROM api_usage WHERE ts >= ?",
                           (month_start(),)).fetchone()
        return row["s"]
    finally:
        conn.close()


def incidents_since(seconds):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM incidents WHERE received_at >= ? ORDER BY received_at",
            (time.time() - seconds,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def actions_since(seconds):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM actions WHERE ts >= ? ORDER BY ts", (time.time() - seconds,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
