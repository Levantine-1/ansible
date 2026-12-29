#!/usr/bin/env python3
"""Tests for zammad_relay.py's stale-ticket check and re-fire notes.

    python monitoring/tests/test_zammad_relay.py
"""
import os
import sys

os.environ.update(ZAMMAD_URL="http://zammad.invalid", ZAMMAD_API_TOKEN="t", ZAMMAD_HUMAN_ADMIN_USER_ID="9")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
import zammad_relay as r  # noqa: E402

FAIL = []


def check(name, ok):
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    if not ok:
        FAIL.append(name)


def ticket(i, fp, alert, owner=1, state=1):
    return {"id": i, "number": str(i), "title": f"[{fp}] {alert} - x:9100", "owner_id": owner, "state_id": state,
            "updated_at": "2026-12-01T00:00:00.000Z"}


A, B = "a" * 12, "b" * 12
TAGS = {3: ["security"], 4: ["config-change-needed"], 6: ["physical-intervention"]}
TICKETS = [
    ticket(1, A, "InstanceDown"), ticket(2, B, "InstanceDown"), ticket(3, A, "SomethingNew"),
    ticket(4, A, "DiskSpaceLow"), ticket(5, A, "DiskSpaceLow", owner=9),
    ticket(6, A, "ProbeFailed", owner=9), ticket(7, A, "VaultLoginFailures"),
    ticket(8, A, "SecurityLogMissing"), ticket(9, A, "InstanceDown", state=4),
    {"id": 10, "number": "10", "title": "[fleet-recovery] Recovery run", "owner_id": 1, "state_id": 1},
    {"id": 11, "number": "11", "title": "[todo] Follow-ups", "owner_id": 1, "state_id": 1},
]
calls = []


def fake_request(method, path, data=None):
    calls.append((method, path, data))
    if path.startswith("/api/v1/tags?"):
        return {"tags": TAGS.get(int(path.rsplit("=", 1)[1]), [])}
    if path.startswith("/api/v1/tickets?"):
        return TICKETS
    if path.startswith("/api/v1/tickets/search"):
        return search_result
    return {}


search_result = []
r.zammad_request = fake_request
real_firing = r.firing_fingerprints
r.firing_fingerprints = lambda now: {B}

print("== stale tickets ==")
T = 1_800_000_000
check("nothing closes on the first pass", r.reconcile(T) == [])
check("nothing closes after only 15 minutes", r.reconcile(T + 900) == [])
check("cleared alerts close after 30 minutes; firing, held and non-alert tickets stay",
      r.reconcile(T + 1800) == ["1", "6", "8"])
r._clear_since.clear()
r.reconcile(T)
r.firing_fingerprints = lambda now: {A, B}
r.reconcile(T + 900)
r.firing_fingerprints = lambda now: {B}
check("firing again in between restarts the clock", r.reconcile(T + 1800) == [])
r.firing_fingerprints = lambda now: None
check("no decision while Alertmanager's state can't be trusted", r.reconcile(T + 9000) == [])

r.firing_fingerprints = real_firing
answers = {"status": {"uptime": "2027-01-15T07:00:00.123Z"},
           "runtimeinfo": {"data": {"startTime": "2027-01-15T07:55:00.573729448Z"}},
           "alerts": [{"fingerprint": B + "ffff"}]}
r.get_json = lambda url: answers[url.rsplit("/", 1)[1]]
check("a recent Prometheus restart blocks it", r.firing_fingerprints(T) is None)
check("30 minutes later it is trusted", r.firing_fingerprints(T + 1800) == {B})

print("== firing alert with an open ticket ==")
alert = {"fingerprint": A, "status": "firing", "startsAt": "2026-12-29T00:00:00Z",
         "labels": {"alertname": "InstanceDown", "instance": "x"}, "annotations": {}}
search_result = [TICKETS[0]]
calls.clear()
r.handle_alert(alert)
posts = [c for c in calls if c[0] == "POST"]
check("a new occurrence is noted, not ticketed", len(posts) == 1 and posts[0][1] == "/api/v1/ticket_articles")
calls.clear()
r.handle_alert(dict(alert, startsAt="2026-11-30T00:00:00Z"))
check("a mere re-notification adds nothing", not [c for c in calls if c[0] == "POST"])

print("== resolved alert ==")
for t, closes in ((0, True), (4, False), (5, True), (6, False), (7, True)):
    search_result = [TICKETS[t]]
    calls.clear()
    name = TICKETS[t]["title"].split()[1]
    sec = {"category": "security"} if name.startswith(("Vault", "Security")) else {}
    r.handle_alert(dict(alert, status="resolved", labels={"alertname": name, "instance": "x", **sec}))
    check(f"ticket {t + 1} ({name}) {'closes' if closes else 'stays open'}",
          any(c[0] == "PUT" and c[2]["state"] == "closed" for c in calls) == closes)

print(f"{len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
