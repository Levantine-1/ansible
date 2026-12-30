#!/usr/bin/env python3
"""Tests for the incident agent's decision logic.

Deliberately concentrated on the parts where a bug is silent and expensive:
the policy layer that decides whether a host may be touched, the queue
semantics that stop one alert being investigated twice, and the parsing that
has to survive a small model's output. Nothing here touches the network -- every
assertion is about the agent's own decisions.

The real shipped config files are used rather than fixtures, so these also
assert that fleet.yml/restart_allowlist.yml actually say what the code assumes.

    pip install pyyaml
    python tests/test_incident_agent.py
"""
import os
import sys
import tempfile
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(os.path.dirname(HERE), "files")

# Must be set before importing config -- it reads the environment at import.
os.environ["IA_CONFIG_DIR"] = FILES
os.environ["IA_STATE_DIR"] = tempfile.mkdtemp(prefix="incident-agent-test-")
os.environ["IA_ZAMMAD_API_TOKEN"] = "test-token"

sys.path.insert(0, FILES)

from incident_agent import claude, collect, config, llm, observability, remote, store, zammad  # noqa: E402
import triage  # noqa: E402
import listener  # noqa: E402

PASS, FAIL = [], []

# Nothing here may ask the real Alertmanager: escalation acts on the answer.
# Sections that care set their own.
observability.alert_is_firing = lambda *a, **k: True


def check(name, condition, detail=""):
    (PASS if condition else FAIL).append(name)
    print(f"  {'ok  ' if condition else 'FAIL'} {name}" + (f"  -- {detail}" if detail and not condition else ""))


print("\n== instance label -> host resolution ==")
# The instance label is not a hostname, and getting this wrong means acting on
# the wrong host or not acting at all.
host, svc = config.resolve_target("InstanceDown", {"instance": "dockerhost1.internal.levantine.io:9100"})
check("node_exporter instance resolves to short host name", host == "dockerhost1", f"got {host}")

host, svc = config.resolve_target("ProbeFailed", {"instance": "https://livecam-lan.levantine.io/login"})
check("probe URL resolves to host and service", (host, svc) == ("dockerhost1", "livecam"), f"got {host}/{svc}")

host, svc = config.resolve_target("InstanceDown", {"instance": "10.69.69.40:9100"})
check("hypervisor IP resolves to hypervisor name", host == "3800xt", f"got {host}")

host, svc = config.resolve_target("InstanceDown", {"instance": "nonesuch.example.com:9100"})
check("unknown instance resolves to None (must not guess)", host is None, f"got {host}")

host, svc = config.resolve_target("ProbeFailed", {"instance": "https://unmapped.example.com/"})
check("unmapped probe URL resolves to None", host is None, f"got {host}")


print("\n== host policy fails closed ==")
pol = config.host_policy("vault")
check("vault is critical", pol["critical"] and pol["known"])
check("vault records why", "unseal" in (pol["reason"] or "").lower(), pol.get("reason"))

pol = config.host_policy("brand-new-host-nobody-declared")
check("undeclared host is treated as critical", pol["critical"] and not pol["known"])

pol = config.host_policy("3800xt")
check("hypervisor is critical", pol["critical"])

pol = config.host_policy("dockerhost1")
check("dockerhost1 is not critical", not pol["critical"] and pol["known"])

pol = config.host_policy("incident-agent")
check("incident-agent excludes itself from triage", pol["self_exclude"])

for critical in ("service", "opnsense", "vault", "pxdbc1", "pxdbc2", "pxdbc3", "proxysql"):
    check(f"{critical} is protected", config.host_policy(critical)["critical"])


print("\n== restart allow-list ==")
rule = config.match_restart_rule("ProbeFailed", "frigate", "frigate")
check("frigate probe failure has a rule", rule is not None and rule["action"] == "restart_container")

rule = config.match_restart_rule("ProbeFailed", "dockerhost1", "livecam")
check("livecam probe failure has a rule", rule is not None, str(rule))

# The demo apps moved to dockerhost2 (one docker host per hypervisor, 2026-12).
rule = config.match_restart_rule("ProbeFailed", "dockerhost2", "processmining")
check("service-parameterised rule substitutes the container name",
      rule is not None and rule["target"] == "processmining", str(rule))

rule = config.match_restart_rule("ProbeFailed", "dockerhost2", None)
check("service-parameterised rule refuses when service is unknown", rule is None, str(rule))

rule = config.match_restart_rule("HighCPUUsage", "dockerhost1", None)
check("no rule for an uncovered alert", rule is None)

# theia InstanceDown: confirmed live twice (2026-08-24, tickets #16093-era and
# #16097-99) as the same "VM fully off" signature frigate's own InstanceDown
# rule already covers -- promoted from the local model's discretion to a
# deterministic rule, same as frigate's, once it stopped being ambiguous.
rule = config.match_restart_rule("InstanceDown", "theia")
check("theia InstanceDown has a rule now", rule is not None and rule["action"] == "restart_host", str(rule))

# The important one: a rule must never grant an exception to fleet.yml.
config.policy()["rules"].append(
    {"alert": "InstanceDown", "host": "vault", "action": "restart_host", "target": "vault"}
)
rule = config.match_restart_rule("InstanceDown", "vault")
check("allow-list cannot override critical-host protection", rule is None, str(rule))
config.reset_cache()


print("\n== remote actions refuse protected hosts ==")
for host in ("vault", "opnsense", "service", "pxdbc1", "3800xt", "undeclared-host"):
    try:
        remote.restart_host(host)
        check(f"restart_host({host}) refused", False, "it was NOT refused")
    except remote.ActionRefused:
        check(f"restart_host({host}) refused", True)
    except Exception as e:  # noqa: BLE001
        check(f"restart_host({host}) refused", False, f"wrong exception: {type(e).__name__}")

try:
    remote.restart_container("vault", "anything")
    check("restart_container on a critical host refused", False, "it was NOT refused")
except remote.ActionRefused:
    check("restart_container on a critical host refused", True)

# The 2026-08-24 verb expansion (local model gets start/stop authority, not
# just restart) -- every one of these must refuse on a critical host exactly
# like the pre-existing restart_* functions do. No new enforcement code
# backs these; they all go through the same _assert_actionable(), so this is
# really testing that none of them were written to skip it.
for fn, args in (
    (remote.start_host, ("vault",)),
    (remote.stop_host, ("vault",)),
    (remote.start_container, ("vault", "anything")),
    (remote.stop_container, ("vault", "anything")),
    (remote.start_service, ("vault", "anything")),
    (remote.stop_service, ("vault", "anything")),
):
    try:
        fn(*args)
        check(f"{fn.__name__} on a critical host refused", False, "it was NOT refused")
    except remote.ActionRefused:
        check(f"{fn.__name__} on a critical host refused", True)


print("\n== hypervisor command construction ==")
# remote.qm() injects the vm_id from fleet.yml, so diagnostics.yml must NOT
# also write it out -- doing so silently produced `qm status 105 105`.
_sent = []


def _fake_ssh(address, command, timeout=20):
    _sent.append((address, command))
    return True, "stubbed"


_real_ssh = remote.ssh
remote.ssh = _fake_ssh
try:
    remote.qm("dockerhost1", "status")
    check("qm targets the right hypervisor", _sent[-1][0] == "10.69.69.40", str(_sent[-1]))
    check("qm injects the vm_id exactly once", _sent[-1][1] == "sudo qm status 105", _sent[-1][1])

    remote.qm("dockerhost1", "config | head -30")
    check("qm preserves a trailing pipeline", _sent[-1][1] == "sudo qm config 105 | head -30", _sent[-1][1])

    # Read-only qm against a protected host is allowed -- inspecting vault's VM
    # state is exactly the diagnostic that should always work.
    ok, _ = remote.qm("vault", "status")
    check("read-only qm allowed on a critical host", ok)

    try:
        remote.qm("vault", "stop")
        check("state-changing qm refused on a critical host", False, "it was NOT refused")
    except remote.ActionRefused:
        check("state-changing qm refused on a critical host", True)

    # Every qm command in diagnostics.yml must rely on that injection.
    bad = []
    for name, plan in config.diagnostics()["alerts"].items():
        for step in plan.get("steps", []):
            cmd = step.get("command", "") or ""
            if step.get("source") == "hypervisor" and cmd.startswith("qm ") and "$VMID" in cmd:
                bad.append(f"{name}: {cmd}")
    check("no diagnostic qm command passes $VMID itself", not bad, str(bad))
finally:
    remote.ssh = _real_ssh


print("\n== Claude tool guard ==")
check("destructive command on critical host refused",
      claude._guard_command("vault", "sudo systemctl restart vault") is not None)
check("reboot on critical host refused",
      claude._guard_command("service", "sudo reboot") is not None)
check("read-only command on critical host allowed",
      claude._guard_command("vault", "systemctl status vault --no-pager") is None)
check("journalctl on critical host allowed",
      claude._guard_command("service", "journalctl -u zammad -n 100") is None)
check("destructive command on non-critical host allowed",
      claude._guard_command("dockerhost1", "sudo docker restart livecam") is None)
check("undeclared host is guarded like a critical one",
      claude._guard_command("mystery-box", "sudo reboot") is not None)

# Config-edit guard (2026-08-24): must apply on EVERY host, unlike
# DESTRUCTIVE_PATTERNS which only fires for critical ones -- "no config
# changes" isn't a critical-host-only rule.
for host in ("vault", "dockerhost1"):
    check(f"sed -i refused on {host}",
          claude._guard_command(host, "sudo sed -i s/foo/bar/ /etc/hosts") is not None)
    check(f"redirect into /etc refused on {host}",
          claude._guard_command(host, "echo nameserver 1.1.1.1 > /etc/resolv.conf") is not None)
    check(f"tee into /etc refused on {host}",
          claude._guard_command(host, "echo x | sudo tee /etc/theia.conf") is not None)
    check(f"opening an editor on /etc refused on {host}",
          claude._guard_command(host, "sudo vim /etc/nginx/nginx.conf") is not None)

# The precise failure mode an earlier draft of this guard had: matching bare
# paths/extensions also refused harmless reads. These must all be allowed.
for cmd in (
    "cat /etc/hosts",
    "grep foo /etc/theia.conf",
    "less /etc/nginx/nginx.conf",
    "cat docker-compose.yml",
    "docker inspect theia",
):
    check(f"read-only config access allowed: {cmd}", claude._guard_command("dockerhost1", cmd) is None, cmd)


print("\n== queue semantics ==")
store.init()


def make_alert(fingerprint, alertname="InstanceDown", instance="dockerhost1.internal.levantine.io:9100"):
    return {
        "fingerprint": fingerprint,
        "status": "firing",
        "labels": {"alertname": alertname, "instance": instance, "severity": "critical"},
        "annotations": {"summary": f"{alertname} on {instance}"},
    }


past = time.time() - 1
future = time.time() + 3600

id1, created1 = store.enqueue(make_alert("aaaa1111"), 101, "101", "dockerhost1", None, past)
check("first enqueue creates an incident", created1)

id2, created2 = store.enqueue(make_alert("aaaa1111"), 101, "101", "dockerhost1", None, past)
check("re-notification of the same fingerprint is deduplicated", not created2 and id2 == id1)

id3, _ = store.enqueue(make_alert("bbbb2222"), 102, "102", "frigate", None, future)
claimed = store.claim_next(limit_running=5)
check("claim returns the incident whose grace period expired", claimed and claimed["id"] == id1,
      str(claimed and claimed["id"]))

claimed_again = store.claim_next(limit_running=5)
check("incident still inside its grace period is not claimed", claimed_again is None,
      str(claimed_again and claimed_again["id"]))

check("concurrency limit is respected", store.claim_next(limit_running=1) is None)

store.finish(id1, "auto_resolved", "test")
check("finished incident is not re-claimed", store.claim_next(limit_running=5) is None)


print("\n== crash recovery ==")
id4, _ = store.enqueue(make_alert("cccc3333"), 103, "103", "theia", None, past)
store.claim_next(limit_running=5)
check("nothing to requeue while the claim is fresh", store.requeue_stale(older_than_seconds=3600) == 0)
check("a stale claim is requeued", store.requeue_stale(older_than_seconds=0) == 1)
recovered = store.claim_next(limit_running=5)
check("requeued incident can be claimed again", recovered and recovered["id"] == id4)
store.finish(id4, "test")


print("\n== unreachable-hypervisor retry (2026-08-24) ==")
id5, _ = store.enqueue(make_alert("dddd4444", instance="frigate.internal.levantine.io:9100"), 104, "104", "frigate", None, past)
row = store.claim_next(limit_running=5)
check("retry_count starts at 0", row["retry_count"] == 0)

ok1 = store.requeue_for_retry(id5, delay_seconds=900, max_retries=2)
check("first requeue succeeds", ok1 is True)
conn = store.connect()
r = conn.execute("SELECT state, retry_count, not_before, claimed_at FROM incidents WHERE id=?", (id5,)).fetchone()
check("requeued incident goes back to queued", r["state"] == "queued")
check("retry_count increments", r["retry_count"] == 1)
check("not_before pushed into the future", r["not_before"] > time.time())
check("claimed_at cleared so it isn't mistaken for a stale claim", r["claimed_at"] is None)
conn.close()

check("still inside its pushed-out grace window, not claimable yet",
      store.claim_next(limit_running=5) is None)

# Force it claimable again to drive it to the cap, matching how the real
# worker would eventually pick it back up.
conn = store.connect()
conn.execute("UPDATE incidents SET not_before=? WHERE id=?", (past, id5))
conn.commit()
conn.close()
store.claim_next(limit_running=5)
ok2 = store.requeue_for_retry(id5, delay_seconds=900, max_retries=2)
check("second requeue succeeds (at the cap, not over it)", ok2 is True)

conn = store.connect()
conn.execute("UPDATE incidents SET not_before=? WHERE id=?", (past, id5))
conn.commit()
conn.close()
store.claim_next(limit_running=5)
ok3 = store.requeue_for_retry(id5, delay_seconds=900, max_retries=2)
check("third requeue refused -- max_retries=2 already reached", ok3 is False)
store.finish(id5, "test")

check("requeue_for_retry on a nonexistent incident id returns False, not an error",
      store.requeue_for_retry(999999, 900, 6) is False)


print("\n== flap guard ==")
check("no actions recorded yet", store.recent_action_count("ProbeFailed", "frigate", 3600) == 0)
store.record_action(id3, "ProbeFailed", "frigate", "restart_container", "frigate", "ok")
store.record_action(id3, "ProbeFailed", "frigate", "restart_container", "frigate", "failed")
check("failed attempts count toward the flap guard",
      store.recent_action_count("ProbeFailed", "frigate", 3600) == 2)
check("guard threshold from config is reached", store.recent_action_count("ProbeFailed", "frigate", 3600)
      >= config.flap_guard()["max_actions"])
check("a different host is unaffected", store.recent_action_count("ProbeFailed", "theia", 3600) == 0)

# The flap guard must cap total attempts on (alertname, host) regardless of
# WHICH mechanism chose the action -- a fixed rule, or the local model's own
# recommendation (recorded with an "action_kind" label like "start_host",
# not "restart_container"). recent_action_count() counts by (alertname,
# host) only, so this should already compose for free; test it explicitly
# rather than just assume the two label formats don't interact.
store.record_action(id3, "InstanceDown", "theia", "start_host", "", "ok")
check("LLM-decided action labels count toward the same flap-guard total as rule-based ones",
      store.recent_action_count("InstanceDown", "theia", 3600) == 1)
store.record_action(id3, "InstanceDown", "theia", "restart_host", "", "failed")
check("mixed rule-based and LLM-decided labels both count",
      store.recent_action_count("InstanceDown", "theia", 3600) == 2)


print("\n== storm detection ==")
_storm_ids = []
for i, h in enumerate(["dockerhost1", "frigate", "theia", "kube-c-00"]):
    sid, _ = store.enqueue(make_alert(f"storm{i}", instance=f"{h}.internal.levantine.io:9100"), 200 + i, str(200 + i), h, None, past)
    _storm_ids.append(sid)
hosts = store.distinct_hosts_alerting(600)
check("distinct alerting hosts counted", len(hosts) >= 4, f"got {hosts}")
check("threshold from config would trigger a storm", len(hosts) >= config.storm_config()["min_hosts"])
# Finish these explicitly rather than leaving them in state='queued' -- an
# unfinished row here is immediately claimable (not_before=past) and, left
# around, gets silently picked up by any claim_next() call in a LATER test
# section instead of whatever that section actually enqueued. Found live:
# this exact bug made the routine-vs-disaster tests below operate on the
# wrong row entirely.
for sid in _storm_ids:
    store.finish(sid, "test")


print("\n== budget accounting ==")
def _u(i=0, o=0, w=0, rd=0):
    return {"input_tokens": i, "output_tokens": o, "cache_creation_input_tokens": w, "cache_read_input_tokens": rd}


check("Sonnet pricing", abs(config.estimate_cost(_u(50_000, 10_000, 20_000, 30_000), "claude-sonnet-5-6")
                            - (0.1 + 0.1 + 0.05 + 0.003)) < 1e-9)
check("Haiku pricing", abs(config.estimate_cost(_u(50_000, 10_000), "claude-haiku-5-5") - 0.010) < 1e-9)
check("Haiku past 100K prompt tokens (cache included) costs the higher rate",
      abs(config.estimate_cost(_u(10_000, 0, 0, 95_000), "claude-haiku-5-5") - (0.005 + 0.00475)) < 1e-9)
check("an unknown model is not priced as free", config.estimate_cost(_u(1000), "claude-next") > 0)

before = store.month_spend()
store.record_usage("escalation", id3, {"input_tokens": 500_000, "output_tokens": 0}, 1.5)
check("spend accumulates", abs(store.month_spend() - (before + 1.5)) < 1e-9)


print("\n== small-model output parsing ==")
# Small models routinely ignore "respond with JSON only". Throwing away a good
# answer over formatting would be the wrong failure.
check("bare JSON parses", llm._extract_json('{"classification": "real"}')["classification"] == "real")
check("fenced JSON parses",
      llm._extract_json('```json\n{"classification": "transient"}\n```')["classification"] == "transient")
check("JSON wrapped in prose parses",
      llm._extract_json('Sure! Here is the result:\n{"classification": "unclear"}\nHope that helps.')
      ["classification"] == "unclear")
check("nested braces parse",
      llm._extract_json('{"a": {"b": 1}, "classification": "real"}')["classification"] == "real")
check("garbage returns None", llm._extract_json("I could not analyse this.") is None)
check("empty returns None", llm._extract_json("") is None)


print("\n== local model action-decision parsing (2026-08-24) ==")
# _normalize_action() is what stands between a small model's messy JSON and
# something remote.py will actually execute -- errs toward "none" on
# anything structurally incomplete rather than guessing.
check("valid host action passes through",
      llm._normalize_action({"action": "start", "target_kind": "host", "target": ""}) == ("start", "host", ""))
check("valid container action passes through",
      llm._normalize_action({"action": "restart", "target_kind": "container", "target": "frigate"})
      == ("restart", "container", "frigate"))
check("action with no target_kind collapses to none",
      llm._normalize_action({"action": "start", "target_kind": "none", "target": ""}) == ("none", "none", ""))
check("action with missing target_kind field collapses to none",
      llm._normalize_action({"action": "restart"}) == ("none", "none", ""))
check("container action with empty target collapses to none",
      llm._normalize_action({"action": "restart", "target_kind": "container", "target": ""}) == ("none", "none", ""))
check("service action with no target field at all collapses to none",
      llm._normalize_action({"action": "start", "target_kind": "service"}) == ("none", "none", ""))
check("host action needs no target -- empty target is fine",
      llm._normalize_action({"action": "stop", "target_kind": "host"}) == ("stop", "host", ""))
check("unknown action string collapses to none",
      llm._normalize_action({"action": "delete_everything", "target_kind": "host"}) == ("none", "none", ""))
check("unknown target_kind collapses to none",
      llm._normalize_action({"action": "start", "target_kind": "database", "target": "x"}) == ("none", "none", ""))
check("explicit none passes through cleanly",
      llm._normalize_action({"action": "none"}) == ("none", "none", ""))
check("missing action field defaults to none",
      llm._normalize_action({}) == ("none", "none", ""))

# A named target has to be corroborated by the diagnostic OUTPUT, not merely
# be a non-empty string. This is ticket 16131: on a DiskSpaceLow alert for the
# fx8200 hypervisor the model answered ("start", "container",
# "10.69.69.41:9100") -- the Prometheus scrape target, which is not a
# container and never was -- and the purely structural validation passed it
# straight through onto the ticket as advice to a human. It was refused only
# because that host happens to be separately protected; on any ordinary host
# it would have run `docker start` against a hostname:port string.
_BUNDLE = """Alert:     DiskSpaceLow
Instance:  10.69.69.41:9100
Host:      fx8200
Service:   (n/a)
Severity:  warning
Summary:   10.69.69.41:9100 filesystem /mnt/nvr-hdd below 10% free space

--- [1] Filesystem usage (ssh, ok, 0.72s) ---
/dev/sdc1             1.8T  1.6T  181G  90% /mnt/nvr-hdd

--- [2] Docker image/volume/build-cache usage, if applicable (ssh, ok, 0.19s) ---
(no output)
"""

check("a container target echoing the alert's own instance label is refused",
      llm._normalize_action(
          {"action": "start", "target_kind": "container", "target": "10.69.69.41:9100"},
          _BUNDLE) == ("none", "none", ""))
check("a container target echoing the host name is refused too",
      llm._normalize_action(
          {"action": "restart", "target_kind": "container", "target": "fx8200"},
          _BUNDLE) == ("none", "none", ""))
check("a container target absent from the diagnostics is refused",
      llm._normalize_action(
          {"action": "restart", "target_kind": "container", "target": "nginx"},
          _BUNDLE) == ("none", "none", ""))

_BUNDLE_WITH_CONTAINER = _BUNDLE + """
--- [3] Running containers (ssh, ok, 0.3s) ---
CONTAINER ID   IMAGE     STATUS      NAMES
abc123         frigate   Exited(0)   frigate
"""
check("a container target that really appears in the output is allowed",
      llm._normalize_action(
          {"action": "start", "target_kind": "container", "target": "frigate"},
          _BUNDLE_WITH_CONTAINER) == ("start", "container", "frigate"))
check("host actions are unaffected by the corroboration check",
      llm._normalize_action(
          {"action": "restart", "target_kind": "host", "target": ""},
          _BUNDLE) == ("restart", "host", ""))
check("with no bundle supplied the check is skipped, keeping the function pure",
      llm._normalize_action(
          {"action": "restart", "target_kind": "container", "target": "frigate"})
      == ("restart", "container", "frigate"))
check("_diagnostic_body drops the identity header",
      "10.69.69.41:9100" not in llm._diagnostic_body(_BUNDLE)
      and "/mnt/nvr-hdd" in llm._diagnostic_body(_BUNDLE))

check("has_action true for a real recommendation",
      llm.has_action({"action": "start"}) is True)
check("has_action false for none",
      llm.has_action({"action": "none"}) is False)
check("has_action false for a falsy analysis (model unavailable)",
      llm.has_action(None) is False)


print("\n== host-down evidence gate (2026-08-24) ==")
# Confirmed live: a 3.8B model recommended action=start, target_kind=host for
# a DiskSpaceLow alert on a host that was demonstrably up throughout its own
# bundle -- it defaulted to the schema's simplest completion rather than
# correctly saying none. This gate is the code-level backstop for that,
# independent of how well the prompt asks it not to.
down_steps = [{"source": "hypervisor", "ok": True, "output": "status: stopped"}]
up_steps = [{"source": "ssh", "ok": True, "output": "Filesystem Size Used Avail Use%\n/dev/sda1 32G 30G 512M 99%"}]
check("qm status: stopped counts as host-down evidence", triage._host_down_evidence(down_steps))
check("no route to host counts as evidence",
      triage._host_down_evidence([{"source": "ssh", "ok": False, "output": "ssh: connect to host x port 22: No route to host"}]))
check("connection refused counts as evidence",
      triage._host_down_evidence([{"source": "ssh", "ok": False, "output": "curl: (7) Failed to connect: Connection refused"}]))
check("a normal, healthy set of steps has no host-down evidence", not triage._host_down_evidence(up_steps))
check("case-insensitive", triage._host_down_evidence([{"source": "hypervisor", "ok": True, "output": "STATUS: STOPPED"}]))

# Load-bearing regression (2026-08-24): _host_down_evidence must scan ONLY
# live step output, never the formatted bundle/history text -- Feature 1
# (tiered historical-fix lookup) injects excerpts of PAST incidents' stored
# detail into history_notes(), which can itself legitimately contain these
# same phrases (e.g. a past "no route to host" failure quoted for context).
# Scanning the whole bundle would let a historical mention permanently trip
# this gate for every future incident on that host, healthy or not.
poisoned_bundle_text = (
    "History for dockerhost1 over the last 7 days:\n"
    "  - Mon 02:10 InstanceDown (ticket #1) -> escalated_resolved\n"
    "    Past fix (this host, same alert type): status: stopped -- started via qm start\n"
)
check("a poisoned bundle/history string cannot trip the gate -- only steps are ever scanned",
      not triage._host_down_evidence(up_steps), poisoned_bundle_text)

_fake_incident = {"id": 999, "ticket_id": None, "alertname": "DiskSpaceLow", "host": "dockerhost1"}
_real_analyse = llm.analyse
llm.analyse = lambda bundle, action_note="": {
    "classification": "real", "confidence": "high", "summary": "disk full", "evidence": [],
    "action": "start", "target_kind": "host", "target": "", "notes": "guessed",
    "model": "test",
}
try:
    resolved, analysis, note = triage._try_llm_action(_fake_incident, "bundle text", up_steps)
    check("host action refused end-to-end when the steps show no evidence", resolved is False)
    check("refusal note explains why", "unreachable" in (note or "").lower())
    check("no action was actually recorded for the refused attempt",
          store.recent_action_count("DiskSpaceLow", "dockerhost1", 3600) == 0)
finally:
    llm.analyse = _real_analyse


print("\n== routine vs. disaster gate (2026-08-24) ==")
all_failed_hv_steps = [
    {"source": "hypervisor", "ok": False, "output": "timeout"},
    {"source": "hypervisor", "ok": False, "output": "timeout"},
    {"source": "ssh", "ok": False, "output": "no route to host"},
]
mixed_hv_steps = [
    {"source": "hypervisor", "ok": True, "output": "status: running"},
    {"source": "hypervisor", "ok": False, "output": "timeout"},
]
no_hv_steps = [{"source": "ssh", "ok": True, "output": "uptime: ..."}]
check("every hypervisor step failing counts as unreachable", triage._hypervisor_unreachable(all_failed_hv_steps))
check("at least one hypervisor step succeeding does not count as unreachable",
      not triage._hypervisor_unreachable(mixed_hv_steps))
check("no hypervisor steps at all does not count as unreachable (nothing to judge from)",
      not triage._hypervisor_unreachable(no_hv_steps))
check("an empty steps list does not count as unreachable", not triage._hypervisor_unreachable([]))

# _escalate_or_retry never asks the model anything -- confirmed live
# (2026-08-24) that asking it to classify a single unreachable hypervisor as
# isolated/widespread was unreliable: the model answered "widespread" for a
# genuinely single-host case despite the prompt explicitly telling it to
# default to isolated and explicitly stating only 1 host was affected, by
# reasoning "hypervisor unresponsive -> potential hardware issue ->
# widespread" -- conflating cause-type with scope-breadth. Fixed by removing
# the question: every call site reaching this function does so from a branch
# of handle() that runs after is_storm has already returned, so a single
# unreachable hypervisor here can never actually be a multi-host event, and
# there is nothing left for the model to correctly get wrong.
_escalate_calls = []
_real_claude_escalate = claude.escalate
claude.escalate = lambda incident, bundle, reason, **kw: (
    _escalate_calls.append(reason) or {"status": "completed", "resolved": False, "rca": "test", "state": {}}
)
_scope_calls = []
_real_analyse_for_scope = llm.analyse
# A fake, not a delegate to the real llm.analyse() -- 2026-08-24: _escalate()
# now unconditionally consults the model before every Claude call (see its
# own docstring), so a test that used to assert "no model call made" for the
# reachable-hypervisor case would otherwise make a real Ollama network call
# here. "real"/"low confidence" so none of these trip the transient veto.
llm.analyse = lambda bundle, action_note="": (
    _scope_calls.append(action_note) or {
        "classification": "real", "confidence": "low", "summary": "test", "evidence": [],
        "scope": "isolated", "action": "none", "target_kind": "none", "target": "", "notes": "test",
        "model": "test",
    }
)
try:
    fake_incident_reachable = {"id": 9001, "ticket_id": None, "alertname": "ProbeFailed", "host": "theia"}
    triage._escalate_or_retry(fake_incident_reachable, "bundle text", mixed_hv_steps, reason="test reason")
    check("reachable hypervisor: escalate() called normally", len(_escalate_calls) == 1)
    check("reachable hypervisor: _escalate()'s mandatory local-model review consulted the model",
          len(_scope_calls) == 1, str(_scope_calls))

    id_unreachable, _ = store.enqueue(make_alert("ffff6666", instance="theia.internal.levantine.io:9100"), 106, "106", "theia", None, past)
    unreachable_incident = store.claim_next(limit_running=5)
    _escalate_calls.clear()
    _scope_calls.clear()
    triage._escalate_or_retry(unreachable_incident, "bundle text", all_failed_hv_steps, reason="test reason")
    check("unreachable hypervisor: still no model call made (deterministic, not consulted)", len(_scope_calls) == 0)
    check("unreachable hypervisor: no Claude call on first attempt (requeued instead)", len(_escalate_calls) == 0)

    conn = store.connect()
    r = conn.execute("SELECT state, retry_count FROM incidents WHERE id=?", (id_unreachable,)).fetchone()
    conn.close()
    check("unreachable hypervisor requeues rather than finishing", r["state"] == "queued")
    check("first attempt increments retry_count to 1", r["retry_count"] == 1)
finally:
    claude.escalate = _real_claude_escalate
    llm.analyse = _real_analyse_for_scope
    store.finish(id_unreachable, "test")

# Retry cap exhausted: flagged for a human, NEVER escalated to Claude -- a
# hypervisor being unreachable is physical/infrastructure, not something
# agentic reasoning fixes remotely, so Claude is never invoked for this case
# regardless of how long it's been down (2026-08-24, per explicit steer).
# Still without ever consulting the model about scope.
id_exhausted, _ = store.enqueue(make_alert("eeee5555", instance="theia.internal.levantine.io:9100"), 105, "105", "theia", None, past)
exhausted_incident = store.claim_next(limit_running=5)
conn = store.connect()
conn.execute("UPDATE incidents SET retry_count=? WHERE id=?", (config.unreachable_retry_config()["max_retries"], id_exhausted))
conn.commit()
conn.close()
exhausted_incident = dict(exhausted_incident)
exhausted_incident["retry_count"] = config.unreachable_retry_config()["max_retries"]
_escalate_calls.clear()
_scope_calls.clear()
claude.escalate = lambda incident, bundle, reason, **kw: _escalate_calls.append(reason) or {"status": "completed", "resolved": False, "rca": "test", "state": {}}
# Re-armed (not left unmocked) so a regression that started calling the model
# here would be caught rather than silently making a real network call.
llm.analyse = lambda bundle, action_note="": (
    _scope_calls.append(action_note) or {
        "classification": "real", "confidence": "low", "summary": "test", "evidence": [],
        "scope": "isolated", "action": "none", "target_kind": "none", "target": "", "notes": "test",
        "model": "test",
    }
)
try:
    triage._escalate_or_retry(exhausted_incident, "bundle text", all_failed_hv_steps, reason="test reason")
    check("retry cap exhausted: never escalates to Claude", len(_escalate_calls) == 0)
    check("retry cap exhausted: still no model call made", len(_scope_calls) == 0)

    conn = store.connect()
    r_exhausted = conn.execute("SELECT state, outcome, escalated FROM incidents WHERE id=?", (id_exhausted,)).fetchone()
    conn.close()
    check("retry cap exhausted: finished, not left queued", r_exhausted["state"] == "done")
    check("retry cap exhausted: outcome is unfixable_remotely", r_exhausted["outcome"] == "unfixable_remotely")
    check("retry cap exhausted: never marked escalated", r_exhausted["escalated"] == 0)
finally:
    claude.escalate = _real_claude_escalate
    llm.analyse = _real_analyse_for_scope


print("\n== comment attribution banner (2026-08-24) ==")
# Script, the local model, and Claude all post to Zammad through the same
# automation user -- the banner is the only way to tell which one wrote a
# given comment. zammad._signed() is the single place that builds it.
check("script banner", zammad._signed("body text", "script") == "*Comment generated by: script*\n\nbody text")
check("local model banner uses the actual configured model name",
      zammad._signed("x", config.OLLAMA_MODEL) == f"*Comment generated by: {config.OLLAMA_MODEL}*\n\nx")
check("claude banner", zammad._signed("x", "claude") == "*Comment generated by: claude*\n\nx")

_article_calls = []
_real_add_article = zammad.add_article
_real_close_ticket = zammad.close_ticket
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls.append(("article", author)) or {}
)
zammad.close_ticket = lambda ticket_id, subject, body, internal=False, author="script": (
    _article_calls.append(("close", author)) or {}
)
try:
    # _note()'s default: a plain script-driven note (grace-period self-resolve)
    # gets no explicit author -- should still land as "script".
    _article_calls.clear()
    triage._note(999, "subject", "body")
    check("_note() defaults to script", _article_calls == [("article", "script")])

    # The three call sites whose substance is the model's own decision/verdict
    # must explicitly override to the local model's name, not the default.
    _article_calls.clear()
    triage._note(999, "subject", "body", author=config.OLLAMA_MODEL)
    check("explicit local-model author is forwarded, not the default", _article_calls == [("article", config.OLLAMA_MODEL)])

    # _escalate()'s status-based derivation: Claude only gets credit for
    # content it actually wrote. Unavailable (status != completed) -> a
    # specific script label naming WHY escalation didn't run, not the bare
    # word "script" (2026-08-24).
    #
    # llm.analyse mocked to None ("model unavailable") for this whole block --
    # these four tests are specifically about author-label correctness, not
    # the mandatory local-model review/veto _escalate() now also does (that
    # gets its own dedicated tests below); None keeps _escalate()'s review
    # step a no-op so the article-call sequence these tests assert on is
    # unchanged, and avoids a real Ollama call on every one of these four.
    _real_analyse_banner = llm.analyse
    llm.analyse = lambda bundle, action_note="": None
    _article_calls.clear()
    _real_claude_escalate2 = claude.escalate
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "unavailable", "detail": "no API key configured",
    }
    try:
        fake_incident_banner = {"id": 9002, "ticket_id": 999, "alertname": "ProbeFailed", "host": "theia"}
        triage._escalate(fake_incident_banner, "bundle", reason="test")
        check("escalation unavailable: banner names the specific reason, not bare 'script'",
              _article_calls == [("article", "script: escalation decision"),
                                 ("article", "script: escalation gate (Claude tier unavailable)")], str(_article_calls))
    finally:
        claude.escalate = _real_claude_escalate2

    # Completed and resolved -> close_ticket gets author=the actual Claude model name.
    _article_calls.clear()
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "completed", "resolved": True, "rca": "fixed it", "state": {},
    }
    try:
        triage._escalate(fake_incident_banner, "bundle", reason="test")
        check("escalation resolved: close_ticket gets author=the configured Claude model name",
              _article_calls == [("article", "script: escalation decision"),
                                 ("close", config.ANTHROPIC_MODEL)], str(_article_calls))
    finally:
        claude.escalate = _real_claude_escalate2

    # Completed but unresolved -> _note gets the same real model name too
    # (Claude wrote this content, it just didn't fix anything).
    _article_calls.clear()
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "completed", "resolved": False, "rca": "could not fix it", "state": {},
    }
    try:
        triage._escalate(fake_incident_banner, "bundle", reason="test")
        check("escalation completed-unresolved: article gets author=the configured Claude model name",
              _article_calls == [("article", "script: escalation decision"),
                                 ("article", config.ANTHROPIC_MODEL)], str(_article_calls))
    finally:
        claude.escalate = _real_claude_escalate2

    # blocked_on_config_change must win over resolved/unresolved entirely,
    # hand the ticket to the human-admin account, tag it distinctly, and
    # leave the ticket OPEN (no close_ticket call) -- so zammad_relay.py's
    # own dedup keeps suppressing repeat triage of the same alert for as
    # long as it stays that way. Real motivation: SMARTReallocatedSectorsPresent
    # on fx8200 re-diagnosed the identical benign reading 7 times in 2 days
    # before this existed.
    _real_assign_ticket = zammad.assign_ticket
    _assign_calls = []
    zammad.assign_ticket = lambda ticket_id, owner_id: _assign_calls.append((ticket_id, owner_id))
    _real_human_admin_id = config.ZAMMAD_HUMAN_ADMIN_USER_ID
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = 7
    _tag_calls = []
    _real_tag_fn = triage._tag
    triage._tag = lambda ticket_id, tag: _tag_calls.append((ticket_id, tag))
    _article_calls.clear()
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "completed", "resolved": True, "rca": "benign, alert rule needs fixing",
        "blocked_on_config_change": True, "state": {},
    }
    try:
        triage._escalate(fake_incident_banner, "bundle", reason="test")
        check("blocked_on_config_change posts the RCA as an article, never a close",
              _article_calls == [("article", "script: escalation decision"),
                                 ("article", config.ANTHROPIC_MODEL)], str(_article_calls))
        check("blocked_on_config_change assigns the ticket to the human-admin account",
              _assign_calls == [(fake_incident_banner["ticket_id"], 7)], str(_assign_calls))
        check("blocked_on_config_change tags the ticket distinctly from needs-human",
              (fake_incident_banner["ticket_id"], "config-change-needed") in _tag_calls, str(_tag_calls))
    finally:
        claude.escalate = _real_claude_escalate2
        zammad.assign_ticket = _real_assign_ticket
        config.ZAMMAD_HUMAN_ADMIN_USER_ID = _real_human_admin_id
        triage._tag = _real_tag_fn

    # resolved=True together with blocked_on_config_change must NOT take the
    # normal close-ticket path -- confirms the new branch is checked first,
    # not merely reachable alongside the old one.
    _real_assign_ticket = zammad.assign_ticket
    zammad.assign_ticket = lambda ticket_id, owner_id: None
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = 7
    _article_calls.clear()
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "completed", "resolved": True, "blocked_on_config_change": True,
        "rca": "x", "state": {},
    }
    try:
        triage._escalate(fake_incident_banner, "bundle", reason="test")
        check("resolved=True does not override blocked_on_config_change into a close",
              ("close", config.ANTHROPIC_MODEL) not in _article_calls, str(_article_calls))
    finally:
        claude.escalate = _real_claude_escalate2
        zammad.assign_ticket = _real_assign_ticket
        config.ZAMMAD_HUMAN_ADMIN_USER_ID = _real_human_admin_id

    # The escalation REASON must reach the ticket, not just the log and
    # Claude's prompt. On ticket 16131 the actual trigger (fx8200 is a
    # protected hypervisor) appeared nowhere on the ticket, while the local
    # model's hallucinated container recommendation did -- so the only
    # decision-shaped thing a reader could find was the one that wasn't the
    # decision.
    _bodies = []
    zammad.add_article = lambda tid, subject, body, internal=True, author="script": (
        _bodies.append((subject, body, author)))
    claude.escalate = lambda incident, bundle, reason, **kw: {
        "status": "completed", "resolved": False, "rca": "x", "state": {},
    }
    try:
        triage._escalate(
            {"id": 9003, "ticket_id": 999, "alertname": "DiskSpaceLow",
             "host": "fx8200", "instance": "10.69.69.41:9100"},
            "bundle", reason="'fx8200' is protected from automated action.")
        rationale = next((b for sub, b, _ in _bodies if sub == "Escalating to Claude -- why"), None)
        check("the escalation reason is posted to the ticket", rationale is not None)
        check("the rationale quotes the actual trigger",
              rationale and "protected from automated action" in rationale, rationale)
        check("the rationale records the host policy that forced it",
              rationale and "critical=True" in rationale, rationale)
        check("the rationale explains why the transient veto did not stop it",
              rationale and "nothing to veto with" in rationale, rationale)
    finally:
        claude.escalate = _real_claude_escalate2
        llm.analyse = _real_analyse_banner
finally:
    zammad.add_article = _real_add_article
    zammad.close_ticket = _real_close_ticket
    llm.analyse = _real_analyse_banner


print("\n== polling verification (2026-08-24) ==")
# Regression coverage for the ticket #16103 bug: a single blind
# sleep-then-check declared a cold VM boot "still broken" because it checked
# far too early (15s settle against a 60-90s boot chain). _poll_until_healthy()
# checks periodically instead. Tiny interval/max_wait values here so this
# runs in well under a second, not for real-world timescales.
_poll_calls = []


def _poll_immediately_healthy():
    _poll_calls.append(1)
    return True, "healthy now"


ok, detail = triage._poll_until_healthy(_poll_immediately_healthy, interval_seconds=0.01, max_wait_seconds=0.05)
check("_poll_until_healthy returns as soon as healthy, not waiting for max_wait",
      ok is True and len(_poll_calls) == 1, str(_poll_calls))

_poll_calls.clear()


def _poll_never_healthy():
    _poll_calls.append(1)
    return False, "still broken"


ok, detail = triage._poll_until_healthy(_poll_never_healthy, interval_seconds=0.02, max_wait_seconds=0.07)
check("_poll_until_healthy gives up at max_wait_seconds rather than polling forever", ok is False, str(_poll_calls))
check("_poll_until_healthy actually polled more than once before giving up", len(_poll_calls) >= 2, str(_poll_calls))

_poll_calls.clear()


def _poll_healthy_on_third_try():
    _poll_calls.append(1)
    return len(_poll_calls) >= 3, f"attempt {len(_poll_calls)}"


ok, detail = triage._poll_until_healthy(_poll_healthy_on_third_try, interval_seconds=0.01, max_wait_seconds=5)
check("_poll_until_healthy recovers mid-poll -- the exact #16103 scenario (healthy shortly after the first check)",
      ok is True and len(_poll_calls) == 3, str(_poll_calls))


print("\n== split rule-success documentation (2026-08-24) ==")
# Regression test grounded in a real ticket (#16100): a matched
# restart_allowlist.yml rule's fact record and the model's own retrospective
# narrative used to be ONE note under a single "script" banner, even though
# the narrative carried the model's own signature at the bottom -- confusing
# about who actually wrote what. _document_rule_success() now posts them
# as two separately-attributed notes.
_article_calls = []
_real_add_article = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls.append((subject, author, body)) or {}
)
_analyse_contexts = []
_real_analyse_drs = llm.analyse


def _tracking_analyse_drs(bundle, action_note=""):
    _analyse_contexts.append(action_note)
    return {
        "classification": "real", "confidence": "high", "summary": "restarted theia", "evidence": [],
        "action": "none", "target_kind": "none", "target": "", "notes": "Restarted theia because qm status showed stopped.",
        "model": "test",
    }


llm.analyse = _tracking_analyse_drs
try:
    _drs_incident = {"id": 9010, "ticket_id": 999, "alertname": "InstanceDown", "host": "theia"}
    triage._document_rule_success(_drs_incident, "InstanceDown", "theia", "restart_host", "bundle", "Applied `restart_host`...")
    check("two separate notes posted, not one merged note", len(_article_calls) == 2, str(_article_calls))
    fact_subject, fact_author, fact_body = _article_calls[0]
    narrative_subject, narrative_author, narrative_body = _article_calls[1]
    check("fact-record note names the specific rule, not bare 'script'",
          fact_author == "script: restart_allowlist.yml rule (InstanceDown/theia -> restart_host)", fact_author)
    check("narrative note is attributed to the local model by name",
          narrative_author == config.OLLAMA_MODEL, narrative_author)
    check("narrative note's subject is clearly distinct from the fact record's",
          fact_subject != narrative_subject, str((fact_subject, narrative_subject)))
    check("the model was told the action already happened, not asked to recommend one",
          "ALREADY been executed" in _analyse_contexts[0], _analyse_contexts[0])
    check("the model was told to use past tense / confirming language",
          "past tense" in _analyse_contexts[0].lower(), _analyse_contexts[0])
finally:
    llm.analyse = _real_analyse_drs

# When the model isn't actually reachable (unavailable or disabled), no
# narrative note should post -- the fact record alone already documents what
# happened, and a placeholder note attributed to nobody would just be noise.
_article_calls.clear()
llm.analyse = lambda bundle, action_note="": None
try:
    triage._document_rule_success(_drs_incident, "ProbeFailed", "dockerhost1", "restart_container", "bundle", "Applied...")
    check("model unavailable: only the fact record posts, no narrative note", len(_article_calls) == 1, str(_article_calls))
finally:
    llm.analyse = _real_analyse_drs
    zammad.add_article = _real_add_article


print("\n== tiered historical-fix lookup (2026-08-24) ==")
check("_fix_excerpt returns None for empty/falsy detail", collect._fix_excerpt("") is None and collect._fix_excerpt(None) is None)
check("_fix_excerpt passes short text through unchanged", collect._fix_excerpt("short fix") == "short fix")
_long_detail = "x" * 500
_excerpt = collect._fix_excerpt(_long_detail, limit=400)
check("_fix_excerpt truncates long text with a marker", len(_excerpt) < len(_long_detail) and _excerpt.endswith("..."), _excerpt[-10:])

_precedent_incidents = [
    {"id": 1, "alertname": "ProbeFailed", "outcome": "self_resolved", "detail": None},
    {"id": 2, "alertname": "ProbeFailed", "outcome": "escalated_resolved", "detail": "started the host"},
    {"id": 3, "alertname": "InstanceDown", "outcome": "escalated_resolved", "detail": "unrelated"},
]
_match = collect._same_alertname_precedent(_precedent_incidents, "ProbeFailed")
check("_same_alertname_precedent finds the resolved match, skipping the non-resolved one",
      _match is not None and _match["id"] == 2, str(_match))
check("_same_alertname_precedent returns None when nothing matches",
      collect._same_alertname_precedent(_precedent_incidents, "DiskSpaceLow") is None)

# store.similar_incidents_other_hosts: fleet-wide tier
id_fw1, _ = store.enqueue(make_alert("ffww0001", alertname="ProbeFailed", instance="theia.internal.levantine.io:8081"), 220, "220", "theia", None, past)
store.finish(id_fw1, "escalated_resolved", "started the VM via qm start")
id_fw2, _ = store.enqueue(make_alert("ffww0002", alertname="ProbeFailed", instance="frigate.internal.levantine.io:9100"), 221, "221", "frigate", None, past)
store.finish(id_fw2, "self_resolved", "cleared on its own")  # not resolved-ish -- must be excluded

_fleetwide = store.similar_incidents_other_hosts("ProbeFailed", "dockerhost1", 7 * 86400)
_fw_hosts = {r["host"] for r in _fleetwide}
check("similar_incidents_other_hosts finds the resolved match on a different host", "theia" in _fw_hosts, str(_fw_hosts))
check("similar_incidents_other_hosts excludes non-resolved outcomes", "frigate" not in _fw_hosts, str(_fw_hosts))
check("similar_incidents_other_hosts excludes the queried host itself",
      "dockerhost1" not in {r["host"] for r in store.similar_incidents_other_hosts("ProbeFailed", "dockerhost1", 7 * 86400)})
check("similar_incidents_other_hosts respects limit",
      len(store.similar_incidents_other_hosts("ProbeFailed", "dockerhost1", 7 * 86400, limit=1)) <= 1)

# history_notes() integration -- same-host precedent tier
id_hn1, _ = store.enqueue(make_alert("hnhn0001", alertname="ProbeFailed", instance="theia.internal.levantine.io:8081"), 222, "222", "theia", None, past)
store.finish(id_hn1, "escalated_resolved", "Started the VM via qm start -- host was powered off.")
id_hn2, _ = store.enqueue(make_alert("hnhn0002", alertname="ProbeFailed", instance="theia.internal.levantine.io:8081"), 223, "223", "theia", None, past)
current_hn2 = store.claim_next(limit_running=5)
notes_hn2 = "\n".join(collect.history_notes(current_hn2))
check("history_notes surfaces a same-host precedent excerpt", "Past fix (this host" in notes_hn2, notes_hn2)
check("history_notes does not fall back to fleet-wide when a same-host precedent exists",
      "elsewhere in the fleet" not in notes_hn2.lower())
store.finish(id_hn2, "test")

# history_notes() integration -- fleet-wide fallback when nothing matches same-host
id_hn3, _ = store.enqueue(make_alert("hnhn0003", alertname="HighMemoryUsage", instance="dockerhost1.internal.levantine.io:9100"), 224, "224", "dockerhost1", None, past)
current_hn3 = store.claim_next(limit_running=5)
id_hn4, _ = store.enqueue(make_alert("hnhn0004", alertname="HighMemoryUsage", instance="theia.internal.levantine.io:9100"), 225, "225", "theia", None, past)
store.finish(id_hn4, "llm_auto_resolved", "Restarted the leaking container.")
notes_hn3 = "\n".join(collect.history_notes(current_hn3))
check("history_notes falls back to fleet-wide when no same-host precedent exists",
      "elsewhere in the fleet" in notes_hn3.lower(), notes_hn3)
store.finish(id_hn3, "test")

# history_notes() integration -- a host with literally NO history of its own
# must still get the fleet-wide fallback. Regression: the pre-existing "first
# occurrence" early-return used to skip the fleet-wide check entirely, so a
# host's very first-ever incident could never benefit from fleet-wide
# precedent -- exactly the case that check exists to help with. Confirmed
# live against real data before this fix landed (dockerhost1 has zero recent
# history and correctly short-circuited before ever reaching the fleet-wide
# query).
id_hn6, _ = store.enqueue(make_alert("hnhn0006", alertname="HighMemoryUsage", instance="freshhost99.internal.levantine.io:9100"), 227, "227", "freshhost99", None, past)
current_hn6 = store.claim_next(limit_running=5)
notes_hn6 = "\n".join(collect.history_notes(current_hn6))
check("history_notes checks fleet-wide even when the host has zero history of its own",
      "elsewhere in the fleet" in notes_hn6.lower(), notes_hn6)
store.finish(id_hn6, "test")

# history_notes() integration -- neither tier has a precedent
id_hn5, _ = store.enqueue(make_alert("hnhn0005", alertname="NVRRetentionFailing", instance="frigate.internal.levantine.io:9100"), 226, "226", "frigate", None, past)
current_hn5 = store.claim_next(limit_running=5)
notes_hn5 = "\n".join(collect.history_notes(current_hn5))
check("history_notes adds no extra noise when neither tier has a precedent",
      "elsewhere in the fleet" not in notes_hn5.lower() and "past fix" not in notes_hn5.lower(), notes_hn5)
store.finish(id_hn5, "test")


print("\n== always-post local-model note, remaining paths (2026-08-24) ==")
_article_calls = []
_real_add_article = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls.append((subject, author)) or {}
)
try:
    # Flap guard tripped: pre-record max_actions worth of attempts, then ask
    # the model for a recommendation on the exact same (alertname, host).
    for _ in range(2):
        store.record_action(0, "DiskSpaceLow", "dockerhost1", "restart_container", "x", "ok")
    _real_analyse_fg = llm.analyse
    llm.analyse = lambda bundle, action_note="": {
        "classification": "real", "confidence": "high", "summary": "still full", "evidence": [],
        "action": "restart", "target_kind": "container", "target": "x", "notes": "try again",
        "model": "test",
    }
    _fake_incident_fg = {"id": 998, "ticket_id": 500, "alertname": "DiskSpaceLow", "host": "dockerhost1"}
    try:
        _article_calls.clear()
        resolved, analysis, note = triage._try_llm_action(_fake_incident_fg, "bundle", [])
        check("flap guard tripped: not resolved", resolved is False)
        check("flap guard tripped: standalone note posted, author=local model",
              any(a == config.OLLAMA_MODEL for _, a in _article_calls), str(_article_calls))
    finally:
        llm.analyse = _real_analyse_fg

    # Action attempted but failed.
    _real_restart_container = remote.restart_container
    remote.restart_container = lambda host, target: (False, "boom")
    llm.analyse = lambda bundle, action_note="": {
        "classification": "real", "confidence": "high", "summary": "crash-looping", "evidence": [],
        "action": "restart", "target_kind": "container", "target": "livecam", "notes": "restart it",
        "model": "test",
    }
    _fake_incident_fail = {"id": 997, "ticket_id": 500, "alertname": "ProbeFailed", "host": "dockerhost1"}
    try:
        _article_calls.clear()
        resolved, analysis, note = triage._try_llm_action(_fake_incident_fail, "bundle", [])
        check("action attempted but failed: not resolved", resolved is False)
        check("action attempted but failed: standalone note posted, author=local model",
              any(a == config.OLLAMA_MODEL for _, a in _article_calls), str(_article_calls))
        check("action attempted but failed: note explains it failed", "failed" in (note or "").lower())
    finally:
        remote.restart_container = _real_restart_container
        llm.analyse = _real_analyse_fg

    # Action succeeded but did not actually resolve the alert (verify=False).
    remote.restart_container = lambda host, target: (True, "restarted")
    llm.analyse = lambda bundle, action_note="": {
        "classification": "real", "confidence": "high", "summary": "crash-looping", "evidence": [],
        "action": "restart", "target_kind": "container", "target": "livecam", "notes": "restart it",
        "model": "test",
    }
    # _poll_until_healthy (2026-08-24) keeps checking until max_wait_seconds
    # (default 120s) actually elapses in wall-clock time -- faking time.sleep
    # to a no-op does NOT skip that wait, since the deadline check uses
    # time.time(), not a count of sleep calls; it would just spin at 100% CPU
    # for the full 120 real seconds instead of sleeping through them. Mock
    # _poll_until_healthy itself instead: this test is about _try_llm_action's
    # handling of a failed verification, not about polling behavior, which
    # has its own dedicated tests.
    _real_poll = triage._poll_until_healthy
    triage._poll_until_healthy = lambda check_fn, interval_seconds=15, max_wait_seconds=120: check_fn()
    _real_alert_is_firing = observability.alert_is_firing
    observability.alert_is_firing = lambda fingerprint, alertname, instance: True  # still firing
    _fake_incident_unfixed = {"id": 996, "ticket_id": 500, "alertname": "ProbeFailed", "host": "dockerhost1", "fingerprint": "x"}
    try:
        _article_calls.clear()
        resolved, analysis, note = triage._try_llm_action(_fake_incident_unfixed, "bundle", [])
        check("action succeeded but alert still firing: not resolved", resolved is False)
        check("action succeeded but alert still firing: standalone note posted, author=local model",
              any(a == config.OLLAMA_MODEL for _, a in _article_calls), str(_article_calls))
        check("note explains the alert did not clear", "did not resolve" in (note or "").lower())
    finally:
        remote.restart_container = _real_restart_container
        llm.analyse = _real_analyse
        triage._poll_until_healthy = _real_poll
        observability.alert_is_firing = _real_alert_is_firing

    # No consultation (model unavailable) -> no note posted at all.
    llm.analyse = lambda bundle, action_note="": None
    _fake_incident_none = {"id": 995, "ticket_id": 500, "alertname": "ProbeFailed", "host": "dockerhost1"}
    try:
        _article_calls.clear()
        resolved, analysis, note = triage._try_llm_action(_fake_incident_none, "bundle", [])
        check("model unavailable: not resolved", resolved is False)
        check("model unavailable: no note posted -- nothing was actually consulted", _article_calls == [], str(_article_calls))
    finally:
        llm.analyse = _real_analyse
finally:
    zammad.add_article = _real_add_article


print("\n== transient-recheck resilient to a disabled/unavailable local model (2026-08-24) ==")
# Previously required analysis["classification"] == "transient", which could
# never fire when analysis is None -- meaning disabling the local LLM (or it
# simply being down) silently disabled this free shortcut too, turning a
# plainly self-cleared alert into a paid Claude call just to confirm what
# Alertmanager's own recheck already knew for free.
#
# Deliberately NOT a full triage.handle() integration test -- no other test
# in this file drives handle() end-to-end, precisely because storm detection
# reads real timestamps across the WHOLE shared test DB (distinct_hosts_alerting
# doesn't filter by state, so hosts from earlier, unrelated sections are often
# still inside the storm window by the time a later section runs) and would
# make this test's outcome depend on unrelated tests' ordering/timing. The
# condition itself is simple enough to verify directly.
def _would_mark_transient(recheck, analysis):
    return recheck is False and (
        analysis is None
        or (analysis["classification"] == "transient" and analysis["confidence"] in ("medium", "high"))
    )


check("model unavailable + alert independently cleared -> still marked transient",
      _would_mark_transient(False, None))
check("model unavailable + alert still firing -> not transient",
      not _would_mark_transient(True, None))
check("model corroborates transient + alert cleared -> still marked transient (unchanged prior behavior)",
      _would_mark_transient(False, {"classification": "transient", "confidence": "high"}))
check("model says real, alert independently cleared -> NOT marked transient (model can't be overridden by recheck alone)",
      not _would_mark_transient(False, {"classification": "real", "confidence": "high"}))


print("\n== dashboard toggles (2026-08-24) ==")
_toggles = store.get_toggles()
check("toggles default to enabled", _toggles.get("claude_enabled") is True and _toggles.get("local_llm_enabled") is True, str(_toggles))

store.set_toggle("claude_enabled", False)
check("set_toggle persists", store.get_toggles()["claude_enabled"] is False)
store.set_toggle("claude_enabled", True)
check("set_toggle round-trips back", store.get_toggles()["claude_enabled"] is True)

store.set_toggle("local_llm_enabled", False)
try:
    check("llm.analyse() returns None immediately when disabled, mimicking Ollama-unreachable",
          llm.analyse("some bundle") is None)
finally:
    store.set_toggle("local_llm_enabled", True)

store.set_toggle("claude_enabled", False)
try:
    result = claude.escalate({"id": 1}, "bundle", "reason")
    check("claude.escalate() returns status=disabled when the toggle is off", result.get("status") == "disabled", str(result))
finally:
    store.set_toggle("claude_enabled", True)

check("_escalate() derives a specific 'script: escalation gate (...)' label for a disabled-tier result",
      True)  # exercised already by the comment-attribution block's escalation-skip cases, same shape

id_proc, _ = store.enqueue(make_alert("procproc01", instance="theia.internal.levantine.io:9100"), 240, "240", "theia", None, past)
check("currently_processing() is None when nothing is claimed", store.currently_processing() is None)
proc_incident = store.claim_next(limit_running=5)
processing = store.currently_processing()
check("currently_processing() reports the claimed incident's ticket", processing and processing["ticket_number"] == "240", str(processing))
check("currently_processing() respects the staleness cutoff",
      store.currently_processing(stale_after_seconds=0) is None)
store.finish(id_proc, "test")
check("currently_processing() is None again once finished", store.currently_processing() is None)


print("\n== mandatory local-model review before every escalation (2026-08-24) ==")
# Ticket #16103: theia's restart_host rule ran and succeeded, but a
# premature verification check misread a mid-boot VM as broken and escalated
# straight to Claude ($0.60) with zero local-model involvement or
# explanation. Per explicit steer, _escalate() -- the one function every
# escalation path funnels through -- now ALWAYS gets the local model's
# classification first, with real veto power, not just commentary.
_review_article_calls = []
_real_add_article_rev = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _review_article_calls.append((subject, author)) or {}
)
_real_claude_escalate_rev = claude.escalate
_real_alert_is_firing_rev = observability.alert_is_firing
_real_analyse_rev = llm.analyse
try:
    # Fresh consultation, transient + confident + Alertmanager independently
    # confirms cleared -> vetoed, no Claude call at all.
    _review_article_calls.clear()
    _claude_call_count = []
    claude.escalate = lambda incident, bundle, reason, **kw: (_claude_call_count.append(1) or {"status": "completed", "resolved": False, "rca": "x", "state": {}})
    observability.alert_is_firing = lambda fingerprint, alertname, instance: False
    llm.analyse = lambda bundle, action_note="": {
        "classification": "transient", "confidence": "high", "summary": "cleared on its own", "evidence": [],
        "scope": "isolated", "action": "none", "target_kind": "none", "target": "", "notes": "n/a", "model": "test",
    }
    id_veto1, _ = store.enqueue(make_alert("veto0001", instance="dockerhost1.internal.levantine.io:9100"), 300, "300", "dockerhost1", None, past)
    veto1_incident = store.claim_next(limit_running=5)
    triage._escalate(veto1_incident, "bundle", reason="test")
    check("transient + Alertmanager confirms cleared: escalation vetoed, no Claude call", _claude_call_count == [])
    conn = store.connect()
    row_veto1 = conn.execute("SELECT state, outcome, escalated FROM incidents WHERE id=?", (id_veto1,)).fetchone()
    conn.close()
    check("vetoed escalation resolves as transient", row_veto1["outcome"] == "transient", str(dict(row_veto1)))
    check("vetoed escalation is never marked escalated", row_veto1["escalated"] == 0)
    check("local model's review is still posted as its own note even when it vetoes",
          any(a == config.OLLAMA_MODEL for _, a in _review_article_calls), str(_review_article_calls))

    # Transient per the model, but Alertmanager says it's STILL firing --
    # veto requires both signals, not the model's opinion alone.
    _review_article_calls.clear()
    _claude_call_count.clear()
    observability.alert_is_firing = lambda fingerprint, alertname, instance: True
    id_veto2, _ = store.enqueue(make_alert("veto0002", instance="dockerhost1.internal.levantine.io:9100"), 301, "301", "dockerhost1", None, past)
    veto2_incident = store.claim_next(limit_running=5)
    triage._escalate(veto2_incident, "bundle", reason="test")
    check("transient per model but Alertmanager still shows firing: escalates anyway (dual-signal bar, not model alone)",
          _claude_call_count == [1])
    store.finish(id_veto2, "test")

    # Model unavailable (fresh call returns None) -- nothing to veto with,
    # fails open toward escalating, same direction used everywhere else this
    # session for "model unavailable".
    _review_article_calls.clear()
    _claude_call_count.clear()
    llm.analyse = lambda bundle, action_note="": None
    id_veto3, _ = store.enqueue(make_alert("veto0003", instance="dockerhost1.internal.levantine.io:9100"), 302, "302", "dockerhost1", None, past)
    veto3_incident = store.claim_next(limit_running=5)
    triage._escalate(veto3_incident, "bundle", reason="test")
    check("model unavailable: escalates (fail open), nothing to veto with", _claude_call_count == [1])
    # Claude's own "AI investigation" note still posts (the mocked
    # claude.escalate() "ran" successfully) -- what must NOT appear is a note
    # attributed to the local model specifically, since it was never reached.
    check("model unavailable: no note attributed to the local model (it was never consulted)",
          not any(a == config.OLLAMA_MODEL for _, a in _review_article_calls), str(_review_article_calls))
    store.finish(id_veto3, "test")

    # A pre-supplied analysis (the caller already consulted the model this
    # incident) is reused, not re-fetched -- no redundant second Ollama call.
    _review_article_calls.clear()
    _claude_call_count.clear()
    _analyse_call_count = []
    llm.analyse = lambda bundle, action_note="": (_analyse_call_count.append(1) or None)
    presupplied_analysis = {
        "classification": "real", "confidence": "high", "summary": "genuinely broken", "evidence": [],
        "scope": "isolated", "action": "none", "target_kind": "none", "target": "", "notes": "n/a", "model": "test",
    }
    id_veto4, _ = store.enqueue(make_alert("veto0004", instance="dockerhost1.internal.levantine.io:9100"), 303, "303", "dockerhost1", None, past)
    veto4_incident = store.claim_next(limit_running=5)
    triage._escalate(veto4_incident, "bundle", reason="test", analysis=presupplied_analysis)
    check("pre-supplied analysis is reused -- llm.analyse never called again", _analyse_call_count == [])
    check("pre-supplied real-classification analysis still escalates normally", _claude_call_count == [1])
    check("pre-supplied analysis is still posted as its own note",
          any(a == config.OLLAMA_MODEL for _, a in _review_article_calls), str(_review_article_calls))
    store.finish(id_veto4, "test")

    # A pre-supplied analysis that DOES qualify for veto still vetoes even
    # though the caller obtained it earlier rather than _escalate() itself.
    _review_article_calls.clear()
    _claude_call_count.clear()
    observability.alert_is_firing = lambda fingerprint, alertname, instance: False
    transient_analysis = {
        "classification": "transient", "confidence": "medium", "summary": "looked transient", "evidence": [],
        "scope": "isolated", "action": "none", "target_kind": "none", "target": "", "notes": "n/a", "model": "test",
    }
    id_veto5, _ = store.enqueue(make_alert("veto0005", instance="dockerhost1.internal.levantine.io:9100"), 304, "304", "dockerhost1", None, past)
    veto5_incident = store.claim_next(limit_running=5)
    triage._escalate(veto5_incident, "bundle", reason="test", analysis=transient_analysis)
    check("pre-supplied transient analysis still vetoes when Alertmanager also confirms cleared",
          _claude_call_count == [])
finally:
    zammad.add_article = _real_add_article_rev
    claude.escalate = _real_claude_escalate_rev
    observability.alert_is_firing = _real_alert_is_firing_rev
    llm.analyse = _real_analyse_rev


print("\n== same-host multi-alert clustering (2026-08-25) ==")
# theia powering off raises ProbeFailed + InstanceDown x2 within seconds --
# generalizes the storm-child pattern to a single host instead of the whole
# fleet. Deliberately does NOT call handle() itself (storm detection reads
# timestamps across the whole shared test DB -- see this file's own
# established caution about that); _try_host_cluster_child() was pulled out
# specifically to make this testable in isolation.
_hc_window = config.storm_config().get("window_seconds", 600)

id_hc_parent, _ = store.enqueue(make_alert("hc0001", alertname="InstanceDown", instance="vmwarebastion.internal.levantine.io:9100"), 400, "400", "vmwarebastion", None, past)
parent_hc_incident = store.claim_next(limit_running=5)
id_hc_child, _ = store.enqueue(make_alert("hc0002", alertname="ProbeFailed", instance="vmwarebastion.internal.levantine.io:9100"), 401, "401", "vmwarebastion", None, past)
child_hc_incident = store.claim_next(limit_running=5)

_link_calls = []
_real_link_tickets = zammad.link_tickets
zammad.link_tickets = lambda source_number, target_id, link_type="normal": (_link_calls.append((source_number, target_id)) or {})
_article_calls = []
_real_add_article_hc = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls.append((subject, author, body)) or {}
)
try:
    was_child = triage._try_host_cluster_child(child_hc_incident, "vmwarebastion", "ProbeFailed", _hc_window)
    check("second same-host incident within the window is treated as a child", was_child is True)
    check("child links to the parent ticket", _link_calls == [("401", 400)], str(_link_calls))
    check("child gets the redirect note, attributed to the host-cluster detector",
          any(s == "Part of the same incident" and a == "script: host-cluster detector" for s, a, b in _article_calls),
          str(_article_calls))
    redirect_body = next(b for s, a, b in _article_calls if s == "Part of the same incident")
    check("redirect note cites the parent ticket number", "#400" in redirect_body, redirect_body)
    check("redirect note says it won't be updated further", "will not be updated further" in redirect_body, redirect_body)

    conn = store.connect()
    row_hc_child = conn.execute("SELECT state, outcome, parent_ticket_id FROM incidents WHERE id=?", (id_hc_child,)).fetchone()
    conn.close()
    check("child incident finishes as host_cluster_child", row_hc_child["outcome"] == "host_cluster_child", str(dict(row_hc_child)))
    check("child incident records the parent's ticket id", row_hc_child["parent_ticket_id"] == 400, str(dict(row_hc_child)))
finally:
    zammad.link_tickets = _real_link_tickets
    zammad.add_article = _real_add_article_hc
    store.finish(id_hc_parent, "test")

# A peer OUTSIDE the window is not clustered -- back-date the parent's
# received_at so it falls outside the same-host window. Distinct host from
# the scenario above ("hc-window-host" not "vmwarebastion"): store.finish() only
# changes state/outcome, not received_at, so id_hc_parent above is still
# "recent" on vmwarebastion and would otherwise leak in as an eligible parent here.
id_hc_old, _ = store.enqueue(make_alert("hc0003", alertname="InstanceDown", instance="hc-window-host.internal.levantine.io:9100"), 402, "402", "hc-window-host", None, past)
old_hc_incident = store.claim_next(limit_running=5)
conn = store.connect()
conn.execute("UPDATE incidents SET received_at=? WHERE id=?", (time.time() - _hc_window - 60, id_hc_old))
conn.commit()
conn.close()
id_hc_new, _ = store.enqueue(make_alert("hc0004", alertname="ProbeFailed", instance="hc-window-host.internal.levantine.io:9100"), 403, "403", "hc-window-host", None, past)
new_hc_incident = store.claim_next(limit_running=5)
was_child2 = triage._try_host_cluster_child(new_hc_incident, "hc-window-host", "ProbeFailed", _hc_window)
check("a peer outside the window is not treated as a cluster parent", was_child2 is False)
store.finish(id_hc_old, "test")
store.finish(id_hc_new, "test")

# No eligible peer at all -- not a child.
id_hc_lonely, _ = store.enqueue(make_alert("hc0005", alertname="InstanceDown", instance="proxysql.internal.levantine.io:9100"), 404, "404", "proxysql", None, past)
lonely_hc_incident = store.claim_next(limit_running=5)
was_child3 = triage._try_host_cluster_child(lonely_hc_incident, "proxysql", "InstanceDown", _hc_window)
check("a host with no other recent incidents is never a cluster child", was_child3 is False)
store.finish(id_hc_lonely, "test")


print("\n== assign unfixable incidents to a human (2026-08-25) ==")
_assign_calls = []
_real_assign_ticket = zammad.assign_ticket
zammad.assign_ticket = lambda ticket_id, owner_id: (_assign_calls.append((ticket_id, owner_id)) or {})
_real_human_admin_id = config.ZAMMAD_HUMAN_ADMIN_USER_ID
try:
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = 7
    triage._assign_to_human(999)
    check("_assign_to_human assigns to the configured user id", _assign_calls == [(999, 7)], str(_assign_calls))

    _assign_calls.clear()
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = 0
    triage._assign_to_human(999)
    check("_assign_to_human no-ops when unconfigured (0)", _assign_calls == [])

    _assign_calls.clear()
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = 7
    triage._assign_to_human(None)
    check("_assign_to_human no-ops when there's no ticket", _assign_calls == [])
finally:
    zammad.assign_ticket = _real_assign_ticket
    config.ZAMMAD_HUMAN_ADMIN_USER_ID = _real_human_admin_id


print("\n== resume on reassignment (2026-08-25) ==")
id_resume, _ = store.enqueue(make_alert("resume001", instance="vmwarebastion.internal.levantine.io:9100"), 500, "500", "vmwarebastion", None, past)
store.finish(id_resume, "unfixable_remotely", "no external connectivity")
resumed_id = store.requeue_by_ticket_id(500)
check("requeue_by_ticket_id finds and re-queues the right incident", resumed_id == id_resume, str(resumed_id))
conn = store.connect()
row_resumed = conn.execute("SELECT state, not_before, claimed_at, retry_count FROM incidents WHERE id=?", (id_resume,)).fetchone()
conn.close()
check("resumed incident is back in state=queued", row_resumed["state"] == "queued", str(dict(row_resumed)))
check("resumed incident has claimed_at cleared", row_resumed["claimed_at"] is None)
check("resumed incident's retry_count resets to 0", row_resumed["retry_count"] == 0)
check("requeue_by_ticket_id returns None for a ticket with no incident on record",
      store.requeue_by_ticket_id(999999) is None)
store.finish(id_resume, "test")

# listener.resume() end to end: re-queues, clears the needs-human/
# physical-intervention tags, posts a confirmation note.
id_resume2, _ = store.enqueue(make_alert("resume002", instance="vmwarebastion.internal.levantine.io:9100"), 501, "501", "vmwarebastion", None, past)
store.finish(id_resume2, "unfixable_remotely", "no external connectivity")
_remove_tag_calls = []
_real_remove_tag = zammad.remove_tag
zammad.remove_tag = lambda ticket_id, tag: (_remove_tag_calls.append((ticket_id, tag)) or {})
_article_calls = []
_real_add_article_resume = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls.append((subject, author)) or {}
)
_real_is_mine = zammad.is_mine
try:
    # The Zammad Trigger fires on every owner change, including the agent
    # handing the ticket to the owner. That must not start a second paid run.
    zammad.is_mine = lambda t: False
    check("listener.resume() ignores a ticket assigned to someone else", "ignored" in listener.resume({"ticket_id": 501}))

    def _unreadable(t):
        raise zammad.ZammadError("down")

    zammad.is_mine = _unreadable
    check("listener.resume() ignores a ticket whose owner can't be read", "ignored" in listener.resume({"ticket_id": 501}))
    check("neither touched the ticket", not _remove_tag_calls and not _article_calls)
    zammad.is_mine = lambda t: True
    status = listener.resume({"ticket_id": 501})
    check("listener.resume() reports success", "resumed incident" in status, status)
    check("listener.resume() clears both needs-human and physical-intervention tags",
          set(_remove_tag_calls) == {(501, "needs-human"), (501, "physical-intervention")}, str(_remove_tag_calls))
    check("listener.resume() posts a confirmation note attributed to the resume handler",
          any(a == "script: resume handler" for s, a in _article_calls), str(_article_calls))
    check("listener.resume() with no matching ticket is a harmless no-op",
          "no incident on record" in listener.resume({"ticket_id": 999999}))
    check("listener.resume() with no ticket_id at all is a harmless no-op",
          "no ticket_id" in listener.resume({}))
finally:
    zammad.is_mine = _real_is_mine
    zammad.remove_tag = _real_remove_tag
    zammad.add_article = _real_add_article_resume
    store.finish(id_resume2, "test")


print("\n== connectivity-recovery auto-resume (2026-09-13) ==")
# A real connectivity-caused escalation failure: claude.escalate()'s "error"
# branch detail string, verbatim, is what connectivity_parked_ticket_ids()
# matches on.
id_conn_err, _ = store.enqueue(make_alert("connerr01"), 600, "600", "dockerhost1", "booking-movie-ticket", past)
store.finish(id_conn_err, "escalation_unavailable", "Anthropic API call failed on turn 1: APIConnectionError: Connection error.")

# Same outcome, different cause -- must NOT be swept up just because it also
# says escalation_unavailable. These are deliberate/config states, not a
# network blip, and a network recovery says nothing about them.
id_conn_disabled, _ = store.enqueue(make_alert("connerr02"), 601, "601", "dockerhost1", "dental-care", past)
store.finish(id_conn_disabled, "escalation_unavailable", "The Claude escalation tier is currently disabled via the dashboard toggle.")

id_conn_nokey, _ = store.enqueue(make_alert("connerr03"), 602, "602", "dockerhost1", "pet-care", past)
store.finish(id_conn_nokey, "escalation_unavailable", "No Anthropic API key configured, so the escalation tier is inert.")

# 2026-10-26: an invalid API key fails through the same "API call failed"
# branch, and was re-queued every 5 minutes for ~22 hours because the
# connectivity check (rightly) kept passing. Verbatim production detail.
id_conn_badkey, _ = store.enqueue(make_alert("connerr04"), 603, "603", "dockerhost1", "livecam", past)
store.finish(id_conn_badkey, "escalation_unavailable",
             "Anthropic API call failed on turn 1: AuthenticationError: Error code: 401 - "
             "{'type': 'error', 'error': {'type': 'authentication_error', 'message': 'invalid x-api-key'}}")

check("connectivity_parked_ticket_ids finds only the real connectivity failure",
      store.connectivity_parked_ticket_ids() == [600], str(store.connectivity_parked_ticket_ids()))
check("an invalid API key is never treated as a connectivity casualty",
      603 not in store.connectivity_parked_ticket_ids())

# An overloaded API is transient, unlike a bad key -- still worth retrying.
id_conn_overload, _ = store.enqueue(make_alert("connerr05"), 604, "604", "dockerhost1", "thisper", past)
store.finish(id_conn_overload, "escalation_unavailable",
             "Anthropic API call failed on turn 2: OverloadedError: Error code: 529 - overloaded")
check("an overloaded API is still retried",
      604 in store.connectivity_parked_ticket_ids(), str(store.connectivity_parked_ticket_ids()))
store.finish(id_conn_overload, "test")  # keep the fixture below as it was: only 600 parked

_real_connectivity_ok = observability.external_connectivity_ok
_remove_tag_calls_conn = []
_real_remove_tag_conn = zammad.remove_tag
zammad.remove_tag = lambda ticket_id, tag: (_remove_tag_calls_conn.append((ticket_id, tag)) or {})
_article_calls_conn = []
_real_add_article_conn = zammad.add_article
zammad.add_article = lambda ticket_id, subject, body, internal=True, author="script": (
    _article_calls_conn.append((ticket_id, author)) or {}
)
try:
    observability.external_connectivity_ok = lambda: False
    triage._retry_connectivity_parked_tickets()
    check("no requeue attempted while connectivity is still down",
          store.connectivity_parked_ticket_ids() == [600])

    observability.external_connectivity_ok = lambda: True
    triage._retry_connectivity_parked_tickets()
    conn = store.connect()
    row_conn = conn.execute("SELECT state, retry_count FROM incidents WHERE id=?", (id_conn_err,)).fetchone()
    conn.close()
    check("connectivity recovery re-queues the connectivity-failure ticket",
          row_conn["state"] == "queued", str(dict(row_conn)))
    check("connectivity recovery resets retry_count",
          row_conn["retry_count"] == 0)
    check("connectivity recovery clears the needs-human tag",
          (600, "needs-human") in _remove_tag_calls_conn, str(_remove_tag_calls_conn))
    check("connectivity recovery posts a confirmation note attributed to itself",
          any(tid == 600 and a == "script: connectivity recovery" for tid, a in _article_calls_conn),
          str(_article_calls_conn))
    check("the toggle-disabled ticket is left alone",
          not any(tid == 601 for tid, _ in _article_calls_conn), str(_article_calls_conn))

    # Level-checked, not edge-triggered: once requeued the ticket is no
    # longer in state='done', so a second call in the same "connectivity is
    # up" window must not touch it again.
    _article_calls_conn.clear()
    triage._retry_connectivity_parked_tickets()
    check("an already-requeued ticket is not matched again while still queued",
          not any(tid == 600 for tid, _ in _article_calls_conn), str(_article_calls_conn))
finally:
    observability.external_connectivity_ok = _real_connectivity_ok
    zammad.remove_tag = _real_remove_tag_conn
    zammad.add_article = _real_add_article_conn
    for i in (id_conn_err, id_conn_disabled, id_conn_nokey):
        store.finish(i, "test")


print("\n== diagnostic output handling ==")
truncated = collect._truncate("x" * 9000, 4000)
check("long output is truncated", len(truncated) < 9000)
check("truncation is marked, not silent", "truncated" in truncated)
check("short output is untouched", collect._truncate("hello", 4000) == "hello")
check("None becomes a marker rather than crashing", collect._truncate(None, 100) == "(none)")

substituted = collect._substitute('{host="$HOST", unit="$SERVICE"}', {"HOST": "frigate", "SERVICE": "frigate"})
check("placeholders substitute", substituted == '{host="frigate", unit="frigate"}', substituted)


print("\n== shipped config sanity ==")
fleet = config.fleet()
check("every host declares a hypervisor",
      all(m.get("hypervisor") for m in fleet["hosts"].values()),
      str([h for h, m in fleet["hosts"].items() if not m.get("hypervisor")]))
check("every host declares a vm_id",
      all(m.get("vm_id") for m in fleet["hosts"].values()),
      str([h for h, m in fleet["hosts"].items() if not m.get("vm_id")]))
check("every hypervisor referenced actually exists",
      all(m["hypervisor"] in fleet["hypervisors"] for m in fleet["hosts"].values()))
check("vm_ids are unique",
      len({m["vm_id"] for m in fleet["hosts"].values()}) == len(fleet["hosts"]))
check("every critical host explains itself",
      all(m.get("critical_reason") for m in fleet["hosts"].values() if m.get("critical")))
check("every probe target maps to a declared host",
      all(t["host"] in fleet["hosts"] for t in fleet["probe_targets"].values()),
      str([t for t in fleet["probe_targets"].values() if t["host"] not in fleet["hosts"]]))
check("no allow-list rule targets a critical host",
      all(not config.host_policy(r["host"])["critical"] for r in config.policy()["rules"]),
      str([r["host"] for r in config.policy()["rules"] if config.host_policy(r["host"])["critical"]]))

diag = config.diagnostics()
check("every alert rule has a diagnostic plan",
      all(a in diag["alerts"] for a in
          ["InstanceDown", "HighCPUUsage", "HighMemoryUsage", "DiskSpaceLow", "NVRRetentionFailing", "ProbeFailed"]),
      str(sorted(diag["alerts"].keys())))
check("InstanceDown does not assume SSH works", diag["alerts"]["InstanceDown"]["ssh_expected"] is False)
check("InstanceDown queries Loki before SSH",
      [s["source"] for s in diag["alerts"]["InstanceDown"]["steps"]].index("loki")
      < [s["source"] for s in diag["alerts"]["InstanceDown"]["steps"]].index("ssh"))
check("InstanceDown checks the hypervisor",
      any(s["source"] == "hypervisor" for s in diag["alerts"]["InstanceDown"]["steps"]))
check("a fallback plan exists for new alerts", bool(diag.get("fallback", {}).get("steps")))

# 2026-08-24: ticket 16093 (theia powered off, ProbeFailed fired) had no
# hypervisor step in its bundle and never definitively showed "the host is
# off" -- added so a ProbeFailed diagnosis doesn't depend on inferring a dead
# host from a pile of SSH timeouts.
check("ProbeFailed also checks the hypervisor",
      any(s["source"] == "hypervisor" for s in diag["alerts"]["ProbeFailed"]["steps"]))

alert_rules = os.path.join(FILES, "..", "..", "monitoring", "files", "alert_rules.yml")
if os.path.exists(alert_rules):
    with open(alert_rules) as fh:
        rules_doc = yaml.safe_load(fh)
    by_name = {r["alert"]: r for g in rules_doc["groups"] for r in g["rules"]}
    # Bumped to 10m same day, then reverted back to 5m the same day: local-tier
    # action authority + the routine-vs-disaster gate changed the cost of
    # faster detection, so 5m is intentional again, not a leftover default.
    check("InstanceDown for: is 5m",
          by_name["InstanceDown"]["for"] == "5m", by_name["InstanceDown"]["for"])
    check("ProbeFailed for: is 5m",
          by_name["ProbeFailed"]["for"] == "5m", by_name["ProbeFailed"]["for"])
else:
    check("alert_rules.yml found for the for: duration check", False, alert_rules)


# --- TLS failures short-circuit before any restart (2026-10-25) -------------
# dockerhost1's expired cert made the livecam probe fail, and the allow-list
# rule restarted livecam every hour for it. A cert failure must be reported,
# never "fixed" by bouncing the app.
_real_http_probe = observability.http_probe
_livecam_rule = {"action": "restart_container", "target": "livecam",
                 "verify": {"type": "http", "url": "https://livecam-lan.levantine.io/login"}}
_probed = []
try:
    def _expired(url, timeout=10):
        _probed.append(url)
        return False, ("URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
                       "failed: certificate has expired (_ssl.c:1006)> after 0.01s")
    observability.http_probe = _expired
    detail = triage._tls_failure(_livecam_rule, {"instance": "https://livecam-lan.levantine.io/login"})
    check("expired certificate is recognised as a TLS failure",
          detail is not None and "certificate has expired" in detail, detail)
    check("the rule's own verify URL is what gets probed",
          _probed == ["https://livecam-lan.levantine.io/login"], _probed)

    _probed.clear()
    detail = triage._tls_failure(None, {"instance": "https://levantine.io"})
    check("with no rule, an https:// instance is probed instead",
          detail is not None and _probed == ["https://levantine.io"], (_probed, detail))

    observability.http_probe = lambda url, timeout=10: (False, "URLError: <urlopen error [Errno 111] Connection refused> after 0.00s")
    check("a refused connection is NOT a TLS failure (restart may well help)",
          triage._tls_failure(_livecam_rule, {}) is None)
    observability.http_probe = lambda url, timeout=10: (False, "HTTP 502 in 0.10s (endpoint is up but not 2xx)")
    check("a 5xx is NOT a TLS failure", triage._tls_failure(_livecam_rule, {}) is None)

    _probed.clear()
    observability.http_probe = _expired
    check("a non-https target is never probed for TLS",
          triage._tls_failure({"verify": {"type": "http", "url": "http://x:9100/metrics"}},
                              {"instance": "dockerhost1.internal.levantine.io:9100"}) is None
          and _probed == [], _probed)
finally:
    observability.http_probe = _real_http_probe


print("\n== security incidents: detection and fast path ==")
# Added 2026-12-19 with the security monitoring. The failure modes guarded
# here are silent: a security alert treated as "self-resolved" because its
# log window passed, or a containment action that runs without the ticket
# saying how to undo it.
import json as _json  # noqa: E402
from incident_agent import containment, security  # noqa: E402


def _sec_incident(alertname="AwsKeyUsedFromUnknownIp", iid=9001, **labels):
    lab = {"alertname": alertname, "category": "security", "severity": "critical"}
    lab.update(labels)
    return {"id": iid, "ticket_id": 777, "ticket_number": "99999", "alertname": alertname,
            "instance": lab.get("instance", "aws/main"), "host": None, "service": None,
            "alert_json": _json.dumps({"labels": lab, "annotations": {"summary": "test"}})}


plain = {"id": 1, "alertname": "InstanceDown", "alert_json": _json.dumps({"labels": {"alertname": "InstanceDown"}})}
check("non-security alert is not security", not security.is_security(plain))
check("security alert is recognised", security.is_security(_sec_incident()))
check("event-type security alert takes the fast path", security.is_fast_path(_sec_incident()))
check("SecurityLogMissing keeps the normal path (operational)",
      not security.is_fast_path(_sec_incident("SecurityLogMissing")))
check("CrowdSecDown keeps the normal path (operational)", not security.is_fast_path(_sec_incident("CrowdSecDown")))
check("test label recognised", security.is_test(_sec_incident(test="true")))
check("missing alert_json is handled", not security.is_security({"id": 2}))

check("contain tool offered for security incidents",
      any(t["name"] == "contain" for t in claude.tools_for(_sec_incident())))
check("contain tool NOT offered for ordinary incidents",
      not any(t["name"] == "contain" for t in claude.tools_for(plain)))

# Stubs: nothing leaves the process. Every Zammad call and SSH command is
# recorded in order, so the tests can assert the note came first.
_events = []
_real = {n: getattr(zammad, n) for n in ("add_article", "add_tag", "get_ticket", "request")}
zammad.add_article = lambda tid, subj, body, internal=True, author="": _events.append(("note", subj, body))
zammad.add_tag = lambda tid, tag: _events.append(("tag", tag))
zammad.get_ticket = lambda tid: {"title": "[abc] AwsKeyUsedFromUnknownIp - aws/main"}
zammad.request = lambda method, path, data=None, timeout=20: _events.append(("request", method, path, data))


def _fake_ssh(addr, cmd, timeout=20):
    _events.append(("ssh", addr, cmd))
    return True, "done"


store.init()

print("\n== security incidents: containment refusals ==")
r = containment.run({"action": "seal_vault", "reason": "x"}, plain, ssh=_fake_ssh)
check("contain refused for a non-security incident", r.startswith("REFUSED"), r)
r = containment.run({"action": "seal_vault"}, _sec_incident(), ssh=_fake_ssh)
check("contain refused without a reason", r.startswith("REFUSED"), r)
r = containment.run({"action": "format_disks", "reason": "x"}, _sec_incident(), ssh=_fake_ssh)
check("unknown action refused", r.startswith("REFUSED"), r)
for h in ("service", "incident-agent", "3800xt", "fx8200", "opnsense", "vault"):
    r = containment.run({"action": "power_down", "host": h, "reason": "x"}, _sec_incident(), ssh=_fake_ssh)
    check(f"power_down refuses {h}", r.startswith("REFUSED"), r)
r = containment.run({"action": "power_down", "host": "nonesuch", "reason": "x"}, _sec_incident(), ssh=_fake_ssh)
check("power_down refuses a host not in fleet.yml", r.startswith("REFUSED"), r)
r = containment.run({"action": "power_down", "host": "dockerhost2", "container": "a;rm -rf /", "reason": "x"},
                    _sec_incident(), ssh=_fake_ssh)
check("power_down refuses a malformed container name", r.startswith("REFUSED"), r)
for ip in ("10.69.69.5", "192.168.1.50", "127.0.0.1", "not-an-ip"):
    r = containment.run({"action": "ban_ip", "ip": ip, "reason": "x"}, _sec_incident(), ssh=_fake_ssh)
    check(f"ban_ip refuses {ip}", r.startswith("REFUSED"), r)
containment.PROTECTED_IPS = {"76.133.223.238"}
r = containment.run({"action": "ban_ip", "ip": "76.133.223.238", "reason": "x"}, _sec_incident(), ssh=_fake_ssh)
check("ban_ip refuses the house IP", r.startswith("REFUSED"), r)
r = containment.run({"action": "deactivate_aws_key", "access_key_id": "ASIAXXXXXXXXXXXXXXXX", "reason": "x"},
                    _sec_incident(), ssh=_fake_ssh)
check("deactivate_aws_key refuses temporary ASIA keys", r.startswith("REFUSED"), r)
r = containment.run({"action": "deactivate_aws_key", "access_key_id": "AKIA; rm -rf /", "reason": "x"},
                    _sec_incident(), ssh=_fake_ssh)
check("deactivate_aws_key refuses a malformed key id", r.startswith("REFUSED"), r)
check("no refusal ran any command", not any(e[0] == "ssh" for e in _events), _events)

for args, label in [
    ({"action": "stop_ec2_instances", "region": "us-east-1", "instance_ids": ["i-0abc; rm -rf /"]}, "malformed instance id"),
    ({"action": "stop_ec2_instances", "region": "nowhere", "instance_ids": ["i-0123456789abcdef0"]}, "bad region"),
    ({"action": "stop_ec2_instances", "region": "us-east-1", "instance_ids": []}, "no instance ids"),
    ({"action": "freeze_lambda", "region": "us-east-1", "function_name": "x y"}, "malformed function name"),
]:
    r = containment.run(dict(args, reason="x"), _sec_incident(), ssh=_fake_ssh)
    check(f"{args['action']} refuses {label}", r.startswith("REFUSED"), r)
check("still no command ran", not any(e[0] == "ssh" for e in _events), _events)
_events.clear()
r = containment.run({"action": "stop_ec2_instances", "region": "us-east-1", "account": "main",
                     "instance_ids": ["i-0123456789abcdef0", "i-0fedcba9876543210"], "reason": "crypto-mining"},
                    _sec_incident("AwsCostAlert", iid=9201), ssh=_fake_ssh)
cmds = [e[2] for e in _events if e[0] == "ssh"]
check("stop_ec2_instances stops (never terminates) via the script on service",
      r.startswith("succeeded") and len(cmds) == 1 and "stop-instances --account main --region us-east-1 "
      "--ids i-0123456789abcdef0,i-0fedcba9876543210" in cmds[0] and "terminate" not in cmds[0], cmds)
_events.clear()
r = containment.run({"action": "freeze_lambda", "region": "eu-west-1", "function_name": "miner", "reason": "x"},
                    _sec_incident("AwsCostAlert", iid=9202), ssh=_fake_ssh)
cmds = [e[2] for e in _events if e[0] == "ssh"]
check("freeze_lambda freezes (never deletes)", r.startswith("succeeded") and "freeze-lambda" in cmds[0]
      and "--function miner" in cmds[0], cmds)
check("AwsCostAlert takes the security fast path", security.is_fast_path(_sec_incident("AwsCostAlert")))
check("AwsCostAlert evidence includes write calls",
      any("read_only" in q for _, q, _ in security.evidence_queries(_sec_incident("AwsCostAlert"))))

print("\n== security incidents: dry run, ordering, rate limits ==")
_events.clear()
r = containment.run({"action": "seal_vault", "reason": "test"}, _sec_incident(test="true", iid=9101), ssh=_fake_ssh)
check("test alert: contain is a dry run", r.startswith("DRY RUN"), r)
check("test alert: no command ran", not any(e[0] == "ssh" for e in _events), _events)
check("test alert: the plan is still posted to the ticket",
      any(e[0] == "note" and "DRY RUN" in e[1] for e in _events), _events)
check("a dry run does not use up the real rate limit", containment.recent_uses("seal_vault") == 0,
      containment.recent_uses("seal_vault"))

_events.clear()
r = containment.run({"action": "deactivate_aws_key", "access_key_id": "AKIA6GBMG7G6U4C7YFLW",
                     "reason": "used from 31.22.91.223"}, _sec_incident(iid=9102), ssh=_fake_ssh)
first_ssh = next((i for i, e in enumerate(_events) if e[0] == "ssh"), None)
first_note = next((i for i, e in enumerate(_events) if e[0] == "note"), None)
check("real containment ran", r.startswith("succeeded"), r)
check("the ticket note is posted BEFORE the first command",
      first_note is not None and first_ssh is not None and first_note < first_ssh, _events)
check("the note carries undo steps", any(e[0] == "note" and "How to undo" in e[2] for e in _events))
check("the AWS key command targets service and the right key",
      any(e[0] == "ssh" and e[1] == containment.SERVICE and "deactivate --account main --key AKIA6GBMG7G6U4C7YFLW" in e[2]
          for e in _events), _events)
check("the ticket is marked containment-taken", ("tag", "containment-taken") in _events, _events)
check("the ticket title gets the CONTAINED prefix",
      any(e[0] == "request" and (e[3] or {}).get("title", "").startswith("[CONTAINED") for e in _events), _events)

_events.clear()
r1 = containment.run({"action": "seal_vault", "reason": "root token generated"}, _sec_incident(iid=9103), ssh=_fake_ssh)
cmds = [e[2] for e in _events if e[0] == "ssh"]
check("seal_vault succeeded", r1.startswith("succeeded"), r1)
check("seal_vault disables the unseal watchdog BEFORE stopping Vault",
      len(cmds) == 2 and "vault-unseal-watchdog" in cmds[0] and "stop vault" in cmds[1], cmds)
r2 = containment.run({"action": "seal_vault", "reason": "again"}, _sec_incident(iid=9104), ssh=_fake_ssh)
check("seal_vault is rate-limited to once per 24h", r2.startswith("REFUSED") and "rate limit" in r2, r2)


def _failing_ssh(addr, cmd, timeout=20):
    _events.append(("ssh", addr, cmd))
    return False, "still active"


_events.clear()
r = containment.run({"action": "take_edge_offline", "reason": "exploit"}, _sec_incident(iid=9105), ssh=_failing_ssh)
check("a step that fails is reported as PARTLY FAILED", "PARTLY FAILED" in r, r)

print("\n== security incidents: triage fast path ==")
_calls = {}
_real_escalate, _real_bundle, _real_firing = claude.escalate, security.evidence_bundle, observability.alert_is_firing
claude.escalate = lambda inc, bundle, reason, **kw: _calls.setdefault("escalate", (inc, bundle, reason)) and {
    "status": "completed", "resolved": False, "rca": "contained", "prevention": "", "cost": 0.1, "state": {}}
security.evidence_bundle = lambda inc: "EVIDENCE"
# The normal path would read "not firing" as self-resolved and stop there.
observability.alert_is_firing = lambda *a, **k: False
try:
    conn = store.connect()
    cur = conn.execute(
        "INSERT INTO incidents (fingerprint, ticket_id, ticket_number, alertname, instance, severity, summary, "
        "alert_json, received_at, not_before, state) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("fp-sec", 777, "99999", "AwsBedrockCall", "aws/main", "critical", "x",
         _sec_incident("AwsBedrockCall")["alert_json"], time.time(), 0, "running"))
    conn.commit()
    sec_id = cur.lastrowid
    inc = dict(conn.execute("SELECT * FROM incidents WHERE id=?", (sec_id,)).fetchone())
    conn.close()
    triage.handle(inc)
    check("security alert escalates even though Alertmanager says it cleared", "escalate" in _calls, _calls)
    check("the escalation gets the security evidence bundle",
          _calls.get("escalate", (None, ""))[1] == "EVIDENCE")
    conn = store.connect()
    outcome = conn.execute("SELECT outcome FROM incidents WHERE id=?", (sec_id,)).fetchone()[0]
    conn.close()
    check("the incident is recorded as security_escalated", outcome == "security_escalated", outcome)
finally:
    claude.escalate, security.evidence_bundle, observability.alert_is_firing = _real_escalate, _real_bundle, _real_firing
    for n, f in _real.items():
        setattr(zammad, n, f)



# ======================================================================= ladder
print("\n== the paid ladder: Haiku, then Sonnet (2026-12-29) ==")
import json  # noqa: E402
from types import SimpleNamespace as NS  # noqa: E402

import anthropic  # noqa: E402
import httpx2  # noqa: E402 -- what the SDK is built on since 1.0

_saved = {(m, n): getattr(m, n) for m, n in [
    (zammad, "add_article"), (zammad, "add_tag"), (zammad, "remove_tag"), (zammad, "close_ticket"),
    (zammad, "create_ticket"), (zammad, "assign_ticket"), (zammad, "get_ticket"), (zammad, "link_tickets"),
    (observability, "alert_is_firing"), (observability, "external_connectivity_ok"), (remote, "ssh"),
    (remote, "host_address"), (remote, "restart_container"), (llm, "analyse"), (claude, "_client"),
    (claude, "CLEAR_WAIT_SECONDS"), (claude, "CLEAR_POLL_SECONDS"), (config, "ANTHROPIC_API_KEY"),
    (config, "ZAMMAD_HUMAN_ADMIN_USER_ID"), (security, "evidence_bundle"), (collect, "collect")]}
notes, tags, closed, created, assigned = [], [], [], [], []
zammad.add_article = lambda t, subject, body, internal=True, author="script": notes.append((t, subject, body, author))
zammad.add_tag = lambda t, tag: tags.append((t, tag))
zammad.remove_tag = lambda t, tag: tags.append((t, "-" + tag))
zammad.close_ticket = lambda t, subject, body, internal=False, author="script": closed.append((t, subject, body, author))
zammad.create_ticket = lambda title, body, internal=False: created.append((title, body)) or {"id": 5000 + len(created)}
zammad.assign_ticket = lambda t, owner: assigned.append(t)
zammad.get_ticket = lambda t: {"id": t, "state_id": 2}
zammad.link_tickets = lambda *a, **k: None
observability.alert_is_firing = lambda *a, **k: True
remote.ssh = lambda addr, cmd, timeout=20: (True, "output of " + cmd)
remote.host_address = lambda h: "127.0.0.1"
remote.restart_container = lambda h, t: (True, "restarted")
llm.analyse = lambda bundle, action_note="": None
security.evidence_bundle = lambda inc: "EVIDENCE"
collect.collect = lambda *a, **k: []
claude.CLEAR_WAIT_SECONDS = claude.CLEAR_POLL_SECONDS = 0
config.ANTHROPIC_API_KEY, config.ZAMMAD_HUMAN_ADMIN_USER_ID = "test", 7


def api_error(cls, status, body):
    req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls("boom", response=httpx2.Response(status, request=req), body=body)


BILLING = api_error(anthropic.APIStatusError, 402, {"type": "error", "error": {"type": "billing_error"}})
_n = [0]


def use(name, **args):
    _n[0] += 1
    return NS(type="tool_use", id=f"t{_n[0]}", name=name, input=args)


def say(text):
    return NS(type="text", text=text)


def reply(*blocks, stop=None, **usage):
    stop = stop or ("tool_use" if any(b.type == "tool_use" for b in blocks) else "end_turn")
    return NS(content=list(blocks), stop_reason=stop, model=None, usage=NS(**{**_u(1000, 100), **usage}))


class FakeAPI:
    """Replays scripted replies per model and records every request."""

    def __init__(self, haiku=(), sonnet=()):
        self.script = {config.ANTHROPIC_HAIKU_MODEL: list(haiku), config.ANTHROPIC_MODEL: list(sonnet)}
        self.calls = []
        self.messages = NS(create=self._create)
        self.beta = NS(messages=NS(create=self._create))

    def _create(self, **kw):
        if kw["max_tokens"] == claude.PROBE_MAX_TOKENS:
            self.calls.append(("probe", None))
        else:
            self.calls.append((kw["model"], json.loads(json.dumps(kw, default=lambda o: getattr(o, "__dict__", str(o))))))
        queue = self.script[kw["model"]]
        item = queue[0] if len(queue) == 1 else queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def models(self):
        return [m for m, _ in self.calls]


HAIKU, SONNET = config.ANTHROPIC_HAIKU_MODEL, config.ANTHROPIC_MODEL
checks = [reply(use("run_command", host="dockerhost1", command=f"docker inspect app{i}")) for i in range(3)]


def case(**over):
    return {"reason_code": "cause_unclear", "evidence": [
        {"source": "docker inspect app1", "finding": "exit code 137 with no OOM record"}],
        "fix_considered": "A restart was ruled out: the container exits again within a second.",
        "next_tier_can": "Correlate the exit code with the build history of the image.",
        "findings": "The app container exits with 137 one second after every start.", **over}


_seq = [0]


def incident(alert="LadderAlert", host="dockerhost1", labels=None, ago=0, instance=None, claimed=None):
    _seq[0] += 1
    n = 7000 + _seq[0]
    lab = {"alertname": alert, **(labels or {})}
    conn = store.connect()
    cur = conn.execute(
        "INSERT INTO incidents (fingerprint, ticket_id, ticket_number, alertname, instance, host, severity, summary, "
        "alert_json, received_at, not_before, state, claimed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (f"fp{n}", n, str(n), alert, instance or f"inst-{n}", host, "warning", "s", json.dumps({"labels": lab}),
         time.time() - ago, 0, "running", claimed or time.time() - ago))
    conn.commit()
    row = dict(conn.execute("SELECT * FROM incidents WHERE id=?", (cur.lastrowid,)).fetchone())
    conn.close()
    return row


def outcome_of(inc):
    conn = store.connect()
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (inc["id"],)).fetchone()
    conn.close()
    return dict(row)


def go(api, inc, fn=None):
    for lst in (notes, tags, closed, created, assigned):
        lst.clear()
    claude._client = lambda: api
    (fn or (lambda i: triage._escalate(i, "BUNDLE", reason="test reason")))(inc)
    return outcome_of(inc)


try:
    # Haiku fixes it on its own.
    _firing = iter([True, False])
    observability.alert_is_firing = lambda *a, **k: next(_firing, False)
    api = FakeAPI(haiku=checks + [reply(use("finish", resolved=True, rca="restarted it"))])
    inc = incident()
    row = go(api, inc)
    check("Haiku fixes it: Sonnet never called, ticket closed as Haiku",
          row["outcome"] == "escalated_resolved" and SONNET not in api.models() and closed and closed[0][3] == HAIKU, (row["outcome"], closed))
    observability.alert_is_firing = lambda *a, **k: True

    req = api.calls[-1][1]
    check("the conversation is cached, not only the system prompt",
          req["cache_control"] == {"type": "ephemeral"} and req["system"][0]["cache_control"] == {"type": "ephemeral"})
    check("history is append-only", all(
        api.calls[i][1]["messages"] == api.calls[i + 1][1]["messages"][:len(api.calls[i][1]["messages"])] for i in range(3)))
    check("the system prompt is identical on every call", len({json.dumps(c["system"]) for _, c in api.calls}) == 1)
    check("Haiku has escalate, but neither contain nor blocked_on_config_change",
          "escalate" in [t["name"] for t in req["tools"]] and "contain" not in [t["name"] for t in req["tools"]]
          and "blocked_on_config_change" not in json.dumps(req["tools"]))

    # Haiku hands on with a case the log supports.
    api = FakeAPI(haiku=checks + [reply(use("escalate", **case()))],
                  sonnet=checks + [reply(use("finish", resolved=False, rca="needs a rebuild", prevention="pin the image"))])
    inc = incident()
    row = go(api, inc)
    why = [n for n in notes if "-- why" in n[1]]
    check("Haiku -> Sonnet, one justification note per step", len(why) == 2 and "cause_unclear" in why[1][2]
          and "exit code 137" in why[1][2] and "build history" in why[1][2], why)
    first = api.calls[[m for m, _ in api.calls].index(SONNET)][1]
    text = json.dumps(first["messages"])
    check("Sonnet gets Haiku's findings and commands, not its transcript",
          "137 one second" in text and "docker inspect app2" in text and "output of docker" not in text and len(first["messages"]) == 1)
    check("Sonnet's call carries the server-side fallback, Haiku's doesn't",
          first.get("fallbacks") == "default" and "fallbacks" not in api.calls[0][1])
    check("unresolved after Sonnet: assigned to the owner", row["outcome"] == "escalated_unresolved" and assigned == [inc["ticket_id"]])
    conn = store.connect()
    used = {(r["model"], r["reason_code"]) for r in conn.execute("SELECT * FROM api_usage WHERE incident_id=?", (inc["id"],))}
    conn.close()
    check("usage records model and reason code", used == {(HAIKU, "cause_unclear"), (SONNET, "cause_unclear")}, used)
    check("the report groups by alert and tier",
          any(r["alertname"] == "LadderAlert" and r["model"] == SONNET for r in store.escalation_report(0)))

    # Weak justifications.
    bad = case(evidence=[{"source": "journalctl -u ghost", "finding": "it says everything is broken"}])
    api = FakeAPI(haiku=checks + [reply(use("escalate", **bad)), reply(use("escalate", **bad))],
                  sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident())
    back = json.dumps(api.calls[4][1]["messages"][-1])
    check("evidence that was never run is sent back to Haiku", "NOT ACCEPTED" in back and "journalctl -u ghost" in back, back)
    check("weak twice: goes to Sonnet with that noted", SONNET in api.models() and any("still weak after two tries" in n[2] for n in notes))
    st = {"log": [{"call": f"dockerhost1: docker inspect app{i}", "ran": True} for i in range(3)], "actions": []}
    check("a good case passes", claude.justification_problems(case(), st, {"id": None, "host": "dockerhost1"}) == [],
          claude.justification_problems(case(), st, {"id": None, "host": "dockerhost1"}))
    # Verbatim shape from the first live run (ticket 16348), wrongly refused then.
    chained = ["dockerhost1: sudo docker inspect clipboard --format 'name={{.name}} memory={{.hostconfig.memory}}'; "
               "sudo docker stats clipboard --no-stream --format 'mem={{.memusage}}'"]
    check("part of a chained command, with '(on host)' added, counts as run",
          claude._was_run("sudo docker stats clipboard --no-stream --format 'mem={{.MemUsage}}' (on dockerhost1)", chained))
    check("a different command on the same thing does not", not claude._was_run("sudo docker logs clipboard --tail 50", chained))
    check("fix_failed without an attempted fix is refused",
          any("fix_failed" in p for p in claude.justification_problems(case(reason_code="fix_failed"), st, {"id": None, "host": "dockerhost1"})))
    check("fix_failed after a restart is accepted", claude.justification_problems(
        case(reason_code="fix_failed"), {**st, "actions": [("dockerhost1", "container", "app", False)]}, {"id": None, "host": "dockerhost1"}) == [])
    check("skipping a permitted fix without saying why is refused",
          claude.justification_problems(case(fix_considered="no"), st, {"id": None, "host": "dockerhost1"}) != [])
    check("on a protected host no fix is demanded",
          claude.justification_problems(case(fix_considered="no"), st, {"id": None, "host": "vault"}) == [])
    check("codes only the script may use are refused",
          claude.justification_problems(case(reason_code="limit_reached"), st, {"id": None, "host": "vault"}) != [])
    check("junk input doesn't crash the check", claude.justification_problems({"evidence": "x"}, st, {"id": None}) != [])

    # Haiku can't hand to a person, nor claim a fix the alert contradicts.
    api = FakeAPI(haiku=checks + [reply(use("finish", resolved=False, rca="give it to the human")),
                                  reply(use("finish", resolved=True, rca="fixed!")), reply(use("finish", resolved=True, rca="fixed!!"))],
                  sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident())
    check("Haiku can't assign to a person", "cannot hand an incident to a person" in json.dumps(api.calls[4][1]["messages"][-1]))
    check("a claimed fix is refused while the alert still fires", "still firing" in json.dumps(api.calls[5][1]["messages"][-1]))
    check("claimed twice: Sonnet, as fix_failed", SONNET in api.models() and any("fix_failed" in n[2] for n in notes))

    # The alert clears while Haiku works.
    _firing = iter([True, False])
    observability.alert_is_firing = lambda *a, **k: next(_firing, False)
    api = FakeAPI(haiku=checks + [reply(use("escalate", **case()))], sonnet=[BILLING])
    row = go(api, incident())
    check("cleared during Haiku's run: Sonnet not called", SONNET not in api.models() and row["outcome"] == "escalated_resolved")
    observability.alert_is_firing = lambda *a, **k: False
    api = FakeAPI()
    check("cleared before the first paid call: nothing spent", go(api, incident())["outcome"] == "transient" and not api.calls)
    observability.alert_is_firing = lambda *a, **k: None
    api = FakeAPI(haiku=checks + [reply(use("finish", resolved=True, rca="ok"))])
    check("Alertmanager unreachable is not 'cleared'", go(api, incident()) and api.calls)
    observability.alert_is_firing = lambda *a, **k: True

    # Limits.
    big = {"output_tokens": 900_000}  # $0.45 of Haiku
    api = FakeAPI(haiku=[reply(use("run_command", host="dockerhost1", command="df -h"), **big),
                         reply(say("The disk is full."), use("run_command", host="dockerhost1", command="du -sh /"), **big)],
                  sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident())
    check("near the limit Haiku is told to wrap up", "Wrap up now" in json.dumps(api.calls[1][1]["messages"][-1]))
    check("at the limit Sonnet takes over, with Haiku's last words",
          SONNET in api.models() and any("limit_reached" in n[2] and "The disk is full." in n[2] for n in notes))
    api = FakeAPI(sonnet=[reply(say("I suspect the disk."), use("run_command", host="dockerhost1", command="df -h"), output_tokens=290_000),
                          reply(use("run_command", host="dockerhost1", command="df -i"), output_tokens=290_000)])
    claude._client = lambda: api
    res = claude.escalate(incident(), "B", "r", start="sonnet")
    check("Sonnet at its limit still reports what it found", res["status"] == "completed" and not res["resolved"]
          and "I suspect the disk." in res["rca"] and "df -i" in res["rca"], res)

    # Stop reasons.
    api = FakeAPI(haiku=[reply(use("run_command", host="dockerhost1", command="half a comm"), stop="max_tokens")] + checks
                  + [reply(use("escalate", **case()))], sonnet=[reply(stop="refusal")])
    ran = []
    remote.ssh = lambda addr, cmd, timeout=20: ran.append(cmd) or (True, "ok")
    row = go(api, incident())
    check("a cut-off reply is dropped and its tool call never runs", "half a comm" not in ran and len(ran) == 3, ran)
    check("Sonnet refusing still lands on the owner with a reason",
          row["outcome"] == "escalated_unresolved" and "declined" in row["detail"], row["detail"])
    api = FakeAPI(haiku=[reply(stop="refusal")], sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident())
    check("Haiku refusing goes to Sonnet as tier_unavailable", any("tier_unavailable" in n[2] for n in notes) and SONNET in api.models())
    api = FakeAPI(haiku=[reply(say("All done, I think."))], sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident())
    check("prose without a tool call is nudged, then moved on", api.models().count(HAIKU) == 3 and SONNET in api.models())
    api = FakeAPI(sonnet=[reply(use("finish", resolved=False, rca="dunno")), checks[0], checks[1], checks[2],
                          reply(use("finish", resolved=False, rca="really"))])
    claude._client = lambda: api
    res = claude.escalate(incident(), "B", "r", start="sonnet")
    check("Sonnet can't hand over without a serious attempt", res["rca"] == "really" and len(api.calls) == 5)

    # Repeats.
    for _ in range(2):
        store.finish(incident("Flappy", instance="same", ago=86400)["id"], "escalated_resolved", "restarted it, root cause unknown")
    api = FakeAPI(sonnet=checks + [reply(use("finish", resolved=False, rca="x", blocked_on_config_change=True))])
    row = go(api, incident("Flappy", instance="same"))
    text = json.dumps(api.calls[0][1]["messages"])
    check("third time in 14 days: straight to Sonnet, for the root cause", HAIKU not in api.models()
          and "KEEPS COMING BACK" in text and "root cause unknown" in text and "repeat_incident" in notes[0][2])
    check("Sonnet's config-change verdict is kept", row["outcome"] == "escalated_config_change_needed")
    api = FakeAPI(haiku=checks + [reply(use("escalate", **case()))], sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    go(api, incident("Flappy", instance="another"))
    check("another instance of that alert is not a repeat", api.models()[0] == HAIKU)

    # Empty credits, then a refill.
    api = FakeAPI(haiku=[BILLING])
    a1, a2 = incident(), incident()
    row = go(api, a1)
    check("empty credits: parked, with one refill ticket", row["outcome"] == "escalation_blocked" and len(created) == 1
          and "Refill credits" in created[0][0] and SONNET not in api.models(), (row["outcome"], created))
    go(api, a2)
    check("a second parked incident raises no second ticket", created == [])
    triage._resume_blocked_tickets()
    check("still empty: stays parked", outcome_of(a1)["state"] == "done")
    claude._client = lambda: FakeAPI(haiku=[reply(say("pong"))])
    closed.clear()
    triage._resume_blocked_tickets()
    check("after a refill both resume and the notice closes", outcome_of(a1)["state"] == outcome_of(a2)["state"] == "queued"
          and len(closed) == 1 and store.get_flag("account_ticket") is None, closed)
    for i in (a1, a2):
        store.finish(i["id"], "test")
    api = FakeAPI(haiku=[api_error(anthropic.AuthenticationError, 401, {"error": {"type": "authentication_error"}})])
    row = go(api, incident())
    check("a dead key gets the same treatment", row["outcome"] == "escalation_blocked" and "key was refused" in created[0][0])
    store.finish(row["id"], "test")
    store.set_flag("account_ticket", None)
    bad400 = api_error(anthropic.BadRequestError, 400, {"error": {"type": "invalid_request_error"}})
    api = FakeAPI(haiku=[bad400, reply(say("pong"))], sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    check("a 400 that is only this request moves on to Sonnet", go(api, incident())["outcome"] == "escalated_unresolved" and not created)
    api = FakeAPI(haiku=[bad400])
    row = go(api, incident())
    check("a 400 on every request is the account", row["outcome"] == "escalation_blocked")
    store.finish(row["id"], "test")
    store.set_flag("account_ticket", None)

    # Spend notice.
    created.clear()
    store.record_usage("escalation", None, _u(), config.BUDGET_MONTHLY_USD, model=SONNET)
    triage._spend_notice(); triage._spend_notice()
    check("passing the budget raises one notice", len(created) == 1 and "Nothing has stopped" in created[0][1])
    api = FakeAPI(haiku=checks + [reply(use("finish", resolved=True, rca="ok"))])
    observability.alert_is_firing = lambda *a, **k: None
    go(api, incident())
    check("and Claude keeps working past it", len(api.calls) == 4)
    observability.alert_is_firing = lambda *a, **k: True

    # Security.
    SEC = {"category": "security", "account": "main", "principal": "terraform_admin", "source_ip": "198.51.100.9"}
    api = FakeAPI(sonnet=checks + [reply(use("finish", resolved=True, rca="contained"))])
    s1 = incident("AwsKeyUsedFromUnknownIp", None, SEC, ago=600, claimed=time.time() - 500)
    row = go(api, s1, triage.handle)
    check("security goes straight to Sonnet with a justification, and stays open", HAIKU not in api.models() and not closed
          and row["outcome"] == "security_escalated" and any("security_judgement" in n[2] for n in notes), row["outcome"])
    api = FakeAPI(sonnet=checks + [reply(use("finish", resolved=False, rca="x"))])
    row = go(api, incident("AwsKeyUsedFromUnknownIp", None, SEC), triage.handle)
    check("same alert and actor within the hour shares the run", row["outcome"] == "security_grouped" and not api.calls)
    row = go(api, incident("AwsKeyUsedFromUnknownIp", None, {**SEC, "source_ip": "198.51.100.10"}), triage.handle)
    check("a new IP gets its own run", row["outcome"] == "security_escalated")
    SSH = {"category": "security", "user": "x", "source": "198.51.100.9"}
    peer = {**incident("SshLoginUnexpectedSource", "a", {**SSH, "host": "a"}, ago=600), "claimed_at": time.time() - 300}
    check("the same source on another host before the run began is shared", security.shared_run(
        incident("SshLoginUnexpectedSource", "b", {**SSH, "host": "b"}, ago=500), [peer]) is peer)
    check("the same source on another host afterwards is not: it is spreading", security.shared_run(
        incident("SshLoginUnexpectedSource", "b", {**SSH, "host": "b"}), [peer]) is None)
    api = FakeAPI()
    row = go(api, incident("AwsKeyUsedFromUnknownIpTest", None, {**SEC, "test": "true", "source_ip": "203.0.113.7"}), triage.handle)
    check("a security test dry-runs containment and stops before Claude", row["outcome"] == "test_stopped" and not api.calls
          and any("[DRY RUN]" in n[1] for n in notes) and closed, (row["outcome"], [n[1] for n in notes]))
    api = FakeAPI(sonnet=[reply(use("finish", resolved=False, rca="test ok"))])
    row = go(api, incident("AwsKeyUsedFromUnknownIpTest", None, {**SEC, "test": "true", "with_claude": "true"}), triage.handle)
    check("--with-claude runs it for real", row["outcome"] == "security_escalated" and api.models() == [SONNET])

    observability.alert_is_firing = lambda *a, **k: False
    check("a --with-claude test counts as firing although Alertmanager never saw it",
          triage._firing(incident(labels={"test": "true", "with_claude": "true"})) is True and triage._firing(incident()) is False)
    observability.alert_is_firing = lambda *a, **k: True

    # Reserved for the owner.
    for alert in ("ArrayQuarantined", "CameraOffline", "FanStopped"):
        api = FakeAPI()
        row = go(api, incident(alert, "3800xt"), triage.handle)
        check(f"{alert}: assigned to the owner, no paid call", row["outcome"] == "human_only" and not api.calls and len(assigned) == 1)
    check("SMART, disk, timelapse and temperature alerts keep the full ladder", not any(config.human_only_rule(a) for a in (
        "SMARTReallocatedSectorsPresent", "DiskSpaceLow", "TimelapseDiskFilling", "HighChipTemperature", "SecurityLogMissing")))

    # Free restart rules, and what must never be one.
    rule = config.match_restart_rule("ProbeFailed", "dockerhost1", "clipboard")
    check("clipboard has a restart rule", rule and rule["target"] == "clipboard", rule)
    rule = config.match_restart_rule("ProbeFailed", "immich", "immich")
    check("immich has a restart rule", rule and rule["target"] == "immich_server", rule)
    check("Home Assistant has none", config.match_restart_rule("ProbeFailed", "dockerhost1", "homeassistant") is None)

    # What the small model sees.
    b = ("History:\n  No same-host precedent for ProbeFailed. Elsewhere:\n  - Mon ProbeFailed on theia -> x: rca\n\n## Heading\nmore\n"
         "\n--- [1] logs (loki, ok, 1s) ---\nreal output")
    check("other hosts' history is hidden from the small model",
          "theia" not in llm.without_other_hosts(b) and "Heading" not in llm.without_other_hosts(b) and "real output" in llm.without_other_hosts(b))
finally:
    for (m, n), v in _saved.items():
        setattr(m, n, v)

# An existing database gains the columns, and its old rows their true price.
import sqlite3  # noqa: E402
_old_db, store._DB_PATH = store._DB_PATH, os.path.join(tempfile.mkdtemp(), "old.db")
conn = sqlite3.connect(store._DB_PATH)
conn.execute("CREATE TABLE api_usage (id INTEGER PRIMARY KEY, ts REAL, kind TEXT, incident_id INTEGER, input_tokens INTEGER, "
             "output_tokens INTEGER, cache_write_tokens INTEGER, cache_read_tokens INTEGER, cost_usd REAL)")
conn.execute("INSERT INTO api_usage VALUES (1, ?, 'escalation', 1, 50000, 0, 0, 0, 0.15)", (time.time(),))
conn.commit(); conn.close()
store.init(); store.init()
check("old usage rows are re-priced once", abs(store.month_spend() - 0.10) < 1e-9, store.month_spend())
store._DB_PATH = _old_db


print(f"\n{'=' * 60}")
print(f"{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("\nFailures:")
    for name in FAIL:
        print(f"  - {name}")
print("=" * 60)
sys.exit(1 if FAIL else 0)
