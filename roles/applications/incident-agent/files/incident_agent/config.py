"""Configuration loading and the policy decisions that depend on it.

Everything that answers "may the agent do X to host Y" lives here, so that
question has exactly one implementation. The LLM tiers never make these
decisions -- they are handed the answer.
"""
import fnmatch
import os
import yaml

CONFIG_DIR = os.environ.get("IA_CONFIG_DIR", "/etc/incident-agent")
STATE_DIR = os.environ.get("IA_STATE_DIR", "/var/lib/incident-agent")

# All read-only HTTP diagnostic sources live on `service`. Route prefixes on
# Prometheus/Alertmanager are load-bearing -- both run with --web.route-prefix,
# which covers their API surface too, so the unprefixed paths 404.
ZAMMAD_URL = os.environ.get("IA_ZAMMAD_URL", "http://service.internal.levantine.io:8080").rstrip("/")
ZAMMAD_API_TOKEN = os.environ.get("IA_ZAMMAD_API_TOKEN", "")
ZAMMAD_GROUP = os.environ.get("IA_ZAMMAD_GROUP", "Users")
ZAMMAD_CUSTOMER_EMAIL = os.environ.get("IA_ZAMMAD_CUSTOMER_EMAIL", "zammad-admin@levantine.io")
# The human-admin Zammad account (2026-08-25) -- genuinely unfixable
# incidents (unfixable_remotely) are assigned here instead of just tagged,
# so they show up as this person's own work rather than sitting unowned.
# See zammad.assign_ticket() and listener.py's /resume route.
ZAMMAD_HUMAN_ADMIN_USER_ID = int(os.environ.get("IA_ZAMMAD_HUMAN_ADMIN_USER_ID", "0"))

LOKI_URL = os.environ.get("IA_LOKI_URL", "http://service.internal.levantine.io:3100").rstrip("/")
PROMETHEUS_URL = os.environ.get("IA_PROMETHEUS_URL", "http://service.internal.levantine.io:9090/prometheus").rstrip("/")
ALERTMANAGER_URL = os.environ.get("IA_ALERTMANAGER_URL", "http://service.internal.levantine.io:9093/alertmanager").rstrip("/")

OLLAMA_URL = os.environ.get("IA_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
# Never hardcode the model anywhere else. Swapping to a better local model as
# they improve should be `ollama pull` + this one value + a service restart.
OLLAMA_MODEL = os.environ.get("IA_OLLAMA_MODEL", "phi4-mini")
OLLAMA_TIMEOUT = int(os.environ.get("IA_OLLAMA_TIMEOUT", "180"))

ANTHROPIC_API_KEY = os.environ.get("IA_ANTHROPIC_API_KEY", "")
# Paid tiers, cheapest first (2026-12-29): Haiku investigates and fixes; only
# what it can justify handing on reaches Sonnet; only Sonnet hands to a person.
# Security events go straight to Sonnet.
ANTHROPIC_HAIKU_MODEL = os.environ.get("IA_ANTHROPIC_HAIKU_MODEL", "claude-haiku-5-5")
ANTHROPIC_MODEL = os.environ.get("IA_ANTHROPIC_MODEL", "claude-sonnet-5-6")
ANTHROPIC_EFFORT = os.environ.get("IA_ANTHROPIC_EFFORT", "high")
# Per-incident runaway guards, not a savings measure: the owner wants a serious
# attempt before anything reaches them. Near a limit the model is told to wrap
# up, so its findings are never lost.
ANTHROPIC_MAX_TURNS = int(os.environ.get("IA_ANTHROPIC_MAX_TURNS", "40"))
TIERS = {
    "haiku": {"model": ANTHROPIC_HAIKU_MODEL,
              "max_usd": float(os.environ.get("IA_HAIKU_MAX_INCIDENT_USD", "0.50"))},
    "sonnet": {"model": ANTHROPIC_MODEL,
               "max_usd": float(os.environ.get("IA_ANTHROPIC_MAX_INCIDENT_USD", "3.00"))},
}

# USD per million tokens: (input, output, cache write, cache read). An estimate
# for reporting and the per-incident guards; the Anthropic Console is the truth.
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50, 0.125, 0.01),
    "claude-sonnet-5-6": (2.00, 10.00, 2.50, 0.10),
    "claude-sonnet-5-5": (2.00, 10.00, 2.50, 0.10),
    "claude-sonnet-5": (2.00, 10.00, 2.50, 0.20),
}
# Haiku 5.5 bills the whole request at a higher rate past this prompt size.
LONG_PROMPT_TOKENS = 100_000
LONG_PROMPT_PRICES = {"claude-haiku-5-5": (0.50, 2.50, 0.625, 0.05)}

# Passing this in a calendar month raises one notice ticket. Nothing stops.
BUDGET_MONTHLY_USD = float(os.environ.get("IA_BUDGET_MONTHLY_USD", "20"))

# From this many occurrences of one alert in REPEAT_DAYS, the paid run starts at
# Sonnet with the job of finding the root cause instead of repeating the fix.
REPEAT_COUNT = int(os.environ.get("IA_REPEAT_COUNT", "3"))
REPEAT_DAYS = int(os.environ.get("IA_REPEAT_DAYS", "14"))

SSH_KEY = os.environ.get("IA_SSH_KEY", "/etc/incident-agent/automation.pem")
SSH_USER = os.environ.get("IA_SSH_USER", "automation")

LISTEN_HOST = os.environ.get("IA_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("IA_LISTEN_PORT", "9098"))

MAX_CONCURRENT_TRIAGE = int(os.environ.get("IA_MAX_CONCURRENT_TRIAGE", "2"))
WORKER_POLL_SECONDS = int(os.environ.get("IA_WORKER_POLL_SECONDS", "15"))

# How often the worker checks whether external connectivity has come back for
# tickets parked with outcome=escalation_unavailable because the Anthropic API
# itself was unreachable (2026-09-13, see triage.py's _retry_connectivity_
# parked_tickets()). Deliberately much coarser than WORKER_POLL_SECONDS: this
# does a real outbound HTTP check plus a DB scan, and a WAN outage doesn't
# clear on a 15s cadence -- polling that fast would just waste connectivity
# checks for no earlier detection in practice.
CONNECTIVITY_RECOVERY_CHECK_SECONDS = int(os.environ.get("IA_CONNECTIVITY_RECOVERY_CHECK_SECONDS", "300"))

_cache = {}


def _load(name):
    if name not in _cache:
        with open(os.path.join(CONFIG_DIR, name)) as fh:
            _cache[name] = yaml.safe_load(fh)
    return _cache[name]


def fleet():
    return _load("fleet.yml")


def policy():
    return _load("restart_allowlist.yml")


def human_only_rule(alertname):
    """The human_only.yml entry covering this alert, or None."""
    for rule in (_load("human_only.yml") or {}).get("rules") or []:
        if fnmatch.fnmatchcase(alertname or "", rule.get("alert", "")):
            return rule
    return None


def diagnostics():
    return _load("diagnostics.yml")


def reset_cache():
    """Drop cached config -- used by tests, and by the worker between jobs so
    an edited allow-list takes effect without a service restart."""
    _cache.clear()


def resolve_target(alertname, labels):
    """Map an alert's labels onto a concrete fleet host.

    The `instance` label is not a hostname, which is the whole reason this
    exists. For node_exporter/cAdvisor alerts it is `<fqdn>:9100`; for
    ProbeFailed Prometheus rewrites it to the probed URL
    (see prometheus.yml.j2's blackbox_http relabel_configs); for the two
    hypervisors it is a raw IP because Prometheus runs containerised on
    `service` and cannot rely on guest DNS.

    Returns (host_name, service_name) where either may be None if unresolvable.
    Callers must treat host=None as "escalate, do not act" -- acting on a host
    we could not identify is exactly the wrong response.
    """
    f = fleet()
    instance = (labels or {}).get("instance", "")

    if instance.startswith("http://") or instance.startswith("https://"):
        target = (f.get("probe_targets") or {}).get(instance)
        if target:
            return target.get("host"), target.get("service")
        return None, None

    address = instance.rsplit(":", 1)[0] if ":" in instance else instance
    if not address:
        return None, None

    for name, meta in (f.get("hosts") or {}).items():
        if address in (name, meta.get("fqdn")):
            return name, None

    # Hypervisors are monitored by raw IP, and an alert on one of them is
    # always significant -- fleet-wide outages start here.
    for name, meta in (f.get("hypervisors") or {}).items():
        if address == meta.get("address") or address == name:
            return name, None

    return None, None


def host_policy(host):
    """Everything the agent needs to know about acting on a host.

    Fails closed: an unknown host (a new VM someone added to monitoring but not
    here) is treated as critical, so it gets diagnostics and a human rather
    than unsupervised restarts nobody signed off on.
    """
    f = fleet()
    meta = (f.get("hosts") or {}).get(host)
    if meta is None:
        if host in (f.get("hypervisors") or {}):
            return {
                "known": True,
                "critical": True,
                "self_exclude": False,
                "reason": "Bare-metal hypervisor -- rebooting it takes down every VM on it.",
                "hypervisor": None,
                "vm_id": None,
                "fqdn": (f["hypervisors"][host] or {}).get("address"),
            }
        return {
            "known": False,
            "critical": True,
            "self_exclude": False,
            "reason": f"Host '{host}' is not declared in fleet.yml -- treated as critical by default.",
            "hypervisor": None,
            "vm_id": None,
            "fqdn": None,
        }
    return {
        "known": True,
        "critical": bool(meta.get("critical")),
        "self_exclude": bool(meta.get("self_exclude")),
        "reason": meta.get("critical_reason") or "",
        "note": meta.get("note") or "",
        "hypervisor": meta.get("hypervisor"),
        "vm_id": meta.get("vm_id"),
        "fqdn": meta.get("fqdn"),
    }


def match_restart_rule(alertname, host, service=None):
    """Find the allow-list rule permitting an action, if any.

    Criticality is checked FIRST and wins unconditionally: fleet.yml cannot be
    overridden by restart_allowlist.yml. Two files must agree before anything
    is touched, and the restrictive one always wins.
    """
    pol = host_policy(host)
    if pol["critical"] or not pol["known"]:
        return None

    for rule in (policy().get("rules") or []):
        if rule.get("alert") != alertname:
            continue
        if rule.get("host") != host:
            continue
        if rule.get("service") and rule.get("service") != service:
            continue
        resolved = dict(rule)
        target = rule.get("target") or ""
        if "{service}" in target:
            if not service:
                # The rule is service-parameterised but we could not identify
                # which service -- restarting an unknown container name would
                # either no-op or hit the wrong thing.
                continue
            resolved["target"] = target.replace("{service}", service)
        return resolved
    return None


def flap_guard():
    return (policy().get("flap_guard") or {"max_actions": 2, "window_seconds": 3600})


def storm_config():
    return (policy().get("storm") or {"min_hosts": 4, "window_seconds": 600})


def grace_seconds():
    return int((policy().get("grace") or {}).get("seconds", 300))


def unreachable_retry_config():
    return (policy().get("unreachable_retry") or {"interval_seconds": 900, "max_retries": 6})


def claude_enabled():
    """Whether the dashboard's toggle allows the Claude escalation tier to
    run (2026-08-24). Lazy import -- store.py already imports config at
    module level, so a top-level import here would be circular. Read live
    from the DB every call rather than the _cache dict above: the toggle is
    written by an unprivileged process on a different host, so genuine
    liveness matters more than the cheap SQLite read costs."""
    from . import store
    return store.get_toggles().get("claude_enabled", True)


def local_llm_enabled():
    """Whether the dashboard's toggle allows the local model tier to run.
    See claude_enabled()'s docstring -- same reasoning, same mechanism."""
    from . import store
    return store.get_toggles().get("local_llm_enabled", True)


def estimate_cost(usage, model=None):
    """USD estimate for one API response's token usage. An unknown model is
    priced like Sonnet rather than as free."""
    if not usage:
        return 0.0
    model = model or ANTHROPIC_MODEL
    fresh = usage.get("input_tokens", 0) or 0
    write = usage.get("cache_creation_input_tokens", 0) or 0
    read = usage.get("cache_read_input_tokens", 0) or 0
    rates = PRICES.get(model, PRICES["claude-sonnet-5-6"])
    if fresh + write + read > LONG_PROMPT_TOKENS:
        rates = LONG_PROMPT_PRICES.get(model, rates)
    p_in, p_out, p_write, p_read = rates
    return (fresh * p_in + (usage.get("output_tokens", 0) or 0) * p_out + write * p_write + read * p_read) / 1e6
