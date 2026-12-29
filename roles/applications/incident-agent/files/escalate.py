#!/usr/bin/env python3
"""Manually escalate an incident to Claude.

The automatic path runs through triage.py; this is the on-demand entry point
for two real cases: testing the escalation tier without waiting for something
to break, and an operator deciding that a ticket triage handled conservatively
deserves a proper investigation after all.

Usage:
    escalate.py --ticket 42 [--reason "..."]
    escalate.py --incident 7  [--reason "..."]
    escalate.py --ticket 42 --tier sonnet # skip Haiku
    escalate.py --ticket 42 --dry-run     # show what would be sent, call nothing
    escalate.py --report [days]           # paid runs by alert, tier and reason; default this month
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from incident_agent import claude, collect, config, store, zammad  # noqa: E402


def load_incident(args):
    conn = store.connect()
    try:
        if args.incident:
            row = conn.execute("SELECT * FROM incidents WHERE id=?", (args.incident,)).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM incidents WHERE ticket_id=? ORDER BY received_at DESC LIMIT 1",
                (args.ticket,),
            ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Escalate an incident to Claude for investigation.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ticket", type=int, help="Zammad ticket id")
    group.add_argument("--incident", type=int, help="Local incident id")
    group.add_argument("--report", type=int, nargs="?", const=0, metavar="DAYS",
                       help="Show paid runs by alert, tier and reason, then exit")
    parser.add_argument("--tier", choices=list(config.TIERS), default="haiku", help="Where to start (default haiku)")
    parser.add_argument("--reason", default="Manually escalated by an operator.")
    parser.add_argument("--dry-run", action="store_true", help="Collect and print, but make no API call")
    parser.add_argument("--no-recollect", action="store_true", help="Skip fresh diagnostics; use the alert context only")
    args = parser.parse_args()

    store.init()
    if args.report is not None:
        since = time.time() - args.report * 86400 if args.report else store.month_start()
        rows = store.escalation_report(since)
        print(f"{'cost':>8}  {'runs':>4}  {'model':<20} {'reason':<22} alert")
        for row in rows:
            print(f"${row['cost']:>7.2f}  {row['incidents']:>4}  {row['model']:<20} "
                  f"{row['reason_code'] or '-':<22} {row['alertname']}")
        print(f"${sum(r['cost'] for r in rows):>7.2f}  total since {time.strftime('%Y-%m-%d', time.localtime(since))} (estimate)")
        return 0
    incident = load_incident(args)
    if not incident:
        # Allow escalating a ticket the agent never saw (e.g. one raised before
        # this was deployed, or created by hand) rather than refusing outright.
        if not args.ticket:
            print("No such incident.", file=sys.stderr)
            return 1
        try:
            ticket = zammad.get_ticket(args.ticket)
        except zammad.ZammadError as e:
            print(f"No local incident and could not read ticket {args.ticket}: {e}", file=sys.stderr)
            return 1
        incident = {
            "id": None,
            "ticket_id": args.ticket,
            "ticket_number": ticket.get("number"),
            "alertname": "ManualEscalation",
            "instance": "",
            "host": None,
            "service": None,
            "severity": "",
            "summary": ticket.get("title", ""),
        }
        print(f"No local incident record; escalating ticket {args.ticket} ({ticket.get('title')}) directly.")

    if args.no_recollect:
        bundle = collect.format_bundle(incident, [], ["(diagnostics not re-collected -- --no-recollect)"])
    else:
        print(f"Collecting diagnostics for {incident['alertname']} on {incident.get('host') or '(unknown host)'}...")
        steps = collect.collect(
            incident["alertname"], incident.get("host"), incident.get("service"), incident.get("instance")
        )
        # Same front-loaded history the automatic path provides, so a manual
        # escalation is not a poorer-informed one.
        bundle = collect.format_bundle(incident, steps, collect.history_notes(incident))

    if args.dry_run:
        print("\n===== BUNDLE THAT WOULD BE SENT =====\n")
        print(bundle)
        print(f"\nEstimated spend this month: ${store.month_spend():.2f}")
        print(f"Model: {config.TIERS[args.tier]['model']}; key configured: {bool(config.ANTHROPIC_API_KEY)}")
        return 0

    # An operator asked for it, so it runs even if the alert has cleared.
    result = claude.escalate(incident, bundle, args.reason, start=args.tier, check_firing=False)
    body = claude.format_result(result)
    print(body)

    # Mirror the automatic path exactly (see triage.py's _escalate): a resolved
    # investigation closes the ticket with its RCA, an unresolved one leaves it
    # open and flagged. A manual escalation should not leave the ticket in a
    # different state than the same investigation run automatically would.
    # Same author derivation as _escalate() too: Claude only gets credit for
    # content it actually wrote ("completed"), not for a script message
    # reporting that it didn't run -- labeled with the actual model name and
    # the specific skip reason respectively, not the bare words "claude"/
    # "script", matching triage.py's own attribution.
    _skip_labels = {
        "disabled": "script: escalation gate (disabled via dashboard)",
        "unavailable": "script: escalation gate (Claude tier unavailable)",
        "error": "script: escalation gate (error)",
        "blocked": "script: escalation gate (account)",
    }
    author = result.get("model", config.ANTHROPIC_MODEL) if result.get("status") == "completed" else _skip_labels.get(
        result.get("status"), "script: escalation gate"
    )
    ticket_id = incident.get("ticket_id")
    if ticket_id:
        try:
            if result.get("status") == "completed" and result.get("resolved"):
                zammad.close_ticket(ticket_id, "Resolved by AI investigation", body, internal=False, author=author)
                zammad.add_tag(ticket_id, "auto-resolved")
                print(f"\n(ticket {ticket_id} closed)")
            else:
                zammad.add_article(ticket_id, "AI investigation (Claude, manual)", body, internal=False, author=author)
                zammad.add_tag(ticket_id, "needs-human")
                print(f"\n(ticket {ticket_id} left open, flagged needs-human)")
        except zammad.ZammadError as e:
            print(f"(could not update ticket: {e})", file=sys.stderr)

    if incident.get("id") and result.get("status") == "completed":
        store.finish(
            incident["id"],
            "escalated_resolved" if result.get("resolved") else "escalated_unresolved",
            result.get("rca", "")[:2000],
            escalated=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
