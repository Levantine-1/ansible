# Incident agent

Every alert becomes a Zammad ticket, and the agent on `incident-agent` works on it.
Each step up costs more, so each one needs a reason, posted on the ticket.

| Step | Does | Moves up when |
|---|---|---|
| Rules (`restart_allowlist.yml`) | A known fix, then checks it worked | No rule fits, or the fix failed |
| phi4-mini, on the VM | One bounded action | It didn't resolve it and the alert is still firing |
| Claude Haiku 5.5 | Investigates and fixes | It calls `escalate` with a justification that matches what it actually ran |
| Claude Sonnet 5.6 | The same, starting from Haiku's findings | Never: it fixes it, or assigns it to you with the exact change needed |

- **Security alerts** skip the first three steps and go straight to Sonnet. Your own activity doesn't raise them.
- **`human_only.yml`** lists what no tier touches: `Array*`, `CameraOffline`, `FanStopped`. Those come to you with diagnostics.
- **Repeats:** the third time in 14 days an alert reaches Claude, it starts at Sonnet, which must find the root cause.
- **Limits:** $0.50 (Haiku) and $3.00 (Sonnet) per incident, 40 turns each. They only stop a runaway; near a limit the model writes up what it has.
- **No monthly cut-off.** Passing $20 raises one notice ticket showing where the money went.
- **Out of credits, or a dead key:** one ticket tells you what to do. Waiting incidents are parked and resume by themselves, within about 5 minutes of the account working again.

## Planned work

Silence what you're about to break, on `service`. The end time is required (24h at most):

    homelab-silence immich.levantine.io 30m "renaming the vhost"
    homelab-silence HighChipTemperature 2h "fan swap"
    homelab-silence --list
    homelab-silence --end <id>

## What costs money

On `incident-agent`, paid runs by alert, tier and reason. The top line is the next alert to fix:

    sudo bash -c 'set -a; . /etc/incident-agent.env; /opt/incident-agent/venv/bin/python3 /opt/incident-agent/escalate.py --report 30'

Leave the number out for the current month. Costs are estimates; the Anthropic Console has the real figures.

## Stale tickets

An open ticket suppresses new ones for the same alert, so `zammad_relay.py` closes tickets whose alert has been
clear for 30 minutes. It never closes security tickets or ones tagged `config-change-needed`: close those yourself.
