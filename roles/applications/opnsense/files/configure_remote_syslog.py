#!/usr/bin/env python3
"""Point OPNsense's remote logging at promtail on `service` (Loki job=opnsense).

Added 2026-12-19 for security monitoring: GUI/API/SSH logins, auth failures
and config changes on the firewall land in Loki next to everything else,
where the OpnsenseAuthFailures rule and the Security dashboard read them.

Uses the OPNsense API key in Vault (kv/opnsense/api, rotated by the
credential-rotation runner). Idempotent: an existing destination with the
same description is updated in place.

  set -a; . /etc/vault-approle.env; set +a
  ./configure_remote_syslog.py --host 192.168.1.50 --port 1514
"""
import argparse
import os
import sys

import requests
import urllib3

urllib3.disable_warnings()

OPNSENSE_BASE = "https://192.168.1.1"
DESCRIPTION = "Loki via promtail on service (security monitoring)"


def vault_token(addr):
    r = requests.post(
        addr + "/v1/auth/approle/login",
        json={"role_id": os.environ["VAULT_ROLE_ID"], "secret_id": os.environ["VAULT_SECRET_ID"]},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["auth"]["client_token"]


def vault_read(addr, token, path):
    r = requests.get(addr + "/v1/" + path, headers={"X-Vault-Token": token}, timeout=10)
    r.raise_for_status()
    return r.json()["data"]["data"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="192.168.1.50")
    p.add_argument("--port", default="1514")
    p.add_argument("--vault-addr", default=os.environ.get("VAULT_ADDR", "https://vault.levantine.io:8443"))
    args = p.parse_args()

    creds = vault_read(args.vault_addr, vault_token(args.vault_addr), "kv/data/opnsense/api")
    s = requests.Session()
    s.auth = (creds["api_key"], creds["api_secret"])
    s.verify = False

    want = {
        "enabled": "1",
        "transport": "tcp4",
        "program": "",
        # Everything from informational up; firewall packet logs are not sent
        # (they are noise without a parser, and the 'filterlog' program would
        # dominate the volume).
        "level": "info,notice,warn,err,crit,alert,emerg",
        "facility": "",
        "hostname": args.host,
        "certificate": "",
        "port": str(args.port),
        "rfc5424": "1",
        "description": DESCRIPTION,
    }

    r = s.get(OPNSENSE_BASE + "/api/syslog/settings/searchDestinations", timeout=15)
    r.raise_for_status()
    existing = [row for row in r.json().get("rows", []) if row.get("description") == DESCRIPTION]

    if existing:
        uuid = existing[0]["uuid"]
        r = s.post(OPNSENSE_BASE + f"/api/syslog/settings/setDestination/{uuid}",
                   json={"destination": want}, timeout=15)
        action = "updated"
    else:
        r = s.post(OPNSENSE_BASE + "/api/syslog/settings/addDestination",
                   json={"destination": want}, timeout=15)
        action = "added"
    r.raise_for_status()
    result = r.json()
    if result.get("result") not in ("saved",):
        print(f"OPNsense refused the destination: {result}", file=sys.stderr)
        return 1

    r = s.post(OPNSENSE_BASE + "/api/syslog/service/reconfigure", json={}, timeout=30)
    r.raise_for_status()
    print(f"{action} remote syslog destination -> {args.host}:{args.port} ({r.json()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
