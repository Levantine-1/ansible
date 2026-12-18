#!/usr/bin/env python3
"""Unseal Vault whenever it reports sealed (after a reboot or a crash).

Runs every minute from vault-unseal-watchdog.timer on `service`. The unseal
key shares (3 of the 5, the unseal threshold) are read from
/etc/vault-unseal-keys, one per line, root-only. That file is written by
hand from 1Password (Homelab vault, "HashiCorp Vault Keys"), never by
Ansible and never stored in Vault or a repo.

Trade-off, chosen deliberately (Vault plan, "Unseal"): root on `service`
can unseal Vault. `service` already holds an AppRole that reads most of
kv/, so this adds little, and Vault no longer stays sealed for days after a
power cut. To go back to manual-only unsealing, delete the keys file; the
timer then just logs that Vault is sealed.

Exit codes: 0 unsealed or nothing to do, 1 still sealed (the unit then
shows failed, which the monitoring of systemd units picks up).
"""
import json
import os
import sys
import urllib.error
import urllib.request

VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://vault.internal.levantine.io:8200")
KEYS_FILE = os.environ.get("VAULT_UNSEAL_KEYS_FILE", "/etc/vault-unseal-keys")


def call(path, body=None):
    req = urllib.request.Request(
        f"{VAULT_ADDR}/v1/{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method="PUT" if body is not None else "GET",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def main():
    try:
        status = call("sys/seal-status")
    except (urllib.error.URLError, OSError) as e:
        print(f"Vault unreachable at {VAULT_ADDR}: {e}")
        return 0  # down, not sealed: nothing this job can do

    if not status.get("initialized"):
        print("Vault is not initialized; refusing to touch it")
        return 0
    if not status.get("sealed"):
        return 0

    if not os.path.exists(KEYS_FILE):
        print("Vault is SEALED and no keys file is present (manual-unseal mode)")
        return 1

    with open(KEYS_FILE) as f:
        keys = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    print(f"Vault is sealed; submitting up to {len(keys)} key shares")
    for key in keys:
        status = call("sys/unseal", {"key": key})
        if not status.get("sealed"):
            print("Vault unsealed")
            return 0
    print(f"Vault still sealed after {len(keys)} shares "
          f"(progress {status.get('progress')}/{status.get('t')}); keys file may be stale")
    return 1


if __name__ == "__main__":
    sys.exit(main())
