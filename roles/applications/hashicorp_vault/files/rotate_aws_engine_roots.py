#!/usr/bin/env python3
"""Rotate the AWS secrets engines' own keys (aws/, aws-delegate/).

Vault rotates the static-role keys by itself every 30 days, but scheduled
rotation of an engine's *root* key is Enterprise-only ("rotation manager
capabilities not supported in Vault community edition"), so this timer on
`service` does it every quarter. Each call makes Vault create a new key for
its vault_aws_engine user and delete the old one; nobody sees either.

Vault sealed or unreachable: logs it and exits 0 -- the current keys keep
working, and the next run catches up (rotate, don't expire).
"""
import json
import subprocess
import sys
import urllib.error
import urllib.request

ADDR = "https://vault.levantine.io:8443"
HELPER = "/home/automation/ansible/roles/applications/hashicorp_vault/files/vault_token.py"
MOUNTS = ("aws", "aws-delegate")


def main():
    try:
        with urllib.request.urlopen(f"{ADDR}/v1/sys/seal-status", timeout=10) as r:
            if json.load(r).get("sealed"):
                print("Vault is sealed; skipping this rotation")
                return 0
    except (urllib.error.URLError, OSError) as e:
        print(f"Vault unreachable ({e}); skipping this rotation")
        return 0

    token = subprocess.run(["python3", HELPER, "vault-admin", ADDR], capture_output=True,
                           text=True, check=True).stdout.strip()
    failed = 0
    for mount in MOUNTS:
        req = urllib.request.Request(f"{ADDR}/v1/{mount}/config/rotate-root", method="POST",
                                     headers={"X-Vault-Token": token})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                key = json.load(r)["data"]["access_key"]
            print(f"{mount}: engine key rotated, now {key[:8]}...")
        except urllib.error.HTTPError as e:
            print(f"{mount}: rotation FAILED: HTTP {e.code} {e.read()[:200]!r}")
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
