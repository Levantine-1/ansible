#!/usr/bin/env python3
"""Tests for fleet_recover.py against a fake fleet.

Run on `service` (same as the incident-agent tests):
  python3 roles/applications/fleet_recovery/tests/test_fleet_recover.py
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fleet_recover", os.path.join(HERE, "..", "files", "fleet_recover.py"))
fr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fr)

CFG = {
    "ssh_user": "automation", "ssh_key": "/k",
    "dns_probe_name": "dockerhost2.internal.levantine.io",
    "lan_iface": "eth0", "lan_ip": "10.69.69.50",
    "hypervisors": [
        {"name": "3800xt", "address": "10.69.69.40", "mac": "a8:a1:59:37:7d:62"},
        {"name": "fx8200", "address": "10.69.69.41", "mac": "1c:fd:08:7c:3b:f4"},
    ],
    "wol_broadcast": "10.69.69.255",
    "vm_start_window": [600, 3600],
    "vault_url": "http://vault:8200",
    "public_dns_probe_name": "registry-1.docker.io",
    "internet_probe_url": "https://1.1.1.1",
    "opnsense_url": "https://192.168.1.1",
    "vault_approle_env": "/nonexistent",
    "cold_array": {"host": "10.69.69.40", "clients": [{"address": "immich", "mounts": 1},
                                                      {"address": "dockerhost1", "mounts": 2}]},
    "vault_dependent_units": ["vault-secrets-backup.service"],
    "prometheus_url": "http://localhost:9090/prometheus",
    "alertmanager_url": "http://localhost:9093/alertmanager",
    "zammad_env_file": None,  # set per test
    "settle_seconds": 120, "silence_minutes": 45,
}


class FakeFleet:
    """A tiny model of the fleet that reacts to the commands it's sent."""

    def __init__(self):
        self.t = 1_000_000.0
        self.hv = {"10.69.69.40": {"up": True, "uptime": 99999, "stopped": []},
                   "10.69.69.41": {"up": True, "uptime": 99999, "stopped": []}}
        self.sealed = False
        self.nginx = "active"
        self.dns = True
        self.public_dns = True
        self.internet = True
        self.unbound_restarts = 0
        self.unbound_fixes = True      # does restarting Unbound fix public DNS?
        self.ca_quarantined = False
        self.ca_mounted = True
        self.ca_client_mounts = {"immich": 1, "dockerhost1": 2}
        self.lan_ip = "10.69.69.50"
        self.failed_units = set()
        self.sticky_units = set()  # fail again even after a re-run
        self.commands = []
        self.tickets = {}
        self.articles = []
        self.silences = {}
        self.wol = []
        self.on_sleep = None
        self.sleeps = 0

    # -- Ops interface --------------------------------------------------
    def ssh(self, address, command, timeout=30):
        self.commands.append((address, command))
        if address == "10.69.69.40" and "cold-array" in command:
            return True, (("quarantined\n" if self.ca_quarantined else "")
                          + ("parked\n" if getattr(self, "ca_parked", False) else "")
                          + ("mounted\n" if self.ca_mounted else ""))
        if address in self.hv:
            h = self.hv[address]
            if not h["up"]:
                return False, "timeout"
            if command.startswith("sudo qm start"):
                vmid = command.split()[-1]
                h["stopped"] = [s for s in h["stopped"] if s[0] != vmid]
                return True, ""
            out = [str(h["uptime"])] + [f"STOPPED {i} onboot={o} template=" for i, o in h["stopped"]]
            return True, "\n".join(out)
        if address in self.ca_client_mounts:
            if "findmnt" in command:
                return True, str(self.ca_client_mounts[address])
            if "remote-fs.target" in command:
                self.ca_client_mounts[address] = {"immich": 1, "dockerhost1": 2}[address]
                return True, ""
        return False, f"unhandled {address}: {command}"

    def local(self, argv, timeout=60):
        self.commands.append(("local", " ".join(argv)))
        if argv[:2] == ["systemctl", "is-active"]:
            return self.nginx == "active", self.nginx
        if argv[:2] == ["systemctl", "restart"]:
            self.nginx = "active"
            return True, ""
        if argv[:2] == ["systemctl", "is-failed"]:
            return argv[2] in self.failed_units, "failed" if argv[2] in self.failed_units else "active"
        if argv[0] == "ip":
            return True, f"2: eth0    inet {self.lan_ip}/24 brd 10.69.69.255 scope global"
        if argv[0] == "sh" and "reset-failed" in argv[2]:
            unit = argv[2].split()[2]
            if unit not in self.sticky_units:
                self.failed_units.discard(unit)
            return True, ""
        return True, ""

    def http(self, method, url, data=None, headers=None, timeout=10):
        if "/v1/sys/seal-status" in url:
            return 200, {"sealed": self.sealed, "initialized": True}
        if url == CFG["internet_probe_url"]:
            return (200, "") if self.internet else (0, "no route")
        if "/api/v1/query" in url:
            return 200, {"data": {"result": []}}
        if url.endswith("/api/v2/silences"):
            sid = f"s{len(self.silences) + 1}"
            self.silences[sid] = data
            return 200, {"silenceID": sid}
        if "/api/v2/silence/" in url and method == "DELETE":
            self.silences.pop(url.rsplit("/", 1)[1], None)
            return 200, None
        if url.endswith("/api/v1/tickets") and method == "POST":
            tid = len(self.tickets) + 1
            self.tickets[tid] = {"state": "open", "title": data["title"]}
            self.articles.append(data["article"]["subject"])
            return 201, {"id": tid, "number": f"9{tid}"}
        m = re.search(r"/api/v1/tickets/(\d+)$", url)
        if m and method == "PUT":
            t = self.tickets[int(m.group(1))]
            if "article" in data:
                self.articles.append(data["article"]["subject"])
            if data.get("state"):
                t["state"] = data["state"]
            return 200, {}
        return 404, None

    def tcp_open(self, host, port, timeout=3):
        return False

    def resolves(self, name):
        if name == CFG["public_dns_probe_name"]:
            return self.dns and self.public_dns
        return self.dns

    def restart_unbound(self, vault_url, approle_env, opnsense_url):
        self.unbound_restarts += 1
        self.commands.append(("local", "restart unbound"))
        if self.unbound_fixes:
            self.public_dns = True
        return True, "{'response': 'OK'}"

    def send_wol(self, mac, broadcast):
        self.wol.append(mac)

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s
        self.sleeps += 1
        if self.sleeps > 2000:
            raise RuntimeError("recovery never finished")
        if self.on_sleep:
            self.on_sleep(self)

    # helpers
    def actions(self):
        return [c for a, c in self.commands if any(k in c for k in
                ("qm start", "systemctl start", "systemctl restart", "reset-failed"))]


def make(fleet, **kw):
    d = tempfile.mkdtemp()
    env = os.path.join(d, "zammad.env")
    with open(env, "w") as f:
        f.write("ZAMMAD_URL=http://localhost:8080\nZAMMAD_API_TOKEN=t\n")
    cfg = dict(CFG, zammad_env_file=env)
    fr.DISABLED_FLAG = os.path.join(d, "disabled")
    return fr.Recovery(cfg, fleet, os.path.join(d, "state.json"), log=lambda m: None, **kw), d


class Runs(unittest.TestCase):
    def test_healthy_fleet_exits_quietly(self):
        f = FakeFleet()
        rec, d = make(f)
        self.assertEqual(rec.run(), 0)
        self.assertEqual(f.actions(), [])
        self.assertEqual(f.tickets, {})
        self.assertEqual(f.silences, {})
        self.assertFalse(os.path.exists(os.path.join(d, "state.json")))

    def test_dry_run_on_healthy_fleet_plans_nothing(self):
        f = FakeFleet()
        rec, _ = make(f, dry_run=True)
        rec.run()
        self.assertEqual(rec.planned, [])

    def test_disabled_flag(self):
        f = FakeFleet()
        f.sealed = True
        rec, d = make(f)
        open(fr.DISABLED_FLAG, "w").close()
        self.assertEqual(rec.run(), 0)
        self.assertEqual(f.tickets, {})

    def test_vault_sealed_waits_then_finishes(self):
        f = FakeFleet()
        f.sealed = True
        f.failed_units.add("vault-secrets-backup.service")

        def unseal_later(fl):
            if fl.sleeps == 40:  # 20 minutes of waiting
                fl.sealed = False
        f.on_sleep = unseal_later
        rec, _ = make(f)
        self.assertEqual(rec.run(), 0)
        self.assertIn("Waiting for you: unseal Vault", f.articles)
        self.assertEqual(f.articles.count("Waiting for you: unseal Vault"), 1)  # not every 30s
        self.assertEqual(f.tickets[1]["state"], "closed")
        self.assertEqual(f.silences, {})  # lifted while still waiting on Vault
        self.assertNotIn("vault-secrets-backup.service", f.failed_units)  # re-run after unseal

    def test_vm_start_only_in_post_boot_window(self):
        for uptime, expect_start in ((300, False), (1200, True), (7200, False)):
            f = FakeFleet()
            f.hv["10.69.69.41"].update(uptime=uptime, stopped=[("202", "1")])
            rec, _ = make(f)
            rec.state = {"run_started_at": f.t}
            rec.pass_once()
            started = any(c == "sudo qm start 202" for _, c in f.commands)
            self.assertEqual(started, expect_start, f"uptime={uptime}")

    def test_unreachable_hypervisor_gets_wol_after_two_minutes(self):
        f = FakeFleet()
        f.hv["10.69.69.41"]["up"] = False
        rec, _ = make(f)
        rec.state = {"run_started_at": f.t}
        rec.pass_once()
        self.assertEqual(f.wol, [])
        f.t += 130
        rec.pass_once()
        self.assertEqual(f.wol, ["1c:fd:08:7c:3b:f4"])
        f.t += 60
        rec.pass_once()
        self.assertEqual(len(f.wol), 1)  # not every pass

    def test_zammad_down_queues_updates(self):
        f = FakeFleet()
        f.nginx = "failed"
        real_http = f.http
        calls = {"n": 0}

        def flaky(method, url, data=None, headers=None, timeout=10):
            if "/api/v1/tickets" in url:
                calls["n"] += 1
                if calls["n"] <= 3:
                    return 0, "connection refused"
            return real_http(method, url, data, headers, timeout)
        f.http = flaky
        rec, _ = make(f)
        self.assertEqual(rec.run(), 0)
        self.assertEqual(len(f.tickets), 1)
        self.assertIn("Recovery started", f.articles)

    def test_vault_unit_failing_for_its_own_reasons_is_not_looped(self):
        # 2026-12-06: vault-secrets-backup failed at `git push` (expired PAT)
        # and was re-run every 30s for an hour. A unit that fails again with
        # Vault up gets one re-run per cooldown, across runs, not per loop.
        f = FakeFleet()
        f.nginx = "failed"  # keeps the run looping for a while
        f.failed_units.add("vault-secrets-backup.service")
        f.sticky_units.add("vault-secrets-backup.service")
        rec, d = make(f)
        self.assertEqual(rec.run(), 0)
        reruns = lambda: sum("reset-failed" in c for c in f.actions())
        self.assertEqual(reruns(), 1)

        # The timer's next run (fresh state) within the cooldown: no re-run.
        f.t += 15 * 60
        rec2 = fr.Recovery(rec.cfg, f, os.path.join(d, "state.json"), log=lambda m: None)
        self.assertEqual(rec2.run(), 0)
        self.assertEqual(reruns(), 1)

        # After the cooldown it gets one more try.
        f.t += fr.VAULT_RERUN_COOLDOWN
        rec3 = fr.Recovery(rec.cfg, f, os.path.join(d, "state.json"), log=lambda m: None)
        self.assertEqual(rec3.run(), 0)
        self.assertEqual(reruns(), 2)



class NewPhases(unittest.TestCase):
    """dns and cold_array (added 2026-12-29 after two power cycles)."""

    def test_unbound_answering_only_local_names_gets_one_restart(self):
        f = FakeFleet()
        f.public_dns = False
        r, _ = make(f)
        r.run()
        self.assertEqual(f.unbound_restarts, 1)
        self.assertTrue(f.resolves(CFG["public_dns_probe_name"]))

    def test_no_internet_at_all_restarts_nothing(self):
        f = FakeFleet()
        f.public_dns, f.internet = False, False
        r, _ = make(f, once=True, only="dns")
        r.run()
        self.assertEqual(f.unbound_restarts, 0)

    def test_unbound_restart_that_doesnt_help_is_not_repeated(self):
        f = FakeFleet()
        f.public_dns, f.unbound_fixes = False, False
        r, _ = make(f, only="dns")
        for _ in range(8):
            r.pass_once()
            f.sleep(60)
        self.assertEqual(f.unbound_restarts, 1)
        self.assertEqual(r.phase_dns(), fr.PROBLEM)

    def test_quarantined_cold_array_is_never_touched(self):
        f = FakeFleet()
        f.ca_quarantined, f.ca_mounted = True, False
        f.ca_client_mounts["immich"] = 0
        r, _ = make(f, once=True, only="cold_array")
        r.run()
        self.assertFalse([c for a, c in f.commands if "remote-fs" in c])
        self.assertEqual(r.phase_cold_array(), fr.OK)

    def test_unmounted_array_is_reported_not_repaired(self):
        f = FakeFleet()
        f.ca_mounted = False
        r, _ = make(f, once=True, only="cold_array")
        self.assertEqual(r.phase_cold_array(), fr.PROBLEM)
        self.assertFalse([c for a, c in f.commands if "remote-fs" in c or "cold-array-mount" in c and "restart" in c])

    def test_parked_cold_array_is_healthy_and_clients_untouched(self):
        f = FakeFleet()
        f.ca_parked, f.ca_mounted = True, False
        f.ca_client_mounts["immich"] = 0
        r, _ = make(f, once=True, only="cold_array")
        self.assertEqual(r.phase_cold_array(), fr.OK)
        self.assertFalse([c for a, c in f.commands if "remote-fs" in c])

    def test_client_that_lost_its_mounts_gets_one_restart(self):
        f = FakeFleet()
        f.ca_client_mounts["dockerhost1"] = 0
        r, _ = make(f, once=True, only="cold_array")
        r.run()
        self.assertEqual(f.ca_client_mounts["dockerhost1"], 2)
        self.assertEqual(len([c for a, c in f.commands if "remote-fs" in c]), 1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
