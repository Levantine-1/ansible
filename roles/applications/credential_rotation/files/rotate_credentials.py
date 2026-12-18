#!/usr/bin/env python3
"""Rotate credentials that have an API but no Vault secrets engine
(Vault plan, phase 5).

Runs weekly from credential-rotation.timer on `service`. Each handler owns
one credential stored in Vault KV, rotates it when its `rotated_at` field is
older than its interval (or when named with --force), and always follows the
same order:

    create the new credential -> prove it works -> write it to Vault
    -> remove the old one

so a failure at any step leaves the old credential working. If Vault is
sealed or down, the run does nothing (rotation pauses; nothing expires).
The CredentialRotationOverdue alert fires when `rotated_at` gets older than
1.5x the interval (metrics in /var/lib/node_exporter/textfile/).

Usage:
    rotate_credentials.py                 rotate whatever is due
    rotate_credentials.py --list          show each credential's age
    rotate_credentials.py --force NAME..  rotate these now
"""
import argparse
import base64
import datetime as dt
import json
import os
import secrets
import ssl
import string
import time
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

VAULT = os.environ.get("VAULT_ADDR", "https://vault.levantine.io:8443")
TOKEN_HELPER = "/home/automation/ansible/roles/applications/hashicorp_vault/files/vault_token.py"
SSH_KEY = "/home/automation/.ssh/automation.pem"
PROXMOX_ENV = "/etc/proxmox-token.env"
METRICS = "/var/lib/node_exporter/textfile/credential_rotation.prom"
INSECURE = ssl._create_unverified_context()  # appliance self-signed certs (OPNsense)
NOW = dt.datetime.now(dt.timezone.utc)


# --- Vault -------------------------------------------------------------------
def vault_up():
    try:
        with urllib.request.urlopen(f"{VAULT}/v1/sys/health", timeout=10) as r:
            return not json.load(r).get("sealed", True)
    except Exception:
        return False


_token = None
def vtoken():
    global _token
    if not _token:
        _token = subprocess.check_output(["python3", TOKEN_HELPER, "automation", VAULT], text=True).strip()
    return _token


def kv_read(path):
    r = urllib.request.Request(f"{VAULT}/v1/kv/data/{path}", headers={"X-Vault-Token": vtoken()})
    with urllib.request.urlopen(r, timeout=15) as x:
        return json.load(x)["data"]["data"]


def kv_write(path, data):
    data = dict(data, rotated_at=NOW.isoformat(timespec="seconds"), rotated_by="credential-rotation")
    r = urllib.request.Request(f"{VAULT}/v1/kv/data/{path}", method="POST",
                               data=json.dumps({"data": data}).encode(),
                               headers={"X-Vault-Token": vtoken(), "Content-Type": "application/json"})
    urllib.request.urlopen(r, timeout=15).read()


def kv_update(path, changes, stamp="rotated_at"):
    """Change some fields of a secret, keep the others, stamp the time."""
    data = dict(kv_read(path), **changes)
    data[stamp] = NOW.isoformat(timespec="seconds")
    r = urllib.request.Request(f"{VAULT}/v1/kv/data/{path}", method="POST",
                               data=json.dumps({"data": data}).encode(),
                               headers={"X-Vault-Token": vtoken(), "Content-Type": "application/json"})
    urllib.request.urlopen(r, timeout=15).read()


def age_days(data, stamp="rotated_at"):
    ts = data.get(stamp)
    if not ts:
        return None
    return (NOW - dt.datetime.fromisoformat(ts)).total_seconds() / 86400


# --- helpers -------------------------------------------------------------------
def ssh(host, command, stdin=None):
    p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-i", SSH_KEY,
                        f"automation@{host}", command],
                       input=stdin, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{host}: exit {p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout


def new_password(n=32):
    # Letters and digits only: safe unquoted in SQL, option files and URLs.
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))


def mysql(host, user, password, sql, port=None, tcp_host=None, sudo=False):
    """Run SQL on `host` over ssh. The password and the SQL (which may hold
    a new password) travel on stdin -- never on a command line: the remote
    side reads the option file's three lines, then mysql reads the SQL."""
    opts = f"[client]\nuser={user}\npassword={password}\n"
    conn = (f" -h {tcp_host}" if tcp_host else "") + (f" -P {port}" if port else "")
    remote = ("set -e; f=$(mktemp); trap 'rm -f $f' EXIT; "
              "for i in 1 2 3; do IFS= read -r l; printf '%s\\n' \"$l\" >> $f; done; "
              f"{'sudo ' if sudo else ''}mysql --defaults-extra-file=$f -N -B{conn}")
    return ssh(host, remote, stdin=opts + sql + "\n")


def semaphore_run(template, environment):
    """Run a Semaphore template and wait for it (used to redeploy a
    consumer after its credential changed)."""
    sem = "http://127.0.0.1:13000"
    pw = kv_read("semaphore/admin")["admin_password"]
    req = urllib.request.Request(f"{sem}/api/auth/login", data=json.dumps({"auth": "admin", "password": pw}).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    cookie = urllib.request.urlopen(req, timeout=20).headers.get("Set-Cookie").split(";")[0]
    def api(method, path, body=None):
        q = urllib.request.Request(f"{sem}/api{path}", method=method,
                                   data=json.dumps(body).encode() if body is not None else None,
                                   headers={"Content-Type": "application/json", "Cookie": cookie})
        with urllib.request.urlopen(q, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    pid = next(p["id"] for p in api("GET", "/projects") if p["name"] == "Homelab Ops")
    tid = next(t["id"] for t in api("GET", f"/project/{pid}/templates") if t["name"] == template)
    task = api("POST", f"/project/{pid}/tasks", {"template_id": tid, "environment": json.dumps(environment)})["id"]
    for _ in range(90):
        status = api("GET", f"/project/{pid}/tasks/{task}")["status"]
        if status in ("success", "error", "stopped"):
            break
        time.sleep(10)
    if status != "success":
        raise RuntimeError(f"Semaphore task {task} ({template}) ended {status}")
    return task


# --- handlers --------------------------------------------------------------------
class ProxmoxToken:
    """API token of terraform@pve on one Proxmox node (privsep 0, so it has
    the user's rights). A new token gets a dated id; the old one is removed
    once the new one has answered an API call and is in Vault."""
    interval = 90

    def __init__(self, name, host, kv_path, env_file=None):
        self.name, self.host, self.kv_path, self.env_file = name, host, kv_path, env_file

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        old = self.current()
        user, old_id = old["token_id"].split("!")
        new_id = "terraform-" + NOW.strftime("%Y%m%d%H%M")
        out = ssh(self.host, f"sudo pveum user token add {user} {new_id} --privsep 0 --output-format json")
        secret = json.loads(out)["value"]
        full_id = f"{user}!{new_id}"
        # prove it
        r = urllib.request.Request(f"https://{self.host}:8006/api2/json/version",
                                   headers={"Authorization": f"PVEAPIToken={full_id}={secret}"})
        with urllib.request.urlopen(r, context=INSECURE, timeout=15) as x:
            assert json.load(x)["data"]["version"]
        kv_write(self.kv_path, {"token_id": full_id, "token_secret": secret})
        if self.env_file:
            tmp = self.env_file + ".new"
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(f"PROXMOX_VE_API_TOKEN={full_id}={secret}\n")
            os.replace(tmp, self.env_file)
        if old_id != new_id:
            ssh(self.host, f"sudo pveum user token remove {user} {old_id}")
        return f"{full_id} (old {old_id} removed)"


class OpnsenseApiKey:
    """API key of OPNsense's root user."""
    name, kv_path, interval = "opnsense-api-key", "opnsense/api", 90
    base = "https://192.168.1.1/api/"

    def current(self):
        return kv_read(self.kv_path)

    def call(self, auth, path, body=None):
        h = {"Authorization": "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()}
        if body is not None:
            h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, headers=h, method="POST" if body is not None else "GET",
                                   data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(r, context=INSECURE, timeout=20) as x:
            return json.load(x)

    def rotate(self):
        old = self.current()
        oauth = (old["api_key"], old["api_secret"])
        # addApiKey takes the user NAME (not its uuid); delApiKey the key's id.
        new = self.call(oauth, "auth/user/addApiKey/root", {})
        if "key" not in new or "secret" not in new:
            raise RuntimeError(f"addApiKey returned {new}")
        nauth = (new["key"], new["secret"])
        assert self.call(nauth, "core/firmware/info").get("product_version")
        kv_write(self.kv_path, {"api_key": nauth[0], "api_secret": nauth[1]})
        rows = self.call(nauth, "auth/user/searchApiKey").get("rows", [])
        old_ids = [k["id"] for k in rows if k.get("key") == oauth[0]]
        for kid in old_ids:
            self.call(nauth, f"auth/user/delApiKey/{kid}", {})
        return f"new key ...{nauth[0][-6:]} (removed {len(old_ids)} old)"


PXC_NODE = "pxdbc1.internal.levantine.io"
PXC_PEER = "pxdbc2.internal.levantine.io"
PROXYSQL = "proxysql.internal.levantine.io"


class PerconaRoot:
    """MySQL root on the Percona cluster (Galera replicates ALTER USER).
    Used only by Ansible (setup, health checks)."""
    name, kv_path, interval, stamp = "percona-root", "percona_cluster/pxc-cluster", 90, "rotated_at"

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        old, new = self.current()["root_password"], new_password()
        mysql(PXC_NODE, "root", old, f"ALTER USER 'root'@'%' IDENTIFIED BY '{new}'; "
                                     f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{new}';", sudo=True)
        assert mysql(PXC_PEER, "root", new, "SELECT 1;", sudo=True).strip() == "1"
        kv_update(self.kv_path, {"root_password": new}, self.stamp)
        return "root@% and root@localhost changed, login on a second node OK"


class ProxysqlField:
    """Base for the three ProxySQL-related secrets in percona_cluster/proxy_sql
    (fields admin_password, proxysql, sbuser); each has its own stamp."""
    kv_path, interval = "percona_cluster/proxy_sql", 90

    def current(self):
        return kv_read(self.kv_path)

    def admin(self, sql, pw=None):
        return mysql(PROXYSQL, "admin", pw or self.current()["admin_password"], sql, port=6032, tcp_host="127.0.0.1")


class ProxysqlAdmin(ProxysqlField):
    """ProxySQL's own admin interface (127.0.0.1:6032 on the proxysql VM)."""
    name, stamp = "proxysql-admin", "admin_password_rotated_at"

    def rotate(self):
        old, new = self.current()["admin_password"], new_password()
        creds = self.admin("SELECT variable_value FROM global_variables WHERE variable_name='admin-admin_credentials';").strip()
        parts = [f"admin:{new}" if c.split(":")[0] == "admin" else c for c in creds.split(";")]
        self.admin(f"UPDATE global_variables SET variable_value='{';'.join(parts)}' "
                   "WHERE variable_name='admin-admin_credentials'; LOAD ADMIN VARIABLES TO RUNTIME; SAVE ADMIN VARIABLES TO DISK;", old)
        assert self.admin("SELECT 1;", new).strip() == "1"
        kv_update(self.kv_path, {"admin_password": new}, self.stamp)
        return "admin credentials changed, login OK"


class ProxysqlMonitor(ProxysqlField):
    """The `proxysql` monitor user: a MySQL account ProxySQL health-checks
    the nodes with, also stored in ProxySQL's mysql-monitor_password."""
    name, stamp = "proxysql-monitor", "proxysql_rotated_at"

    def rotate(self):
        new = new_password()
        root = kv_read("percona_cluster/pxc-cluster")["root_password"]
        mysql(PXC_NODE, "root", root, f"ALTER USER 'proxysql'@'%' IDENTIFIED BY '{new}';", sudo=True)
        self.admin(f"UPDATE global_variables SET variable_value='{new}' WHERE variable_name='mysql-monitor_password'; "
                   "LOAD MYSQL VARIABLES TO RUNTIME; SAVE MYSQL VARIABLES TO DISK;")
        kv_update(self.kv_path, {"proxysql": new}, self.stamp)
        time.sleep(20)  # let the monitor reconnect with the new password
        errs = self.admin("SELECT count(*) FROM monitor.mysql_server_connect_log "
                          "WHERE connect_error IS NOT NULL AND time_start_us > (strftime('%s','now')-15)*1000000;").strip()
        assert errs == "0", f"monitor connect errors after the change: {errs}"
        return "monitor user changed in MySQL and ProxySQL, no connect errors"


class DatagatewayDbUser(ProxysqlField):
    """`sbuser`, DataGateway's database account. It lives in three places:
    the MySQL account, ProxySQL's mysql_users (frontend and backend), and
    the DataGateway pods (from Vault at deploy). So: change MySQL and
    ProxySQL, store it, then redeploy DataGateway through Semaphore. New
    connections can fail for the minute the pods take to restart."""
    name, stamp = "datagateway-db-user", "sbuser_rotated_at"

    def rotate(self):
        new = new_password()
        root = kv_read("percona_cluster/pxc-cluster")["root_password"]
        mysql(PXC_NODE, "root", root, f"ALTER USER 'sbuser'@'%' IDENTIFIED BY '{new}';", sudo=True)
        self.admin(f"UPDATE mysql_users SET password='{new}' WHERE username='sbuser'; "
                   "LOAD MYSQL USERS TO RUNTIME; SAVE MYSQL USERS TO DISK;")
        kv_update(self.kv_path, {"sbuser": new}, self.stamp)
        assert mysql(PROXYSQL, "sbuser", new, "SELECT 1;", port=6033, tcp_host="127.0.0.1").strip() == "1"
        task = semaphore_run("Deploy DataGateway", {})
        return f"sbuser changed in MySQL + ProxySQL, login through ProxySQL OK, DataGateway redeployed (Semaphore task {task})"


SEMAPHORE = "http://127.0.0.1:13000"
ZAMMAD = "http://127.0.0.1:18080"
GRAFANA = "http://127.0.0.1:3001"
ANSIBLE = ("cd /home/automation/ansible && sudo -u automation ansible-playbook -i inventories/production/production.ini "
           "--user automation --private-key /home/automation/.ssh/automation.pem ")


def http(url, body=None, headers=None, method=None):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=h, method=method or ("POST" if data is not None else "GET"))
    with urllib.request.urlopen(r, timeout=30) as x:
        raw = x.read()
        try:
            return x.status, (json.loads(raw) if raw else None), x.headers
        except ValueError:
            return x.status, raw.decode(errors="replace"), x.headers


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def run_playbook(path):
    p = subprocess.run(ANSIBLE + path + " 2>&1 | tail -3", shell=True, capture_output=True, text=True)
    if "failed=0" not in p.stdout or "unreachable=0" not in p.stdout:
        raise RuntimeError(f"{path}: {p.stdout.strip()[-300:]}")


def semaphore_session(pw):
    _, _, hdrs = http(f"{SEMAPHORE}/api/auth/login", {"auth": "admin", "password": pw})
    return {"Cookie": hdrs.get("Set-Cookie").split(";")[0]}


class SemaphoreAdmin:
    """Semaphore's admin login. Scripts read it from Vault when they run;
    people reach Semaphore through the ops dashboard's token autologin."""
    name, kv_path, interval = "semaphore-admin", "semaphore/admin", 90
    stamp = "admin_password_rotated_at"

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        old, new = self.current()["admin_password"], new_password()
        sess = semaphore_session(old)
        uid = http(f"{SEMAPHORE}/api/user", headers=sess)[1]["id"]
        http(f"{SEMAPHORE}/api/users/{uid}/password", {"password": new, "current_password": old}, sess)
        semaphore_session(new)  # proves it
        kv_update(self.kv_path, {"admin_password": new}, self.stamp)
        return "admin password changed, login OK"


class SemaphoreCiToken:
    """The Semaphore API token GitHub Actions uses (read from Vault on each
    run via OIDC, so nothing to redeploy)."""
    name, kv_path, interval = "semaphore-ci-token", "semaphore/ci_api_token", 90

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        old = self.current()["token"]
        sess = semaphore_session(kv_read("semaphore/admin")["admin_password"])
        tok = http(f"{SEMAPHORE}/api/user/tokens", {}, sess)[1]["id"]
        assert http(f"{SEMAPHORE}/api/projects", headers={"Authorization": f"Bearer {tok}"})[0] == 200
        kv_update(self.kv_path, {"token": tok, "purpose": "GitHub Actions -> Semaphore deploys (read via Vault OIDC)"})
        try:
            http(f"{SEMAPHORE}/api/user/tokens/{old}", headers=sess, method="DELETE")
            gone = "old token deleted"
        except urllib.error.HTTPError as e:
            gone = f"old token NOT deleted ({e.code}: owned by another user?)"
        return f"new token stored; {gone}"


class GrafanaAdmin:
    """Grafana's admin login (monitoring stack on service)."""
    name, kv_path, interval = "grafana-admin", "monitoring/admin", 90

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        new = new_password()
        p = subprocess.run(["docker", "exec", "-i", "grafana", "grafana", "cli", "admin", "reset-admin-password",
                            "--password-from-stdin"], input=new + "\n", capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-200:])
        assert http(f"{GRAFANA}/api/user", headers=basic("admin", new))[0] == 200
        kv_update(self.kv_path, {"grafana_admin_password": new})
        return "admin password reset, API login OK"


class ZammadAdmin:
    """Zammad's automation admin account (password; its API token is
    separate, below). People log in through the dashboard's SSO."""
    name, kv_path, interval = "zammad-admin", "zammad/admin", 90
    stamp = "admin_password_rotated_at"

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        cur, new = self.current(), new_password()
        # Not the API: tokens may not change passwords, and password_change
        # saves the password and THEN fails (500) sending the notification
        # mail -- leaving a password nobody knows. Rails runner inside the
        # container, password on stdin, is exact and silent.
        ruby = "pw = STDIN.read.strip; u = User.find_by(email: ARGV[0]); u.password = pw; u.save!; puts 'ok'"
        p = subprocess.run(["docker", "exec", "-i", "zammad-zammad-railsserver-1", "bundle", "exec", "rails", "r",
                            ruby, cur["admin_email"]], input=new + "\n", capture_output=True, text=True)
        if not p.stdout.strip().endswith("ok"):
            raise RuntimeError("rails runner: " + (p.stderr or p.stdout).strip()[-200:])
        assert http(f"{ZAMMAD}/api/v1/users/me", headers=basic(cur["admin_email"], new))[0] == 200
        kv_update(self.kv_path, {"admin_password": new}, self.stamp)
        return "admin password changed, login OK"


class ZammadApiToken:
    """Zammad API token of the admin account, used by the alert relay
    (monitoring) and the incident agent -- both get it at deploy time, so
    both are redeployed before the old token is deleted."""
    name, kv_path, interval = "zammad-api-token", "zammad/admin", 90
    stamp = "api_token_rotated_at"

    def current(self):
        return kv_read(self.kv_path)

    def rotate(self):
        cur = self.current()
        # Zammad only lets a password login (not a token) manage tokens.
        oldh = basic(cur["admin_email"], cur["admin_password"])
        tokens = http(f"{ZAMMAD}/api/v1/user_access_token", headers=oldh)[1]
        tokens = tokens.get("tokens", tokens) if isinstance(tokens, dict) else tokens
        perms = sorted({p for t in tokens for p in (t.get("preferences") or {}).get("permission", [])}) or ["admin", "ticket.agent"]
        name = "automation-" + NOW.strftime("%Y%m%d")
        created = http(f"{ZAMMAD}/api/v1/user_access_token", {"name": name, "permission": perms}, oldh)[1]
        newtok = created["token"]
        newh = {"Authorization": f"Token token={newtok}"}
        assert http(f"{ZAMMAD}/api/v1/users/me", headers=newh)[0] == 200
        kv_update(self.kv_path, {"api_token": newtok}, self.stamp)
        run_playbook("roles/applications/monitoring/install.yml")
        run_playbook("roles/applications/incident-agent/install.yml")
        removed = 0
        for t in tokens:
            if t.get("name") != name and t.get("id") != created.get("id"):
                http(f"{ZAMMAD}/api/v1/user_access_token/{t['id']}", headers=oldh, method="DELETE")
                removed += 1
        return f"token {name} ({len(perms)} permissions), relay + incident agent redeployed, {removed} old token(s) deleted"


HANDLERS = [
    ProxmoxToken("proxmox-token-3800xt", "10.69.69.40", "proxmox/api_token", env_file=PROXMOX_ENV),
    ProxmoxToken("proxmox-token-fx8200", "10.69.69.41", "proxmox/host2/api_token"),
    OpnsenseApiKey(),
    PerconaRoot(),
    ProxysqlAdmin(),
    ProxysqlMonitor(),
    DatagatewayDbUser(),
    SemaphoreAdmin(),
    SemaphoreCiToken(),
    GrafanaAdmin(),
    ZammadAdmin(),
    ZammadApiToken(),
]


def write_metrics(ages):
    lines = ["# HELP credential_rotation_age_days Days since each credential was last rotated.",
             "# TYPE credential_rotation_age_days gauge",
             "# HELP credential_rotation_interval_days Intended rotation interval.",
             "# TYPE credential_rotation_interval_days gauge"]
    for h in HANDLERS:
        a = ages.get(h.name)
        if a is not None:
            lines.append(f'credential_rotation_age_days{{credential="{h.name}"}} {a:.2f}')
        lines.append(f'credential_rotation_interval_days{{credential="{h.name}"}} {h.interval}')
    os.makedirs(os.path.dirname(METRICS), exist_ok=True)
    tmp = METRICS + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, METRICS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--force", nargs="*", default=[])
    args = ap.parse_args()

    if not vault_up():
        print("Vault is sealed or unreachable: rotation paused, nothing changed.")
        return 0

    failed, ages = 0, {}
    for h in HANDLERS:
        try:
            age = age_days(h.current(), getattr(h, "stamp", "rotated_at"))
        except Exception as e:
            print(f"{h.name}: cannot read current credential: {e}")
            failed += 1
            continue
        ages[h.name] = age
        due = age is None or age >= h.interval
        if args.list:
            print(f"{h.name:24} age {'never' if age is None else f'{age:.1f}d'} / {h.interval}d{'  DUE' if due else ''}")
            continue
        if h.name in args.force or (due and not args.force):
            try:
                print(f"{h.name}: rotated -> {h.rotate()}")
                ages[h.name] = 0.0
            except Exception as e:
                print(f"{h.name}: ROTATION FAILED: {e!r} -- check whether it failed before or after the change took effect (rotated_at is only written once the new value is in Vault)")
                failed += 1
    write_metrics(ages)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
