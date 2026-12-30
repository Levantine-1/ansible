"""Checks for ak_gate.py: the path rules, and the whole request path against a
fake outpost.

    python roles/applications/ops_dashboard/tests/test_ak_gate.py
"""

import http.client
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "files"))

FAILS = []


def check(name, got, want):
    ok = got == want
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {got!r}" + ("" if ok else f" (want {want!r})"))
    if not ok:
        FAILS.append(name)


# --- a fake outpost: the cookie says who you are ------------------------------
USERS = {"admin": "admins", "fam": "family", "both": "household|admins"}


class Outpost(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        who = (self.headers.get("Cookie") or "").removeprefix("u=")
        if self.path != "/outpost.goauthentik.io/auth/nginx" or who not in USERS:
            self.send_response(401)
            self.send_header("Set-Cookie", "authentik_proxy_x=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-authentik-username", who)
        self.send_header("X-authentik-groups", USERS[who])
        self.send_header("X-Unrelated", "drop-me")
        self.send_header("Content-Length", "0")
        self.end_headers()


outpost = ThreadingHTTPServer(("127.0.0.1", 0), Outpost)
threading.Thread(target=outpost.serve_forever, daemon=True).start()
os.environ.update(AK_OUTPOST_HOST="127.0.0.1", AK_OUTPOST_PORT=str(outpost.server_port))

import ak_gate as g  # noqa: E402

# --- pure rules ----------------------------------------------------------------
check("home page is open", g.needs_admin("https://service.levantine.io/"), False)
check("whoami is open", g.needs_admin("https://service.levantine.io/__whoami"), False)
check("query string ignored", g.needs_admin("https://service.levantine.io/?x=/grafana/"), False)
check("grafana needs admin", g.needs_admin("https://service.levantine.io/grafana/d/x"), True)
check("opnsense php needs admin", g.needs_admin("https://service.levantine.io/index.php"), True)
check("unknown path needs admin", g.needs_admin("https://service.levantine.io/anything"), True)
check("missing URL needs admin", g.needs_admin(None), True)
check("group match is exact", g.in_group("notadmins|family", "admins"), False)
check("group in list", g.in_group("household|admins", "admins"), True)
check("outpost down is 502", g.decide(599, "", "https://s/"), 502)
check("outpost 500 is 502", g.decide(500, "admins", "https://s/"), 502)

# --- through the server --------------------------------------------------------
gate = ThreadingHTTPServer(("127.0.0.1", 0), g.Gate)
threading.Thread(target=gate.serve_forever, daemon=True).start()


def ask(cookie, path):
    c = http.client.HTTPConnection("127.0.0.1", gate.server_port, timeout=5)
    h = {"X-Original-URL": "https://service.levantine.io" + path}
    if cookie:
        h["Cookie"] = "u=" + cookie
    c.request("GET", "/check", headers=h)
    r = c.getresponse()
    r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}


s, h = ask(None, "/")
check("anonymous -> 401", s, 401)
check("401 passes Set-Cookie", h.get("set-cookie"), "authentik_proxy_x=1")
check("anonymous gets no identity", "x-authentik-username" in h, False)
s, h = ask("fam", "/")
check("family on home page -> 200", s, 200)
check("family identity passed", (h.get("x-authentik-username"), h.get("x-authentik-groups")), ("fam", "family"))
check("unrelated header dropped", "x-unrelated" in h, False)
check("family on grafana -> 403", ask("fam", "/grafana/")[0], 403)
check("family on prometheus -> 403", ask("fam", "/prometheus/api/v1/query")[0], 403)
check("admin on grafana -> 200", ask("admin", "/grafana/")[0], 200)
check("household+admins on vault -> 200", ask("both", "/vault/")[0], 200)

c = http.client.HTTPConnection("127.0.0.1", gate.server_port, timeout=5)
c.request("GET", "/whoami", headers={"X-AK-User": "kevin@x", "X-AK-Name": 'K "Q"', "X-AK-Groups": "admins|family"})
import json  # noqa: E402
check("whoami JSON", json.loads(c.getresponse().read()), {"user": "kevin@x", "name": 'K "Q"', "groups": ["admins", "family"]})

# --- /opnsense-login against a fake OPNsense login form ------------------------
class FakeOpnsense(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b'<form><input type="hidden" name="RndName123" value="tok456" autocomplete="new-password"><input name="usernamefld"></form>'
        self.send_response(200)
        self.send_header("Set-Cookie", "PHPSESSID=before; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        import urllib.parse
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        ok = (form.get("usernamefld") == ["sso-proxy"] and form.get("passwordfld") == ["right"]
              and form.get("RndName123") == ["tok456"] and "PHPSESSID=before" in (self.headers.get("Cookie") or ""))
        if ok:
            self.send_response(302)
            self.send_header("Set-Cookie", "PHPSESSID=signedin; path=/")
            self.send_header("Location", "/ui/core/dashboard")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            body = b'<input name="usernamefld">wrong'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


opn = ThreadingHTTPServer(("127.0.0.1", 0), FakeOpnsense)
threading.Thread(target=opn.serve_forever, daemon=True).start()
g.OPNSENSE_URL = f"http://127.0.0.1:{opn.server_port}"


def opn_login(groups):
    c = http.client.HTTPConnection("127.0.0.1", gate.server_port, timeout=10)
    h = {"X-AK-User": "kevin@x", "X-AK-Groups": groups} if groups is not None else {}
    c.request("GET", "/opnsense-login", headers=h)
    r = c.getresponse()
    r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}


os.environ["OPNSENSE_SSO_PASSWORD"] = "right"
st, h = opn_login("household|admins")
check("opnsense: admin -> 302", st, 302)
check("opnsense: lands on dashboard", h.get("location"), "/ui/core/dashboard")
check("opnsense: hands over the signed-in session", (h.get("set-cookie") or "").split(";")[0], "PHPSESSID=signedin")
check("opnsense: cookie for the whole site", "Path=/;" in (h.get("set-cookie") or ""), True)
check("opnsense: family refused", opn_login("family")[0], 403)
check("opnsense: no gate headers refused", opn_login(None)[0], 403)
os.environ["OPNSENSE_SSO_PASSWORD"] = "wrong"
st, h = opn_login("admins")
check("opnsense: bad password -> 502", st, 502)
check("opnsense: no cookie on failure", "set-cookie" in h, False)
os.environ["OPNSENSE_SSO_PASSWORD"] = ""
check("opnsense: no password configured -> 502", opn_login("admins")[0], 502)

# --- /router-login against a fake LuCI -------------------------------------------
class FakeLuci(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        import urllib.parse
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if form.get("luci_username") == ["root"] and form.get("luci_password") == ["r00t"]:
            self.send_response(302)
            self.send_header("Set-Cookie", "sysauth_http=abc123; path=/cgi-bin/luci/; SameSite=strict; HttpOnly")
            self.send_header("Location", "/cgi-bin/luci/")
        else:
            self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()


luci = ThreadingHTTPServer(("127.0.0.1", 0), FakeLuci)
threading.Thread(target=luci.serve_forever, daemon=True).start()
g.ROUTER_URL = f"http://127.0.0.1:{luci.server_port}"


def router_login(groups):
    c = http.client.HTTPConnection("127.0.0.1", gate.server_port, timeout=10)
    c.request("GET", "/router-login", headers={"X-AK-User": "kevin@x", "X-AK-Groups": groups})
    r = c.getresponse()
    r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}


os.environ["ROUTER_PASSWORD"] = "r00t"
st, h = router_login("admins")
check("router: admin -> 302 to LuCI", (st, h.get("location")), (302, "/cgi-bin/luci/"))
check("router: hands over the session", (h.get("set-cookie") or "").split(";")[0], "sysauth_http=abc123")
check("router: cookie scoped to LuCI", "Path=/cgi-bin/luci/;" in (h.get("set-cookie") or ""), True)
check("router: guests refused", router_login("guests")[0], 403)
os.environ["ROUTER_PASSWORD"] = "nope"
check("router: bad password -> 502", router_login("admins")[0], 502)

g.OUTPOST_PORT = 1  # nothing listens there
check("outpost unreachable -> 502", ask("admin", "/grafana/")[0], 502)

print("ALL PASS" if not FAILS else f"{len(FAILS)} FAILED: {FAILS}")
sys.exit(1 if FAILS else 0)
