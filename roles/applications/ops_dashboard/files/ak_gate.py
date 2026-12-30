#!/usr/bin/env python3
"""ak-gate: who may open which path on service.levantine.io.

nginx's auth_request sends every request's headers here (GET /check). This
asks Authentik's embedded outpost whether the visitor is signed in, then
checks the path:

  - the home page itself and /__whoami: anyone the outpost lets in (the
    application's group bindings: admins, household, family, guests);
  - everything else (Grafana, Prometheus, Alertmanager, chat, incidents,
    timelapse, OPNsense, the Vault UI): the `admins` group only.

Default-deny: a path not listed as open to everyone needs admins.

Why a helper and not nginx alone: nginx runs `if` (rewrite phase) before
auth_request (access phase), so it can't test the groups the outpost
returns. Here the order is natural.

Also GET /whoami: the signed-in person as JSON, for the page's tiles.

And GET /opnsense-login (nginx: /__opnsense_login, admins only through the
gate): OPNsense Community Edition has no SSO, so this signs in to OPNsense
as the `sso-proxy` account (roles/applications/opnsense/sso_proxy_user.yml;
password from OPNSENSE_SSO_PASSWORD) and hands the browser that session
cookie, then sends it to OPNsense's dashboard through service's proxy. OPNsense
sees every request from service's address either way, so the session holds.

Answers to /check, as auth_request expects them:
  200  allowed; X-authentik-* headers passed back for auth_request_set
  401  not signed in; nginx sends the browser to sign in
  403  signed in but not allowed
  502  the outpost didn't answer: nothing is let through
"""
import http.client
import json
import os
import re
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUTPOST_HOST = os.environ.get("AK_OUTPOST_HOST", "dockerhost2.internal.levantine.io")
OUTPOST_PORT = int(os.environ.get("AK_OUTPOST_PORT", "9000"))
LISTEN_PORT = int(os.environ.get("AK_GATE_PORT", "5058"))
OPNSENSE_URL = os.environ.get("OPNSENSE_URL", "https://192.168.1.1")
OPNSENSE_USER = os.environ.get("OPNSENSE_SSO_USER", "sso-proxy")
OPNSENSE_LANDING = "/ui/core/dashboard"
ADMIN_GROUP = "admins"

# Exact paths open to every signed-in, approved person.
OPEN_PATHS = {"/", "/index.html", "/__whoami", "/favicon.ico"}

# Request headers forwarded to the outpost, and response headers passed back.
FORWARD_REQUEST = ("Cookie", "X-Original-URL", "X-Original-Method", "X-Forwarded-For",
                   "X-Forwarded-Proto", "Host", "User-Agent")
PASS_BACK = ("X-authentik-username", "X-authentik-groups", "X-authentik-email",
             "X-authentik-name", "X-authentik-uid")


def needs_admin(original_url):
    if not original_url:  # nginx always sends it; anything else is denied
        return True
    path = urllib.parse.urlsplit(original_url).path or "/"
    return path not in OPEN_PATHS


def in_group(groups_header, group):
    return group in [g.strip() for g in (groups_header or "").split("|")]


def decide(status, groups_header, original_url):
    """The gate's answer for an outpost status and the requested URL."""
    if status != 200:
        return 401 if status == 401 else 502
    if needs_admin(original_url) and not in_group(groups_header, ADMIN_GROUP):
        return 403
    return 200


class Gate(BaseHTTPRequestHandler):
    server_version = "ak-gate"

    def log_message(self, fmt, *args):  # nginx already logs every request
        pass

    def do_GET(self):
        if self.path == "/whoami":
            return self.whoami()
        if self.path == "/opnsense-login":
            return self.opnsense_login()
        headers = {h: self.headers[h] for h in FORWARD_REQUEST if self.headers.get(h)}
        try:
            conn = http.client.HTTPConnection(OUTPOST_HOST, OUTPOST_PORT, timeout=5)
            conn.request("GET", "/outpost.goauthentik.io/auth/nginx", headers=headers)
            resp = conn.getresponse()
            resp.read()
            status = resp.status
            out_headers = resp.getheaders()
            conn.close()
        except OSError as exc:
            print(f"outpost unreachable: {exc}", file=sys.stderr, flush=True)
            status, out_headers = 599, []

        groups = next((v for k, v in out_headers if k.lower() == "x-authentik-groups"), "")
        answer = decide(status, groups, self.headers.get("X-Original-URL"))
        self.send_response(answer)
        for k, v in out_headers:
            if k.lower() == "set-cookie" or (answer == 200 and k.lower() in
                                             {p.lower() for p in PASS_BACK}):
                self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def whoami(self):
        """GET /__whoami, proxied by nginx after the gate let the request
        through; nginx fills X-AK-* from the gate's answer."""
        body = json.dumps({
            "user": self.headers.get("X-AK-User", ""),
            "name": self.headers.get("X-AK-Name", ""),
            "groups": [g for g in self.headers.get("X-AK-Groups", "").split("|") if g],
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def opnsense_login(self):
        """GET /__opnsense_login: sign in to OPNsense for an admin the gate let
        through, and hand over the session."""
        # nginx fills these from the gate's answer; the gate already required
        # admins for this path. Checked again so a direct call gets nothing.
        if not in_group(self.headers.get("X-AK-Groups", ""), ADMIN_GROUP):
            return self.page(403, "Only admins can open OPNsense this way.")
        try:
            cookie = opnsense_session(OPNSENSE_URL, OPNSENSE_USER,
                                      os.environ.get("OPNSENSE_SSO_PASSWORD", ""))
        except Exception as exc:  # noqa: BLE001 -- any failure: say so, fall back
            print(f"opnsense sign-in failed: {exc}", file=sys.stderr, flush=True)
            return self.page(502, "Couldn't sign in to OPNsense for you. "
                             '<a href="/opnsense/">Open its own login page</a> instead.')
        print(f"opnsense session for {self.headers.get('X-AK-User', '?')}", flush=True)
        self.send_response(302)
        self.send_header("Location", OPNSENSE_LANDING)
        self.send_header("Set-Cookie", f"PHPSESSID={cookie}; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def page(self, status, html):
        body = f"<html><body style='font-family:sans-serif;padding:2em'>{html}</body></html>".encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def opnsense_session(base, username, password):
    """Sign in to OPNsense's web UI the way its login form does; return the
    PHPSESSID of the signed-in session. Raises if the sign-in didn't work."""
    import requests  # only this endpoint needs it
    import urllib3
    urllib3.disable_warnings()
    if not password:
        raise RuntimeError("no OPNSENSE_SSO_PASSWORD")
    s = requests.Session()
    s.verify = False
    page = s.get(base + "/", timeout=10)
    # The CSRF field's name is random per request (see opnsense/files/
    # add_dns_host_override.py, the same login).
    m = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)" autocomplete="new-password"', page.text)
    if not m:
        raise RuntimeError("no login form on OPNsense's page")
    r = s.post(base + "/", data={"usernamefld": username, "passwordfld": password,
                                 m.group(1): m.group(2), "login": "1"},
               timeout=10, allow_redirects=False)
    if r.status_code != 302 or "usernamefld" in r.text:
        raise RuntimeError(f"OPNsense refused the sign-in (HTTP {r.status_code})")
    cookie = s.cookies.get("PHPSESSID")
    if not cookie:
        raise RuntimeError("OPNsense set no session cookie")
    return cookie


def main():
    ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), Gate).serve_forever()


if __name__ == "__main__":
    main()
