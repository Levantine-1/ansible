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

Answers to /check, as auth_request expects them:
  200  allowed; X-authentik-* headers passed back for auth_request_set
  401  not signed in; nginx sends the browser to sign in
  403  signed in but not allowed
  502  the outpost didn't answer: nothing is let through
"""
import http.client
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUTPOST_HOST = os.environ.get("AK_OUTPOST_HOST", "dockerhost2.internal.levantine.io")
OUTPOST_PORT = int(os.environ.get("AK_OUTPOST_PORT", "9000"))
LISTEN_PORT = int(os.environ.get("AK_GATE_PORT", "5058"))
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


def main():
    ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), Gate).serve_forever()


if __name__ == "__main__":
    main()
