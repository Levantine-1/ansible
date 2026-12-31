#!/usr/bin/env python3
"""ak-onboard: the "Invite people" page (service.levantine.io/__invite).

Admins only (ak-gate lets only admins past every path but the home page,
and this checks the groups header again). What it does, all through
Authentik's API with the bootstrap token:

  Requests      people who asked at auth.levantine.io/request wait in
                `pending`, inactive. Approve: active, into `family`, and the
                welcome email (the setup flow: passkey / password / email
                link). Deny: deleted.
  Invite email  name + email + group: the account is made and the welcome
                email sent (how Nhi was invited).
  Invite code   a short single-use code (K7M-2QX) for auth.levantine.io/code,
                valid N days; an Authentik Invitation named after the code.
  Guest code    a short code for auth.levantine.io/code, valid N hours,
                shareable, or optionally locked to the first public IP that
                uses it (20-flows.yaml, levantine-guest-code-valid): a
                `guests` user guest-<id> with the code's sha256 and expiry.
                View-only Immich.

`ak_onboard.py --cleanup` (ak-onboard-cleanup.timer, every 5 minutes):
writes who is in `admins` (metric authentik_admin_member) and deletes
expired guests -- their Authentik user (ends the sign-in) and their
Immich account (ends Immich's session) -- and requests older than 30 days.

Env: AK_URL, AK_TOKEN, IMMICH_URL, IMMICH_API_KEY, AK_ONBOARD_PORT.
"""
import hashlib
import html
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

AK_URL = os.environ.get("AK_URL", "https://auth.levantine.io").rstrip("/")
AK_TOKEN = os.environ.get("AK_TOKEN", "")
IMMICH_URL = os.environ.get("IMMICH_URL", "http://immich.internal.levantine.io:2283").rstrip("/")
IMMICH_KEY = os.environ.get("IMMICH_API_KEY", "")
PORT = int(os.environ.get("AK_ONBOARD_PORT", "5059"))
ORIGIN = "https://service.levantine.io"
BASE = "/__invite"
TZ = ZoneInfo("America/Los_Angeles")
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"   # no 0/O, 1/I
GUEST_DOMAIN = "guest.levantine.io"
GROUP_CHOICES = ("family", "household", "admins")
REQUEST_MAX_AGE = timedelta(days=30)
RESULTS = {}   # one-shot messages shown after a POST (id -> (time, html))


# --------------------------------------------------------------- helpers ---
def api(method, path, body=None, base=None, key=None):
    """Authentik (default) or Immich API call; returns parsed JSON or None."""
    if base is None:
        url, headers = f"{AK_URL}/api/v3/{path}", {"Authorization": f"Bearer {AK_TOKEN}"}
    else:
        url, headers = f"{base}/api/{path}", {"x-api-key": key}
    headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    req = urllib.request.Request(url, method=method, headers=headers,
                                 data=None if body is None else json.dumps(body).encode())
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def all_pages(path):
    out, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        d = api("GET", f"{path}{sep}page={page}&page_size=100")
        out += d["results"]
        if not d.get("pagination", {}).get("next"):
            return out
        page += 1


def group_pk(name):
    return api("GET", f"core/groups/?name={urllib.parse.quote(name)}")["results"][0]["pk"]


def email_stage_pk(name):
    return api("GET", f"stages/email/?name={urllib.parse.quote(name)}")["results"][0]["pk"]


def flow_pk(slug):
    return api("GET", f"flows/instances/?slug={slug}")["results"][0]["pk"]


def new_code():
    raw = "".join(secrets.choice(ALPHABET) for _ in range(6))
    return raw, f"{raw[:3]}-{raw[3:]}"


def code_link(shown):
    return f"{AK_URL}/code?c={shown}"


def code_hash(code):
    norm = "".join(c for c in code.lower() if c.isalnum())
    return hashlib.sha256(norm.encode()).hexdigest()


def when(iso):
    if not iso:
        return "-"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return html.escape(iso)
    return dt.astimezone(TZ).strftime("%b %d, %I:%M %p").replace(" 0", " ")


def send_welcome(user_pk):
    api("POST", f"core/users/{user_pk}/recovery_email/",
        {"email_stage": email_stage_pk("levantine-welcome-email"), "token_duration": "days=7"})


def immich_delete(email):
    """Delete the Immich account with this email (guests); True if one went."""
    if not IMMICH_KEY:
        return False
    for u in api("GET", "admin/users", base=IMMICH_URL, key=IMMICH_KEY):
        if u["email"].lower() == email.lower():
            api("DELETE", f"admin/users/{u['id']}", {"force": True}, base=IMMICH_URL, key=IMMICH_KEY)
            return True
    return False


def delete_guest(user):
    api("DELETE", f"core/users/{user['pk']}/")
    try:
        immich_delete(user["email"])
    except Exception as e:  # the cleanup timer tries again later
        print(f"immich cleanup of {user['email']} failed: {e}", flush=True)


# --------------------------------------------------------------- actions ---
def act_approve(f):
    pk = int(f["pk"])
    api("PATCH", f"core/users/{pk}/", {"is_active": True, "groups": [group_pk("family")]})
    send_welcome(pk)
    u = api("GET", f"core/users/{pk}/")
    return f"Approved <b>{html.escape(u['name'])}</b>; the welcome email is on its way to {html.escape(u['email'])}."


def act_deny(f):
    pk = int(f["pk"])
    u = api("GET", f"core/users/{pk}/")
    api("DELETE", f"core/users/{pk}/")
    return f"Request from {html.escape(u['email'])} deleted."


def act_resend(f):
    pk = int(f["pk"])
    send_welcome(pk)
    return "Welcome email sent again."


def act_invite_email(f):
    name, email = f.get("name", "").strip(), f.get("email", "").strip().lower()
    group = f.get("group", "family")
    if not name or "@" not in email or group not in GROUP_CHOICES:
        return "Need a name, an email and a group."
    if api("GET", f"core/users/?email={urllib.parse.quote(email)}")["results"]:
        return f"{html.escape(email)} already has an account (or a request): use Resend or Approve below."
    u = api("POST", "core/users/", {"username": email, "name": name, "email": email, "is_active": True,
                                     "path": "users/levantine", "groups": [group_pk(group)]})
    send_welcome(u["pk"])
    return f"Invited <b>{html.escape(name)}</b> ({group}); the welcome email is on its way to {html.escape(email)}."


def act_invite_code(f):
    group = f.get("group", "family")
    days = max(1, min(30, int(f.get("days", "7") or 7)))
    if group not in GROUP_CHOICES:
        return "Unknown group."
    raw, shown = new_code()
    expires = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    api("POST", "stages/invitation/invitations/", {
        "name": raw.lower(), "expires": expires, "single_use": True,
        "flow": flow_pk("levantine-enrollment"),
        "fixed_data": {"attributes.invite_group": group}})
    return (f"Invite code <span class=code>{shown}</span> ({group}, {days} day{'s' if days != 1 else ''}, one person). "
            f"Send them the link <b>{code_link(shown)}</b>, or the code to type in at <b>{AK_URL}/code</b>.")


def act_guest_code(f):
    hours = max(1, min(24 * 7, int(f.get("hours", "24") or 24)))
    label = f.get("label", "").strip()[:60] or "Guest"
    lock = f.get("lock") == "1"
    raw, shown = new_code()
    gid = secrets.token_hex(3)
    expires = datetime.now(timezone.utc) + timedelta(hours=hours)
    api("POST", "core/users/", {
        "username": f"guest-{gid}", "name": f"Guest: {label}", "email": f"guest-{gid}@{GUEST_DOMAIN}",
        "is_active": True, "path": "users/guests", "groups": [group_pk("guests")],
        "attributes": {"guest_code_hash": code_hash(raw), "guest_code": shown,
                       "guest_expires": expires.isoformat(), "guest_label": label, "guest_lock": lock}})
    where = "on the first network that uses it" if lock else "for anyone they share it with"
    return (f"Guest code <span class=code>{shown}</span> for {html.escape(label)}: works until "
            f"{when(expires.isoformat())}, {where}. Send them the link "
            f"<b>{code_link(shown)}</b>, or the code to type in at <b>{AK_URL}/code</b>.")


def act_revoke_guest(f):
    u = api("GET", f"core/users/{int(f['pk'])}/")
    if not u["username"].startswith("guest-"):
        return "Not a guest."
    delete_guest(u)
    return "Guest code revoked; their sign-in and Immich access are gone."


def act_revoke_code(f):
    api("DELETE", f"stages/invitation/invitations/{f['pk']}/")
    return "Invite code revoked."


ACTIONS = {"approve": act_approve, "deny": act_deny, "resend": act_resend,
           "invite-email": act_invite_email, "invite-code": act_invite_code,
           "guest-code": act_guest_code, "revoke-guest": act_revoke_guest,
           "revoke-code": act_revoke_code}


# ------------------------------------------------------------------ page ---
CSS = """
body{font:15px/1.45 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}
main{max-width:880px;margin:0 auto;padding:1.2rem}
h1{font-size:1.4rem;margin:.2rem 0 1rem} h2{font-size:1.05rem;margin:1.6rem 0 .5rem;color:#9ecbff}
a{color:#9ecbff} .muted{color:#9aa0a6;font-size:.85rem}
.card{background:#171a21;border:1px solid #262b36;border-radius:10px;padding:.8rem 1rem;margin:.5rem 0}
table{width:100%;border-collapse:collapse} td,th{text-align:left;padding:.35rem .4rem;border-bottom:1px solid #262b36;vertical-align:top}
th{color:#9aa0a6;font-weight:500;font-size:.85rem}
input,select{background:#0f1115;color:#e6e6e6;border:1px solid #333a48;border-radius:6px;padding:.35rem .5rem;font:inherit}
button{background:#2b5fd9;color:#fff;border:0;border-radius:6px;padding:.38rem .8rem;font:inherit;cursor:pointer}
button.ghost{background:#2a2f3a} button.bad{background:#8a2b2b}
form.inline{display:inline} .row{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.result{background:#14321f;border:1px solid #2c6e43;border-radius:10px;padding:.7rem 1rem}
.code{font:600 1.25rem ui-monospace,Menlo,Consolas,monospace;letter-spacing:.08em;background:#0f1115;padding:.1rem .45rem;border-radius:6px}
"""


def button(action, pk, label, cls="", confirm=None):
    onsubmit = f" onsubmit=\"return confirm('{html.escape(confirm)}')\"" if confirm else ""
    return (f"<form class=inline method=post action='{BASE}/{action}'{onsubmit}>"
            f"<input type=hidden name=pk value='{html.escape(str(pk))}'>"
            f"<button class='{cls}'>{label}</button></form>")


def page(result_html=""):
    pending = all_pages("core/users/?groups_by_name=pending")
    guests = all_pages("core/users/?groups_by_name=guests")
    people = [u for u in all_pages("core/users/?is_active=true&path_startswith=users%2Flevantine")
              if not u["attributes"].get("signin_method") and not u.get("last_login")]
    codes = [i for i in all_pages("stages/invitation/invitations/")
             if len(i.get("name", "")) == 6]
    out = [f"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
           f"<title>Invite people</title><style>{CSS}</style></head><body><main>",
           "<h1>Invite people</h1>",
           "<p class=muted>New people get Photos only (the Public album and their own library). "
           "Camera access: add them to a <code>cam-*</code> group in "
           "<a href='https://auth.levantine.io/if/admin/#/identity/users'>Authentik admin</a>.</p>"]
    if result_html:
        out.append(f"<div class=result>{result_html}</div>")

    out.append(f"<h2>Requests ({len(pending)})</h2>")
    if pending:
        out.append("<div class=card><table><tr><th>Who</th><th>Note</th><th>Asked</th><th></th></tr>")
        for u in pending:
            verified = "" if u["attributes"].get("request_verified") else " <span class=muted>(email not confirmed yet)</span>"
            out.append(f"<tr><td><b>{html.escape(u['name'])}</b><br><span class=muted>{html.escape(u['email'])}</span>{verified}</td>"
                       f"<td>{html.escape(u['attributes'].get('request_note', ''))}</td><td>{when(u.get('date_joined'))}</td>"
                       f"<td>{button('approve', u['pk'], 'Approve')} {button('deny', u['pk'], 'Deny', 'bad', 'Delete this request?')}</td></tr>")
        out.append("</table></div>")
    else:
        out.append("<p class=muted>No one is waiting. People ask at <b>auth.levantine.io/request</b>.</p>")

    groups = "".join(f"<option>{g}</option>" for g in GROUP_CHOICES)
    out.append("<h2>Invite by email</h2><div class=card>"
               f"<form method=post action='{BASE}/invite-email' class=row>"
               "<input name=name placeholder='Name' required> <input name=email type=email placeholder='Email' required> "
               f"<select name=group>{groups}</select> <button>Send invite</button></form>"
               "<p class=muted>They get an email with a link to set up their sign-in (valid 7 days).</p></div>")

    out.append("<h2>Invite code</h2><div class=card>"
               f"<form method=post action='{BASE}/invite-code' class=row>"
               f"<select name=group>{groups}</select> valid for <input name=days type=number min=1 max=30 value=7 style='width:4.5em'> days "
               "<button>Make a code</button></form>"
               "<p class=muted>One person, once. They type it at <b>auth.levantine.io/code</b>.</p>")
    if codes:
        out.append("<table><tr><th>Code</th><th>Group</th><th>Expires</th><th></th></tr>")
        for i in codes:
            n = i["name"].upper()
            out.append(f"<tr><td><span class=code>{n[:3]}-{n[3:]}</span><br><span class=muted>{code_link(n[:3] + '-' + n[3:])}</span></td>"
                       f"<td>{html.escape(str((i.get('fixed_data') or {}).get('attributes.invite_group', 'family')))}</td>"
                       f"<td>{when(i.get('expires'))}</td><td>{button('revoke-code', i['pk'], 'Revoke', 'ghost')}</td></tr>")
        out.append("</table>")
    out.append("</div>")

    hours = "".join(f"<option value={h}{' selected' if h == 24 else ''}>{t}</option>"
                    for h, t in ((1, "1 hour"), (6, "6 hours"), (24, "24 hours"), (72, "3 days"), (168, "7 days")))
    out.append("<h2>Guest code</h2><div class=card>"
               f"<form method=post action='{BASE}/guest-code' class=row>"
               f"<input name=label placeholder='For (e.g. Aunt May)'> <select name=hours>{hours}</select> "
               "<label><input type=checkbox name=lock value=1> lock to the first network</label> <button>Make a guest code</button></form>"
               "<p class=muted>View-only Photos (the Public album), no account to keep. Shareable unless locked to the first network that uses it. "
               "They type it at <b>auth.levantine.io/code</b>.</p>")
    if guests:
        out.append("<table><tr><th>Code</th><th>For</th><th>Until</th><th>First used from</th><th></th></tr>")
        for u in guests:
            a = u["attributes"]
            gc = a.get("guest_code", "")
            out.append(f"<tr><td><span class=code>{html.escape(gc or '(hidden)')}</span>"
                       + (f"<br><span class=muted>{html.escape(code_link(gc))}</span>" if gc else "") + "</td>"
                       f"<td>{html.escape(a.get('guest_label', u['name']))}</td><td>{when(a.get('guest_expires'))}</td>"
                       f"<td>{html.escape(a.get('guest_ip') or 'not used yet')}"
                       f"{' <span class=muted>(locked)</span>' if a.get('guest_lock') is True else ''}</td>"
                       f"<td>{button('revoke-guest', u['pk'], 'Revoke', 'ghost', 'End this guest code now?')}</td></tr>")
        out.append("</table>")
    out.append("</div>")

    if people:
        out.append("<h2>Invited, not set up yet</h2><div class=card><table><tr><th>Who</th><th>Since</th><th></th></tr>")
        for u in people:
            out.append(f"<tr><td><b>{html.escape(u['name'])}</b><br><span class=muted>{html.escape(u['email'])}</span></td>"
                       f"<td>{when(u.get('date_joined'))}</td><td>{button('resend', u['pk'], 'Resend welcome email', 'ghost')}</td></tr>")
        out.append("</table></div>")
    out.append("</main></body></html>")
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"{self.headers.get('X-AK-User', '-')} {fmt % args}", flush=True)

    def _admin(self):
        groups = [g.strip() for g in self.headers.get("X-AK-Groups", "").split("|")]
        return "admins" in groups

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._admin():
            return self._send(403, "Admins only.", "text/plain")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        rid = (q.get("r") or [""])[0]
        result = RESULTS.pop(rid, (0, ""))[1]
        try:
            self._send(200, page(result))
        except Exception as e:
            self._send(502, f"Couldn't reach Authentik: {html.escape(str(e))}")

    def do_POST(self):
        if not self._admin():
            return self._send(403, "Admins only.", "text/plain")
        origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
        if not origin.startswith(ORIGIN):
            return self._send(403, "Bad origin.", "text/plain")
        action = urllib.parse.urlsplit(self.path).path.rsplit("/", 1)[-1]
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}
        fn = ACTIONS.get(action)
        if not fn:
            return self._send(404, "Unknown action.", "text/plain")
        try:
            msg = fn(form)
            print(f"{self.headers.get('X-AK-User')} {action} ok", flush=True)
        except urllib.error.HTTPError as e:
            msg = f"That didn't work: HTTP {e.code} {html.escape(e.read()[:300].decode(errors='replace'))}"
        except Exception as e:
            msg = f"That didn't work: {html.escape(str(e))}"
        now = time.time()
        for k in [k for k, (t, _) in RESULTS.items() if now - t > 600]:
            RESULTS.pop(k, None)
        rid = secrets.token_urlsafe(8)
        RESULTS[rid] = (now, msg)
        self._send(303, "", headers=(("Location", f"{BASE}?r={rid}"),))


# --------------------------------------------------------------- cleanup ---
def cleanup():
    now = datetime.now(timezone.utc)
    gone = 0
    for u in all_pages("core/users/?groups_by_name=guests"):
        try:
            exp = datetime.fromisoformat(u["attributes"].get("guest_expires", ""))
        except ValueError:
            exp = now
        if exp <= now:
            delete_guest(u)
            gone += 1
            print(f"guest {u['username']} expired: deleted", flush=True)
    for u in all_pages("core/users/?groups_by_name=pending"):
        joined = datetime.fromisoformat(u["date_joined"].replace("Z", "+00:00"))
        if now - joined > REQUEST_MAX_AGE and not u["is_active"]:
            api("DELETE", f"core/users/{u['pk']}/")
            gone += 1
            print(f"request from {u['email']} older than 30 days: deleted", flush=True)
    os.makedirs("/var/lib/node_exporter/textfile", exist_ok=True)
    tmp = "/var/lib/node_exporter/textfile/ak_onboard.prom.tmp"
    # Who is an admin, for the AuthentikAdminsChanged alert (alert_rules.yml):
    # Authentik logs a membership change against the user, not the group,
    # so this list is the reliable signal. No emails (30-notifications.yaml).
    admins = sorted(u["username"] for u in all_pages("core/users/?groups_by_name=admins&is_active=true"))
    with open(tmp, "w") as f:
        f.write(f"ak_onboard_cleanup_last_success_timestamp {int(time.time())}\n")
        for name in admins:
            label = name.replace("\\", "").replace('"', "")
            f.write(f'authentik_admin_member{{username="{label}"}} 1\n')
    os.replace(tmp, tmp[:-4])


if __name__ == "__main__":
    if "--cleanup" in sys.argv:
        cleanup()
    else:
        ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
