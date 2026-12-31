#!/usr/bin/env python3
# Managed by ansible (roles/applications/immich). Do not edit.
#
# Shared albums every person gets on their own (2026-12-30). Each Immich
# account's library is private; on top of that:
#   Public       -- every account, as editor (adds their own photos, sees
#                   everyone's, removes only their own). Guest-code accounts
#                   (@guest.levantine.io, ak-onboard) as viewer.
#   KevinAndNhi  -- the owner and one partner account only (PARTNER_EMAIL),
#                   as editor. Nobody else is ever added.
#   any album of the admin's with "#guests" in its description -- every
#                   guest-code account, as viewer (2026-12-31). Guests'
#                   Immich accounts only appear when they first open Photos,
#                   so this is how an album reaches them; ak-onboard deletes
#                   the account (and so the share) when the code expires.
# Both are owned by the account the API key belongs to (the admin). Accounts
# appear on first "Sign in with Levantine"; this runs every minute
# (immich-album-sync.timer), so a new person has Public within about a
# minute. It only ever adds: nobody is removed from an album here.
#
# Env (/etc/immich-album-sync.env): IMMICH_API_KEY, PARTNER_EMAIL (optional).
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("IMMICH_URL", "http://127.0.0.1:2283") + "/api"
KEY = os.environ["IMMICH_API_KEY"]
PARTNER = os.environ.get("PARTNER_EMAIL", "").strip().lower()
PUBLIC, COUPLE = "Public", "KevinAndNhi"
GUEST_DOMAIN = "@guest.levantine.io"
GUEST_TAG = "#guests"
PROM = "/var/lib/node_exporter/textfile/immich_album_sync.prom"


def call(method, path, body=None):
    req = urllib.request.Request(
        API + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"x-api-key": KEY, "Content-Type": "application/json",
                 "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def log(msg):
    print(msg, flush=True)  # stdout goes to the journal


def owner_of(album):
    # Immich 3 lists the owner among albumUsers (role "owner"); older
    # versions had ownerId.
    for u in album.get("albumUsers", []):
        if u.get("role") == "owner":
            return u["user"]["id"]
    return album.get("ownerId")


def ensure_album(name, owner_id, albums):
    for a in albums:
        if a["albumName"] == name and owner_of(a) == owner_id:
            return call("GET", f"/albums/{a['id']}?withoutAssets=true")
    log(f"created album {name}")
    return call("POST", "/albums", {"albumName": name})


def role(user):
    return "viewer" if user["email"].lower().endswith(GUEST_DOMAIN) else "editor"


def share(album, wanted, users):
    have = {u["user"]["id"] for u in album.get("albumUsers", [])}
    have.add(owner_of(album))
    add = [u for u in wanted if u["id"] not in have]
    if add:
        call("PUT", f"/albums/{album['id']}/users",
             {"albumUsers": [{"userId": u["id"], "role": role(u)} for u in add]})
        for u in add:
            log(f"added {u['email']} to {album['albumName']} as {role(u)}")
    return len(add)


def main():
    me = call("GET", "/users/me")
    users = [u for u in call("GET", "/admin/users")
             if not u.get("deletedAt") and u.get("status", "active") == "active"
             and u["id"] != me["id"]]
    albums = call("GET", "/albums")
    added = share(ensure_album(PUBLIC, me["id"], albums), users, users)
    couple = ensure_album(COUPLE, me["id"], albums)
    if PARTNER:
        added += share(couple, [u for u in users if u["email"].lower() == PARTNER], users)
    guests = [u for u in users if u["email"].lower().endswith(GUEST_DOMAIN)]
    for a in albums:
        if owner_of(a) == me["id"] and GUEST_TAG in (a.get("description") or "").lower():
            added += share(a, guests, users)
    os.makedirs(os.path.dirname(PROM), exist_ok=True)
    tmp = PROM + ".tmp"
    with open(tmp, "w") as f:
        f.write("# HELP immich_album_sync_last_success_timestamp Last good run.\n"
                "# TYPE immich_album_sync_last_success_timestamp gauge\n"
                f"immich_album_sync_last_success_timestamp {int(time.time())}\n"
                f"immich_album_sync_users {len(users) + 1}\n"
                f"immich_album_sync_added_last_run {added}\n")
    os.replace(tmp, PROM)


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} on {e.url}: {e.read()[:300]!r}", file=sys.stderr)
        sys.exit(1)
