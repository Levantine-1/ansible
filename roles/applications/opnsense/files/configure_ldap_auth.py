#!/usr/bin/env python3
"""OPNsense sign-in through Authentik's LDAP outpost (2026-12-30).

OPNsense 26.1 has no API for authentication servers or the Administration
page, so this drives the two legacy pages the way the GUI does, as root
(kv/opnsense/admin):

  1. System > Access > Servers: an LDAP server "Authentik" pointing at the
     outpost on dockerhost2 (roles/applications/authentik, blueprints/
     50-ldap.yaml). It searches as the lookup account (kv/authentik/
     ldap-opnsense), matches people by their opnsenseUsername attribute
     (their email before the "@"; set by configure_ldap_auth.yml), reads
     memberOf, and maps only the `admins` group onto OPNsense's own `admins`
     group (all pages). People are created as local users on first sign-in.
  2. System > Settings > Administration: sign-in tries the Local Database
     first, then Authentik -- so root (break-glass) never depends on it.

Every other field on the Administration page is read from the page and sent
back unchanged. Idempotent: an existing "Authentik" server is edited in
place, and nothing is posted when the page already says what we want.

  set -a; . /etc/vault-approle.env; set +a   (or VAULT_TOKEN=...)
  ./configure_ldap_auth.py [--check]
"""
import argparse
import os
import re
import sys
from html.parser import HTMLParser

import requests
import urllib3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from add_dns_host_override import OPNSENSE_BASE, opnsense_login, vault_login, vault_read  # noqa: E402

urllib3.disable_warnings()

SERVER_NAME = "Authentik"
BASE_DN = "dc=ldap,dc=levantine,dc=io"


class FormReader(HTMLParser):
    """Current values of every field in the page's main form, as the browser
    would submit them: [(name, value), ...]."""

    def __init__(self):
        super().__init__()
        self.fields = []
        self._select = None
        self._select_multi = False
        self._select_values = []
        self._first_option = None
        self._in_textarea = None
        self._text = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        name = a.get("name")
        if "disabled" in a:   # browsers don't submit disabled fields
            return
        if tag == "input" and name:
            kind = (a.get("type") or "text").lower()
            if kind in ("submit", "button", "image", "reset", "file"):
                return
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields.append((name, a.get("value", "on")))
            else:
                self.fields.append((name, a.get("value", "")))
        elif tag == "select" and name:
            self._select, self._select_multi = name, "multiple" in a
            self._select_values, self._first_option = [], None
        elif tag == "option" and self._select:
            value = a.get("value", "")
            if self._first_option is None:
                self._first_option = value
            if "selected" in a:
                self._select_values.append(value)
        elif tag == "textarea" and name:
            self._in_textarea, self._text = name, ""

    def handle_endtag(self, tag):
        if tag == "select" and self._select:
            values = self._select_values
            if not values and not self._select_multi and self._first_option is not None:
                values = [self._first_option]
            self.fields += [(self._select, v) for v in values]
            self._select = None
        elif tag == "textarea" and self._in_textarea:
            self.fields.append((self._in_textarea, self._text))
            self._in_textarea = None

    def handle_data(self, data):
        if self._in_textarea:
            self._text += data


def read_form(html):
    r = FormReader()
    r.feed(html)
    return r.fields


def server_id(session):
    """Index of the existing "Authentik" server in the list, or None."""
    page = session.get(OPNSENSE_BASE + "/system_authservers.php", timeout=15).text
    for m in re.finditer(r'act=edit&amp;id=(\d+)', page):
        row = page[max(0, m.start() - 600): m.start()]
        if re.search(r">\s*%s\s*<" % re.escape(SERVER_NAME), row):
            return m.group(1)
    return None


def post_form(session, url, fields):
    r = session.post(url, data=fields, timeout=30)
    r.raise_for_status()
    errors = re.findall(r'class="alert alert-danger[^"]*"[^>]*>(.*?)</div>', r.text, re.S)
    if errors:
        raise RuntimeError(re.sub(r"<[^>]+>|\s+", " ", " ".join(errors)).strip())
    return r


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--vault-addr", default=os.environ.get("VAULT_ADDR", "https://vault.levantine.io:8443"))
    p.add_argument("--ldap-host", default="dockerhost2.internal.levantine.io")
    p.add_argument("--check", action="store_true", help="show what would change, post nothing")
    args = p.parse_args()

    token = os.environ.get("VAULT_TOKEN") or vault_login(
        args.vault_addr, os.environ["VAULT_ROLE_ID"], os.environ["VAULT_SECRET_ID"])
    root = vault_read(args.vault_addr, token, "kv/data/opnsense/admin")
    lookup = vault_read(args.vault_addr, token, "kv/data/authentik/ldap-opnsense")

    s = requests.Session()
    s.verify = False
    opnsense_login(s, root["username"], root["password"])

    # --- 1. the LDAP server ------------------------------------------------------
    sid = server_id(s)
    url = OPNSENSE_BASE + "/system_authservers.php" + (f"?act=edit&id={sid}" if sid else "?act=new")
    page = s.get(url, timeout=15).text
    # Only the CSRF field is taken from the page (its name is random per
    # request); everything else is set below.
    m = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)" autocomplete="new-password"', page)
    if not m:
        raise RuntimeError("no CSRF field on the authentication server page")
    fields = [(m.group(1), m.group(2))]
    want = {
        "name": SERVER_NAME,
        "type": "ldap",
        "ldap_host": args.ldap_host,
        "ldap_port": "389",
        "ldap_urltype": "TCP - Standard",
        "ldap_protver": "3",
        "ldap_binddn": lookup["bind_dn"],
        "ldap_bindpw": lookup["password"],
        "ldap_scope": "subtree",
        "ldap_basedn": BASE_DN,
        "ldapauthcontainers": f"ou=users,{BASE_DN}",
        "ldap_extended_query": "",
        "ldap_tmpltype": "open",
        # Not cn: Authentik usernames are email addresses, and OPNsense can't
        # create a local user with "@" in the name (it signed people in with
        # no pages). configure_ldap_auth.yml gives every Authentik admin this
        # attribute: the part of their email before the "@".
        "ldap_attr_user": "opnsenseUsername",
        "ldap_read_properties": "yes",
        "sync_memberof": "yes",
        "ldap_attr_memberof": "memberOf",
        "sync_memberof_constraint": "yes",
        "sync_create_local_users": "yes",
        "save": "Save",
    }
    fields += list(want.items()) + [("sync_memberof_groups[]", "admins")]
    if sid is not None:
        fields.append(("id", sid))
    print(("would save" if args.check else "saving"), f"LDAP server {SERVER_NAME!r}",
          f"({'edit id ' + sid if sid else 'new'})")
    if not args.check:
        post_form(s, url, fields)
        if server_id(s) is None:
            raise RuntimeError("the server did not appear in the list after saving")

    # --- 2. Administration: Local Database, then Authentik ----------------------
    url = OPNSENSE_BASE + "/system_advanced_admin.php"
    fields = read_form(s.get(url, timeout=15).text)
    current = [v for k, v in fields if k == "authmode[]"]
    target = ["Local Database", SERVER_NAME]
    if current == target:
        print("administration: sign-in order already", target)
        return
    print(("would set" if args.check else "setting"), "administration sign-in order", current, "->", target)
    if args.check:
        for k, v in fields:
            print(f"   {k} = {v if 'pass' not in k.lower() else '***'}")
        return
    fields = [(k, v) for k, v in fields if k != "authmode[]"] + [("authmode[]", v) for v in target]
    fields = [(k, v) for k, v in fields if k != "Submit"] + [("Submit", "Save")]
    post_form(s, url, fields)
    after = [v for k, v in read_form(s.get(url, timeout=15).text) if k == "authmode[]"]
    if after != target:
        raise RuntimeError(f"sign-in order is {after} after saving, expected {target}")
    print("done:", after)


if __name__ == "__main__":
    main()
