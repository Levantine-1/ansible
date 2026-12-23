#!/usr/bin/env python3
"""LAN clipboard: clipboard.levantine.io.

A no-login drop box for the home network. Paste text, screenshots, photos,
videos or any file on one device; it appears on every other open page within
a couple of seconds. Everything is temporary:

  * deleted by hand, or
  * 24 hours after upload unless pinned, or
  * oldest-unpinned-first when the disk is full (5 GB, a dedicated disk).

Photos, videos and audio in awkward formats get a "Download as JPG/MP4/MP3"
button. This app never converts anything itself and never touches Docker: it
drops a job file into DATA_DIR/jobs and a systemd path unit on the host runs a
throwaway, network-less converter container (files/convert/convert.py) that
writes its result back into the item's directory.

Layout under DATA_DIR:
  items/<32 hex>/meta.json       name, kind, size, created, pinned
  items/<32 hex>/blob            the original, exactly as uploaded
  items/<32 hex>/job-<t>.json    conversion state (queued/running/done/failed)
  items/<32 hex>/out.<ext>       converted copy; preview.jpg, probe.json
  jobs/<32 hex>.<target>         queue for the host-side runner

Reachable only from the home LAN, through a relay vhost on `service`
(roles/applications/clipboard/templates/clipboard-lan.conf.j2).
"""

import asyncio
import csv
import html
import io
import itertools
import json
import mimetypes
import os
import re
import secrets
import shutil
import time
import urllib.parse

from aiohttp import web

ID_RE = re.compile(r"^[0-9a-f]{32}$")
MiB = 1024 * 1024

# Extensions by kind. Inline display is limited to formats every browser shows.
WEB_IMAGE = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".avif"}
NEEDS_PREVIEW = {".heic", ".heif", ".tif", ".tiff"}
IMAGE = WEB_IMAGE | NEEDS_PREVIEW
VIDEO = {".mp4", ".m4v", ".mov", ".webm", ".mkv", ".avi", ".3gp", ".wmv",
         ".mpg", ".mpeg", ".ts", ".mts", ".m2ts", ".flv"}
AUDIO = {".mp3", ".m4a", ".aac", ".wav", ".ogg", ".oga", ".opus", ".flac",
         ".wma", ".amr"}
# Shown as text (with a "Show all" toggle) when no bigger than PREVIEW_FILE_MAX.
# Any other small file that turns out to be UTF-8 text is shown too (sniffed
# at upload); these are just the ones we trust by name.
TEXT_EXT = {
    ".txt", ".text", ".md", ".markdown", ".rst", ".log", ".json", ".jsonl", ".xml",
    ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env", ".properties",
    ".html", ".htm", ".css", ".scss", ".js", ".mjs", ".tsx", ".jsx",
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".sql", ".java", ".kt",
    ".c", ".h", ".cpp", ".hpp", ".cs", ".go", ".rs", ".rb", ".php", ".pl", ".lua",
    ".r", ".swift", ".tf", ".hcl", ".j2", ".srt", ".vtt", ".tex", ".diff", ".patch",
}
TABLE_EXT = {".csv", ".tsv"}
# Office documents: the converter extracts their text (or Excel's first sheet)
# into preview.txt / preview.csv, since parsing them means unzipping and
# parsing XML from an untrusted file.
DOC_EXT = {".docx", ".odt", ".xlsx"}
PREVIEW_FILE_MAX = 1 * MiB     # bigger than this: download only
PREVIEW_CHARS = 64 * 1024      # at most this much text is put on the page
TABLE_ROWS, TABLE_COLS, CELL_CHARS = 200, 30, 200
TARGETS = ("jpg", "mp4", "mp3")
JOB_STATES = ("queued", "running", "done", "failed")

# Content types for extensions the stdlib table lacks or gets wrong.
EXTRA_MIME = {
    ".heic": "image/heic", ".heif": "image/heif", ".avif": "image/avif",
    ".webp": "image/webp", ".mkv": "video/x-matroska", ".mov": "video/quicktime",
    ".m4v": "video/mp4", ".m4a": "audio/mp4", ".opus": "audio/ogg",
    ".flac": "audio/flac", ".amr": "audio/amr", ".mts": "video/mp2t",
    ".m2ts": "video/mp2t", ".3gp": "video/3gpp",
}
# Browser-supplied content type -> extension, for nameless pastes.
TYPE_EXT = {
    "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif",
    "image/webp": ".webp", "image/heic": ".heic", "image/tiff": ".tiff",
    "image/bmp": ".bmp", "video/mp4": ".mp4", "video/quicktime": ".mov",
    "video/webm": ".webm", "audio/mpeg": ".mp3", "text/plain": ".txt",
}

CSP_PAGE = ("default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'")


def mime_for(ext):
    return EXTRA_MIME.get(ext) or mimetypes.types_map.get(ext) or "application/octet-stream"


def kind_for(ext):
    if ext in IMAGE:
        return "image"
    if ext in VIDEO:
        return "video"
    if ext in AUDIO:
        return "audio"
    return "file"


def clean_name(raw, content_type=""):
    """A display/download name only: never used as a path."""
    name = urllib.parse.unquote(raw or "")
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*').strip(" .")
    name = name[:180] or "file"
    stem, ext = os.path.splitext(name)
    if not ext:
        ext = TYPE_EXT.get((content_type or "").split(";")[0].strip().lower(), "")
        name = stem + ext
    return name


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def human_left(seconds):
    if seconds <= 0:
        return "expiring"
    h, m = int(seconds // 3600), int(seconds % 3600 // 60)
    return "expires in %dh" % h if h else "expires in %dm" % max(m, 1)


def disposition(kind, name):
    ascii_name = name.encode("ascii", "replace").decode().replace("?", "_").replace('"', "")
    return '%s; filename="%s"; filename*=UTF-8\'\'%s' % (
        kind, ascii_name, urllib.parse.quote(name, safe=""))


def looks_like_text(path):
    """True if the start of the file is UTF-8 text (no NULs)."""
    with open(path, "rb") as f:
        head = f.read(8192)
    if not head or b"\x00" in head:
        return False
    for cut in range(4):  # the sample may end mid-character
        try:
            head[:len(head) - cut].decode("utf-8")
            return True
        except UnicodeDecodeError:
            continue
    return False


def read_text(path, limit=PREVIEW_CHARS):
    """(text, truncated): at most `limit` bytes of a file, as text."""
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    truncated = len(data) > limit
    text = data[:limit].decode("utf-8", "replace")
    return (text[1:] if text.startswith("\ufeff") else text), truncated


class Full(Exception):
    pass


class Store:
    def __init__(self, root, cap=0, expire=86400, margin=16 * MiB, clock=time.time,
                 text_max=1 * MiB):
        self.root = root
        self.items = os.path.join(root, "items")
        self.jobs = os.path.join(root, "jobs")
        os.makedirs(self.items, exist_ok=True)
        os.makedirs(self.jobs, exist_ok=True)
        self.cap = cap
        self.expire = expire
        self.margin = margin
        self.clock = clock
        self.text_max = text_max
        self.boot = secrets.token_hex(4)
        self.n = 0
        self.reserved = 0
        self.watch = {}  # item id -> last seen signature of its job files

    # -- bookkeeping ----------------------------------------------------
    @property
    def rev(self):
        return "%s-%d" % (self.boot, self.n)

    def bump(self):
        self.n += 1

    def path(self, item_id, *parts):
        if not ID_RE.match(item_id or ""):
            raise web.HTTPNotFound()
        return os.path.join(self.items, item_id, *parts)

    def meta(self, item_id):
        try:
            with open(self.path(item_id, "meta.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def write_meta(self, m):
        p = self.path(m["id"], "meta.json")
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(m, f)
        os.replace(tmp, p)

    def all(self):
        out = []
        for entry in os.scandir(self.items):
            if entry.is_dir() and ID_RE.match(entry.name):
                m = self.meta(entry.name)
                if m:
                    out.append(m)
        out.sort(key=lambda m: m["created"], reverse=True)
        return out

    def dir_size(self, item_id):
        total = 0
        try:
            for e in os.scandir(self.path(item_id)):
                if e.is_file(follow_symlinks=False):
                    total += e.stat(follow_symlinks=False).st_size
        except OSError:
            pass
        return total

    def used(self):
        return sum(self.dir_size(e.name) for e in os.scandir(self.items)
                   if e.is_dir() and ID_RE.match(e.name))

    def capacity(self):
        """Total bytes the clipboard may hold."""
        used = self.used()
        fs = used + shutil.disk_usage(self.items).free - self.margin
        return min(fs, self.cap) if self.cap else fs

    def free(self):
        used = self.used()
        fs_free = shutil.disk_usage(self.items).free - self.margin
        free = min(fs_free, self.cap - used) if self.cap else fs_free
        return free - self.reserved

    def make_room(self, need, keep=()):
        """Delete the oldest unpinned items until `need` bytes fit, or raise Full."""
        items = self.all()
        protected = sum(self.dir_size(m["id"]) for m in items
                        if m.get("pinned") or m["id"] in keep)
        if need > self.capacity() - protected - self.reserved:
            raise Full("Clipboard full: unpin or delete something")
        victims = sorted((m for m in items if not m.get("pinned") and m["id"] not in keep),
                         key=lambda m: m["created"])
        while self.free() < need:
            if not victims:
                raise Full("Clipboard full: unpin or delete something")
            self.delete(victims.pop(0)["id"])

    def delete(self, item_id):
        shutil.rmtree(self.path(item_id), ignore_errors=True)
        for t in TARGETS + ("inspect",):
            try:
                os.remove(os.path.join(self.jobs, "%s.%s" % (item_id, t)))
            except OSError:
                pass
        self.watch.pop(item_id, None)
        self.bump()

    # -- creating items ---------------------------------------------------
    def new_id(self):
        return secrets.token_hex(16)

    def add_text(self, text):
        data = text.encode("utf-8")
        if not text.strip():
            raise web.HTTPBadRequest(text="Empty text")
        if len(data) > self.text_max:
            raise web.HTTPRequestEntityTooLarge(self.text_max, len(data))
        self.make_room(len(data) + 4096)
        item_id = self.new_id()
        os.makedirs(self.path(item_id))
        with open(self.path(item_id, "blob"), "wb") as f:
            f.write(data)
        first = text.strip().splitlines()[0][:60]
        m = {"id": item_id, "kind": "text", "name": first, "ext": ".txt",
             "mime": "text/plain; charset=utf-8", "size": len(data),
             "created": self.clock(), "pinned": False}
        self.write_meta(m)
        self.bump()
        return m

    async def add_stream(self, name, content_type, length, chunks):
        """Store an upload from an async iterator of byte chunks."""
        if length is None:
            raise web.HTTPLengthRequired()
        self.make_room(length + 4096)
        item_id = self.new_id()
        os.makedirs(self.path(item_id))
        part = self.path(item_id, "blob.part")
        size = 0
        self.reserved += length
        try:
            with open(part, "wb") as f:
                async for chunk in chunks:
                    size += len(chunk)
                    if size > length + 64 * 1024:
                        raise web.HTTPBadRequest(text="Upload larger than announced")
                    f.write(chunk)
        except BaseException:
            shutil.rmtree(self.path(item_id), ignore_errors=True)
            raise
        finally:
            self.reserved -= length
        if size == 0:
            shutil.rmtree(self.path(item_id), ignore_errors=True)
            raise web.HTTPBadRequest(text="Empty file")
        os.replace(part, self.path(item_id, "blob"))
        name = clean_name(name, content_type)
        ext = os.path.splitext(name)[1].lower()
        m = {"id": item_id, "kind": kind_for(ext), "name": name, "ext": ext,
             "mime": mime_for(ext), "size": size, "created": self.clock(),
             "pinned": False}
        if m["kind"] == "file" and ext not in DOC_EXT and ext not in TEXT_EXT | TABLE_EXT \
                and size <= PREVIEW_FILE_MAX:
            m["textual"] = looks_like_text(self.path(item_id, "blob"))
        self.write_meta(m)
        if ext in NEEDS_PREVIEW or m["kind"] == "video" or (ext in DOC_EXT and size <= 50 * MiB):
            self.enqueue(item_id, "inspect")
        self.bump()
        return m

    # -- conversions ------------------------------------------------------
    def job(self, item_id, target):
        try:
            with open(self.path(item_id, "job-%s.json" % target), encoding="utf-8") as f:
                j = json.load(f)
            return j if j.get("state") in JOB_STATES else None
        except (OSError, ValueError):
            return None

    def probe(self, item_id):
        try:
            with open(self.path(item_id, "probe.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def convert_target(self, m):
        """Which format the item can be converted to, or None."""
        ext, kind = m["ext"], m["kind"]
        if kind == "image":
            return None if ext in (".jpg", ".jpeg") else "jpg"
        if kind == "audio":
            return None if ext == ".mp3" else "mp3"
        if kind == "video":
            p = self.probe(m["id"])
            if ext in (".mp4", ".m4v"):
                if p is None:
                    j = self.job(m["id"], "inspect")
                    # Still being inspected: decide once we know the codecs.
                    return "mp4" if j and j["state"] == "failed" else None
                if p.get("vcodec") == "h264" and p.get("acodec") in (None, "", "aac", "mp3"):
                    return None
            return "mp4"
        return None

    def enqueue(self, item_id, target):
        state = {"state": "queued", "progress": 0, "t": self.clock()}
        with open(self.path(item_id, "job-%s.json" % target), "w", encoding="utf-8") as f:
            json.dump(state, f)
        with open(os.path.join(self.jobs, "%s.%s" % (item_id, target)), "w") as f:
            f.write("")
        self.watch[item_id] = None

    def request_convert(self, item_id, target):
        m = self.meta(item_id)
        if not m or target not in TARGETS or self.convert_target(m) != target:
            raise web.HTTPNotFound()
        j = self.job(item_id, target)
        if j and j["state"] in ("queued", "running", "done"):
            return
        # Room for the output, at worst the size of the original.
        self.make_room(m["size"] + 4096, keep=(item_id,))
        self.enqueue(item_id, target)
        self.bump()

    def job_signature(self, item_id):
        sig = []
        try:
            for e in os.scandir(self.path(item_id)):
                if e.name.startswith("job-") or e.name in ("preview.jpg", "probe.json"):
                    st = e.stat()
                    sig.append((e.name, st.st_mtime_ns, st.st_size))
        except OSError:
            return None
        return tuple(sorted(sig))

    def check_watch(self):
        """Bump rev when a converter wrote progress; stop watching finished items."""
        changed = False
        for item_id in list(self.watch):
            sig = self.job_signature(item_id)
            if sig is None:
                self.watch.pop(item_id, None)
                changed = True
                continue
            if sig != self.watch[item_id]:
                self.watch[item_id] = sig
                changed = True
            states = [self.job(item_id, t) for t in TARGETS + ("inspect",)]
            if not any(s and s["state"] in ("queued", "running") for s in states):
                self.watch.pop(item_id, None)
                changed = True
        if changed:
            self.bump()

    # -- maintenance ------------------------------------------------------
    def sweep(self):
        now = self.clock()
        for m in self.all():
            if not m.get("pinned") and now - m["created"] > self.expire:
                self.delete(m["id"])
                continue
            for t in TARGETS + ("inspect",):
                j = self.job(m["id"], t)
                # The runner never picked it up (or died without saying so).
                if j and j["state"] in ("queued", "running") and now - j.get("t", now) > 2 * 3600:
                    self._fail(m["id"], t, "The converter didn't finish. Try again.")
        # Leftovers: half-written uploads and directories without metadata.
        for e in os.scandir(self.items):
            if e.is_dir() and not os.path.exists(os.path.join(e.path, "meta.json")):
                try:
                    newest = max([e.stat().st_mtime] + [f.stat().st_mtime for f in os.scandir(e.path)])
                except OSError:
                    continue
                if now - newest > 3600:
                    shutil.rmtree(e.path, ignore_errors=True)
        for e in os.scandir(self.jobs):
            item_id = e.name.split(".")[0]
            if not ID_RE.match(item_id) or not os.path.isdir(os.path.join(self.items, item_id)):
                try:
                    os.remove(e.path)
                except OSError:
                    pass

    def _fail(self, item_id, target, msg):
        with open(self.path(item_id, "job-%s.json" % target), "w", encoding="utf-8") as f:
            json.dump({"state": "failed", "error": msg, "t": self.clock()}, f)
        self.bump()

    def resume_watch(self):
        for m in self.all():
            for t in TARGETS + ("inspect",):
                j = self.job(m["id"], t)
                if j and j["state"] in ("queued", "running"):
                    self.watch[m["id"]] = None


# ---------------------------------------------------------------------------
# Rendering. Server-side, so the page works with no JavaScript at all (Kindle,
# smart TVs); clipboard.js only adds paste, drag-and-drop and live updates.

def esc(s):
    return html.escape(str(s), quote=True)


def file_url(m, download=False):
    return "/f/%s/%s%s" % (m["id"], urllib.parse.quote(m["name"]), "?dl=1" if download else "")


TRUNC_NOTE = '<p class="note-in">Showing the first %d KB. Download for the rest.</p>' % (PREVIEW_CHARS // 1024)


def clip(inner, long, note=""):
    """A phone-height box; "Show all" (JavaScript) expands it. Without
    JavaScript the box simply scrolls."""
    button = '<button type="button" class="expand js">Show all</button>' if long else ""
    return '<div class="clip%s">%s</div>%s%s' % (" long" if long else "", inner, note, button)


def render_text(text, truncated):
    long = text.count("\n") >= 12 or len(text) > 700
    return clip('<pre class="text">%s</pre>' % esc(text), long, TRUNC_NOTE if truncated else "")


def render_table(text, ext, truncated, note=""):
    """CSV/TSV as a small table, or None if it doesn't parse as one."""
    if ext == ".tsv":
        delim = "\t"
    else:
        try:
            delim = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|").delimiter
        except csv.Error:
            delim = ","
    try:
        rows = list(itertools.islice(csv.reader(io.StringIO(text), delimiter=delim), TABLE_ROWS + 1))
    except csv.Error:
        return None
    if not rows or max(len(r) for r in rows) < 2:
        return None
    more = len(rows) > TABLE_ROWS or truncated
    rows = rows[:TABLE_ROWS]
    out = []
    for i, row in enumerate(rows):
        tag = "th" if i == 0 else "td"
        out.append("<tr>%s</tr>" % "".join(
            "<%s>%s</%s>" % (tag, esc(cell[:CELL_CHARS]), tag) for cell in row[:TABLE_COLS]))
    if more:
        note += '<p class="note-in">Showing the first %d rows. Download for the rest.</p>' % len(rows)
    return clip('<div class="tablewrap"><table>%s</table></div>' % "".join(out), len(rows) > 8, note)


def render_file(store, m):
    """Inline preview for text-like files and office documents, or None."""
    ext, path = m["ext"], store.path(m["id"], "blob")
    if m["size"] <= PREVIEW_FILE_MAX and (ext in TEXT_EXT | TABLE_EXT or m.get("textual")):
        text, truncated = read_text(path)
        if ext in TABLE_EXT:
            table = render_table(text, ext, truncated)
            if table:
                return table, "tbl"
        return render_text(text, truncated), "txt"
    if ext in DOC_EXT:
        csv_p, txt_p = store.path(m["id"], "preview.csv"), store.path(m["id"], "preview.txt")
        if os.path.exists(csv_p):
            text, truncated = read_text(csv_p)
            table = render_table(text, ".csv", truncated, '<p class="note-in">First sheet only.</p>')
            if table:
                return table, "dcsv"
        if os.path.exists(txt_p):
            text, truncated = read_text(txt_p)
            if not text.strip():
                return '<div class="ph">No text in this document.</div>', "dempty"
            return render_text(text, truncated), "dtxt"
        j = store.job(m["id"], "inspect")
        state = (j or {}).get("state", "")
        if state == "failed" or (not j and m["size"] > 50 * MiB):
            return None, "dfail"
        return '<div class="ph">%s: reading the document...</div>' % esc(ext.upper().lstrip(".")), "dw" + state
    if m["size"] > PREVIEW_FILE_MAX and ext in TEXT_EXT | TABLE_EXT:
        return '<div class="ph">Too large to preview (over %d MB). Download to read it.</div>' % (
            PREVIEW_FILE_MAX // MiB), "big"
    return None, "f"


def render_media(store, m):
    kind, ext, url = m["kind"], m["ext"], file_url(m)
    if kind == "text":
        text, truncated = read_text(store.path(m["id"], "blob"))
        return render_text(text, truncated), "t"
    if kind == "image":
        if ext in WEB_IMAGE:
            return '<a href="%s"><img src="%s" alt="%s"></a>' % (esc(url), esc(url), esc(m["name"])), "i"
        if os.path.exists(store.path(m["id"], "preview.jpg")):
            p = "/p/%s" % m["id"]
            return '<a href="%s"><img src="%s" alt="%s"></a>' % (esc(p), esc(p), esc(m["name"])), "p"
        j = store.job(m["id"], "inspect")
        msg = "No preview for this format." if j and j["state"] == "failed" else "Making a preview..."
        return '<div class="ph">%s %s</div>' % (esc(ext.upper().lstrip(".")), msg), "w%s" % (j or {}).get("state", "")
    if kind == "video":
        return ('<video controls playsinline preload="metadata" src="%s"></video>' % esc(url)), "v"
    if kind == "audio":
        return ('<audio controls preload="none" src="%s"></audio>' % esc(url)), "a"
    preview, version = render_file(store, m)
    if preview:
        return preview, version
    label = (ext.lstrip(".") or "file").upper()[:6]
    return '<div class="file"><span class="badge">%s</span> %s</div>' % (esc(label), esc(m["name"])), "f"


def render_actions(store, m, now):
    parts = []
    stem = os.path.splitext(m["name"])[0] or "file"
    copyable = m["size"] <= PREVIEW_CHARS and (
        m["kind"] == "text" or m["ext"] in TEXT_EXT or m.get("textual"))
    if copyable:
        parts.append('<button type="button" class="copy js">Copy</button>')
    if m["kind"] == "text":
        parts.append('<a class="btn" href="%s">Download .txt</a>' % esc(file_url(dict(m, name="clipboard.txt"), True)))
    else:
        parts.append('<a class="btn" href="%s">Download</a>' % esc(file_url(m, True)))
    target = store.convert_target(m)
    state = "-"
    if target:
        j = store.job(m["id"], target)
        state = (j or {}).get("state", "none") + str((j or {}).get("progress", ""))
        label = target.upper()
        if j and j["state"] == "done":
            parts.append('<a class="btn go" href="/c/%s/%s/%s">Download %s</a>' % (
                m["id"], target, esc(urllib.parse.quote(stem + "." + target)), label))
        elif j and j["state"] in ("queued", "running"):
            pct = j.get("progress") or 0
            what = "Converting" if j["state"] == "running" else "Waiting to convert"
            parts.append('<span class="busy">%s to %s... %d%%</span>' % (what, label, pct))
        else:
            if j and j["state"] == "failed":
                parts.append('<span class="err">%s</span>' % esc(j.get("error") or "Conversion failed"))
            parts.append('<form method="post" action="/api/items/%s/convert/%s"><button>%s as %s</button></form>' % (
                m["id"], target, "Retry" if j else "Download", label))
    if m.get("pinned"):
        parts.append('<form method="post" action="/api/items/%s/unpin"><button class="on" title="Pinned: never expires">&#9733; Pinned</button></form>' % m["id"])
    else:
        parts.append('<form method="post" action="/api/items/%s/pin"><button title="Keep past 24 hours">&#9734; Pin</button></form>' % m["id"])
    parts.append('<form method="post" action="/api/items/%s/delete"><button class="del">Delete</button></form>' % m["id"])
    return "".join(parts), "%s|%s" % (int(bool(m.get("pinned"))), state)


def render_item(store, m, now):
    media, mv = render_media(store, m)
    actions, av = render_actions(store, m, now)
    if m.get("pinned"):
        life = '<span class="life">pinned</span>'
    else:
        exp = m["created"] + store.expire
        life = '<span class="life" data-exp="%d">%s</span>' % (exp, human_left(exp - now))
    title = "" if m["kind"] == "text" else '<span class="name">%s</span>' % esc(m["name"])
    return ('<li class="item k-%s" id="i-%s" data-m="%s" data-v="%s">'
            '<div class="media">%s</div>'
            '<div class="bar"><div class="info">%s<span class="size">%s</span>%s</div>'
            '<div class="actions">%s</div></div></li>') % (
        m["kind"], m["id"], esc(mv), esc(av), media, title, human_size(m["size"]), life, actions)


def usage_info(store):
    used = store.used()
    cap = store.capacity()
    return used, cap


def render_page(store, now):
    items = store.all()
    used, cap = usage_info(store)
    pct = min(100, int(used * 100 / cap)) if cap else 0
    lis = "".join(render_item(store, m, now) for m in items)
    empty = '' if items else '<li class="empty">Nothing here yet. Paste, drop or upload something.</li>'
    with open(os.path.join(os.path.dirname(__file__), "templates", "index.html"), encoding="utf-8") as f:
        tpl = f.read()
    return (tpl.replace("{{rev}}", esc(store.rev))
               .replace("{{used}}", human_size(used))
               .replace("{{cap}}", human_size(cap))
               .replace("{{pct}}", str(pct))
               .replace("{{items}}", lis + empty))


# ---------------------------------------------------------------------------
# HTTP

def wants_json(request):
    return request.headers.get("X-Requested-With") == "XMLHttpRequest"


def done(request, payload=None):
    if wants_json(request):
        return web.json_response(payload or {"ok": True})
    raise web.HTTPSeeOther("/")


@web.middleware
async def security(request, handler):
    if request.method not in ("GET", "HEAD"):
        # Cross-site form posts from some web page a home user happens to visit
        # must not be able to upload or delete. Old browsers send neither header.
        origin = request.headers.get("Origin")
        if origin and origin != "null" and urllib.parse.urlsplit(origin).netloc != request.host:
            raise web.HTTPForbidden(text="Cross-site request refused")
        if request.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            raise web.HTTPForbidden(text="Cross-site request refused")
    try:
        resp = await handler(request)
    except Full as e:
        if wants_json(request):
            resp = web.json_response({"ok": False, "error": str(e)}, status=507)
        else:
            resp = web.Response(status=507, text=str(e) + "\n\nGo back and try again.")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path.startswith(("/f/", "/p/", "/c/")):
        resp.headers["Content-Security-Policy"] = "sandbox"
    else:
        resp.headers.setdefault("Content-Security-Policy", CSP_PAGE)
        if not request.path.startswith("/static/"):
            resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def make_app(store):
    app = web.Application(middlewares=[security], client_max_size=2 * MiB)
    routes = web.RouteTableDef()

    @routes.get("/")
    async def index(request):
        return web.Response(text=render_page(store, store.clock()), content_type="text/html")

    @routes.get("/healthz")
    async def healthz(request):
        return web.Response(text="ok\n")

    @routes.get("/api/items")
    async def items(request):
        if request.query.get("rev") == store.rev:
            return web.Response(status=304)
        now = store.clock()
        used, cap = usage_info(store)
        data = {
            "rev": store.rev, "now": now, "used": used, "cap": cap,
            "used_h": human_size(used), "cap_h": human_size(cap),
            "items": [render_item(store, m, now) for m in store.all()],
        }
        return web.json_response(data)

    @routes.post("/api/text")
    async def text(request):
        form = await request.post()
        m = store.add_text(str(form.get("text", "")).replace("\r\n", "\n"))
        return done(request, {"ok": True, "id": m["id"]})

    @routes.put("/api/upload")
    async def upload_raw(request):
        async def chunks():
            async for chunk in request.content.iter_chunked(256 * 1024):
                yield chunk
        m = await store.add_stream(request.headers.get("X-Filename", ""),
                                   request.headers.get("Content-Type", ""),
                                   request.content_length, chunks())
        return web.json_response({"ok": True, "id": m["id"]})

    @routes.post("/upload")
    async def upload_form(request):
        """The no-JavaScript path: a plain multipart form, one or more files."""
        reader = await request.multipart()
        remaining = request.content_length
        stored = 0
        while True:
            part = await reader.next()
            if part is None:
                break
            if part.name == "text":
                value = (await part.text()).replace("\r\n", "\n")
                if value.strip():
                    store.add_text(value)
                    stored += 1
                continue
            if part.name != "file" or not part.filename:
                continue

            async def chunks(part=part):
                while True:
                    chunk = await part.read_chunk(256 * 1024)
                    if not chunk:
                        break
                    yield chunk
            # The browser only gives the whole request's length: reserve that.
            await store.add_stream(part.filename, part.headers.get("Content-Type", ""),
                                   remaining, chunks())
            stored += 1
        if not stored:
            raise web.HTTPBadRequest(text="Nothing to upload")
        return done(request)

    def item_file(request, filename):
        item_id = request.match_info["id"]
        m = store.meta(item_id)
        p = store.path(item_id, filename)
        if not m or not os.path.isfile(p):
            raise web.HTTPNotFound()
        return m, p

    @routes.get("/f/{id}/{name:.*}")
    async def original(request):
        m, p = item_file(request, "blob")
        inline = m["kind"] in ("video", "audio") or (m["kind"] == "image" and m["ext"] in WEB_IMAGE)
        if request.query.get("dl"):
            inline = False
        resp = web.FileResponse(p, headers={
            "Content-Type": m["mime"] if (inline or m["kind"] == "text") else "application/octet-stream",
            # Names come from the stored metadata, never from the URL.
            "Content-Disposition": disposition("inline" if inline else "attachment",
                                               "clipboard.txt" if m["kind"] == "text" else m["name"]),
            "Cache-Control": "private, max-age=86400",
        })
        return resp

    @routes.get("/p/{id}")
    async def preview(request):
        m, p = item_file(request, "preview.jpg")
        return web.FileResponse(p, headers={"Content-Type": "image/jpeg",
                                            "Cache-Control": "private, max-age=86400"})

    @routes.get("/c/{id}/{target}/{name}")
    async def converted(request):
        target = request.match_info["target"]
        if target not in TARGETS:
            raise web.HTTPNotFound()
        m, p = item_file(request, "out." + target)
        ctype = {"jpg": "image/jpeg", "mp4": "video/mp4", "mp3": "audio/mpeg"}[target]
        return web.FileResponse(p, headers={
            "Content-Type": ctype,
            "Content-Disposition": disposition(
                "attachment", (os.path.splitext(m["name"])[0] or "file") + "." + target),
            "Cache-Control": "private, max-age=86400",
        })

    @routes.post("/api/items/{id}/{action:pin|unpin|delete}")
    async def item_action(request):
        item_id, action = request.match_info["id"], request.match_info["action"]
        m = store.meta(item_id)
        if not m:
            raise web.HTTPNotFound()
        if action == "delete":
            store.delete(item_id)
        else:
            m["pinned"] = action == "pin"
            store.write_meta(m)
            store.bump()
        return done(request)

    @routes.post("/api/items/{id}/convert/{target}")
    async def convert(request):
        store.request_convert(request.match_info["id"], request.match_info["target"])
        return done(request)

    @routes.post("/api/clear")
    async def clear(request):
        for m in store.all():
            if not m.get("pinned"):
                store.delete(m["id"])
        return done(request)

    app.add_routes(routes)
    app.router.add_static("/static/", os.path.join(os.path.dirname(__file__), "static"))

    async def background(app):
        async def loop():
            last_sweep = 0
            while True:
                try:
                    store.check_watch()
                    if time.monotonic() - last_sweep >= 60:
                        store.sweep()
                        last_sweep = time.monotonic()
                except Exception as e:  # keep serving; log and carry on
                    print("background error:", repr(e), flush=True)
                await asyncio.sleep(1)
        task = asyncio.create_task(loop())
        yield
        task.cancel()

    store.resume_watch()
    app.cleanup_ctx.append(background)
    return app


def main():
    store = Store(os.environ.get("DATA_DIR", "/data"),
                  cap=int(os.environ.get("CAP_BYTES", "0")),
                  expire=int(os.environ.get("EXPIRE_SECONDS", "86400")))
    host, _, port = os.environ.get("LISTEN", "0.0.0.0:8080").rpartition(":")
    # Uploads stream straight to disk, so the request-size cap only bounds
    # forms read into memory (text); uploads are bounded by free space.
    web.run_app(make_app(store), host=host, port=int(port), access_log=None)


if __name__ == "__main__":
    main()
