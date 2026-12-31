"""Tests for the LAN clipboard web app (files/app/clipboard.py) and converter.

    python -m pytest roles/applications/clipboard/tests -q

Needs aiohttp. The converter tests also need pillow + pillow-heif (skipped
otherwise), and the video test needs ffmpeg on PATH (skipped otherwise).
"""

import asyncio
import io
import json
import os
import shutil
import subprocess
import sys

import pytest
from aiohttp.test_utils import TestClient, TestServer

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "..", "files", "app")
CONVERT = os.path.join(HERE, "..", "files", "convert", "convert.py")
sys.path.insert(0, APP_DIR)
import clipboard  # noqa: E402

XHR = {"X-Requested-With": "XMLHttpRequest"}


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def run(coro):
    return asyncio.run(coro)


async def client_for(store):
    c = TestClient(TestServer(clipboard.make_app(store)))
    await c.start_server()
    return c


def make_store(tmp_path, cap=0, **kw):
    clock = kw.pop("clock", Clock())
    return clipboard.Store(str(tmp_path), cap=cap, margin=0, clock=clock, **kw), clock


async def put(c, name, data, ctype="application/octet-stream"):
    return await c.put("/api/upload", data=data, headers=dict(XHR, **{
        "X-Filename": name, "Content-Type": ctype}))


# --- basics ------------------------------------------------------------------------

def test_text_roundtrip_and_escaping(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            r = await c.post("/api/text", data={"text": "hello <script>alert(1)</script>\nline 2"}, headers=XHR)
            assert r.status == 200
            page = await (await c.get("/")).text()
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
            assert "<script>alert(1)" not in page
            r = await c.get("/api/items")
            data = await r.json()
            assert len(data["items"]) == 1 and "k-text" in data["items"][0]
            # Empty text is refused.
            r = await c.post("/api/text", data={"text": "   "}, headers=XHR)
            assert r.status == 400
        finally:
            await c.close()
    run(go())


def test_rev_unchanged_gives_304(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            rev = (await (await c.get("/api/items")).json())["rev"]
            r = await c.get("/api/items?rev=" + rev)
            assert r.status == 304
            await c.post("/api/text", data={"text": "x"}, headers=XHR)
            r = await c.get("/api/items?rev=" + rev)
            assert r.status == 200
        finally:
            await c.close()
    run(go())


def test_upload_headers_inline_vs_attachment(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            png = (await (await put(c, "shot.png", b"\x89PNG fake", "image/png")).json())["id"]
            svg = (await (await put(c, "x.svg", b"<svg onload=alert(1)>", "image/svg+xml")).json())["id"]
            htm = (await (await put(c, "page.html", b"<script>alert(1)</script>", "text/html")).json())["id"]
            vid = (await (await put(c, "clip.mp4", b"0123456789" * 100, "video/mp4")).json())["id"]

            r = await c.get("/f/%s/shot.png" % png)
            assert r.headers["Content-Disposition"].startswith("inline")
            assert r.headers["Content-Type"] == "image/png"
            assert r.headers["Content-Security-Policy"] == "sandbox"
            assert r.headers["X-Content-Type-Options"] == "nosniff"

            for item_id, name in ((svg, "x.svg"), (htm, "page.html")):
                r = await c.get("/f/%s/%s" % (item_id, name))
                assert r.headers["Content-Disposition"].startswith("attachment"), name
                assert r.headers["Content-Type"] == "application/octet-stream", name
                assert r.headers["Content-Security-Policy"] == "sandbox"

            # ?dl=1 forces a download even for inline types.
            r = await c.get("/f/%s/shot.png?dl=1" % png)
            assert r.headers["Content-Disposition"].startswith("attachment")

            # Range requests work (iPhone video seeking depends on it).
            r = await c.get("/f/%s/clip.mp4" % vid, headers={"Range": "bytes=10-19"})
            assert r.status == 206 and await r.read() == b"0123456789"

            # The page has its own strict CSP.
            r = await c.get("/")
            assert "script-src 'self'" in r.headers["Content-Security-Policy"]
            assert r.headers["Cache-Control"] == "no-store"
        finally:
            await c.close()
    run(go())


def test_names_cannot_escape_or_inject(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            r = await put(c, "..%2F..%2Fetc%2Fpasswd", b"data")
            m = store.meta((await r.json())["id"])
            assert m["name"] == "passwd"
            assert os.path.isfile(os.path.join(str(tmp_path), "items", m["id"], "blob"))
            r = await put(c, "a%0D%0ASet-Cookie: x=1.txt", b"data")
            m = store.meta((await r.json())["id"])
            assert "\r" not in m["name"] and "\n" not in m["name"]
            # The download name comes from metadata, not from the URL.
            r = await c.get("/f/%s/any-name.txt" % m["id"])
            assert r.status == 200
            assert "Set-Cookie" not in r.headers
            assert "\n" not in r.headers["Content-Disposition"]
            # A line break smuggled into the URL never reaches a handler.
            r = await c.get("/f/%s/evil%%0D%%0Aname" % m["id"])
            assert r.status in (200, 404) and "Set-Cookie" not in r.headers
            # Malformed ids are just 404.
            for bad in ("/f/../../etc/passwd", "/f/ABC/x", "/p/..%2F..", "/c/%s/exe/x" % m["id"]):
                assert (await c.get(bad)).status == 404, bad
        finally:
            await c.close()
    run(go())


def test_nameless_paste_gets_extension(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            r = await put(c, "", b"\x89PNG", "image/png")
            m = store.meta((await r.json())["id"])
            assert m["name"] == "file.png" and m["kind"] == "image"
        finally:
            await c.close()
    run(go())


def test_cross_site_posts_are_refused(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            r = await c.post("/api/text", data={"text": "x"}, headers={"Origin": "https://evil.example"})
            assert r.status == 403
            r = await c.post("/api/text", data={"text": "x"}, headers={"Sec-Fetch-Site": "cross-site"})
            assert r.status == 403
            # Same origin, or an old browser that sends neither header: fine.
            host = "%s:%s" % (c.host, c.port)
            r = await c.post("/api/text", data={"text": "x"}, headers=dict(XHR, Origin="http://" + host))
            assert r.status == 200
            r = await c.post("/api/text", data={"text": "y"}, headers=XHR)
            assert r.status == 200
        finally:
            await c.close()
    run(go())


def test_no_javascript_forms(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            import aiohttp
            form = aiohttp.FormData()
            form.add_field("text", "from the kindle")
            form.add_field("file", b"hello file", filename="notes.pdf", content_type="application/pdf")
            r = await c.post("/upload", data=form, allow_redirects=False)
            assert r.status == 303 and r.headers["Location"] == "/"
            kinds = sorted(m["kind"] for m in store.all())
            assert kinds == ["file", "text"]
            item = [m for m in store.all() if m["kind"] == "file"][0]
            r = await c.post("/api/items/%s/pin" % item["id"], allow_redirects=False)
            assert r.status == 303 and store.meta(item["id"])["pinned"] is True
            r = await c.post("/api/items/%s/delete" % item["id"], allow_redirects=False)
            assert r.status == 303 and store.meta(item["id"]) is None
        finally:
            await c.close()
    run(go())


# --- lifetime and space ------------------------------------------------------------------

def test_expiry_skips_pinned(tmp_path):
    store, clock = make_store(tmp_path)
    a = store.add_text("old unpinned")
    b = store.add_text("old pinned")
    b["pinned"] = True
    store.write_meta(b)
    clock.t += 23 * 3600
    store.sweep()
    assert store.meta(a["id"]) and store.meta(b["id"])
    clock.t += 2 * 3600
    store.sweep()
    assert store.meta(a["id"]) is None
    assert store.meta(b["id"]) is not None


def test_eviction_oldest_unpinned_first(tmp_path):
    store, clock = make_store(tmp_path, cap=120_000)

    async def go():
        c = await client_for(store)
        try:
            ids = []
            for i in range(2):
                ids.append((await (await put(c, "f%d.bin" % i, b"x" * 40_000)).json())["id"])
                clock.t += 10
            # Pin the oldest: the next upload must evict the second one instead.
            await c.post("/api/items/%s/pin" % ids[0], headers=XHR)
            r = await put(c, "f2.bin", b"y" * 50_000)
            assert r.status == 200
            assert store.meta(ids[0]) is not None, "pinned item was evicted"
            assert store.meta(ids[1]) is None, "oldest unpinned item should have gone"
        finally:
            await c.close()
    run(go())


def test_full_of_pinned_is_refused_without_deleting(tmp_path):
    store, clock = make_store(tmp_path, cap=100_000)

    async def go():
        c = await client_for(store)
        try:
            pinned = (await (await put(c, "keep.bin", b"x" * 70_000)).json())["id"]
            await c.post("/api/items/%s/pin" % pinned, headers=XHR)
            loose = (await (await put(c, "loose.bin", b"x" * 10_000)).json())["id"]
            r = await put(c, "big.bin", b"z" * 40_000)
            assert r.status == 507
            assert "unpin or delete" in (await r.json())["error"]
            # Nothing was thrown away for an upload that couldn't fit anyway.
            assert store.meta(loose) is not None and store.meta(pinned) is not None
            assert not [d for d in os.listdir(os.path.join(str(tmp_path), "items"))
                        if not os.path.exists(os.path.join(str(tmp_path), "items", d, "meta.json"))]
        finally:
            await c.close()
    run(go())


def test_clear_keeps_pinned(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            a = store.add_text("a")
            b = store.add_text("b")
            await c.post("/api/items/%s/pin" % b["id"], headers=XHR)
            await c.post("/api/clear", headers=XHR)
            assert store.meta(a["id"]) is None and store.meta(b["id"]) is not None
        finally:
            await c.close()
    run(go())


def test_sweep_removes_half_uploads_and_orphan_jobs(tmp_path):
    store, clock = make_store(tmp_path)
    half = os.path.join(str(tmp_path), "items", "a" * 32)
    os.makedirs(half)
    with open(os.path.join(half, "blob.part"), "wb") as f:
        f.write(b"partial")
    old = clock.t - 2 * 3600
    os.utime(os.path.join(half, "blob.part"), (old, old))
    os.utime(half, (old, old))
    open(os.path.join(str(tmp_path), "jobs", "b" * 32 + ".jpg"), "w").close()
    clock.t = max(clock.t, os.path.getmtime(half) + 2 * 3600)
    store.sweep()
    assert not os.path.exists(half)
    assert os.listdir(os.path.join(str(tmp_path), "jobs")) == []


# --- conversions -------------------------------------------------------------------------

def test_convert_targets(tmp_path):
    store, _ = make_store(tmp_path)

    def item(name, probe=None, inspect=None):
        ext = os.path.splitext(name)[1]
        m = {"id": store.new_id(), "name": name, "ext": ext, "kind": clipboard.kind_for(ext),
             "size": 1, "created": 0, "pinned": False}
        os.makedirs(store.path(m["id"]))
        if probe is not None:
            with open(store.path(m["id"], "probe.json"), "w") as f:
                json.dump(probe, f)
        if inspect:
            with open(store.path(m["id"], "job-inspect.json"), "w") as f:
                json.dump({"state": inspect}, f)
        return m

    assert store.convert_target(item("a.tiff")) == "jpg"
    assert store.convert_target(item("a.HEIC".lower())) == "jpg"
    assert store.convert_target(item("a.png")) == "jpg"
    assert store.convert_target(item("a.jpg")) is None
    assert store.convert_target(item("a.mov")) == "mp4"
    assert store.convert_target(item("a.mkv")) == "mp4"
    assert store.convert_target(item("a.mp4", inspect="queued")) is None
    assert store.convert_target(item("a.mp4", inspect="failed")) == "mp4"
    assert store.convert_target(item("a.mp4", probe={"vcodec": "h264", "acodec": "aac"})) is None
    assert store.convert_target(item("a.mp4", probe={"vcodec": "hevc", "acodec": "aac"})) == "mp4"
    assert store.convert_target(item("a.flac")) == "mp3"
    assert store.convert_target(item("a.mp3")) is None
    assert store.convert_target(item("a.zip")) is None


def test_convert_queue_and_result(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            item_id = (await (await put(c, "scan.tiff", b"II*\x00fake", "image/tiff")).json())["id"]
            # A TIFF can't be shown by browsers: a preview job is queued at upload.
            assert os.path.exists(os.path.join(str(tmp_path), "jobs", item_id + ".inspect"))
            rev = store.rev
            r = await c.post("/api/items/%s/convert/jpg" % item_id, headers=XHR)
            assert r.status == 200
            assert os.path.exists(os.path.join(str(tmp_path), "jobs", item_id + ".jpg"))
            assert store.job(item_id, "jpg")["state"] == "queued"
            assert "Waiting to convert to JPG" in "".join((await (await c.get("/api/items")).json())["items"])
            # Asking twice doesn't queue twice; an unsupported target is 404.
            assert (await c.post("/api/items/%s/convert/jpg" % item_id, headers=XHR)).status == 200
            assert (await c.post("/api/items/%s/convert/mp4" % item_id, headers=XHR)).status == 404
            # The converter (simulated) finishes: the page notices via check_watch.
            d = os.path.join(str(tmp_path), "items", item_id)
            with open(os.path.join(d, "out.jpg"), "wb") as f:
                f.write(b"\xff\xd8jpeg")
            with open(os.path.join(d, "job-jpg.json"), "w") as f:
                json.dump({"state": "done", "progress": 100, "t": 0}, f)
            with open(os.path.join(d, "job-inspect.json"), "w") as f:
                json.dump({"state": "done", "progress": 100, "t": 0}, f)
            store.check_watch()
            assert store.rev != rev
            assert not store.watch, "finished items should no longer be watched"
            html = "".join((await (await c.get("/api/items")).json())["items"])
            assert "/c/%s/jpg/scan.jpg" % item_id in html
            r = await c.get("/c/%s/jpg/whatever" % item_id)
            assert r.status == 200 and await r.read() == b"\xff\xd8jpeg"
            assert r.headers["Content-Disposition"].startswith('attachment; filename="scan.jpg"')
            # Deleting the item takes queued jobs with it.
            await c.post("/api/items/%s/delete" % item_id, headers=XHR)
            assert os.listdir(os.path.join(str(tmp_path), "jobs")) == []
        finally:
            await c.close()
    run(go())


def test_stuck_job_is_marked_failed(tmp_path):
    store, clock = make_store(tmp_path)
    m = store.add_text("x")
    store.enqueue(m["id"], "jpg")
    clock.t += 3 * 3600
    store.sweep()
    assert store.job(m["id"], "jpg")["state"] == "failed"


# --- the converter itself -------------------------------------------------------------------

def _convert(tmp_path, data_writer, ext, kind, target):
    work = tmp_path / "work"
    work.mkdir()
    data_writer(str(work / "blob"))
    (work / "meta.json").write_text(json.dumps({"kind": kind, "ext": ext, "name": "x" + ext}))
    p = subprocess.run([sys.executable, CONVERT, target], env=dict(os.environ, WORK=str(work)),
                       capture_output=True, text=True, timeout=300)
    state = json.loads((work / ("job-%s.json" % target)).read_text())
    return p, state, work


def test_converter_tiff_with_alpha_to_jpg(tmp_path):
    Image = pytest.importorskip("PIL.Image")
    pytest.importorskip("pillow_heif")

    def write(path):
        Image.new("RGBA", (300, 200), (255, 0, 0, 0)).save(path, "TIFF")
    p, state, work = _convert(tmp_path, write, ".tiff", "image", "jpg")
    assert p.returncode == 0, p.stderr
    assert state["state"] == "done"
    out = Image.open(str(work / "out.jpg"))
    assert out.format == "JPEG" and out.size == (300, 200)
    assert out.getpixel((10, 10)) == (255, 255, 255) or sum(out.getpixel((10, 10))) > 740  # transparent -> white


def test_converter_heic_preview(tmp_path):
    Image = pytest.importorskip("PIL.Image")
    pillow_heif = pytest.importorskip("pillow_heif")
    pillow_heif.register_heif_opener()

    def write(path):
        try:
            Image.new("RGB", (4000, 3000), (0, 128, 255)).save(path, "HEIF")
        except Exception as e:  # wheel without an HEVC encoder
            pytest.skip("can't encode HEIC here: %s" % e)
    p, state, work = _convert(tmp_path, write, ".heic", "image", "inspect")
    assert p.returncode == 0, p.stderr
    prev = Image.open(str(work / "preview.jpg"))
    assert max(prev.size) == 1600


def test_converter_reports_garbage_cleanly(tmp_path):
    pytest.importorskip("PIL.Image")
    pytest.importorskip("pillow_heif")
    p, state, _ = _convert(tmp_path, lambda path: open(path, "wb").write(b"not an image"), ".tiff", "image", "jpg")
    assert p.returncode == 1
    assert state["state"] == "failed" and "can't be converted" in state["error"]


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg not installed")
def test_converter_video_to_mp4(tmp_path):
    def write(path):
        subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i",
                        "testsrc=duration=2:size=2560x1440:rate=30", "-f", "lavfi", "-i",
                        "sine=duration=2", "-c:v", "mpeg4", "-c:a", "pcm_s16le", "-f", "matroska", path],
                       check=True)
    p, state, work = _convert(tmp_path, write, ".mkv", "video", "mp4")
    assert p.returncode == 0, p.stderr
    probe = json.loads((work / "probe.json").read_text())
    assert probe["vcodec"] == "mpeg4"
    out = subprocess.run(["ffprobe", "-v", "error", "-show_streams", "-of", "json", str(work / "out.mp4")],
                         capture_output=True, text=True, check=True)
    streams = json.loads(out.stdout)["streams"]
    v = [s for s in streams if s["codec_type"] == "video"][0]
    assert v["codec_name"] == "h264" and v["height"] == 1080 and v["pix_fmt"] == "yuv420p"
    assert [s for s in streams if s["codec_type"] == "audio"][0]["codec_name"] == "aac"


# --- text, table and document previews -----------------------------------------------------

def _item_html(c_json, item_id):
    import re
    html = "".join(c_json["items"])
    return re.search(r'<li[^>]*id="i-%s".*?</li>' % item_id, html, re.S).group(0)


def test_text_file_previews(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            short = (await (await put(c, "notes.txt", b"hello\nworld")).json())["id"]
            long_text = "\n".join("line %d" % i for i in range(200)).encode()
            long_id = (await (await put(c, "app.log", long_text)).json())["id"]
            big = (await (await put(c, "huge.txt", b"x" * (clipboard.PREVIEW_FILE_MAX + 1))).json())["id"]
            mid = (await (await put(c, "mid.json", b"[" + b"1," * 40000 + b"1]")).json())["id"]
            sniffed = (await (await put(c, "README", b"plain text without an extension")).json())["id"]
            binary = (await (await put(c, "blob.bin", b"\x00\x01\x02binary")).json())["id"]
            html_file = (await (await put(c, "page.html", b"<script>alert(1)</script><b>x</b>")).json())["id"]
            data = await (await c.get("/api/items")).json()

            li = _item_html(data, short)
            assert '<pre class="text">hello\nworld</pre>' in li
            assert "Show all" not in li and 'class="copy js"' in li

            li = _item_html(data, long_id)
            assert 'class="clip long"' in li and "Show all" in li and "line 199" in li

            li = _item_html(data, big)
            assert "Too large to preview" in li and "<pre" not in li and 'class="copy' not in li

            li = _item_html(data, mid)  # 80 KB: previewed, but only the first 64 KB
            assert "Showing the first 64 KB" in li and 'class="copy' not in li

            assert "plain text without an extension" in _item_html(data, sniffed)
            li = _item_html(data, binary)
            assert "<pre" not in li and 'class="badge"' in li

            li = _item_html(data, html_file)  # shown as text, never rendered
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in li and "<script>" not in li
        finally:
            await c.close()
    run(go())


def test_csv_and_tsv_tables(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            csv_id = (await (await put(c, "people.csv", b'name,age\n"Smith, J",42\n<b>x</b>,7\n')).json())["id"]
            semi = (await (await put(c, "eu.csv", b"a;b;c\n1;2;3\n")).json())["id"]
            tsv = (await (await put(c, "t.tsv", b"x\ty\n1\t2\n")).json())["id"]
            rows = b"n,v\n" + b"".join(b"%d,%d\n" % (i, i) for i in range(500))
            many = (await (await put(c, "many.csv", rows)).json())["id"]
            one_col = (await (await put(c, "list.csv", b"apples\npears\n")).json())["id"]
            data = await (await c.get("/api/items")).json()

            li = _item_html(data, csv_id)
            assert "<th>name</th><th>age</th>" in li and "<td>Smith, J</td>" in li
            assert "&lt;b&gt;x&lt;/b&gt;" in li
            assert "<td>1</td><td>2</td><td>3</td>" in _item_html(data, semi)
            assert "<td>1</td><td>2</td>" in _item_html(data, tsv)
            li = _item_html(data, many)
            assert "Showing the first 200 rows" in li and li.count("<tr>") == 200
            assert "Show all" in li
            # A single column isn't a table: shown as text instead.
            li = _item_html(data, one_col)
            assert "<table" not in li and "apples" in li
        finally:
            await c.close()
    run(go())


def test_documents_queue_preview_and_render(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            doc = (await (await put(c, "letter.docx", b"PK fake")).json())["id"]
            sheet = (await (await put(c, "budget.xlsx", b"PK fake")).json())["id"]
            jobs = os.listdir(os.path.join(str(tmp_path), "jobs"))
            assert doc + ".inspect" in jobs and sheet + ".inspect" in jobs
            data = await (await c.get("/api/items")).json()
            assert "reading the document" in _item_html(data, doc)
            # The converter (simulated) writes the previews.
            d = lambda i, n: os.path.join(str(tmp_path), "items", i, n)
            open(d(doc, "preview.txt"), "w", encoding="utf-8", newline="").write("Dear <you>,\nthanks.")
            open(d(sheet, "preview.csv"), "w", encoding="utf-8", newline="").write("item,cost\nrent,1000\n")
            for i in (doc, sheet):
                json.dump({"state": "done"}, open(d(i, "job-inspect.json"), "w"))
            data = await (await c.get("/api/items")).json()
            assert "Dear &lt;you&gt;,\nthanks." in _item_html(data, doc)
            li = _item_html(data, sheet)
            assert "<td>rent</td><td>1000</td>" in li and "First sheet only" in li
        finally:
            await c.close()
    run(go())


def _zip(path, members):
    import zipfile
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)


def test_converter_docx_odt_xlsx(tmp_path):
    W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    docx = ('<w:document %s><w:body><w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:tab/><w:t>world</w:t></w:r></w:p>'
            '<w:p><w:r><w:t>Second &amp; last</w:t></w:r></w:p></w:body></w:document>' % W)
    p, state, work = _convert(tmp_path, lambda path: _zip(path, {"word/document.xml": docx}), ".docx", "file", "inspect")
    assert p.returncode == 0, p.stderr
    assert (work / "preview.txt").read_text(encoding="utf-8") == "Hello\tworld\nSecond & last"

    T = 'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
    odt = ('<office:document-content %s><office:body><office:text><text:h>Title</text:h>'
           '<text:p>a<text:s text:c="2"/>b<text:span> c</text:span></text:p></office:text></office:body>'
           '</office:document-content>' % T)
    shutil.rmtree(str(tmp_path / "work"))
    p, state, work = _convert(tmp_path, lambda path: _zip(path, {"content.xml": odt}), ".odt", "file", "inspect")
    assert p.returncode == 0, p.stderr
    assert (work / "preview.txt").read_text(encoding="utf-8") == "Title\na  b c"

    X = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    shared = '<sst %s><si><t>item</t></si><si><t>cost</t></si><si><t>rent</t></si></sst>' % X
    sheet = ('<worksheet %s><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
             '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="C2"><v>1000</v></c></row></sheetData></worksheet>' % X)
    shutil.rmtree(str(tmp_path / "work"))
    p, state, work = _convert(tmp_path, lambda path: _zip(path, {
        "xl/sharedStrings.xml": shared, "xl/worksheets/sheet1.xml": sheet,
        "xl/worksheets/sheet2.xml": "<worksheet %s/>" % X}), ".xlsx", "file", "inspect")
    assert p.returncode == 0, p.stderr
    assert (work / "preview.csv").read_text(encoding="utf-8") == "item,cost\nrent,,1000\n"

    shutil.rmtree(str(tmp_path / "work"))
    p, state, _ = _convert(tmp_path, lambda path: open(path, "wb").write(b"not a zip"), ".docx", "file", "inspect")
    assert p.returncode == 1 and "Not a valid docx" in state["error"]


# --- private clipboards (/private/, per signed-in person) ---------------------------

ALICE = dict(XHR, **{"X-Authentik-Username": "alice@example.com"})
BOB = dict(XHR, **{"X-Authentik-Username": "bob@example.com"})


def test_private_spaces_are_separate(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            await c.post("/api/text", data={"text": "open note"}, headers=XHR)
            r = await c.post("/private/api/text", data={"text": "alice secret"}, headers=ALICE)
            secret = (await r.json())["id"]

            open_page = await (await c.get("/")).text()
            assert "open note" in open_page and "alice secret" not in open_page

            alice = await (await c.get("/private/", headers=ALICE)).text()
            assert "alice secret" in alice and "open note" not in alice
            assert 'action="/private/api/clear"' in alice and 'href="/static/' in alice

            bob = await (await c.get("/private/", headers=BOB)).text()
            assert "alice secret" not in bob and "open note" not in bob

            items = await (await c.get("/private/api/items", headers=ALICE)).json()
            assert len(items["items"]) == 1 and "/private/f/" in items["items"][0]

            # Someone else's item: not through the open space, not as Bob.
            assert (await c.get("/f/%s/x" % secret)).status == 404
            assert (await c.get("/private/f/%s/x" % secret, headers=BOB)).status == 404
            assert (await c.post("/api/items/%s/delete" % secret, headers=XHR)).status == 404
            assert (await c.post("/private/api/items/%s/delete" % secret, headers=BOB)).status == 404
            assert store.meta(secret) is not None
            assert (await c.get("/private/f/%s/x" % secret, headers=ALICE)).status == 200
        finally:
            await c.close()
    run(go())


def test_private_needs_the_signed_in_user(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            assert (await c.get("/private/")).status == 403
            assert (await c.post("/private/api/text", data={"text": "x"}, headers=XHR)).status == 403
            r = await c.get("/private", allow_redirects=False)
            assert r.status == 301 and r.headers["Location"] == "/private/"
            assert store.all() == []
        finally:
            await c.close()
    run(go())


def test_clear_stays_in_its_space(tmp_path):
    store, _ = make_store(tmp_path)

    async def go():
        c = await client_for(store)
        try:
            o = store.add_text("open")
            a = store.add_text("mine", owner=clipboard.owner_for("alice@example.com"))
            await c.post("/private/api/clear", headers=ALICE)
            assert store.meta(a["id"]) is None and store.meta(o["id"]) is not None
            b = store.add_text("mine again", owner=clipboard.owner_for("alice@example.com"))
            await c.post("/api/clear", headers=XHR)
            assert store.meta(o["id"]) is None and store.meta(b["id"]) is not None
        finally:
            await c.close()
    run(go())


def test_eviction_stays_within_the_owner(tmp_path):
    store, clock = make_store(tmp_path, cap=120_000)

    async def go():
        c = await client_for(store)
        try:
            theirs = (await (await put(c, "open.bin", b"x" * 60_000)).json())["id"]
            clock.t += 10
            r = await c.put("/private/api/upload", data=b"y" * 40_000, headers=dict(ALICE, **{
                "X-Filename": "a.bin", "Content-Type": "application/octet-stream"}))
            mine = (await r.json())["id"]
            clock.t += 10
            # Alice needs more room: only her own old item may go.
            r = await c.put("/private/api/upload", data=b"z" * 50_000, headers=dict(ALICE, **{
                "X-Filename": "b.bin", "Content-Type": "application/octet-stream"}))
            assert r.status == 200
            assert store.meta(theirs) is not None, "someone else's item was evicted"
            assert store.meta(mine) is None
            # Bigger than her share can ever free: refused, nothing else deleted.
            r = await c.put("/private/api/upload", data=b"w" * 100_000, headers=dict(ALICE, **{
                "X-Filename": "c.bin", "Content-Type": "application/octet-stream"}))
            assert r.status == 507 and store.meta(theirs) is not None
        finally:
            await c.close()
    run(go())


def test_old_items_without_owner_stay_open(tmp_path):
    store, _ = make_store(tmp_path)
    m = store.add_text("from before")
    m.pop("owner")
    store.write_meta(m)
    assert [x["id"] for x in store.all(None)] == [m["id"]]
    assert store.all(clipboard.owner_for("alice@example.com")) == []
