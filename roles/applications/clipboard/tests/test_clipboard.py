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
