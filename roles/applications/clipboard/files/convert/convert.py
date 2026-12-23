#!/usr/bin/env python3
"""Clipboard converter: one job, then exit.

Run by clipboard-convert-runner.sh on dockerhost1 as a throwaway container
(`docker run --rm --network none --read-only ...`) with exactly one item's
directory mounted at /work. It parses untrusted uploads (HEIC, TIFF, any
video), which is why it is sandboxed and never long-lived.

    convert.py inspect   preview.jpg for HEIC/TIFF; probe.json for videos;
                         preview.txt for .docx/.odt, preview.csv for .xlsx
    convert.py jpg       out.jpg   (any image -> JPEG, EXIF-rotated, flattened)
    convert.py mp4       out.mp4   (H.264 + AAC, at most 1080p, faststart)
    convert.py mp3       out.mp3

State goes to /work/job-<target>.json ({state, progress, error}), which the
clipboard app shows on the page.
"""

import csv
import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile
import xml.etree.ElementTree as ET

WORK = os.environ.get("WORK", "/work")
SRC = os.path.join(WORK, "blob")
PREVIEW_MAX = 1600


def state(target, st, progress=0, error=None):
    data = {"state": st, "progress": int(progress), "t": time.time()}
    if error:
        data["error"] = error[:300]
    tmp = os.path.join(WORK, "job-%s.json.tmp" % target)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, os.path.join(WORK, "job-%s.json" % target))


def meta():
    with open(os.path.join(WORK, "meta.json"), encoding="utf-8") as f:
        return json.load(f)


# ---- images -------------------------------------------------------------------
def open_image():
    from PIL import Image, ImageOps
    import pillow_heif
    pillow_heif.register_heif_opener()
    Image.MAX_IMAGE_PIXELS = 200_000_000  # big panoramas yes, decompression bombs no
    img = Image.open(SRC)
    img.seek(0)  # first frame of a GIF / first page of a TIFF
    img = ImageOps.exif_transpose(img)
    if img.mode in ("RGBA", "LA", "P", "PA") or "transparency" in img.info:
        img = img.convert("RGBA")
        flat = Image.new("RGB", img.size, (255, 255, 255))
        flat.paste(img, mask=img.getchannel("A"))
        img = flat
    elif img.mode != "RGB":
        img = img.convert("RGB")
    return img


def save_jpeg(img, path, quality):
    tmp = path + ".part"
    img.save(tmp, "JPEG", quality=quality, optimize=True, progressive=True)
    os.replace(tmp, path)


def to_jpg():
    save_jpeg(open_image(), os.path.join(WORK, "out.jpg"), 90)


def make_preview():
    img = open_image()
    img.thumbnail((PREVIEW_MAX, PREVIEW_MAX))
    save_jpeg(img, os.path.join(WORK, "preview.jpg"), 82)


# ---- audio / video ------------------------------------------------------------------
def probe():
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-print_format", "json", "-show_streams", "-show_format", SRC],
        capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise RuntimeError("Couldn't read this file: " + (out.stderr.strip().splitlines() or ["unknown error"])[-1])
    data = json.loads(out.stdout)
    v = next((s for s in data.get("streams", []) if s.get("codec_type") == "video"
              and not s.get("disposition", {}).get("attached_pic")), None)
    a = next((s for s in data.get("streams", []) if s.get("codec_type") == "audio"), None)
    return {
        "vcodec": v and v.get("codec_name"),
        "acodec": a and a.get("codec_name"),
        "width": v and v.get("width"),
        "height": v and v.get("height"),
        "transfer": v and v.get("color_transfer"),
        "pix_fmt": v and v.get("pix_fmt"),
        "duration": float(data.get("format", {}).get("duration") or 0),
    }


def write_probe(p):
    tmp = os.path.join(WORK, "probe.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(p, f)
    os.replace(tmp, os.path.join(WORK, "probe.json"))


def run_ffmpeg(args, target, duration):
    """Run ffmpeg, reporting progress from its -progress output."""
    cmd = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
           "-i", SRC] + args + ["-progress", "pipe:1", "-nostats"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    last = 0
    for line in proc.stdout:
        m = re.match(r"out_time_us=(\d+)", line)
        if m and duration > 0:
            pct = min(99, int(int(m.group(1)) / 1e6 / duration * 100))
            if pct != last:
                state(target, "running", pct)
                last = pct
    err = proc.stderr.read()
    proc.wait()
    if proc.returncode != 0:
        lines = [l for l in err.strip().splitlines() if l.strip()]
        raise RuntimeError("ffmpeg failed: " + (lines[-1] if lines else "exit %d" % proc.returncode))


def scale_filter(p):
    # At most 1080p on the short side (1920x1080 or 1080x1920), even dimensions.
    return ("scale='if(gte(iw,ih),-2,min(1080,iw))':'if(gte(iw,ih),min(1080,ih),-2)'")


def to_mp4(target):
    p = probe()
    write_probe(p)
    if not p["vcodec"]:
        raise RuntimeError("No video stream in this file")
    hdr = p.get("transfer") in ("arib-std-b67", "smpte2084")
    base_vf = scale_filter(p)
    tonemap = ("zscale=t=linear:npl=100,format=gbrpf32le,zscale=p=bt709,"
               "tonemap=hable:desat=0,zscale=t=bt709:m=bt709:r=tv,")
    out = os.path.join(WORK, "out.mp4")
    part = out + ".part.mp4"

    def args(vf):
        return ["-map", "0:v:0", "-map", "0:a:0?", "-map_metadata", "0",
                "-vf", vf + ",format=yuv420p",
                "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
                "-profile:v", "high", "-level", "4.1", "-threads", "3",
                "-c:a", "aac", "-b:a", "160k", "-ac", "2",
                "-movflags", "+faststart", part]
    try:
        # iPhone HDR (HLG / Dolby Vision) looks washed out unless tone-mapped to SDR.
        run_ffmpeg(args((tonemap if hdr else "") + base_vf), target, p["duration"])
    except RuntimeError:
        if not hdr:
            raise
        run_ffmpeg(args(base_vf), target, p["duration"])
    os.replace(part, out)


def to_mp3(target):
    p = probe()
    if not p["acodec"]:
        raise RuntimeError("No audio in this file")
    out = os.path.join(WORK, "out.mp3")
    part = out + ".part.mp3"
    run_ffmpeg(["-vn", "-map", "0:a:0", "-c:a", "libmp3lame", "-q:a", "2", part], target, p["duration"])
    os.replace(part, out)


# ---- office documents (text preview only) -------------------------------------------
# .docx/.odt/.xlsx are zip files of XML. Only the text is wanted, so the
# standard library is enough. Untrusted input: each archive member is
# size-checked before it's read (zip bombs), and expat refuses entity
# expansion attacks.
PREVIEW_TEXT_MAX = 64 * 1024 + 1   # one past the app's limit, so it can say "truncated"
MEMBER_MAX = 64 * 1024 * 1024
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
X = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
TEXT_NS = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"


def zip_xml(z, name):
    info = z.getinfo(name)
    if info.file_size > MEMBER_MAX:
        raise RuntimeError("Document too large to preview")
    with z.open(info) as f:
        return ET.parse(f).getroot()


def docx_text(z):
    out = []
    for p in zip_xml(z, "word/document.xml").iter(W + "p"):
        line = []
        for el in p.iter():
            if el.tag == W + "t" and el.text:
                line.append(el.text)
            elif el.tag == W + "tab":
                line.append("\t")
            elif el.tag in (W + "br", W + "cr"):
                line.append("\n")
        out.append("".join(line))
        if sum(len(x) for x in out) > PREVIEW_TEXT_MAX:
            break
    return "\n".join(out)


def odt_text(z):
    out = []

    def walk(el, buf):
        if el.text:
            buf.append(el.text)
        for child in el:
            if child.tag == TEXT_NS + "s":
                buf.append(" " * int(child.get(TEXT_NS + "c", "1")))
            elif child.tag == TEXT_NS + "tab":
                buf.append("\t")
            elif child.tag == TEXT_NS + "line-break":
                buf.append("\n")
            else:
                walk(child, buf)
            if child.tail:
                buf.append(child.tail)

    for el in zip_xml(z, "content.xml").iter():
        if el.tag in (TEXT_NS + "p", TEXT_NS + "h"):
            buf = []
            walk(el, buf)
            out.append("".join(buf))
            if sum(len(x) for x in out) > PREVIEW_TEXT_MAX:
                break
    return "\n".join(out)


def col_index(ref):
    n = 0
    for ch in re.match(r"[A-Z]+", ref).group(0):
        n = n * 26 + ord(ch) - 64
    return n - 1


def xlsx_rows(z, max_rows=201, max_cols=30):
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in zip_xml(z, "xl/sharedStrings.xml").iter(X + "si"):
            shared.append("".join(t.text or "" for t in si.iter(X + "t")))
    sheets = sorted((n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n)),
                    key=lambda n: int(re.search(r"(\d+)", n.rsplit("/", 1)[1]).group(1)))
    if not sheets:
        return []
    rows = []
    for row in zip_xml(z, sheets[0]).iter(X + "row"):
        cells = {}
        for c in row.iter(X + "c"):
            ref, t = c.get("r", ""), c.get("t")
            idx = col_index(ref) if ref else len(cells)
            if idx >= max_cols:
                continue
            if t == "inlineStr":
                val = "".join(x.text or "" for x in c.iter(X + "t"))
            else:
                v = c.find(X + "v")
                val = v.text if v is not None and v.text else ""
                if t == "s" and val.isdigit() and int(val) < len(shared):
                    val = shared[int(val)]
                elif t == "b":
                    val = "TRUE" if val == "1" else "FALSE"
            cells[idx] = val
        if cells:
            rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
        if len(rows) >= max_rows:
            break
    return rows


def write_text_file(name, text):
    tmp = os.path.join(WORK, name + ".part")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text[:PREVIEW_TEXT_MAX])
    os.replace(tmp, os.path.join(WORK, name))


def document_preview(ext):
    try:
        z = zipfile.ZipFile(SRC)
    except zipfile.BadZipFile:
        raise RuntimeError("Not a valid %s document" % ext.lstrip("."))
    with z:
        if ext == ".docx":
            write_text_file("preview.txt", docx_text(z))
        elif ext == ".odt":
            write_text_file("preview.txt", odt_text(z))
        elif ext == ".xlsx":
            buf = io.StringIO()
            csv.writer(buf, lineterminator="\n").writerows(xlsx_rows(z))
            write_text_file("preview.csv", buf.getvalue())


def inspect():
    m = meta()
    if m["kind"] == "video":
        write_probe(probe())
    elif m["kind"] == "image":
        make_preview()
    elif m.get("ext") in (".docx", ".odt", ".xlsx"):
        document_preview(m["ext"])


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else ""
    if target not in ("inspect", "jpg", "mp4", "mp3"):
        print("usage: convert.py inspect|jpg|mp4|mp3", file=sys.stderr)
        return 2
    state(target, "running", 0)
    try:
        if target == "inspect":
            inspect()
        elif target == "jpg":
            to_jpg()
        elif target == "mp4":
            to_mp4(target)
        else:
            to_mp3(target)
    except Exception as e:  # report anything to the page, never a stack trace
        for leftover in ("out.jpg.part", "out.mp4.part.mp4", "out.mp3.part.mp3", "preview.jpg.part",
                         "preview.txt.part", "preview.csv.part"):
            try:
                os.remove(os.path.join(WORK, leftover))
            except OSError:
                pass
        msg = str(e) or e.__class__.__name__
        if "cannot identify image file" in msg:
            msg = "This image format can't be converted."
        state(target, "failed", 0, msg)
        print("failed:", msg, file=sys.stderr)
        return 1
    state(target, "done", 100)
    return 0


if __name__ == "__main__":
    sys.exit(main())
