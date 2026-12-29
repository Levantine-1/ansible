#!/usr/bin/env python3
"""Talk to the old DD-WRT router: a small telnet client and a full backup.

DD-WRT (build 40559) has telnet but no SSH, and its busybox has no way to
send a file except curl. So `backup` opens a one-off HTTP receiver, has the
router curl each flash partition to it, and compares md5sums at both ends.
It only reads from the router.

    ddwrt.py backup OUTDIR --listen 10.69.69.50   (password in $DDWRT_PASSWORD)

Also imported by cutover.py. Standard library only: runs on service and on
the Windows PC.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import socket
import threading
import time
import urllib.request

ROUTER = "10.69.69.1"
IAC = 255


class Telnet:
    def __init__(self, password, host=ROUTER, user="root"):
        self.s = socket.create_connection((host, 23), 10)
        self.s.settimeout(1)
        self.n = 0
        self._until(rb"ogin: ?$", 15)
        self.s.sendall(user.encode() + b"\r\n")
        self._until(rb"assword: ?$", 15)
        self.s.sendall(password.encode() + b"\r\n")
        self._until(rb"# ?$", 15)

    def _until(self, pattern, timeout):
        out, end = b"", time.time() + timeout
        while time.time() < end:
            try:
                c = self.s.recv(65536)
            except socket.timeout:
                continue
            if not c:
                raise ConnectionError("router closed the connection")
            i = 0
            while i < len(c):
                if c[i] == IAC and i + 2 < len(c):
                    cmd, opt = c[i + 1], c[i + 2]
                    if cmd == 253:      # DO -> WONT
                        self.s.sendall(bytes([IAC, 252, opt]))
                    elif cmd == 251:    # WILL -> DO echo/SGA, DONT the rest
                        self.s.sendall(bytes([IAC, 253 if opt in (1, 3) else 254, opt]))
                    i += 3
                else:
                    out += c[i:i + 1]
                    i += 1
            if re.search(pattern, out):
                return out
        raise TimeoutError(f"no {pattern!r} from the router; got {out[-300:]!r}")

    def run(self, cmd, timeout=30):
        """Run cmd; return (exit status, output)."""
        self.n += 1
        # The '' keeps the echoed command line from matching the marker.
        self.s.sendall(f"echo S''T{self.n}; {cmd}; echo E''N{self.n}:$?:\r\n".encode())
        out = self._until(rb"EN%d:\d+:" % self.n, timeout)
        m = re.search(rb"ST%d\r?\n(.*)EN%d:(\d+):" % (self.n, self.n), out, re.S)
        if not m:
            raise RuntimeError(f"cannot parse reply: {out[-300:]!r}")
        return int(m.group(2)), m.group(1).decode(errors="replace").replace("\r\n", "\n")

    def check(self, cmd, timeout=30):
        rc, out = self.run(cmd, timeout)
        if rc:
            raise RuntimeError(f"router command failed ({rc}): {cmd}\n{out}")
        return out


def parse_nvram(blob):
    """nvrambak.bin: 'DD-WRT', u16 count, then (u8 len, name, u16 len, value)."""
    if blob[:6] != b"DD-WRT":
        raise ValueError("not a DD-WRT settings backup")
    i, kv = 8, {}
    while i < len(blob):
        n = blob[i]
        k = blob[i + 1:i + 1 + n].decode(errors="replace")
        i += 1 + n
        ln = blob[i] | blob[i + 1] << 8
        kv[k] = blob[i + 2:i + 2 + ln].decode(errors="replace")
        i += 2 + ln
    return kv


def fetch_nvrambak(password, user="root"):
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = urllib.request.Request(f"http://{ROUTER}/nvrambak.bin", headers={
        "Authorization": "Basic " + auth, "Referer": f"http://{ROUTER}/config.asp"})
    return urllib.request.urlopen(req, timeout=30).read()


def receiver(outdir, listen):
    """HTTP PUT receiver that accepts only the router. Returns (server, md5s)."""
    got = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            name = os.path.basename(self.path)
            if self.client_address[0] != ROUTER or not re.fullmatch(r"mtd\d+\.bin", name):
                self.send_error(403)
                return
            md5 = hashlib.md5()
            if self.headers.get("Expect"):
                self.send_response_only(100)
                self.end_headers()
            with open(os.path.join(outdir, name), "wb") as f:
                while True:     # curl -T - sends chunked
                    size = int(self.rfile.readline().split(b";")[0], 16)
                    data = self.rfile.read(size)
                    self.rfile.readline()
                    if not size:
                        break
                    f.write(data)
                    md5.update(data)
            got[name] = md5.hexdigest()
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    H.protocol_version = "HTTP/1.1"
    srv = http.server.ThreadingHTTPServer((listen, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, got


def dump_mtd(t, n, srv, got):
    name = f"mtd{n}.bin"
    url = f"http://{srv.server_address[0]}:{srv.server_address[1]}/{name}"
    t.check(f"dd if=/dev/mtd{n} bs=128k 2>/dev/null | curl -s -f -T - {url}", 300)
    want = t.check(f"dd if=/dev/mtd{n} bs=128k 2>/dev/null | md5sum", 120).split()[0]
    ok = got.get(name) == want
    print(f"mtd{n}: {'ok' if ok else 'MISMATCH'} {want}", flush=True)
    return ok


def backup(password, user, outdir, listen, only=None):
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    blob = fetch_nvrambak(password, user)
    kv = parse_nvram(blob)
    with open(os.path.join(outdir, "nvrambak.bin"), "wb") as f:
        f.write(blob)
    with open(os.path.join(outdir, "nvram.json"), "w") as f:
        json.dump(kv, f, indent=1, sort_keys=True)
    print(f"nvrambak.bin: {len(blob)} bytes, {len(kv)} settings", flush=True)
    t = Telnet(password)
    with open(os.path.join(outdir, "state.txt"), "w") as f:
        for c in ("cat /proc/mtd", "cat /proc/cmdline", "ubootenv list", "cat /tmp/dnsmasq.conf",
                  "cat /tmp/dnsmasq.leases", "ifconfig", "ip route", "iptables -L -n -v",
                  "iptables -t nat -L -n -v"):
            f.write(f"### {c}\n{t.run(c)[1]}\n")
    mtds = only or [int(x) for x in re.findall(r"^mtd(\d+):", t.check("cat /proc/mtd"), re.M)]
    srv, got = receiver(outdir, listen)
    bad = [n for n in mtds if not dump_mtd(t, n, srv, got)]
    srv.shutdown()
    with open(os.path.join(outdir, "MD5SUMS"), "w") as f:
        f.writelines(f"{m}  {n}\n" for n, m in sorted(got.items()))
    if bad:
        raise SystemExit(f"checksum mismatch on mtd {bad}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["backup"])
    ap.add_argument("outdir")
    ap.add_argument("--listen", required=True, help="this machine's address on the home LAN")
    ap.add_argument("--only", type=int, nargs="*")
    a = ap.parse_args()
    backup(os.environ["DDWRT_PASSWORD"], os.environ.get("DDWRT_USER", "root"), a.outdir, a.listen, a.only)
