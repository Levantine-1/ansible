#!/usr/bin/env python3
"""One-off: flash OpenWrt into the WRT3200ACM's boot slot 2 from DD-WRT.

Runs on service (home LAN, needs no internet), started detached because the
house goes offline. DD-WRT in slot 1 is not touched.

    DDWRT_PASSWORD=... cutover.py check IMAGE    # everything but the flash
    DDWRT_PASSWORD=... cutover.py flash IMAGE    # write, verify, reboot
    cutover.py watch                             # wait, test, then confirm

Unless `watch` confirms, the router goes back to DD-WRT by itself 20 minutes
after OpenWrt boots (files/ddwrt-guard).
"""
import hashlib
import http.server
import os
import subprocess
import sys
import threading
import time

import ddwrt

LISTEN = "10.69.69.50"
KEY = "/home/automation/.ssh/automation.pem"
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "LogLevel=ERROR", "root@" + ddwrt.ROUTER]
STOCK = "Linksys WRT3200 Router"


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def env(t, name):
    # ubootenv prints two lines of CRC chatter first.
    return t.check(f"ubootenv get {name}").strip().splitlines()[-1].split(f"{name}=", 1)[-1].strip()


def preflight(t, image):
    """Raise unless the router is exactly in the state the plan assumes."""
    blob = open(image, "rb").read()
    assert blob[:4] == b"\x27\x05\x19\x56", "not a uImage"
    assert blob[32:64].startswith(b"ARM OpenWrt Linux"), "not an OpenWrt kernel"
    assert blob[6 << 20:(6 << 20) + 4] == b"UBI#", "no UBI at 6 MiB"
    assert len(blob) % 2048 == 0 and len(blob) < 79 << 20, "bad image size"
    mtd = t.check("cat /proc/mtd")
    assert 'mtd7: 04f00000 00020000 "linux2"' in mtd, "unexpected flash layout"
    assert t.check("cat /sys/class/mtd/mtd7/offset").strip() == "94371840"
    assert t.check("cat /sys/class/mtd/mtd7/bad_blocks").strip() == "0", "bad blocks in slot 2"
    assert "root=/dev/mtdblock6" in t.check("cat /proc/cmdline"), "DD-WRT is not running from slot 1"
    assert env(t, "boot_part") == "1", "slot 1 is not the boot choice"
    assert env(t, "auto_recovery") == "yes", "bootloader fallback is off"
    free = int(t.check("grep MemFree /proc/meminfo").split()[1])
    assert free > 100_000, f"only {free} kB of RAM free"
    log(f"router is as expected; {free // 1024} MB of RAM free")
    return blob


def upload(t, blob):
    """Copy the image to the router's RAM and compare checksums."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.client_address[0] != ddwrt.ROUTER:
                return self.send_error(403)
            self.send_response(200)
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer((LISTEN, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t.check(f"curl -s -f -o /tmp/factory.img http://{LISTEN}:{srv.server_address[1]}/", 60)
    srv.shutdown()
    want = hashlib.md5(blob).hexdigest()
    got = t.check("md5sum /tmp/factory.img", 30).split()[0]
    assert got == want, "image was damaged on the way"
    log(f"image is in the router's RAM, checksum matches ({want})")
    return want


def flash(t, blob, want):
    log("writing slot 2")
    log(t.check("mtd -f write /tmp/factory.img linux2", 180).strip()[-200:])
    got = t.check(f"dd if=/dev/mtd7 bs=2048 count={len(blob) // 2048} 2>/dev/null | md5sum", 60).split()[0]
    if got != want:
        raise SystemExit("MISMATCH after writing: not switching. DD-WRT keeps running.")
    log("slot 2 reads back correctly")
    t.check('ubootenv set bootcmd "run altnandboot"')
    t.check("ubootenv set boot_part 2")
    if (env(t, "boot_part"), env(t, "bootcmd")) != ("2", "run altnandboot"):
        t.run("ubootenv set boot_part 1")
        t.run('ubootenv set bootcmd "run nandboot"')
        raise SystemExit("could not change the boot slot; put it back. DD-WRT keeps running.")
    log("boot slot is 2; rebooting")
    t.s.sendall(b"sync; reboot\r\n")
    time.sleep(3)


def ssh(cmd, timeout=20):
    try:
        r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


CHECKS = [
    ("it is OpenWrt in slot 2", "grep -q 25.12.7 /etc/openwrt_release && [ \"$(fw_printenv -n boot_part)\" = 2 ]"),
    ("WAN has an address", "ip -4 a show wan | grep -q 'inet '"),
    ("internet by IP", "ping -c 2 -W 3 1.1.1.1"),
    ("DNS", "nslookup openwrt.org 127.0.0.1"),
    ("TV filter", "nslookup -port=5354 samsung.com 127.0.0.1 | grep -q 0.0.0.0"),
    ("shaper", "tc qdisc show dev wan | grep -q 'cake.*100Mbit'"),
    ("firewall", "nft list ruleset | grep -q TV-DNS-filter"),
    ("rollback is possible", "ddwrt-rollback --check"),
]


def watch(minutes=17):
    end = time.time() + minutes * 60
    log("waiting for OpenWrt")
    while ssh("true", 10)[0]:
        if time.time() > end:
            raise SystemExit("no SSH: not confirmed. Expect the automatic return to DD-WRT, or power-cycle.")
        time.sleep(5)
    log("SSH is up: " + ssh("uptime")[1])
    while True:
        bad = [(n, ssh(c)) for n, c in CHECKS]
        bad = [(n, r[1][-200:]) for n, r in bad if r[0]]
        lan = subprocess.run(["curl", "-4", "-s", "-m", "10", "-o", "/dev/null", "--interface", "eth0",
                              "https://cloudflare.com/cdn-cgi/trace"]).returncode
        if lan:
            bad.append(("HTTPS from service through the router", f"curl exit {lan}"))
        if not bad:
            break
        log("not yet: " + "; ".join(f"{n} [{o}]" for n, o in bad))
        if time.time() > end:
            raise SystemExit("checks failed: not confirmed, so the router returns to DD-WRT.")
        time.sleep(10)
    rc, out = ssh("touch /etc/router-confirmed && sync && /etc/init.d/ddwrt-guard stop; ls /etc/router-confirmed; "
                  "ip -4 -o a show wan")
    log(f"ALL CHECKS PASS, confirmed: {out}")


if __name__ == "__main__":
    action = sys.argv[1]
    if action in ("check", "flash"):
        t = ddwrt.Telnet(os.environ["DDWRT_PASSWORD"])
        blob = preflight(t, sys.argv[2])
        want = upload(t, blob)
        if action == "check":
            t.check("rm /tmp/factory.img")
            log("check only: nothing was written to flash")
        else:
            flash(t, blob, want)
            watch()
    elif action == "watch":
        watch()
