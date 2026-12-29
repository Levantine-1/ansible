# Immich (family photos): setting up a phone, a tablet or a browser

A one-time setup, done by whoever installs the app for a relative. There is one
address, `https://immich.levantine.io`, and it works everywhere.

At our house, that address leads straight to the server in the house, which is
faster and free. Everywhere else it goes through AWS, and every photo, video
and upload counts against the free 100 GB a month (see the Network & egress
dashboard). Phones and browsers don't need any setting for this.

## Phone or tablet (Immich app)

1. Install **Immich** from the App Store or Google Play.
2. Server URL: `https://immich.levantine.io`, then log in with the person's
   account.
3. **Backup:** the backup tab, then choose albums (Camera / Recents) and turn
   it on. Leave "use cellular data" **off** so big videos only upload on
   Wi-Fi.

Phones set up before 2026-12-29 may have **Automatic URL switching** on
(Settings, then Networking) with `immich-lan` as the local address. That still
works; it can simply be turned off.

## Browser (computer or tablet)

Bookmark `https://immich.levantine.io`. A small label at the bottom of the page
shows the route:
- **Local connection · no egress charges** (green): inside the house.
- **External connection · egress charges apply** (amber): through AWS.

**"External" at our house?** The device isn't using the house's DNS. Reconnect
it to Wi-Fi first. If that doesn't help, look for Private DNS (Android:
Settings, then Network), a VPN, or iCloud Private Relay (iPhone: turn it off for
our Wi-Fi). Everything still works meanwhile; it just isn't free. The app shows
no label, but the same applies to it.

## Videos

Immich keeps the original of every video and also makes a 720p H.264 copy
for watching. That copy is what plays in the app and the website (about
15-20 MB per minute instead of 300+ MB for a 4K phone video), and it plays on
any device. **Download** always gives the full original.

## "This is in cold storage"

Older photos and videos keep their full-quality original on archive disks
that are powered down most of the time, so they last longer. Scrolling,
searching, opening a photo and watching a video all work as usual, because
those use copies kept on the fast disks.

Only the original itself needs the archive disks: **Download**, zooming far
in, or the odd old video. On the website, a box then asks *"This is in cold
storage. Power them on to get it?"*:
- **Yes:** wait a few seconds to 1-2 minutes (there's a progress bar), and
  the page reloads with the original.
- **No:** nothing happens, and it won't ask again this visit.

In the phone app there's no box: the first try fails, the disks power on by
themselves, and trying again a minute later works.

