# Immich (family photos): setting up a phone, a tablet or a browser

A one-time setup, done by whoever installs the app for a relative. After it,
there's nothing to remember: at our house the app and the website use the
home address by themselves, and everywhere else they go over the internet.

Why it matters: at home, `immich-lan.levantine.io` keeps photos and uploads
inside the house, which is faster and free. Everywhere else,
`immich.levantine.io` works through AWS, and every photo, video and upload
counts against the free 100 GB a month (see the Network & egress dashboard).

## Phone or tablet (Immich app)

1. Install **Immich** from the App Store or Google Play.
2. Server URL: `https://immich.levantine.io`, then log in with the person's
   account.
3. Tap the profile picture (top right), then **Settings**, then **Networking**.
4. Turn on **Automatic URL switching**.
   - **Local network:** tap the Wi-Fi field and **use the current Wi-Fi**
     (do this while connected to our home Wi-Fi). Local URL:
     `https://immich-lan.levantine.io`.
   - **External network:** `https://immich.levantine.io`.
   - Allow **location** when asked ("precise", or "while using the app"):
     phones only reveal the Wi-Fi name to apps that have it. Without it the
     app can't tell it's at home and always uses the internet address.
5. **Backup:** the backup tab, then choose albums (Camera / Recents) and turn
   it on. Leave "use cellular data" **off** so big videos only upload on
   Wi-Fi.

Check: on home Wi-Fi, Settings, then Networking shows it is using
`immich-lan`.

## Browser (computer or tablet)

Bookmark `https://immich.levantine.io`. At our house the page notices it's on
the home network and says *"You're at home: switching to the home address in
3…"*, then moves to `immich-lan`. The first time, log in once more there (the
browser's password manager fills it in). **Stay here** skips the switch for
this visit.

Some browsers ask whether the page may "access devices on your local
network". Answer **Allow**: that's the at-home check.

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

