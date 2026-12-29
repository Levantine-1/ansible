// Managed by ansible (roles/os_configs/nginx_reverse_proxy). Do not edit.
//
// Immich's cold-storage prompt, injected by the proxies into Immich's HTML
// (immich.levantine.io: edge_routes.j2 `cold_archive:`; immich-lan: the
// immich role's immich-lan.conf.j2). Immich has no hook for its own
// notifications, so this draws its own.
//
// Old photo/video originals live on the cold array, which rests parked
// (drives stopped, enclosure off USB) except for the nightly window.
// Thumbnails, previews and playback copies never move there, so browsing
// works; only an original (Download, deep zoom, a video without a playback
// copy) fails. The proxy answers such a failure with 503 + X-Cold-Archive:
// parked|waking|unavailable. This script notices -- from fetch/XHR responses,
// or an <img>/<video> that failed (then it asks /__cold/status) -- and asks:
//   "This is in cold storage. Power on the archive disks to get it?" Yes/No
// Yes wakes the array (/__cold/wake, which needs the Immich login), shows
// progress, and reloads the view when it's ready. No: not asked again this
// session. If anything goes wrong, a plain notice says to try again shortly.
(() => {
  const DECLINED = 'coldArchive.declined';
  const POLL_MS = 3000, GIVE_UP_MS = 4 * 60 * 1000;
  let box = null, busy = false, lastCheck = 0;
  const realFetch = window.fetch.bind(window);

  const declined = () => { try { return sessionStorage.getItem(DECLINED) === '1'; } catch (e) { return false; } };
  const isAssetUrl = (u) => {
    try { return new URL(u, location.href).pathname.startsWith('/api/assets/'); } catch (e) { return false; }
  };

  // ---- UI ----------------------------------------------------------------
  function ensureBox() {
    if (box) return box;
    const style = document.createElement('style');
    style.textContent = `
      #coldBox { position:fixed; left:50%; top:50%; transform:translate(-50%,-50%); z-index:2147483647;
        width:min(calc(100% - 2rem),460px); padding:1.1rem 1.2rem; border-radius:12px;
        background:#1b2230; border:1px solid #3b4a66; box-shadow:0 10px 40px #000a;
        font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; color:#e8ecf3; }
      #coldBox h2 { margin:0 0 .4rem; font-size:17px; }
      #coldBox p { margin:.3rem 0 0; }
      #coldBox .row { display:flex; gap:.6rem; margin-top:1rem; }
      #coldBox button { flex:1; padding:.7rem .8rem; border:0; border-radius:8px; font:inherit;
        font-size:15px; cursor:pointer; }
      #coldBox .yes { background:#3f7fe0; color:#fff; font-weight:600; }
      #coldBox .no { background:#2c3445; color:#e8ecf3; }
      #coldBox .bar { height:6px; border-radius:3px; background:#2c3445; margin-top:.9rem; overflow:hidden; }
      #coldBox .bar span { display:block; height:100%; width:0; background:#3f7fe0; transition:width .9s linear; }`;
    document.head.appendChild(style);
    box = document.createElement('div');
    box.id = 'coldBox';
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-live', 'polite');
    document.body.appendChild(box);
    return box;
  }
  function close() { if (box) { box.remove(); box = null; } busy = false; }
  function show(html) { ensureBox().innerHTML = html; return box; }

  function ask() {
    busy = true;
    const b = show(`<h2>This is in cold storage</h2>
      <p>The full-quality original is on the archive disks, which are powered down to make them last.</p>
      <p>Power them on to get it? This can take a few seconds to 1-2 minutes.</p>
      <div class="row"><button type="button" class="yes">Yes, power on</button>
      <button type="button" class="no">No</button></div>`);
    b.querySelector('.yes').addEventListener('click', wake);
    b.querySelector('.no').addEventListener('click', () => {
      try { sessionStorage.setItem(DECLINED, '1'); } catch (e) { /* private mode */ }
      close();
    });
  }

  function notice(msg) {
    busy = true;
    const b = show(`<h2>Archived item</h2><p>${msg}</p>
      <div class="row"><button type="button" class="no">OK</button></div>`);
    b.querySelector('.no').addEventListener('click', close);
  }
  const TRY_AGAIN = "You've tried to open an archived item. The archive disks are coming online "
    + '(a few seconds to 1-2 minutes); please try again shortly.';

  async function wake() {
    try {
      const r = await realFetch('/__cold/wake', { method: 'POST', credentials: 'same-origin', cache: 'no-store' });
      const body = await r.json().catch(() => ({}));
      if (r.status === 429 || r.status === 409) { notice(body.message || TRY_AGAIN); return; }
      if (!r.ok) { notice(TRY_AGAIN); return; }
      progress();
    } catch (e) { notice(TRY_AGAIN); }
  }

  function progress() {
    busy = true;
    const started = Date.now();
    const b = show(`<h2>Powering on the archive disks…</h2>
      <p class="msg">This can take a few seconds to 1-2 minutes. You can keep browsing.</p>
      <div class="bar"><span></span></div>
      <div class="row"><button type="button" class="no">Hide</button></div>`);
    b.querySelector('.no').addEventListener('click', () => { if (box) box.style.display = 'none'; });
    const bar = b.querySelector('.bar span');
    const tick = async () => {
      const elapsed = Date.now() - started;
      if (bar) bar.style.width = Math.min(95, (elapsed / 90000) * 100).toFixed(0) + '%';
      let st = null;
      try {
        const r = await realFetch('/__cold/status', { credentials: 'same-origin', cache: 'no-store' });
        if (r.ok) st = (await r.json()).state;
      } catch (e) { /* keep polling */ }
      if (st === 'online') {
        if (box) { box.style.display = ''; }
        show('<h2>Ready</h2><p>The archive disks are on. Loading the original…</p>');
        setTimeout(() => location.reload(), 1200);
        return;
      }
      if (st === 'quarantined') { notice('The archive disks are offline for maintenance right now.'); return; }
      if (elapsed > GIVE_UP_MS) { notice(TRY_AGAIN); return; }
      setTimeout(tick, POLL_MS);
    };
    setTimeout(tick, POLL_MS);
  }

  // ---- detection ---------------------------------------------------------
  function handle(state) {
    if (busy) return;
    if (state === 'waking') { progress(); return; }
    if (state === 'unavailable' || state === 'quarantined') {
      notice('This item is in cold storage, which is offline for maintenance right now.'); return;
    }
    if (state !== 'parked' || declined()) return;
    ask();
  }

  async function checkStatus() {
    if (busy || Date.now() - lastCheck < 5000) return;
    lastCheck = Date.now();
    try {
      const r = await realFetch('/__cold/status', { credentials: 'same-origin', cache: 'no-store' });
      if (!r.ok) return;
      const st = (await r.json()).state;
      if (st === 'parked' || st === 'waking') handle(st);
    } catch (e) { /* not logged in, or offline */ }
  }

  window.fetch = async function (...args) {
    const r = await realFetch(...args);
    try { const st = r.headers.get('X-Cold-Archive'); if (st) handle(st); } catch (e) { /* ignore */ }
    return r;
  };

  const realOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (...args) {
    this.addEventListener('load', () => {
      try { const st = this.getResponseHeader('X-Cold-Archive'); if (st) handle(st); } catch (e) { /* ignore */ }
    });
    return realOpen.apply(this, args);
  };

  // <img>/<video> errors don't bubble; capture them. Only asset URLs.
  window.addEventListener('error', (e) => {
    const t = e.target;
    if (!t || !t.tagName || !/^(IMG|VIDEO|SOURCE)$/.test(t.tagName)) return;
    const src = t.currentSrc || t.src;
    if (src && isAssetUrl(src)) checkStatus();
  }, true);
})();
