// Managed by ansible (roles/os_configs/nginx_reverse_proxy). Do not edit.
//
// The small "Local connection / External connection" label on Immich, livecam
// and Frigate. Each app has ONE address: at home the router's DNS points it at
// `service` (free), anywhere else public DNS points it at the AWS bastion
// (billed egress). A browser can't tell which it got, but the proxies can:
// each answers /__route/status with its own side ("home" on service,
// "external" on vmwarebastion; templates/homelab-route.conf.j2).
//
// Asked again every minute (every 30 s while external), on return to the page
// and on reconnecting, since a phone can leave the house with the page open. A
// change fires `homelab:route` on window (livecam reloads on it).
//
// Home switch (2026-12-30): while external, also asks /__route/home, which
// answers with the app's home address only when the visitor's IP is the
// house's (edge_routes `home_hostname:`, edge_routes.j2). Then the page moves
// there, keeping its path, unless a video is playing or an upload/save is
// still in flight; it tries again on the next round. Apps without a home
// address answer 404 and nothing happens.
(() => {
  if (window.__homelabRoute !== undefined) return;
  window.__homelabRoute = null;
  const LABELS = {
    home: ['Local connection \u00b7 no egress charges', '#7fd18b'],
    external: ['External connection \u00b7 egress charges apply', '#f0b45a'],
  };
  let pill = null, busy = false, moving = false, writes = 0;

  // Count requests that send data (uploads, edits), so a switch never cuts
  // one off.
  const track = (p) => { writes++; return p.finally(() => { writes--; }); };
  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    const m = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    const p = origFetch.apply(this, arguments);
    return m === 'GET' || m === 'HEAD' ? p : track(p);
  };
  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method) {
    this.__homelabWrite = !/^(GET|HEAD)$/i.test(method);
    return origOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function () {
    if (this.__homelabWrite) {
      writes++;
      this.addEventListener('loadend', () => { writes--; }, { once: true });
    }
    return origSend.apply(this, arguments);
  };

  const busyPage = () => writes > 0
    || Array.from(document.querySelectorAll('video,audio')).some((v) => !v.paused && !v.ended);

  async function goHomeIfThere() {
    if (moving) return;
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), 5000);
    try {
      const r = await origFetch('/__route/home', { cache: 'no-store', signal: c.signal });
      const home = r.status === 200 ? (await r.text()).trim() : '';
      if (/^https:\/\/[a-z0-9.-]+$/i.test(home) && new URL(home).host !== location.host && !busyPage()) {
        moving = true;
        location.replace(home + location.pathname + location.search + location.hash);
      }
    } catch (e) { /* not answered: try next round */ }
    clearTimeout(t);
  }

  function paint(route) {
    if (!pill) {
      pill = document.createElement('div');
      pill.id = 'homelabRoute';
      pill.setAttribute('role', 'status');
      // pointer-events:none, so it never blocks a button underneath.
      pill.style.cssText = 'position:fixed;left:50%;transform:translateX(-50%);'
        + 'bottom:calc(3px + env(safe-area-inset-bottom, 0px));z-index:2147483646;'
        + 'pointer-events:none;padding:1px 8px;border-radius:8px;background:#14161acc;'
        + 'font:11px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;white-space:nowrap;';
    }
    [pill.textContent, pill.style.color] = LABELS[route];
    // Single-page apps may rebuild <body>; put it back if it went.
    if (!pill.isConnected) document.body.appendChild(pill);
  }

  // Not AbortSignal.timeout: older phones lack it.
  async function check() {
    if (busy || document.hidden) return;
    busy = true;
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), 5000);
    try {
      const r = await origFetch('/__route/status', { cache: 'no-store', signal: c.signal });
      const route = r.ok ? (await r.text()).trim() : '';
      if (LABELS[route]) {
        const before = window.__homelabRoute;
        window.__homelabRoute = route;
        paint(route);
        if (before && before !== route) {
          window.dispatchEvent(new CustomEvent('homelab:route', { detail: route }));
        }
      }
      if (route === 'external') await goHomeIfThere();
    } catch (e) { /* offline or between networks: keep the last answer */ }
    clearTimeout(t);
    busy = false;
  }

  // Every 30 s while external (to notice getting home), every minute at home.
  function loop() {
    check().finally(() => {
      setTimeout(loop, window.__homelabRoute === 'external' ? 30000 : 60000);
    });
  }

  const start = () => {
    loop();
    document.addEventListener('visibilitychange', check);
    window.addEventListener('online', check);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
