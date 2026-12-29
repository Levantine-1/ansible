// Managed by ansible (roles/os_configs/nginx_reverse_proxy). Do not edit.
//
// "You're at home" switch for apps we don't write ourselves (Immich), injected
// by the downstream proxy into the app's HTML on the *public* hostname
// (edge_routes.j2, `lan_switch:`). A port of livecam's _lan_switch.html:
//
//   - probe https://<lan host>/__lan/ping (2 s abort, then every 60 s). That
//     address only answers from the home network, so success means "at home";
//   - offer the switch with a 3 s countdown and Switch now / Stay here;
//   - go to the same path on the LAN hostname, where traffic never leaves the
//     house (no AWS egress, LAN speed).
//
// There is no session handoff: the app's login cookie belongs to each
// hostname, so a browser logs in once on the LAN name (a password manager
// fills it in) and stays logged in there.
(() => {
  const me = document.currentScript;
  const LAN_HOST = me && me.dataset.lan;
  if (!LAN_HOST || location.hostname === LAN_HOST) return;
  const PING = `https://${LAN_HOST}/__lan/ping`;
  const STAY_KEY = 'lanSwitch.stay.' + LAN_HOST;
  const COUNTDOWN = 3;

  // sessionStorage: being at home isn't a permanent property of a browser.
  // Declining stops the offer for this visit; it comes back next time.
  const declined = () => { try { return sessionStorage.getItem(STAY_KEY) === '1'; } catch (e) { return false; } };
  if (declined()) return;

  let toast = null, timer = null, probe = null;

  function build() {
    const style = document.createElement('style');
    style.textContent = `
      #lanToast { position:fixed; left:50%; bottom:1rem; transform:translateX(-50%); z-index:2147483647;
        width:min(calc(100% - 2rem),440px); padding:.9rem 1rem; border-radius:10px;
        background:#18291c; border:1px solid #2f6b3d; box-shadow:0 6px 24px #0008;
        font:15px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; color:#dcecc9; }
      #lanToast .row { display:flex; gap:.5rem; margin-top:.7rem; }
      #lanToast button { flex:1; padding:.6rem .8rem; border:0; border-radius:6px; font:inherit;
        font-size:14px; cursor:pointer; }
      #lanToast .go { background:#3f9e57; color:#fff; font-weight:600; }
      #lanToast .stay { background:#2a2f3a; color:#e8eaed; }`;
    document.head.appendChild(style);
    toast = document.createElement('div');
    toast.id = 'lanToast';
    toast.setAttribute('role', 'status');
    toast.innerHTML = '<span class="txt"></span><div class="row">'
      + '<button type="button" class="go">Switch now</button>'
      + '<button type="button" class="stay">Stay here</button></div>';
    document.body.appendChild(toast);
    toast.querySelector('.go').addEventListener('click', go);
    toast.querySelector('.stay').addEventListener('click', () => {
      try { sessionStorage.setItem(STAY_KEY, '1'); } catch (e) { /* private mode */ }
      clearInterval(timer); clearInterval(probe);
      toast.remove();
    });
  }

  function go() {
    clearInterval(timer);
    location.replace(`https://${LAN_HOST}${location.pathname}${location.search}${location.hash}`);
  }

  function offer() {
    if (declined() || toast) return;
    build();
    const text = toast.querySelector('.txt');
    let left = COUNTDOWN;
    const paint = () => {
      text.textContent = `You're at home: switching to the home address in ${left}… `
        + `It's faster, and photos and videos don't go out over the internet.`;
    };
    paint();
    timer = setInterval(() => { if (--left <= 0) { paint(); go(); return; } paint(); }, 1000);
  }

  // AbortSignal.timeout is Chrome 103+ / Safari 16+; older devices are exactly
  // who this is for, so fall back to an AbortController.
  function abortAfter(ms) {
    if (AbortSignal.timeout) return AbortSignal.timeout(ms);
    const c = new AbortController();
    setTimeout(() => c.abort(), ms);
    return c.signal;
  }

  async function check() {
    if (declined()) { clearInterval(probe); return; }
    try {
      // An unreachable private address hangs until the TCP timeout; the abort
      // turns "not at home" into a quick, quiet answer.
      const r = await fetch(PING, { cache: 'no-store', signal: abortAfter(2000) });
      if (!r.ok) return;
      clearInterval(probe);
      offer();
    } catch (e) { /* not reachable from here; try again later */ }
  }

  const start = () => { check(); probe = setInterval(check, 60000); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
