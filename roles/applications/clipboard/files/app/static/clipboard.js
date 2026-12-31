/* LAN clipboard: progressive enhancement over the plain HTML page.
 *
 * Plain ES5 (no arrow functions, let/const, fetch or promises) so it runs on
 * old phones, smart TVs and Kindles. Without it the page still works: forms
 * post and redirect back, and there is a Refresh link.
 *
 * Adds: paste anywhere (text or screenshots), drag and drop, upload progress,
 * copy buttons, live updates (polls every 2 s, paused while the tab is hidden).
 */
(function () {
  "use strict";
  if (!window.XMLHttpRequest || !document.querySelector || !window.JSON) { return; }

  var body = document.body;
  // "/private" on someone's own clipboard (signed in), "" on the open one.
  var BASE = location.pathname.indexOf("/private/") === 0 ? "/private" : "";
  var list = document.querySelector(".items");
  var addForm = document.querySelector(".add");
  var textarea = addForm.querySelector("textarea");
  var fileInput = addForm.querySelector("input[type=file]");
  var progress = addForm.querySelector(".progress");
  var progressFill = addForm.querySelector(".bar-fill");
  var progressText = addForm.querySelector(".progress-text");
  var errorBox = addForm.querySelector(".error");
  var dropZone = document.querySelector(".drop");
  var rev = body.getAttribute("data-rev");
  var clockSkew = 0;  // server time minus local time, seconds
  var busy = 0;       // uploads in flight
  var queue = [];

  body.className += " js-on";

  function xhr(method, url, data, headers, cb, onProgress) {
    var r = new XMLHttpRequest();
    r.open(method, url, true);
    r.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    for (var k in headers) { if (headers.hasOwnProperty(k)) { r.setRequestHeader(k, headers[k]); } }
    if (onProgress && r.upload) {
      r.upload.onprogress = function (e) { if (e.lengthComputable) { onProgress(e.loaded, e.total); } };
    }
    r.onreadystatechange = function () {
      if (r.readyState !== 4) { return; }
      var json = null;
      try { json = JSON.parse(r.responseText); } catch (e) { /* not JSON */ }
      cb(r.status, json, r.responseText);
    };
    r.send(data);
    return r;
  }

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.hidden = false;
    setTimeout(function () { errorBox.hidden = true; }, 8000);
  }

  function failure(status, json, text) {
    if (json && json.error) { return json.error; }
    if (status === 0) { return "Couldn't reach the clipboard. Check you're on the home network."; }
    if (status === 413) { return "Too large."; }
    return (text || "Something went wrong").split("\n")[0].slice(0, 200);
  }

  // ---- live updates --------------------------------------------------------
  function fmtLeft(seconds) {
    if (seconds <= 0) { return "expiring"; }
    var h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60);
    return h ? "expires in " + h + "h" : "expires in " + Math.max(m, 1) + "m";
  }

  function tickLabels() {
    var now = new Date().getTime() / 1000 + clockSkew;
    var labels = list.querySelectorAll(".life[data-exp]");
    for (var i = 0; i < labels.length; i++) {
      labels[i].textContent = fmtLeft(parseFloat(labels[i].getAttribute("data-exp")) - now);
    }
  }

  function parseItem(html) {
    var tmp = document.createElement("ul");
    tmp.innerHTML = html;
    return tmp.firstChild;
  }

  // Merge the server's list into the page without touching items that didn't
  // change, so a playing video or a half-read text block is never reset.
  function apply(data) {
    rev = data.rev;
    clockSkew = data.now - new Date().getTime() / 1000;
    var usageText = document.querySelector(".usage-text");
    if (usageText) { usageText.textContent = data.used_h + " of " + data.cap_h; }
    var fill = document.querySelector(".usage .fill");
    if (fill && data.cap) { fill.style.width = Math.min(100, Math.round(data.used * 100 / data.cap)) + "%"; }

    var wanted = [], byId = {}, i, el;
    for (i = 0; i < data.items.length; i++) {
      el = parseItem(data.items[i]);
      wanted.push(el);
      byId[el.id] = el;
    }
    var existing = list.querySelectorAll("li");
    for (i = 0; i < existing.length; i++) {
      if (!existing[i].id || !byId[existing[i].id]) { list.removeChild(existing[i]); }
    }
    var prev = null;
    for (i = 0; i < wanted.length; i++) {
      var fresh = wanted[i];
      var cur = document.getElementById(fresh.id);
      if (!cur) {
        cur = fresh;
        list.insertBefore(cur, prev ? prev.nextSibling : list.firstChild);
        flash(cur);
      } else {
        if (cur.getAttribute("data-m") !== fresh.getAttribute("data-m")) {
          cur.replaceChild(fresh.querySelector(".media"), cur.querySelector(".media"));
          cur.setAttribute("data-m", fresh.getAttribute("data-m"));
        }
        if (cur.getAttribute("data-v") !== fresh.getAttribute("data-v")) {
          cur.replaceChild(fresh.querySelector(".bar"), cur.querySelector(".bar"));
          cur.setAttribute("data-v", fresh.getAttribute("data-v"));
        } else {
          var life = cur.querySelector(".life"), freshLife = fresh.querySelector(".life");
          if (life && freshLife) { life.parentNode.replaceChild(freshLife, life); }
        }
      }
      prev = cur;
    }
    if (!wanted.length) {
      list.innerHTML = '<li class="empty">Nothing here yet. Paste, drop or upload something.</li>';
    }
  }

  function flash(el) {
    el.className += " fresh";
    setTimeout(function () { el.className = el.className.replace(" fresh", ""); }, 3000);
  }

  var polling = false;
  function poll(force) {
    if (polling) { return; }
    if (!force && document.hidden) { return; }
    polling = true;
    xhr("GET", BASE + "/api/items?rev=" + encodeURIComponent(force ? "" : rev), null, {}, function (status, json) {
      polling = false;
      if (status === 200 && json) { apply(json); }
      tickLabels();
    });
  }
  setInterval(poll, 2000);
  if (document.addEventListener) {
    document.addEventListener("visibilitychange", function () { if (!document.hidden) { poll(true); } });
  }

  // ---- adding things ---------------------------------------------------------
  function setProgress(done, total, label) {
    progress.hidden = false;
    progressFill.style.width = (total ? Math.round(done * 100 / total) : 0) + "%";
    progressText.textContent = label;
  }

  function uploadNext() {
    if (busy || !queue.length) {
      if (!busy) { progress.hidden = true; }
      return;
    }
    var file = queue.shift();
    busy++;
    var name = file.name || "file";
    var label = name + (queue.length ? " (+" + queue.length + " more)" : "");
    setProgress(0, file.size, "Uploading " + label);
    xhr("PUT", BASE + "/api/upload", file, {
      "X-Filename": encodeURIComponent(name),
      "Content-Type": file.type || "application/octet-stream"
    }, function (status, json, text) {
      busy--;
      if (status !== 200) { showError(name + ": " + failure(status, json, text)); }
      poll(true);
      uploadNext();
    }, function (loaded, total) {
      setProgress(loaded, total, "Uploading " + label + " " + Math.round(loaded * 100 / total) + "%");
    });
  }

  function addFiles(files, pasted) {
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (pasted && (!f.name || /^image\.\w+$/.test(f.name))) {
        // Pasted screenshots all arrive as "image.png": give them a useful name.
        var d = new Date(), pad = function (n) { return (n < 10 ? "0" : "") + n; };
        var ext = (f.type.split("/")[1] || "png").replace("jpeg", "jpg");
        var stamp = d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + "-" +
          pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds());
        try { f = new File([f], "paste-" + stamp + "." + ext, { type: f.type }); } catch (e) { /* old browser: keep name */ }
      }
      queue.push(f);
    }
    uploadNext();
  }

  function addText(text, cb) {
    if (!text || !/\S/.test(text)) { if (cb) { cb(false); } return; }
    xhr("POST", BASE + "/api/text", "text=" + encodeURIComponent(text),
      { "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8" },
      function (status, json, t) {
        if (status !== 200) { showError(failure(status, json, t)); }
        poll(true);
        if (cb) { cb(status === 200); }
      });
  }

  // Browsers without the File API (some e-readers and TVs) keep the plain
  // form post for files; only text is handled here for them.
  var canUpload = !!(window.File && window.FormData && fileInput.files !== undefined);

  addForm.onsubmit = function (e) {
    if (!canUpload) { return true; }
    e.preventDefault();
    var text = textarea.value;
    if (fileInput.files && fileInput.files.length) {
      addFiles(fileInput.files, false);
      fileInput.value = "";
    }
    if (/\S/.test(text)) {
      addText(text, function (ok) { if (ok) { textarea.value = ""; } });
    }
    return false;
  };
  // Picking files uploads them straight away; no need to press Add.
  fileInput.onchange = function () {
    if (canUpload && fileInput.files && fileInput.files.length) {
      addFiles(fileInput.files, false);
      fileInput.value = "";
    }
  };
  // Ctrl+Enter in the box adds the text.
  textarea.onkeydown = function (e) {
    if ((e.ctrlKey || e.metaKey) && e.keyCode === 13) { addForm.onsubmit(e); }
  };

  // Paste anywhere: files (screenshots) upload; text pasted outside the box is added.
  document.addEventListener("paste", function (e) {
    var cd = e.clipboardData;
    if (!cd) { return; }
    var files = [];
    if (cd.files && cd.files.length) {
      for (var i = 0; i < cd.files.length; i++) { files.push(cd.files[i]); }
    } else if (cd.items) {
      for (var j = 0; j < cd.items.length; j++) {
        if (cd.items[j].kind === "file") { var f = cd.items[j].getAsFile(); if (f) { files.push(f); } }
      }
    }
    if (files.length) {
      e.preventDefault();
      addFiles(files, true);
      return;
    }
    var target = e.target || {};
    if (target.tagName === "TEXTAREA" || target.tagName === "INPUT") { return; }  // normal paste into the box
    var text = cd.getData && cd.getData("text/plain");
    if (text) { e.preventDefault(); addText(text); }
  });

  // Drag and drop anywhere.
  var dragDepth = 0;
  function hasFiles(e) {
    var t = e.dataTransfer && e.dataTransfer.types;
    if (!t) { return false; }
    for (var i = 0; i < t.length; i++) { if (t[i] === "Files") { return true; } }
    return false;
  }
  document.addEventListener("dragenter", function (e) {
    if (!hasFiles(e)) { return; }
    e.preventDefault(); dragDepth++; dropZone.hidden = false;
  });
  document.addEventListener("dragover", function (e) { if (hasFiles(e)) { e.preventDefault(); } });
  document.addEventListener("dragleave", function () {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) { dropZone.hidden = true; }
  });
  document.addEventListener("drop", function (e) {
    dragDepth = 0; dropZone.hidden = true;
    if (!hasFiles(e)) { return; }
    e.preventDefault();
    addFiles(e.dataTransfer.files, false);
  });

  // ---- item buttons ------------------------------------------------------------
  function copyText(text, button) {
    function ok() {
      var was = button.textContent;
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = was; }, 1500);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(ok, function () { legacyCopy(text) && ok(); });
    } else if (legacyCopy(text)) {
      ok();
    } else {
      showError("This browser won't copy automatically; select the text and copy it.");
    }
  }
  function legacyCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed"; ta.style.top = "-1000px";
    body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    body.removeChild(ta);
    return ok;
  }

  // One delegated handler for every item's buttons and forms.
  document.addEventListener("click", function (e) {
    var el = e.target;
    while (el && el !== document && !(el.tagName === "BUTTON")) { el = el.parentNode; }
    if (!el || el === document) { return; }
    if (el.className.indexOf("expand") !== -1) {
      var box = el.parentNode.querySelector(".clip");
      if (box) {
        var open = box.className.indexOf(" open") === -1;
        box.className = open ? box.className + " open" : box.className.replace(" open", "");
        el.textContent = open ? "Show less" : "Show all";
      }
      return;
    }
    if (el.className.indexOf("copy") !== -1) {
      var item = el;
      while (item && item.tagName !== "LI") { item = item.parentNode; }
      var pre = item && item.querySelector("pre.text");
      if (pre) { copyText(pre.textContent, el); }
      return;
    }
    var form = el.form;
    if (!form || form === addForm) { return; }
    var action = form.getAttribute("action");
    if (/\/delete$/.test(action) || /\/api\/clear$/.test(action)) {
      if (/\/api\/clear$/.test(action) && !window.confirm("Delete everything that isn't pinned?")) {
        e.preventDefault(); return;
      }
    }
    e.preventDefault();
    el.disabled = true;
    xhr("POST", action, "", { "Content-Type": "application/x-www-form-urlencoded" }, function (status, json, text) {
      el.disabled = false;
      if (status !== 200) { showError(failure(status, json, text)); }
      poll(true);
    });
  });

  tickLabels();
})();
