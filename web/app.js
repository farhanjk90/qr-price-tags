/* QR Price Tags — synced version.
   The QR holds only a fixed random ID (RTCQ2.<id>). The 4 details are encrypted on the phone with the
   shop passcode and stored online, so editing never changes the printed QR. The server only ever sees
   scrambled data, and it refuses anyone without the passcode. */
(() => {
'use strict';
const QR_PREFIX = 'RTCQ2.';
const OLD_PREFIX = 'RTCQ1.';                       // tags from the offline version (details inside the QR)
const ID_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
const isNative = !!(window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform());
const $app = document.getElementById('app');
const te = new TextEncoder(), td = new TextDecoder();
let key = null, token = '', stopScanner = null, current = null;

// ---------------------------------------------------------------- helpers
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const money = v => (v === null || v === undefined || v === '' || isNaN(v)) ? '—' : '₹' + Number(v).toLocaleString('en-IN', {maximumFractionDigits: 2});
const num = v => (v === '' || v == null) ? null : Number(v);
function toast(m) { const t = document.getElementById('toast'); t.textContent = m; t.classList.add('show'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), 2800); }
function b64u(bytes) { let s = ''; bytes.forEach(b => s += String.fromCharCode(b)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64u(str) { str = str.replace(/-/g, '+').replace(/_/g, '/'); while (str.length % 4) str += '='; return Uint8Array.from(atob(str), c => c.charCodeAt(0)); }
function newId() { const r = crypto.getRandomValues(new Uint8Array(10)); return [...r].map(x => ID_ALPHABET[x % ID_ALPHABET.length]).join(''); }
const cache = {
  all() { try { return JSON.parse(localStorage.getItem('cache') || '{}'); } catch { return {}; } },
  set(id, d, updated_at) { const c = cache.all(); c[id] = {d, updated_at}; localStorage.setItem('cache', JSON.stringify(c)); },
  del(id) { const c = cache.all(); delete c[id]; localStorage.setItem('cache', JSON.stringify(c)); },
  replace(obj) { localStorage.setItem('cache', JSON.stringify(obj)); },
};
function serverUrl() {
  const s = localStorage.getItem('server') || window.QR_SERVER || (!isNative && /^https?:$/.test(location.protocol) ? location.origin : '');
  return (s || '').replace(/\/+$/, '');
}

// ---------------------------------------------------------------- crypto
async function pbkdf2(pass, salt, usage) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, usage === 'bits' ? ['deriveBits'] : ['deriveKey']);
  const params = {name: 'PBKDF2', salt: te.encode(salt), iterations: 150000, hash: 'SHA-256'};
  if (usage === 'bits') return new Uint8Array(await crypto.subtle.deriveBits(params, base, 256));
  return crypto.subtle.deriveKey(params, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
async function keysFor(pass) {
  return {
    key: await pbkdf2(pass, 'rtc-qr-price-tags-v1', 'key'),            // encrypts the details
    token: b64u(await pbkdf2(pass, 'rtc-qr-auth-v1', 'bits')),          // proves the passcode to the server
  };
}
async function encrypt(d, k = key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, k, te.encode(JSON.stringify(d))));
  const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12);
  return b64u(all);
}
async function decrypt(blob, k = key) {
  const all = unb64u(blob);
  const pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv: all.slice(0, 12)}, k, all.slice(12));
  return JSON.parse(td.decode(pt));
}

// ---------------------------------------------------------------- server
// "This phone only" mode: same API, stored in this phone's storage (still encrypted).
async function localApi(path, opts, tok) {
  const db = JSON.parse(localStorage.getItem('localdb') || '{}');
  const save = () => localStorage.setItem('localdb', JSON.stringify(db));
  const fail = (status, msg) => { const e = new Error(msg); e.status = status; throw e; };
  const method = (opts.method || 'GET').toUpperCase(), body = opts.body ? JSON.parse(opts.body) : {};
  const now = new Date().toISOString().slice(0, 19) + 'Z';
  const stored = localStorage.getItem('localToken');
  if (path === '/api/login') {
    if (!stored) { localStorage.setItem('localToken', tok); return {ok: true, new_shop: true}; }
    if (stored !== tok) fail(401, 'Wrong passcode'); return {ok: true, new_shop: false};
  }
  if (stored !== tok) fail(401, 'Wrong passcode');
  if (path === '/api/tags') return Object.entries(db).map(([id, v]) => ({id, ...v})).sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  if (path === '/api/change-passcode') {
    localStorage.setItem('localToken', body.token);
    for (const t of body.tags) if (db[t.id]) { db[t.id].data = t.data; db[t.id].updated_at = now; }
    save(); return {ok: true};
  }
  const id = path.split('/').pop().toUpperCase();
  if (method === 'GET') { if (!db[id]) fail(404, 'Tag not found'); return {id, ...db[id]}; }
  if (method === 'PUT') { db[id] = {data: body.data, updated_at: now}; save(); return {ok: true, updated_at: now}; }
  if (method === 'DELETE') { delete db[id]; save(); return {ok: true}; }
  fail(400, 'Bad request');
}
async function api(path, opts = {}, tok = token, base = serverUrl()) {
  if (!base) throw new Error('No server address set (Settings).');
  if (base === 'local') return localApi(path, opts, tok);
  let res;
  try {
    res = await fetch(base + path, {...opts, headers: {'Content-Type': 'application/json', 'X-Shop-Token': tok}});
  } catch { const e = new Error('No internet or server not reachable'); e.offline = true; throw e; }
  if (!res.ok) {
    let msg = 'Error ' + res.status;
    try { const j = await res.json(); if (typeof j.detail === 'string') msg = j.detail; } catch {}
    const e = new Error(msg); e.status = res.status; throw e;
  }
  return res.json();
}

// ---------------------------------------------------------------- drawing & sharing
function drawLabel(text, name, size = 600) {
  const qr = qrcode(0, 'M'); qr.addData(text); qr.make();
  const n = qr.getModuleCount(), quiet = 4, cell = Math.floor(size / (n + quiet * 2));
  const qrPx = cell * (n + quiet * 2), textH = name ? 70 : 0;
  const c = document.createElement('canvas'); c.width = qrPx; c.height = qrPx + textH;
  const g = c.getContext('2d');
  g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.fillStyle = '#000';
  for (let r = 0; r < n; r++) for (let col = 0; col < n; col++)
    if (qr.isDark(r, col)) g.fillRect((col + quiet) * cell, (r + quiet) * cell, cell, cell);
  if (name) {
    g.font = 'bold 34px system-ui, sans-serif'; g.textAlign = 'center'; g.textBaseline = 'middle';
    let t = name; while (g.measureText(t).width > qrPx - 30 && t.length > 3) t = t.slice(0, -2);
    if (t !== name) t = t.slice(0, -1) + '…';
    g.fillText(t, qrPx / 2, qrPx + textH / 2 - 8);
  }
  return c;
}
function drawSheet(items, showNames) {
  const cols = 3, w = 600, gap = 30, labels = items.map(it => drawLabel(QR_PREFIX + it.id, showNames ? it.d.n : '', w));
  const h = Math.max(...labels.map(l => l.height)), rows = Math.ceil(labels.length / cols);
  const c = document.createElement('canvas');
  c.width = cols * w + (cols + 1) * gap; c.height = rows * h + (rows + 1) * gap;
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
  g.strokeStyle = '#ccc'; g.setLineDash([12, 10]); g.lineWidth = 2;
  labels.forEach((l, i) => {
    const x = gap + (i % cols) * (w + gap), y = gap + Math.floor(i / cols) * (h + gap);
    g.drawImage(l, x + (w - l.width) / 2, y); g.strokeRect(x - 6, y - 6, w + 12, h + 12);
  });
  return c;
}
async function shareCanvas(canvas, filename) {
  const dataUrl = canvas.toDataURL('image/png');
  const P = window.Capacitor && window.Capacitor.Plugins;
  if (isNative && P && P.Filesystem && P.Share) {
    try {
      const r = await P.Filesystem.writeFile({path: filename, data: dataUrl.split(',')[1], directory: 'CACHE'});
      await P.Share.share({title: filename, files: [r.uri], dialogTitle: 'Save or send QR'});
    } catch (e) { if (!/cancel/i.test(String(e && e.message))) toast('Could not share: ' + (e.message || e)); }
    return;
  }
  const a = document.createElement('a'); a.href = dataUrl; a.download = filename; a.click();
}
const fileName = s => (s || 'qr').replace(/[^\p{L}\p{N} _.-]/gu, '').trim().replace(/\s+/g, '-').slice(0, 40) || 'qr';
const nameOnTag = () => localStorage.getItem('nameOnTag') !== '0';

// ---------------------------------------------------------------- router
function setNav(name) {
  const nav = document.getElementById('nav');
  nav.classList.toggle('hidden', !key);
  nav.querySelectorAll('a').forEach(a => a.classList.toggle('on', a.dataset.r === name));
}
async function route() {
  if (stopScanner) { stopScanner(); stopScanner = null; }
  if (!key) {
    const pass = localStorage.getItem('pass');
    if (!pass || !serverUrl()) return viewSetup();
    ({key, token} = await keysFor(pass));
  }
  const page = (location.hash.replace(/^#\/?/, '') || 'new').split('?')[0];
  try {
    await ({new: viewNew, scan: viewScan, saved: viewSaved, settings: viewSettings, show: viewShow, view: viewRead}[page] || viewNew)();
  } catch (e) { $app.innerHTML = `<p class="bad center">${esc(e.message)}</p>`; }
}
const go = h => { if (location.hash === h) route(); else location.hash = h; };

// ---------------------------------------------------------------- setup
function viewSetup() {
  setNav('');
  const srv = serverUrl();
  $app.innerHTML = `
    <h1>Shop passcode</h1>
    <div class="card o small"><b>First phone:</b> choose a passcode. <b>Staff phones:</b> type the same one.<br><br>
      Only people with this passcode can read your tags. Customers scanning a tag see only a code.</div>
    <div ${srv && window.QR_SERVER ? 'class="hidden"' : ''}>
      <label>Server address</label><input id="srv" type="url" inputmode="url" placeholder="https://…vercel.app" value="${esc(srv)}">
    </div>
    <label>Passcode</label><input id="p1" type="password" autocomplete="new-password">
    <label>Type it again</label><input id="p2" type="password" autocomplete="new-password">
    <p><button class="btn full" id="go">Continue</button></p>
    <p><button class="btn grey full" id="local">No server yet? Use on this phone only</button></p>
    <p id="msg" class="small center"></p>`;
  document.getElementById('local').onclick = () => { document.getElementById('srv').value = 'local'; document.getElementById('go').click(); };
  document.getElementById('go').onclick = async () => {
    const a = document.getElementById('p1').value, b = document.getElementById('p2').value;
    let s = document.getElementById('srv').value.trim();
    if (s && s !== 'local' && !/^https?:\/\//i.test(s)) s = 'https://' + s;
    s = s.replace(/\/+$/, '');
    if (!s) return toast('Enter the server address');
    if (a.length < 6) return toast('Use at least 6 characters');
    if (a !== b) return toast('The two passcodes do not match');
    const msg = document.getElementById('msg'); msg.className = 'small center muted'; msg.textContent = 'Checking…';
    try {
      const k = await keysFor(a);
      const r = await api('/api/login', {method: 'POST'}, k.token, s);
      localStorage.setItem('server', s); localStorage.setItem('pass', a);
      ({key, token} = k);
      toast(r.new_shop ? 'Shop set up. Share this passcode only with your staff.' : 'Passcode correct ✓');
      go('#/new');
    } catch (e) { msg.className = 'small center bad'; msg.textContent = e.message; }
  };
}

// ---------------------------------------------------------------- create / edit
function viewNew() {
  setNav('new');
  const edit = current && current.edit ? current : null;
  const p = edit ? edit.d : {};
  current = null;
  $app.innerHTML = `
    <h1>${edit ? 'Edit' : 'New tag'}</h1>
    ${edit && edit.id ? '<div class="card o small">Same QR — you don\'t need to reprint the sticker.</div>' : ''}
    <label>Name</label><input id="n" value="${esc(p.n || '')}" placeholder="Product name">
    <div class="grid2">
      <div><label>Sell at ₹</label><input id="s" type="number" inputmode="decimal" min="0" step="any" value="${esc(p.s ?? '')}"></div>
      <div><label>MRP ₹</label><input id="m" type="number" inputmode="decimal" min="0" step="any" value="${esc(p.m ?? '')}"></div>
    </div>
    <label>Bought for ₹</label><input id="b" type="number" inputmode="decimal" min="0" step="any" value="${esc(p.b ?? '')}">
    <p id="mg" class="margin small"></p>
    <p><button class="btn full" id="save">${edit && edit.id ? 'Save changes' : 'Create QR'}</button></p>
    ${edit ? '<p><button class="btn grey full" id="cancel">Cancel</button></p>' : ''}`;
  const f = id => document.getElementById(id);
  const upd = () => { f('mg').innerHTML = marginHtml(num(f('s').value), num(f('b').value)); };
  f('s').oninput = f('b').oninput = upd; upd();
  if (edit) f('cancel').onclick = () => history.back();
  f('save').onclick = async () => {
    const d = {n: f('n').value.trim(), s: num(f('s').value), m: num(f('m').value), b: num(f('b').value)};
    if (!d.n) return toast('Enter the product name');
    if (d.s == null || d.m == null || d.b == null) return toast('Fill in all three prices');
    if (d.s < d.b && !confirm('Selling price is lower than what you bought it for. Save anyway?')) return;
    const id = (edit && edit.id) || newId();
    f('save').disabled = true;
    try {
      const r = await api('/api/tags/' + id, {method: 'PUT', body: JSON.stringify({data: await encrypt(d)})});
      cache.set(id, d, r.updated_at);
      toast(edit && edit.id ? 'Updated ✓ — same QR' : 'Saved ✓');
      current = {id, d}; go('#/show');
    } catch (e) { toast(e.message); f('save').disabled = false; }
  };
}
function marginHtml(s, b) {
  if (s == null || b == null || !b) return '';
  const diff = s - b, pct = diff / b * 100;
  return `<span class="${diff < 0 ? 'bad' : 'good'}">Margin: ${money(diff)} (${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%)</span>`;
}
function infoHtml(d) {
  return `<div class="pname">${esc(d.n)}</div>
    <div class="info">
      <div class="sell"><small>Sell at</small><b>${money(d.s)}</b></div>
      <div><small>MRP</small><b>${money(d.m)}</b></div>
      <div><small>Bought for</small><b>${money(d.b)}</b></div>
      <div><small>Margin</small><b class="${d.s - d.b < 0 ? 'bad' : 'good'}">${money(d.s - d.b)}</b></div>
    </div>`;
}

// ---------------------------------------------------------------- show QR
function viewShow() {
  setNav('saved');
  if (!current || !current.id) return go('#/saved');
  const {id, d} = current;
  const canvas = drawLabel(QR_PREFIX + id, nameOnTag() ? d.n : '');
  $app.innerHTML = `<div class="qrbox" id="qb"></div>${infoHtml(d)}
    <div class="row"><button class="btn" id="share">${isNative ? 'Share' : 'Download'}</button>
      <button class="btn ghost" id="edit">Edit</button></div>
    <p><a class="btn grey full" href="#/new">New tag</a></p>`;
  document.getElementById('qb').appendChild(canvas);
  document.getElementById('share').onclick = () => shareCanvas(canvas, fileName(d.n) + '.png');
  document.getElementById('edit').onclick = () => { current = {edit: true, id, d}; go('#/new'); };
}

// ---------------------------------------------------------------- scan & read
function viewScan() {
  setNav('scan');
  $app.innerHTML = `<h1>Scan</h1>
    <div class="scan-wrap"><video id="v" playsinline muted></video><div class="frame"></div></div>
    <p id="msg" class="small muted center">Starting camera…</p>`;
  startScanner(document.getElementById('v'), document.getElementById('msg'));
}
async function openScanned(text, msg) {
  text = (text || '').trim();
  if (text.startsWith(QR_PREFIX)) {
    const id = text.slice(QR_PREFIX.length).toUpperCase();
    msg.textContent = 'Loading…';
    try {
      const r = await api('/api/tags/' + id);
      const d = await decrypt(r.data);
      cache.set(id, d, r.updated_at);
      current = {id, d, updated_at: r.updated_at}; return true;
    } catch (e) {
      const c = cache.all()[id];
      if (e.offline && c) { current = {id, d: c.d, updated_at: c.updated_at, stale: true}; return true; }
      msg.innerHTML = `<span class="bad">${e.status === 404 ? 'This tag was deleted.' : esc(e.message)}</span>`; return false;
    }
  }
  if (text.startsWith(OLD_PREFIX)) {           // old offline tag: details are inside the QR
    try { current = {d: await decrypt(text.slice(OLD_PREFIX.length)), old: true}; return true; }
    catch { msg.innerHTML = '<span class="bad">This tag was made with a different passcode.</span>'; return false; }
  }
  msg.innerHTML = '<span class="bad">This is not one of your price tags.</span>'; return false;
}
function viewRead() {
  setNav('scan');
  if (!current) return go('#/scan');
  const c = current;
  $app.innerHTML = `${c.stale ? '<div class="card o small">Offline — showing the last saved copy on this phone.</div>' : ''}
    ${c.old ? '<div class="card o small">Old-style tag. Editing it will make a new QR you can reuse forever.</div>' : ''}
    ${infoHtml(c.d)}
    ${c.updated_at ? `<p class="small muted">Last changed ${esc(new Date(c.updated_at).toLocaleString('en-IN'))}</p>` : ''}
    <div class="row"><a class="btn" href="#/scan">Scan next</a><button class="btn ghost" id="edit">Edit</button></div>`;
  document.getElementById('edit').onclick = () => { current = {edit: true, id: c.id, d: c.d}; go('#/new'); };
}
async function startScanner(video, msg) {
  let stream, raf, stopped = false, lastBad = '';
  stopScanner = () => { stopped = true; cancelAnimationFrame(raf); stream && stream.getTracks().forEach(t => t.stop()); };
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { msg.innerHTML = '<span class="bad">Camera not available here.</span>'; return; }
  try { stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: 'environment', width: {ideal: 1280}}, audio: false}); }
  catch { msg.innerHTML = '<span class="bad">Camera permission was blocked.</span> Allow it in your phone settings for this app.'; return; }
  if (stopped) { stream.getTracks().forEach(t => t.stop()); return; }
  video.srcObject = stream; await video.play().catch(() => {});
  msg.textContent = 'Point the camera at a price tag QR';
  let detector = null;
  if ('BarcodeDetector' in window) { try { detector = new BarcodeDetector({formats: ['qr_code']}); } catch {} }
  const cv = document.createElement('canvas'), ctx = cv.getContext('2d', {willReadFrequently: true});
  let busy = false;
  const tick = async () => {
    if (stopped) return;
    if (!busy && video.readyState >= 2) {
      busy = true;
      try {
        let text = null;
        if (detector) { const r = await detector.detect(video); if (r.length) text = r[0].rawValue; }
        else {
          const s = Math.min(1, 640 / Math.max(video.videoWidth, video.videoHeight));
          cv.width = video.videoWidth * s; cv.height = video.videoHeight * s;
          ctx.drawImage(video, 0, 0, cv.width, cv.height);
          const img = ctx.getImageData(0, 0, cv.width, cv.height);
          const r = jsQR(img.data, img.width, img.height, {inversionAttempts: 'dontInvert'});
          if (r) text = r.data;
        }
        if (text && text !== lastBad) {
          if (await openScanned(text, msg)) { if (navigator.vibrate) navigator.vibrate(60); stopScanner(); stopScanner = null; go('#/view'); return; }
          lastBad = text;
        }
      } catch {}
      busy = false;
    }
    raf = requestAnimationFrame(tick);
  };
  tick();
}

// ---------------------------------------------------------------- saved list (from the server)
async function loadAll() {
  try {
    const rows = await api('/api/tags');
    const fresh = {}, out = [];
    for (const r of rows) {
      try { const d = await decrypt(r.data); fresh[r.id] = {d, updated_at: r.updated_at}; out.push({id: r.id, d}); } catch {}
    }
    cache.replace(fresh);
    return {items: out, offline: false};
  } catch (e) {
    if (!e.offline) throw e;
    const c = cache.all();
    return {items: Object.entries(c).sort((a, b) => (b[1].updated_at || '').localeCompare(a[1].updated_at || '')).map(([id, v]) => ({id, d: v.d})), offline: true};
  }
}
async function viewSaved() {
  setNav('saved');
  $app.innerHTML = '<p class="muted center">Loading…</p>';
  const {items, offline} = await loadAll();
  $app.innerHTML = `<h1>Tags <span class="muted" style="font-weight:400">${items.length}</span></h1>
    ${offline ? '<div class="card o small">Offline — showing the copy saved on this phone.</div>' : ''}
    ${items.length ? `<input id="q" placeholder="Search…" style="margin-bottom:6px">
      <div id="list">${items.map(it => `<div class="item" data-id="${it.id}"><input type="checkbox" data-id="${it.id}">
        <span class="nm">${esc(it.d.n)}</span><span class="small muted">${money(it.d.s)}</span></div>`).join('')}</div>
      <div class="row"><button class="btn" id="sheet">Print sheet</button><button class="btn red" id="del">Delete</button></div>
      <p><button class="btn grey full" id="all">Select all</button></p>`
    : '<p class="muted center">No tags yet. Make one from the New tab.</p>'}`;
  if (!items.length) return;
  const byId = id => items.find(x => x.id === id);
  const ticked = () => [...$app.querySelectorAll('#list input:checked')].map(c => c.dataset.id);
  document.getElementById('q').oninput = e => {
    const q = e.target.value.toLowerCase();
    $app.querySelectorAll('.item').forEach(el => el.classList.toggle('hidden', !byId(el.dataset.id).d.n.toLowerCase().includes(q)));
  };
  $app.querySelectorAll('.item').forEach(el => el.onclick = e => {
    if (e.target.type === 'checkbox') return;
    const it = byId(el.dataset.id); current = {id: it.id, d: it.d}; go('#/show');
  });
  document.getElementById('all').onclick = () => $app.querySelectorAll('.item:not(.hidden) input').forEach(c => c.checked = true);
  document.getElementById('sheet').onclick = () => {
    const ids = ticked(); if (!ids.length) return toast('Tick some tags first');
    shareCanvas(drawSheet(ids.map(byId), nameOnTag()), `price-tags-${ids.length}.png`);
  };
  document.getElementById('del').onclick = async () => {
    const ids = ticked(); if (!ids.length) return toast('Tick some tags first');
    if (!confirm(`Delete ${ids.length} tag(s)? Their stickers will stop working on every phone.`)) return;
    try { for (const id of ids) { await api('/api/tags/' + id, {method: 'DELETE'}); cache.del(id); } toast('Deleted'); }
    catch (e) { toast(e.message); }
    viewSaved();
  };
}

// ---------------------------------------------------------------- settings
function viewSettings() {
  setNav('settings');
  $app.innerHTML = `<h1>Settings</h1>
    <div class="card"><label style="display:flex;align-items:center;gap:10px;margin:0">
      <input type="checkbox" id="nm" ${nameOnTag() ? 'checked' : ''} style="width:22px;height:22px"> Print product name under the QR</label>
      <p class="small muted">Prices are never printed.</p></div>
    <div class="card"><b>Shop passcode</b>
      <p class="small muted">Staff phones need this same passcode.</p>
      <div class="row"><button class="btn ghost" id="show">Show</button><button class="btn red" id="chg">Change</button></div>
      <p id="pv" class="center" style="font-size:20px;font-weight:700"></p>
      <div id="chgBox" class="hidden">
        <label>New passcode (6+ characters)</label><input id="n1" type="password">
        <label>Type it again</label><input id="n2" type="password">
        <p class="small muted">All tags are re-locked with the new passcode. Printed QRs keep working. Staff must enter the new passcode.</p>
        <p><button class="btn full" id="doChg">Change passcode</button></p></div></div>
    <div class="card small"><span class="muted">${serverUrl() === 'local' ? 'Mode: this phone only' : 'Server: ' + esc(serverUrl())}</span>
      <label>Switch to server</label><input id="srv2" type="url" placeholder="https://…vercel.app">
      <p class="small muted">Your tags on this phone are copied to the server, and their QRs stay the same.</p>
      <p><button class="btn ghost full" id="mv">Connect</button></p></div>
    <p><button class="btn grey full" id="out">Remove passcode from this phone</button></p>`;
  const $ = id => document.getElementById(id);
  $('nm').onchange = e => localStorage.setItem('nameOnTag', e.target.checked ? '1' : '0');
  $('show').onclick = () => { $('pv').textContent = localStorage.getItem('pass'); };
  $('chg').onclick = () => $('chgBox').classList.toggle('hidden');
  $('doChg').onclick = async () => {
    const a = $('n1').value, b = $('n2').value;
    if (a.length < 6) return toast('Use at least 6 characters');
    if (a !== b) return toast('The two passcodes do not match');
    $('doChg').disabled = true;
    try {
      const rows = await api('/api/tags');
      const k = await keysFor(a), tags = [];
      for (const r of rows) { try { tags.push({id: r.id, data: await encrypt(await decrypt(r.data), k.key)}); } catch {} }
      await api('/api/change-passcode', {method: 'POST', body: JSON.stringify({token: k.token, tags})});
      localStorage.setItem('pass', a); ({key, token} = k);
      toast('Passcode changed. Tell your staff the new one.'); viewSettings();
    } catch (e) { toast(e.message); $('doChg').disabled = false; }
  };
  $('mv').onclick = async () => {
    let s2 = $('srv2').value.trim(); if (!s2) return toast('Enter the server address');
    if (!/^https?:\/\//i.test(s2)) s2 = 'https://' + s2; s2 = s2.replace(/\/+$/, '');
    $('mv').disabled = true;
    try {
      const rows = await api('/api/tags');
      await api('/api/login', {method: 'POST'}, token, s2);
      for (const r of rows) await api('/api/tags/' + r.id, {method: 'PUT', body: JSON.stringify({data: r.data})}, token, s2);
      localStorage.setItem('server', s2); toast(`Connected. ${rows.length} tag(s) copied.`); viewSettings();
    } catch (e) { toast(e.message); $('mv').disabled = false; }
  };
  $('out').onclick = () => {
    if (!confirm('Remove the passcode from this phone? You can type it again later.')) return;
    localStorage.removeItem('pass'); localStorage.removeItem('cache'); key = null; token = ''; go('#/new');
  };
}

window.addEventListener('hashchange', route);
route();
})();
