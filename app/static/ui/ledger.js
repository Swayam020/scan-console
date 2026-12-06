// rework/js/ledger.js: the live device list under the dashboard scene (Swayam 23 Nov: "at the bottom … in real time the devices
// found, the cves associated with that device only, with the number of cves"). Frame-owned, shared by all four versions.
// Data: feed only. One row per device; its CVEs only; chips worst first; unconfirmed chips dashed (UI-COLOUR-1).
import * as model from './model.js';
import { svgIcon } from './icons.js';
import { whyNot, heldEnd } from './pages/unconfirmed.js';   // SAFETY T07d: no "ended" words while a Stop is out (the pages' one signal)
const summary = (t) => `${model.figure(t.devices)} ${model.pl(t.devices, 'device', 'devices')} found · ${model.figure(t.devicesWithCve)} with known vulnerabilities · ${model.figure(t.matches)} ${model.pl(t.matches, 'match', 'matches')}`;
const { esc, levelOf, honesty, deviceStatus, deviceMark, classOf, nameOf, roleLabel, levelCounts, LEVELS, LEVEL_LABEL, matchingDone } = model;
const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)' };
const CHIPS = 8;

export function mountLedger(host, feed, ctx = null) {   // ctx: the frame's PAGE_CTX (its stopFailed / stopping, lan)
  host.innerHTML = `
    <div class="panel-h ledger-h"><div><h2>Devices and their known vulnerabilities</h2><p class="muted small" id="lg-sum"></p></div>
      <div class="row"><div class="seg" role="group" aria-label="Order"><button data-o="new">Newest first</button><button data-o="most">Most CVEs</button></div>
      <label class="lg-only"><input type="checkbox" id="lg-only"> Only devices with CVEs</label></div></div>
    <div class="ledger-list" id="lg-list" aria-live="polite" aria-relevant="additions"></div>`;
  const list = host.querySelector('#lg-list'), sum = host.querySelector('#lg-sum');
  let order = null, only = false;                         // null = automatic: newest while matching runs, most CVEs after
  const rows = new Map(), open = new Set();
  let dirty = new Set(), all = false;

  const orderNow = () => order || (matchingDone(feed.state) ? 'most' : 'new');
  function rowHTML(v) {
    const st = deviceStatus(v, feed.state), mk = deviceMark(v), n = v.vulns.length;
    const sorted = [...v.vulns].sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0) || b.kev - a.kev);
    const seen = new Set(), uniq = sorted.filter((r) => !seen.has(r.cve) && seen.add(r.cve));
    const shown = open.has(v.id) ? uniq : uniq.slice(0, CHIPS);
    const chips = shown.map((r) => { const l = levelOf(r.cvss), h = honesty(r);
      return `<button class="cvechip ${l} ${h.confirmed ? 'sure' : 'unsure'}" data-cve="${esc(r.cve)}" title="${esc(`${model.rowWord(r.cvss)}${model.cvssBeside(r.cvss) ? ` · CVSS ${model.cvssBeside(r.cvss)}` : ''} · ${h.text}${r.kev ? ' · known exploited (CISA KEV)' : ''}`)}">${r.kev ? '<i class="kevdot" aria-label="known exploited"></i>' : ''}${esc(r.cve)}</button>`; }).join('');
    const more = uniq.length > CHIPS ? `<button class="cvechip more" data-more="${esc(v.id)}">${open.has(v.id) ? 'Show fewer' : `+${uniq.length - CHIPS} more`}</button>` : '';
    const c = levelCounts(v.vulns);
    const body = st === 'fragile' ? '<span class="muted">Left alone on purpose: never probed</span>'
      : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked…</span>'
      : st === 'not-checked' ? `<span class="muted">Not checked: ${esc(whyNot(ctx, model.forDevice(model, v), feed.state))}</span>`
      : n ? `<div class="cvechips">${chips}${more}</div>` : '<span class="muted">No known vulnerability matched (we cannot see inside the device)</span>';
    return `<button class="lmain" data-dev="${esc(v.id)}"><span class="devico">${svgIcon(classOf(v))}</span><span class="lname"><b>${esc(nameOf(v))}</b><span class="mono small steel">${esc(v.ip)}</span><span class="small muted">${esc(roleLabel(v))}${v.unknown_why ? ` · ${esc(v.unknown_why)}` : ''}</span></span></button>
      <div class="lcount ${st === 'done' && n ? mk.level : ''}">${st === 'done' || n ? `<b>${n}</b><span>CVE${n === 1 ? '' : 's'}</span>` : '<b>–</b><span>CVEs</span>'}
        ${n ? `<div class="minibar">${LEVELS.map((s) => c[s] ? `<i style="flex:${c[s]};background:${SEVC[s]}"></i>` : '').join('')}</div>` : ''}</div>
      <div class="lbody">${body}</div>`;
  }
  function paint(v, fresh) {
    let el = rows.get(v.id);
    if (!el) { el = document.createElement('div'); el.className = 'lrow'; el.dataset.id = v.id; rows.set(v.id, el); }
    el.innerHTML = rowHTML(v);
    el.classList.toggle('has', v.vulns.length > 0);
    if (fresh && !matchMedia('(prefers-reduced-motion: reduce)').matches) { el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash'); }
    return el;
  }
  function arrange() {
    const devs = feed.devices().filter((v) => !only || v.vulns.length);
    const o = orderNow();
    devs.sort(o === 'most' ? (a, b) => b.vulns.length - a.vulns.length || (deviceMark(b).level > deviceMark(a).level ? 1 : -1) || a.ip.localeCompare(b.ip, 'en', { numeric: true })
      : (a, b) => b.found_t - a.found_t || a.ip.localeCompare(b.ip, 'en', { numeric: true }));
    const vis = all ? devs : devs.slice(0, 40);
    const frag = document.createDocumentFragment();
    for (const v of vis) frag.appendChild(rows.get(v.id) || paint(v, false));
    list.replaceChildren(frag);
    if (devs.length > vis.length) { const b = document.createElement('button'); b.className = 'btn small ghost lg-all'; b.textContent = `Show all ${devs.length} devices`; b.onclick = () => { all = true; arrange(); }; list.appendChild(b); }
    host.querySelectorAll('[data-o]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.o === o)));
    const t = model.totals(feed.state);
    sum.textContent = feed.state.devices.size ? summary(t) : feed.state.phase.live ? 'Devices appear here the moment they answer.' : t.devices == null ? (ctx && heldEnd(ctx) ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') :   /* F3 (pen 30 Nov): a hold is no end */ 'No devices were found in this scan.';
  }
  function rebuild() { rows.clear(); for (const v of feed.devices()) paint(v, false); arrange(); }
  host.addEventListener('click', (e) => {
    const m = e.target.closest('[data-more]'); if (m) { e.stopPropagation(); const id = m.dataset.more; open.has(id) ? open.delete(id) : open.add(id); paint(feed.device(id)); return; }
    const o = e.target.closest('[data-o]'); if (o) { order = o.dataset.o; arrange(); }
  });
  host.querySelector('#lg-only').addEventListener('change', (e) => { only = e.target.checked; arrange(); });
  let wasDone = matchingDone(feed.state);
  const offs = [
    feed.on('device', (e) => { paint(e.device, true); dirty.add('*'); }),
    feed.on('update', (e) => dirty.add(e.id)),
    feed.on('vuln', (e) => dirty.add(e.row.device)),
    feed.on('finding', () => dirty.add('*')),
    feed.on('reset', rebuild),
  ];
  const timer = setInterval(() => {
    const done = matchingDone(feed.state);
    if (!dirty.size && done === wasDone) return;
    let re = dirty.has('*') || done !== wasDone; wasDone = done;
    for (const id of dirty) { if (id === '*') continue; const v = feed.device(id); if (v) { const had = rows.get(id)?.classList.contains('has'); paint(v, !had && v.vulns.length > 0); if (orderNow() === 'most') re = true; } }
    dirty.clear(); if (re) arrange(); else { const t = model.totals(feed.state); sum.textContent = summary(t); }
  }, 500);
  rebuild();
  // SAFETY T07d: the frame calls stopChanged() when the Stop's signal changes (a not-checked row's words follow it)
  return { destroy() { clearInterval(timer); offs.forEach((f) => f()); }, stopChanged() { rebuild(); } };
}
