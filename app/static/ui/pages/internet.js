// The Internet-facing page, option A (UI-PICKS-26N: A now, B after X1; design round 5 b3 frames 31-internet*, card.md "31").
// The night landscape (../dash/atlas/scene.js, the same scene as Live) with the gold lines design 3 draws from "The internet" to the
// devices the scan found on approved public addresses; two cards over it: left, what the inside scan saw there (the scan's own
// records: service 'external'); right, the outside scan, Not set up yet, with what it will show as dashed places. A key strip at the foot.
// Data: only `feed` and `ctx.model`; no request. No outside scan exists on this console (X1), so nothing here comes from one and the
// page says so in two places. "Not checked" is never 0 and never "nothing found"; a level from a version match only says "not confirmed".
// This page has no scan control: the band keeps Scan this network and Stop; with no scan at all the frame's no-scan page shows instead.
import { createScene } from '../dash/atlas/scene.js';
import { mountKey } from '../dash/atlas/key.js';
import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';

const SHOW = ['names found', 'the addresses they point to', 'in scope or not', 'services that answer', 'problems found'];
const END = { done: 'Finished', stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' };
const TAGS = 6;                                              // name tags on the scene: the devices on public addresses (the frame names all four)

export function mount(host, feed, ctx) {
  const M = ctx.model, { esc, fmt, sevMark, kevTag, fmtTime } = ctx.ui;
  const links = ['../dash/atlas/style.css', './internet.css'].map((href, i) => {
    const id = i ? 'inet-css' : 'atlas-css';
    if (document.getElementById(id)) return null;
    const l = document.createElement('link'); l.id = id; l.rel = 'stylesheet'; l.href = new URL(href, import.meta.url).href; document.head.appendChild(l); return l;
  });

  host.innerHTML = `<div class="page-inet"><div class="at in">
    <canvas class="at-scene" tabindex="0" role="application" aria-roledescription="network landscape"
      aria-label="Your network as a landscape of light: a gold line joins the internet to each device the scan found on a public address you approved. Arrow keys move between devices, Enter opens one."></canvas>
    <div class="at-grain" aria-hidden="true"></div>
    <div class="at-labs" aria-hidden="true"></div>
    <header class="in-head"><h1>Internet-facing</h1><p>What the internet can see of this organisation: its names, the addresses they point to, and what answers there.</p></header>
    <section class="in-col in-left" aria-labelledby="in-left-cap"><h2 class="in-cap" id="in-left-cap">Seen from the inside scan</h2><div class="at-hud in-panel in-seen"></div></section>
    <section class="in-col in-right" aria-labelledby="in-right-cap"><h2 class="in-cap" id="in-right-cap">The outside scan</h2>
      <div class="at-hud in-panel in-out">
        <div class="in-out-h"><h2>No internet-facing scan yet</h2><span class="in-nsy">Not set up yet</span></div>
        <p>An outside scan starts from your domain names, finds the names under them from public sources, and checks only the addresses in your approved scope. It is not set up on this console yet.</p>
        <div class="in-show"><h3>What this page will show</h3><ul>${SHOW.map((l, i) => `<li><span>${l}</span><i class="in-ph" style="width:${[86, 64, 40, 74, 52][i]}%" aria-hidden="true"></i></li>`).join('')}</ul></div>
        ${ctx.lan ? '<p class="in-next">Until it is set up, this page shows only what the inside scan saw.</p>'
          : '<p class="in-next">Next: the outside scan. It needs your domain names, and it checks only addresses you approve. Until then this page shows only what the inside scan saw.</p>'}
      </div></section>
    <footer class="at-hud in-key" aria-label="What the picture shows">
      <span class="in-k in-mute">Select a device to open it. From the inside scan only: no outside scan has run.</span>
      <a class="btn small" href="#/map">Open the network map</a>
    </footer>
    <div class="at-live" role="status" aria-live="polite" aria-atomic="true"></div>
  </div></div>`;
  const root = host.querySelector('.in'), $ = (q) => root.querySelector(q);
  const el = { seen: $('.in-seen') };
  // UI tonight item 5: the shared "What each mark means" key opens above the strip at the foot (it replaces the strip's two partial lines)
  const key = mountKey($('.in-key'), { height: 'beam', news: true, inet: true, up: true, cls: 'in-mk' });
  $('.in-key').prepend(key.el);
  const set = (node, html) => { if (node.dataset.h !== html) { node.innerHTML = html; node.dataset.h = html; } };

  // ---------- what the inside scan saw on the approved public addresses ----------
  function problemsOf(v) {                                   // its problems, as the map's device card counts them; a version match only: not confirmed
    const rows = [...v.findings.filter((f) => f.severity !== 'info').map(() => true), ...v.vulns.map((r) => M.honesty(r).confirmed)];
    return { n: rows.length, unsure: rows.filter((x) => !x).length };
  }
  function row(v, s) {
    const st = M.deviceStatus(v, s), mk = M.deviceMark(v), live = s.phase.live, p = problemsOf(v);
    const ports = M.portsChecked(s) ? `${fmt(v.open_ports || 0)} open ${M.pl(v.open_ports || 0, 'port', 'ports')}` : '<span class="in-mute">open ports not checked</span>';
    let probs, level = '';
    if (st === 'fragile') probs = '<span class="in-mute">left alone on purpose: not probed</span>';
    else if (st === 'checking' && !p.n) probs = '<span class="in-mute">problems not checked yet</span>';
    else if (st === 'not-checked') probs = '<span class="in-mute">problems not checked</span>';
    else {
      probs = p.n ? `${fmt(p.n)} ${M.pl(p.n, 'problem', 'problems')}${live && !M.matchingDone(s) ? ' so far' : ''}${p.unsure ? ` · ${fmt(p.unsure)} not confirmed` : ''}` : 'nothing found';
      if (p.n) level = `${sevMark(mk.level)}${M.LEVELS.includes(mk.level) && !mk.sure ? ' <span class="conf">not confirmed</span>' : ''}`;
    }
    const kev = st !== 'fragile' && M.hasKev(v) ? kevTag() : '';
    return `<li><button class="in-row" data-dev="${esc(v.id)}" type="button">
        <span class="in-who"><b>${esc(M.nameOf(v))}</b><span class="mono">${esc(v.ip)}</span></span><span class="in-lvl">${level}</span>
        <span class="in-what">${esc(M.roleLabel(v))} · ${st === 'fragile' ? '' : `${ports} · `}${probs}</span><span class="in-kev">${kev}</span></button></li>`;
  }
  function runLine(s) {
    const he = heldEnd(ctx);   // r6 (NEXT 164): the Stop's word, or Checking… before the first slot read
    if (he) return `<span class="in-when">${feed.meta?.run?.started ? `${esc(fmtTime(feed.meta.run.started))} · ` : ''}<b class="in-end warn">${esc(he)}</b></span>`;   // SAFETY T08b: before live, fail closed
    if (s.phase.live) return `<span class="at-pill on"><i></i>${esc(s.phase.total ? `Running, step ${s.phase.step} of ${s.phase.total}` : 'Running')}</span>`;
    if (s.run.state === 'idle') return '<span class="at-pill"><i></i>Waiting to start</span>';
    const word = END[s.run.state] || 'Ended', when = feed.meta?.run?.started ? `${esc(fmtTime(feed.meta.run.started))} · ` : '';
    return `<span class="in-when">${when}<b class="in-end ${s.run.state === 'done' ? 'ok' : 'warn'}">${esc(word)}</b></span>`;
  }
  function seen() {
    const s = feed.state, live = s.phase.live;
    const ext = feed.devices().filter((v) => v.service === 'external');
    el.seen.classList.toggle('few', !ext.length);              // nothing to list: the card is as tall as its words
    if (!ext.length) {
      // T31 review M1: "no device" only when the scan ran to its end (done or partial); any other end says it was not checked
      const ranAll = ['done', 'partial'].includes(s.run.state), cut = ['stopped', 'interrupted', 'failed'].includes(s.run.state);
      set(el.seen, `<div class="in-run">${runLine(s)}</div>${live
        ? '<h2 class="in-ttl">None found yet in this scan.</h2><p>Devices on the public addresses you approved show here as the scan finds them; a gold line is drawn as each one is found.</p>'
        : ranAll ? '<h2 class="in-ttl">No device on approved public addresses</h2><p>This scan found no device on approved public addresses.</p>'
        : `<h2 class="in-ttl">Not checked in this scan</h2><p class="in-mute">Not checked: ${words(ctx) ? `${esc(words(ctx).first)}, so it cannot say whether any device answers on the public addresses you approved` : cut ? 'this scan was cut short, so it cannot say whether any device answers on the public addresses you approved' : 'this scan cannot say whether any device answers on the public addresses you approved'}.</p>`}`);
      more();
      return;
    }
    const n = ext.length, ended = !live && s.run.state !== 'idle';
    const lead = live && !M.matchingDone(s) ? 'Found on the public addresses you approved; known vulnerabilities are not checked yet:'
      : `This scan found ${fmt(n)} ${M.pl(n, 'device', 'devices')} on the public addresses you approved:`;
    const why = ended && !M.matchingRan(s) ? `<p class="in-mute in-why">Problems: not checked, because ${esc(whyNot(ctx, M, s))}.</p>` : '';
    set(el.seen, `<div class="in-run">${runLine(s)}</div>
      <h2 class="in-ttl"><span class="in-n">${fmt(n)} ${M.pl(n, 'device', 'devices')}</span> ${M.pl(n, 'answers', 'answer')} from the internet</h2>
      <p>${lead}</p><ul class="in-rows">${ext.map((v) => row(v, s)).join('')}</ul><p class="in-more" hidden></p>${why}`);
    more();
  }
  // T31 review S2: rows that do not fit in the card say so ("+N more"), and the list scrolls to them
  function more() {
    const list = el.seen.querySelector('.in-rows'), cue = el.seen.querySelector('.in-more'); if (!list || !cue) return;
    const edge = list.scrollTop + list.clientHeight + 1, n = [...list.children].filter((li) => li.offsetTop - list.offsetTop + li.offsetHeight > edge).length;
    const txt = n ? `+${fmt(n)} more: scroll the list` : '';
    if (cue.textContent !== txt) cue.textContent = txt;
    cue.hidden = !n;
  }
  el.seen.addEventListener('scroll', more, true);
  window.addEventListener('resize', more);

  // ---------- the scene: the same landscape as Live, kept clear of the cards and above the key ----------
  const sc = createScene(root, feed, { ...ctx, tip: document.getElementById('tip') }, {
    districts: () => M.networksOf(feed.meta, feed.state), pick: (id) => ctx.openDevice(id), enterWord: 'Press Enter to open.',
    keep: cards, floor: keyTop, ceil: headBottom, low: true, fill: 0.95, tags: () => [...sc.recs().values()].filter((r) => r.inet).slice(0, TAGS).map((r) => r.id), after: seen,
  });
  function box(e) { return e.getBoundingClientRect(); }
  function cards() {                                         // the head and both cards on the scene (host px): rows keep to the side of them
    const c = box($('.at-scene'));
    return [$('.in-left'), $('.in-right')].map(box).filter((a) => a.width && a.top < c.bottom)
      .map((a) => ({ l: a.left - c.left, r: a.right - c.left, b: a.bottom - c.top + 8 }));
  }
  function headBottom() { const a = box($('.in-head')), c = box($('.at-scene')); return Math.max(0, a.bottom - c.top + 24); }
  function keyTop() { const a = box($('.in-key')), c = box($('.at-scene')); return a.width && a.top < c.bottom ? a.top - c.top : c.height; }
  sc.render();
  const unslot = readSlot(ctx, () => sc.render());   // T08b r2 MUST-1: a stop out on a run this view does not show

  return {
    destroy() { key.destroy(); unslot(); sc.destroy(); window.removeEventListener('resize', more); links.forEach((l) => l?.remove()); host.innerHTML = ''; },
    highlight(id) { sc.select(id); },
    stopChanged() { sc.render(); unslot.again(); },   // SAFETY T08b: the run line follows the Stop's own lines
  };
}
