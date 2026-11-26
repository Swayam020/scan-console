// pages/home.js: Home, the page the console opens on (Swayam 26 Nov: a home dashboard separate from the scan's signal flow;
// UI-PICKS-26N option A). One card per network this console scans, from that network's latest finished scan; the running
// scan as a strip with a link into its live signal flow; what needs attention first; the scans (last, running, next).
// Every figure is a feed's own (totals, coverage, run stamps): nothing is computed that the engine did not give, a figure
// a scan did not check is "not checked", and there is no "next scan" because scheduled scans are not set up.
import { getJSON } from '../net.js';
import { createFeed } from '../feed.js';

const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];
const LIVE = ['running', 'starting'];
const LEVELS = ['critical', 'high', 'medium', 'low'];
const LEVEL_WORD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const SPARK_RUNS = 6;                 // the trend reads at most this many finished scans per network

export function mount(host, feed, ctx) {
  const { esc, fmt, fmtTime } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./home.css', import.meta.url).href; document.head.appendChild(link);
  const snaps = new Map();            // "site/run" -> { state, t } (the run's feed state and model.totals of it), 'failed', or null while it loads
  let gone = false, planMod = null, last = '';

  const finished = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state));
  const liveRun = (s) => (s.runs || []).find((r) => LIVE.includes(r.state)) || null;
  const keyOf = (site, id) => `${site}/${id}`;
  const snapOf = (site, id) => { const v = snaps.get(keyOf(site, id)); return v && v !== 'failed' ? v : null; };
  const runHref = (site, id) => `?site=${encodeURIComponent(site)}&run=${encodeURIComponent(id)}#/dashboard`;
  // the one count (P0): every figure through model.totals of a feed state, as every other page reads them
  const matchesChecked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;

  async function load(site, run) {
    const k = keyOf(site, run.id);
    if (snaps.has(k)) return;
    snaps.set(k, null);
    try {
      const f = createFeed({ snapshot: await getJSON(`/api/runs/${encodeURIComponent(site)}/${encodeURIComponent(run.id)}/feed`) });
      snaps.set(k, { state: f.state, t: ctx.model.totals(f.state), scope: Array.isArray(f.meta.scope?.allow) ? f.meta.scope.allow : [] });
    } catch { snaps.set(k, 'failed'); }
    if (!gone) render();
  }

  // the worst level among the confirmed and likely matches (the feed's by_severity), never a score of our own
  function worst(snap) {
    if (!matchesChecked(snap)) return '<span class="muted">Not checked</span>';
    const by = snap.t.byLevel || {};
    const w = LEVELS.find((l) => Number(by[l]) > 0);
    return w ? ctx.ui.sevMark(w, LEVEL_WORD[w]) : '<span class="hm-clean">None found</span>';
  }
  function spark(site, runs) {
    const pts = runs.slice(0, SPARK_RUNS).reverse().map((r) => snapOf(site, r.id)).filter((s) => s && matchesChecked(s)).map((s) => s.t.matches);
    if (!pts.length) return '';
    const max = Math.max(1, ...pts), step = pts.length > 1 ? 100 / (pts.length - 1) : 0;
    const xy = pts.map((n, i) => [pts.length > 1 ? 10 + i * step : 60, 26 - (n / max) * 20]);
    const label = pts.length > 1 ? `Matches over the last ${pts.length} finished scans: ${pts.join(', ')}` : `Matches in the one finished scan so far: ${pts[0]}`;
    return `<svg class="hm-spark" viewBox="0 0 120 32" role="img" aria-label="${esc(label)}"><line x1="0" y1="31" x2="120" y2="31"/>${pts.length > 1 ? `<polyline points="${xy.map((p) => p.join(',')).join(' ')}"/>` : ''}${xy.map(([x, y]) => `<circle cx="${x}" cy="${y}" r="3"/>`).join('')}</svg><span class="quiet">${pts.length > 1 ? `${fmt(pts.length)} scans` : '1 scan so far'}</span>`;
  }
  function card(s) {
    const runs = finished(s), latest = runs[0] || null, snap = latest ? snapOf(s.site, latest.id) : null;
    const name = esc(s.display_name || s.site);
    if (!latest) return `<section class="panel hm-card"><div class="hm-card-h"><h2>${name}</h2></div><p class="steel">No finished scan of this network yet.</p></section>`;
    if (!snap) return `<section class="panel hm-card"><div class="hm-card-h"><h2>${name}</h2></div><p class="steel">${snaps.get(keyOf(s.site, latest.id)) === 'failed' ? 'Its latest scan could not be read.' : 'Reading its latest scan…'}</p></section>`;
    const t = snap.t, by = t.byLevel || {}, ok = matchesChecked(snap), run = snap.state.run || {};
    const num = (n) => (n == null ? '<b class="hm-nc">—</b>' : `<b>${fmt(n)}</b>`);
    const levels = ok ? LEVELS.filter((l) => Number(by[l]) > 0).map((l) => `${fmt(by[l])} ${l}`).join(' · ') : '';
    return `<section class="panel hm-card" data-site="${esc(s.site)}"><div class="hm-card-h"><h2>${name}</h2><span class="tag">${esc(snap.scope.join(' · '))}</span></div>
      <div class="hm-nums">
        <div>${worst(snap)}<span>worst vulnerability level</span></div>
        <div>${num(t.devices)}<span>devices found</span></div>
        <div>${ok ? num(t.matches) : '<b class="hm-nc">—</b>'}<span>confirmed or likely matches${levels ? `<small>${esc(levels)}</small>` : ok ? '' : '<small>not checked in this scan</small>'}</span></div>
        <div>${ok ? `<b class="${Number(t.kev) > 0 ? 'hm-kev' : ''}">${fmt(t.kev)}</b>` : '<b class="hm-nc">—</b>'}<span>known-exploited (CISA KEV)</span></div>
      </div>
      <div class="hm-card-f"><span class="quiet">Latest finished scan ${esc(fmtTime(run.started))}${ok && t.notConfirmed ? ` · ${fmt(t.notConfirmed)} not confirmed, listed apart` : ''}</span>
        <span class="hm-trend">${spark(s.site, runs)}</span><a class="btn small" href="${runHref(s.site, latest.id)}">Open its dashboard</a></div></section>`;
  }
  function liveStrip() {
    return (ctx.sites || []).map((s) => { const r = liveRun(s); if (!r) return '';
      const shown = ctx.site === s.site && ctx.runId === r.id && feed.state.phase.live;
      const words = shown ? [feed.state.phase.text, feed.state.step].filter(Boolean).join(' · ') : 'Running now';
      return `<section class="panel hm-live"><span class="live-dot"></span><div class="hm-grow"><b>Scanning ${esc(s.display_name || s.site)}</b><p class="quiet">${esc(words)}</p></div>${shown && feed.state.progressKnown !== false ? `<div class="hm-gate"><i style="width:${Math.round(Math.max(0, Math.min(1, feed.state.progress)) * 100)}%"></i></div>` : ''}<a class="btn small" href="${runHref(s.site, r.id)}">Watch it live</a></section>`; }).join('');
  }
  function attention() {
    if (!planMod) return '<p class="quiet">Reading…</p>';
    if (!ctx.model.matchingRan(feed.state) && !feed.state.findings.length) return `<p class="steel">${feed.state.phase.live ? 'The scan has not checked for problems yet.' : 'This scan did not check for problems.'}</p>`;
    const items = planMod.buildPlan(feed, ctx.model).slice(0, 3);
    if (!items.length) return '<p class="steel">Nothing to fix in this scan.</p>';
    return `<ol class="hm-att">${items.map((x) => `<li>${ctx.ui.sevMark(x.level, LEVEL_WORD[x.level] || 'No score')}<div><b>${esc(x.title || x.text)}</b>${x.sure ? '' : ' <span class="conf">not confirmed</span>'}${x.kev ? ` ${ctx.ui.kevTag()}` : ''}</div></li>`).join('')}</ol>`;
  }
  function scans() {
    const s = (ctx.sites || []).find((x) => x.site === ctx.site), runs = s ? finished(s) : [], lastRun = runs[0], snap = lastRun ? snapOf(s.site, lastRun.id) : null, live = s ? liveRun(s) : null;
    const took = (a, b) => { const ms = new Date(b) - new Date(a); if (!(ms >= 0)) return ''; const m = Math.floor(ms / 60000), sec = Math.round((ms % 60000) / 1000); return ` · took ${m ? `${m} min ` : ''}${sec} s`; };
    const sr = snap ? snap.state.run || {} : {};
    return `<dl class="hm-dl"><dt>Last finished</dt><dd>${snap ? `${esc(fmtTime(sr.started))}${sr.finished ? esc(took(sr.started, sr.finished)) : ''}` : lastRun ? 'Reading…' : 'None yet'}</dd>
      <dt>Running now</dt><dd>${live ? `Started ${esc(fmtTime(live.started))}` : 'Nothing'}</dd>
      <dt>Next</dt><dd class="steel">Not scheduled: scheduled scans are not set up yet</dd></dl>`;
  }
  function render() {
    if (gone) return;
    const site = (ctx.sites || []).find((x) => x.site === ctx.site);
    const html = `<div class="page pg-home">
      <div class="page-head"><div><h1>Home</h1><p>Every network this console scans, from its latest finished scan.</p></div>${ctx.lan ? '' : '<button class="btn primary es-go" type="button" data-scan-now>Scan this network</button>'}</div>
      ${liveStrip()}
      <div class="hm-grid"><div class="hm-cards">${(ctx.sites || []).map(card).join('')}
        ${ctx.lan ? '' : '<section class="panel hm-card hm-more"><b>Another network</b><p class="quiet">Plug this machine into another network and scan it: it gets its own card here.</p></section>'}</div>
        <aside class="hm-rail"><section class="panel"><div class="panel-h"><h2>Needs attention first</h2></div><div class="panel-b"><p class="quiet hm-from">${esc(site?.display_name || ctx.site)} · ${feed.state.phase.live ? 'the running scan, so far' : 'the scan shown on the dashboard'}</p>${attention()}<a class="btn small" href="#/fix">The whole plan</a></div></section>
          <section class="panel"><div class="panel-h"><h2>Scans</h2></div><div class="panel-b">${scans()}</div></section></aside></div></div>`;
    if (html !== last) { last = html; host.innerHTML = html; }
  }

  for (const s of ctx.sites || []) for (const r of finished(s).slice(0, SPARK_RUNS)) load(s.site, r);
  import('./plan.js').then((m) => { planMod = m; render(); }).catch((e) => console.warn('plan.js', e));
  const offs = ['reset', 'tick', 'done', 'finding', 'vuln'].map((ev) => feed.on(ev, render));
  render();
  return { destroy() { gone = true; offs.forEach((o) => o()); link.remove(); } };
}
