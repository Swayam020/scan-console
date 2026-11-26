// pages/history.js: History (UI-TABS-26N, UI-PICKS-26N option A). Every scan of the shown network: a chart of the confirmed and
// likely matches by level per finished scan, the list of scans, and a compare of any two that are ticked. Every figure is a
// feed's own, through model.totals (the one count); a scan that did not check for known vulnerabilities draws no bar and
// is never compared on them; nothing is drawn for a scan that has not finished.
import { getJSON } from '../net.js';
import { createFeed } from '../feed.js';

const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];
const LIVE = ['running', 'starting'];
const PARTIAL = ['partial', 'stopped', 'interrupted', 'failed'];
const LEVELS = ['critical', 'high', 'medium', 'low'];
const END = { done: 'Finished', partial: 'Partly finished', stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Could not be read' };
const CHART_RUNS = 12;

export function mount(host, feed, ctx) {
  const { esc, fmt, fmtTime } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./history.css', import.meta.url).href; document.head.appendChild(link);
  const site = (ctx.sites || []).find((s) => s.site === ctx.site) || null;
  const runs = site ? site.runs || [] : [];
  const done = runs.filter((r) => FINISHED.includes(r.state));
  const picked = new Set(done.slice(0, 2).map((r) => r.id));       // the two newest finished scans, ticked to start
  const snaps = new Map();                                        // run id -> { state, t } | 'failed' | null while it loads
  let gone = false, last = '';
  const got = (id) => { const v = snaps.get(id); return v && v !== 'failed' ? v : null; };
  const checked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;
  const runHref = (id) => `?site=${encodeURIComponent(ctx.site)}&run=${encodeURIComponent(id)}#/dashboard`;

  async function load(run) {
    if (snaps.has(run.id)) return;
    snaps.set(run.id, null);
    try {
      const f = createFeed({ snapshot: await getJSON(`/api/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(run.id)}/feed`) });
      snaps.set(run.id, { state: f.state, t: ctx.model.totals(f.state) });
    } catch { snaps.set(run.id, 'failed'); }
    if (!gone) render();
  }

  function chart() {
    const cols = done.slice(0, CHART_RUNS).reverse().map((r) => ({ r, s: got(r.id) }));
    if (!cols.length) return '<p class="steel">No finished scan of this network yet.</p>';
    const max = Math.max(1, ...cols.map(({ s }) => (checked(s) ? s.t.matches : 0)));
    return `<div class="hi-chart" role="img" aria-label="Confirmed and likely matches per finished scan, by level">${cols.map(({ r, s }) => {
      const by = s && checked(s) ? s.t.byLevel || {} : null, n = by ? s.t.matches : null;
      const bar = !s ? '<div class="hi-bar wait"></div>' : !by ? '<div class="hi-bar nc" title="Not checked in this scan"></div>'
        : `<div class="hi-bar ${PARTIAL.includes(r.state) ? 'part' : ''}" style="height:${Math.max(2, Math.round((n / max) * 120))}px">${LEVELS.map((l) => (by[l] ? `<i class="${l}" style="flex:${by[l]}"></i>` : '')).join('')}</div>`;
      return `<div class="hi-col">${bar}<span class="hi-n">${n == null ? '—' : fmt(n)}</span><span class="quiet">${esc(fmtTime(r.started).split(',')[0])}</span></div>`;
    }).join('')}</div>
      <p class="quiet">Confirmed and likely matches per finished scan, by level. A scan that stopped part way is hatched; one that did not check for known vulnerabilities shows a dash.</p>`;
  }

  function table() {
    const row = (r) => {
      const s = got(r.id), live = LIVE.includes(r.state), fin = FINISHED.includes(r.state), ok = checked(s);
      const cell = (n) => `<td class="num">${n == null ? '<span class="muted">—</span>' : fmt(n)}</td>`;
      return `<tr><td>${fin ? `<input type="checkbox" data-pick="${esc(r.id)}" aria-label="Compare the scan of ${esc(fmtTime(r.started))}" ${picked.has(r.id) ? 'checked' : ''}>` : ''}</td>
        <td>${esc(fmtTime(r.started))}</td><td>${live ? '<span class="live-dot"></span>Running' : esc(END[r.state] || r.state)}</td>
        ${live || !s ? '<td class="num muted">—</td><td class="num muted">—</td><td class="num muted">—</td>' : `${cell(s.t.devices)}${ok ? cell(s.t.matches) : cell(null)}${ok ? cell(s.t.kev) : cell(null)}`}
        <td><a class="btn small" href="${runHref(r.id)}">${live ? 'Watch it live' : 'Open its dashboard'}</a></td></tr>`;
    };
    return `<table class="t"><thead><tr><th><span class="sr-only">Compare</span></th><th>Started</th><th>How it ended</th><th class="num">Devices</th><th class="num">Matches</th><th class="num">Known-exploited</th><th></th></tr></thead><tbody>${runs.map(row).join('')}</tbody></table>`;
  }

  // the two ticked scans, older first: devices that came and went (by address), and the confirmed or likely matches that are new,
  // fixed or still open (by device and CVE), only when both scans checked for known vulnerabilities
  function compare() {
    const ids = done.filter((r) => picked.has(r.id)).map((r) => r.id).reverse();
    if (ids.length !== 2) return '<p class="steel">Tick two finished scans in the list to compare them.</p>';
    const [a, b] = ids.map(got), [ra, rb] = ids.map((id) => done.find((r) => r.id === id));
    if (!a || !b) return '<p class="quiet">Reading the two scans…</p>';
    const devA = new Set(a.state.devices.keys()), devB = new Set(b.state.devices.keys());
    const came = [...devB].filter((d) => !devA.has(d)), went = [...devA].filter((d) => !devB.has(d));
    const head = `<p class="steel">${esc(fmtTime(ra.started))} compared with the later ${esc(fmtTime(rb.started))}.</p>`;
    const devs = `<div class="hi-cmp"><div><b>${fmt(came.length)}</b><span>${ctx.model.pl(came.length, 'device', 'devices')} new</span></div><div><b>${fmt(went.length)}</b><span>${ctx.model.pl(went.length, 'device', 'devices')} gone</span></div>`;
    if (!checked(a) || !checked(b)) return `${head}${devs}</div><p class="quiet">Known vulnerabilities are not compared: one of the two scans did not check for them.</p>`;
    const key = (row) => `${row.device}|${row.cve}`;
    const va = new Set(a.state.headline.map(key)), vb = new Set(b.state.headline.map(key));
    // a match gone from the later scan is "fixed" only when its device was seen again; on a device not seen it is unknown, said apart
    const devOf = (k) => k.slice(0, k.lastIndexOf('|'));
    const goneRows = [...va].filter((k) => !vb.has(k));
    const fresh = [...vb].filter((k) => !va.has(k)).length, fixed = goneRows.filter((k) => devB.has(devOf(k))).length, unseen = goneRows.length - fixed, open = [...vb].filter((k) => va.has(k)).length;
    return `${head}${devs}<div><b>${fmt(fresh)}</b><span>new ${ctx.model.pl(fresh, 'match', 'matches')}</span></div><div><b>${fmt(fixed)}</b><span>fixed</span></div><div><b>${fmt(open)}</b><span>still open</span></div></div>
      <p class="quiet">A match is one known vulnerability on one device, confirmed or likely. "Fixed" means the later scan saw the device again and no longer found it.${unseen ? ` ${fmt(unseen)} more ${ctx.model.pl(unseen, 'match was', 'matches were')} on devices the later scan did not see, so ${unseen === 1 ? 'it is' : 'they are'} not counted as fixed.` : ''}</p>`;
  }

  function render() {
    if (gone) return;
    const html = `<div class="page pg-history"><div class="page-head"><div><h1>History</h1><p>Every scan of ${esc(site?.display_name || ctx.site || 'this network')}. Tick two to compare them.</p></div></div>
      <section class="panel"><div class="panel-h"><h2>Across finished scans</h2></div><div class="panel-b">${chart()}</div></section>
      <section class="panel"><div class="panel-h"><h2>Compare two scans</h2></div><div class="panel-b">${compare()}</div></section>
      <section class="panel"><div class="panel-h"><h2>Scans</h2><span class="chip">${fmt(runs.length)} ${ctx.model.pl(runs.length, 'scan', 'scans')}</span></div><div class="panel-b hi-table">${runs.length ? table() : '<p class="steel">No scan of this network yet.</p>'}</div></section></div>`;
    if (html !== last) { last = html; host.innerHTML = html; }
  }
  const onChange = (e) => {
    const box = e.target.closest('[data-pick]'); if (!box) return;
    const run = done.find((r) => r.id === box.dataset.pick); if (run) load(run);      // a scan past the chart's twelve is read when ticked
    if (box.checked) { picked.add(box.dataset.pick); while (picked.size > 2) picked.delete([...picked].find((id) => id !== box.dataset.pick)); } else picked.delete(box.dataset.pick);
    render();
  };
  host.addEventListener('change', onChange);
  for (const r of done.slice(0, CHART_RUNS)) load(r);
  render();
  return { destroy() { gone = true; host.removeEventListener('change', onChange); link.remove(); } };
}
