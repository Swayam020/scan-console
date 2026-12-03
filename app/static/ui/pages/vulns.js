// Vulnerabilities page (build-out, 24 Nov): levels, known-exploited, how sure, top products, then one row per CVE.
// Totals come from state.totals (the one count, model.totals); the rows below are listed, never counted for a total.
// Seam (T04, 27 Nov): the data functions (collect, summaryData, listData) gather and count; the view functions below only
// turn their results into markup or words; mount() wires the events and the live schedule. A reskin swaps view (and
// vulns.css), never the data functions. The page head in mount() holds a LAN branch: it moves only in a SAFETY commit.
// T09 (27 Nov): design 3's Telemetry frame (4-findings.png, carbon): the head row, the search and chips, then the list grouped
// by level (one row per CVE: what it is, its id, where, the tags; devices, matches, CVSS, how sure) beside a column with the
// four summary panels. A row still opens the CVE drawer (frame.js, unchanged). No "first seen", P-rank or per-row Patch
// button: the feed carries no first-seen date, and patching is not set up.

import { AREA_WORDS, LIKELY_WORDS, CONFIRMED_SHORT } from '../catalog.js';
import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';

export function mount(host, feed, ctx) {
  const { ui } = ctx;
  // SAFETY T08b: this page's model reads model.uncheckedWhy through whyNot, so a Stop out never says the scan ended (pages/unconfirmed.js)
  const model = { ...ctx.model, uncheckedWhy: (st) => whyNot(ctx, ctx.model, st) };
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./vulns.css', import.meta.url).href;
  document.head.appendChild(link);

  const f = { lvl: 'all', kev: false, sure: '', prod: '', q: '' };
  const k = { feed, model, ui, f, he: () => heldEnd(ctx), wd: () => words(ctx) };   // r6 (NEXT 164): he, the end word held until the first slot read; r7: wd, the how too

  host.innerHTML = `<div class="page pg-vulns">
    <div class="page-head"><div><h1>Vulnerabilities</h1><p id="vn-sub">Every known vulnerability (CVE) we matched, on every device, with how sure we are.</p></div>
      <span class="refresh" id="vn-refresh"><span class="live-dot"></span>New results <button class="btn small" id="vn-refresh-btn">Show them</button></span>
      ${ctx.lan ? '' : `<a class="btn small" href="/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}/cves.csv">Download CSV</a>`}</div>
    <div class="toolbar"><input class="search" id="vn-q" placeholder="Search a CVE id or a product" aria-label="Search vulnerabilities">
      <span id="vn-chips" class="vn-chips"></span></div>
    <p class="vn-note" id="vn-note" hidden></p>
    <div class="vn-grid"><section class="panel vn-list"><div class="table-wrap"><table class="t"><thead><tr><th>Problem</th><th class="num">Devices</th><th class="num hide-sm">Matches</th><th class="num hide-sm">CVSS</th><th class="hide-sm">How sure</th></tr></thead><tbody id="vn-rows"></tbody></table></div></section>
    <aside class="vn-sum" id="vn-sum" aria-label="Summary"></aside></div></div>`;
  const $ = (s) => host.querySelector(s);

  function drawSummary(d) {
    const sd = summaryData(d, feed, model);
    $('#vn-sum').innerHTML = view.summary(sd, k);
    const note = $('#vn-note'), text = view.note(sd, k);
    note.hidden = !text;
    if (text) note.textContent = text;
  }

  function drawChips() { $('#vn-chips').innerHTML = view.chips(k); }

  function drawTable(d) {
    const list = listData(d, f, model);
    $('#vn-rows').innerHTML = view.rows(list, d, k);
    $('#vn-sub').textContent = view.sub(list, d, k);
    $('#vn-refresh').classList.remove('on');
  }

  const collectNow = () => collect(feed, model);
  function drawAll() { const d = collectNow(); drawSummary(d); drawChips(d); drawTable(d); }
  let tableBusy = false, timer = 0, dirty = false;
  function drawLive() { const d = collectNow(); drawSummary(d); drawChips(d); if (tableBusy) $('#vn-refresh').classList.add('on'); else drawTable(d); }
  const wrap = $('.table-wrap');
  wrap.addEventListener('mouseenter', () => { tableBusy = true; });
  wrap.addEventListener('mouseleave', () => { tableBusy = wrap.contains(document.activeElement); });
  wrap.addEventListener('focusin', () => { tableBusy = true; });
  wrap.addEventListener('focusout', () => { tableBusy = false; });
  const schedule = () => { dirty = true; if (!timer) timer = setTimeout(() => { timer = 0; if (dirty) { dirty = false; drawLive(); } }, 500); };

  host.addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b || !host.contains(b)) return;
    if (b.dataset.f) { const k = b.dataset.f;
      if (k === 'kev') f.kev = !f.kev; else if (k === 'sure' || k === 'notc') f.sure = f.sure === k ? '' : k; else f.lvl = k; }
    else if (b.dataset.fl) f.lvl = f.lvl === b.dataset.fl ? 'all' : b.dataset.fl;
    else if (b.dataset.fp !== undefined) f.prod = b.dataset.fp === f.prod ? '' : b.dataset.fp;
    else if (b.id === 'vn-kevbtn') f.kev = !f.kev;
    else if (b.id === 'vn-refresh-btn') { /* redraw below */ }
    else return;
    tableBusy = false; drawAll();
  });
  $('#vn-q').addEventListener('input', (e) => { f.q = e.target.value.trim().toLowerCase(); tableBusy = false; drawTable(collectNow()); });
  $('#vn-rows').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });   // NEXT 169 K8 (and item 11: no Enter activation on the drawer's Close)

  const offs = ['reset', 'device', 'update', 'vuln', 'run'].map((ev) => feed.on(ev, ev === 'reset' ? drawAll : schedule));
  let lastTick = 0;
  offs.push(feed.on('tick', () => { const t = performance.now(); if (t - lastTick > 1000 && feed.state.phase.live) { lastTick = t; schedule(); } }));
  drawAll();
  const unslot = readSlot(ctx, drawAll);   // T08b r2 MUST-1: a stop out on a run this view does not show

  return { destroy() { unslot(); clearTimeout(timer); offs.forEach((o) => o()); link.remove(); }, stopChanged() { drawAll(); unslot.again(); } };   // T08b
}

const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--info)' };
const TIERS = [
  { id: 'confirmed', label: 'Confirmed', hint: `${CONFIRMED_SHORT[0].toUpperCase()}${CONFIRMED_SHORT.slice(1)}` },   // NEXT 317
  { id: 'likely', label: 'Likely', hint: `${LIKELY_WORDS[0].toUpperCase()}${LIKELY_WORDS.slice(1)}; not confirmed` },   // NEXT 298
  { id: 'possible', label: 'Possible', hint: "Listed apart, not counted: version banner only (or a version seen in the web server's response), distro-patched, client-side or disputed" },
];

// ----- data: gathering and counts, no markup
export function collect(feed, model) {
  const { tierOf, honesty } = model;
  const productOf = (r) => {
    const v = feed.device(r.device); const p = v && v.ports.find((x) => x.port === r.port);
    return p ? model.productText(p) || p.service || '' : '';
  };
  const prodName = (r) => { const v = feed.device(r.device); const p = v && v.ports.find((x) => x.port === r.port); return p ? p.product || p.service || '' : ''; };
  const shortOf = (r) => { const v = feed.device(r.device); const p = v && v.ports.find((x) => x.port === r.port); return p ? model.shortProduct(p) : ''; };   // note 2 item 4
  const nameOfP = (r) => { const v = feed.device(r.device); const p = v && v.ports.find((x) => x.port === r.port); return p ? model.productName(p) : ''; };   // the title's product
  // possible-tier rows (banner only, distro-patched, client-side, disputed) never count next to the headline: they are listed apart, each with its reason, known exploited first
  const all = feed.state.vulns, rows = feed.state.headline, byCve = new Map(), prods = new Map(), poss = new Map();
  for (const r of model.possibleSort(all.filter((r) => tierOf(r) === 'possible'))) { const x = poss.get(r.cve) || { id: r.cve, cvss: r.cvss, kev: false, where: new Set(), why: new Set(), prods: new Set(), names: new Set(), short: new Set(), devs: new Set() }; x.devs.add(r.device); x.kev = x.kev || !!r.kev; x.why.add(model.POSSIBLE_WHY[model.possibleWhy(r)]); const p = productOf(r), pn = prodName(r), sp = shortOf(r), nm = nameOfP(r); if (p) x.where.add(p); if (pn) x.prods.add(pn); if (sp) x.short.add(sp); if (nm) x.names.add(nm); poss.set(r.cve, x); }
  for (const r of rows) {
    const x = byCve.get(r.cve) || { id: r.cve, cvss: r.cvss, kev: r.kev, n: 0, sure: 0, where: new Set(), prods: new Set(), names: new Set(), short: new Set(), devs: new Set() };
    x.n++; x.devs.add(r.device); if (honesty(r).confirmed) x.sure++;
    const p = productOf(r), pn = prodName(r), sp = shortOf(r), nm = nameOfP(r); if (p) x.where.add(p); if (pn) x.prods.add(pn); if (sp) x.short.add(sp); if (nm) x.names.add(nm);
    byCve.set(r.cve, x);
    if (pn) prods.set(pn, (prods.get(pn) || 0) + 1);
  }
  return { rows, possible: [...poss.values()], cves: [...byCve.values()], prods: [...prods.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])) };
}

export function summaryData(d, feed, model) {
  const { LEVELS, levelOf, tierOf, honesty, matchingRan, matchingDone } = model;
  const LV = [...LEVELS, 'unknown'];
  const rows = d.rows, T = model.totals(feed.state), n = T.matches ?? 0;
  const lvl = Object.fromEntries(LV.map((l) => [l, { n: 0, sure: 0 }]));
  for (const r of rows) { const o = lvl[levelOf(r.cvss)]; if (tierOf(r) === 'possible') continue; o.n++; if (honesty(r).confirmed) o.sure++; }
  if (T.byLevel) for (const l of LV) { lvl[l].n = T.byLevel[l] ?? 0; lvl[l].sure = Math.min(lvl[l].sure, lvl[l].n); }   // the level figures are the snapshot's
  const maxL = Math.max(1, ...LV.map((l) => lvl[l].n));
  const lvRows = LV.filter((l) => lvl[l].n || LEVELS.includes(l));

  const kevRows = rows.filter((r) => r.kev), kevCves = d.cves.filter((x) => x.kev).sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || b.n - a.n);
  const kevDevs = new Set(kevRows.map((r) => r.device)).size;

  // the three tiers are the snapshot's totals (matches, likely, possible), never counted from rows; a check that did not run reads "—"
  // NEXT 258: an ended run with not one device checked has no figure: the summary says so (view.summary), the tiers are "—"
  const none = !feed.state.phase?.live && model.noneChecked(feed.state);
  const tierRan = matchingRan(feed.state) && !none;
  const tier = tierRan ? { confirmed: T.confirmed, likely: T.likely, possible: T.possible } : { confirmed: null, likely: null, possible: null };

  const top = d.prods.slice(0, 6), maxP = Math.max(1, ...top.map((p) => p[1]));
  const notRun = !matchingRan(feed.state) && matchingDone(feed.state) && !n;
  return { T, n, lvl, maxL, lvRows, kevCves, kevDevs, tier, top, maxP, notRun, none };
}

export function listData(d, f, model) {
  const { levelOf, cveInfo } = model;
  const q = f.q;
  return d.cves.filter((x) => (f.lvl === 'all' || levelOf(x.cvss) === f.lvl) && (!f.kev || x.kev) && (f.sure !== 'sure' || x.sure > 0) && (f.sure !== 'notc' || x.sure === 0) && (!f.prod || x.prods.has(f.prod))
    && (!q || `${x.id} ${[...x.where].join(' ')} ${model.cvePlainTitle(x.id, [...x.names], x.cvss)} ${cveInfo(x.id)?.title || ''}`.toLowerCase().includes(q))).sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || b.n - a.n);   // NEXT 248: a 0.0 row before a row with no score
}

// possible-tier CVEs: listed apart, only when no filter is on, matched by the search
export const possibleList = (d, f) => (f.lvl !== 'all' || f.kev || f.sure || f.prod ? [] : d.possible.filter((x) => !f.q || `${x.id} ${[...x.where].join(' ')}`.toLowerCase().includes(f.q)));

// ----- view: markup and words only (k = { feed, model, ui, f })
const SOON = ['waiting', 'being checked'];   // the coverage words of an area a live run has not reached yet (feedview WAITING, BEING)
// pen 30 Nov (NITs on 7d0ef011): running now first, then waiting (Reports' order); under any hold (a Stop out, not confirmed, or the
// first slot read not answered: N3-SOFAR-30N, fail closed) the not-yet areas say Reports' "Not checked yet", since those checks may
// never run; "Still to come" only while the run is live with no hold
const soonFirst = (l) => [...l.filter(([, c]) => c?.word === 'being checked'), ...l.filter(([, c]) => c?.word === 'waiting')];
const soonHead = (he) => (he?.() ? 'Not checked yet' : 'Still to come');
const DONE = ['checked', 'partly checked', 'recorded by an import'];   // NIT-4: an import's area counts as checked in the line and the panel
export const view = {
  summary(sd, { feed, model, ui, f, he }) {   // SAFETY: the held end word reaches coverage (it took the Stop word set, which coverage never reads)
    const { esc, sevMark, fmt } = ui, { LEVEL_LABEL } = model;
    const LV_WORD = { ...LEVEL_LABEL, unknown: 'No score or 0.0' };   // NEXT 248 S3: the bucket holds both, as the list's two groups say
    const { T, n, lvl, maxL, lvRows, kevCves, kevDevs, tier, top, maxP, notRun, none } = sd;
    // NEXT 258: no device checked: one not-checked panel, never level rows, tiers or a known-exploited count of 0; a held Stop says so far
    if (none && !notRun) { const dv = model.totals(feed.state).devices;
      return `<section class="panel vn-notrun"><div class="panel-h"><h2>Not checked</h2></div><div class="panel-b"><p class="steel">${dv == null ? '' : `${fmt(dv)} ${model.pl(dv, 'device was', 'devices were')} found. `}${he?.() ? 'No device has been checked for known vulnerabilities so far.' : `No device was fully checked for known vulnerabilities (${esc(model.noneCheckedWhy(feed.state))}).`} An empty list here means not checked, not safe.</p></div></section>`; }
    if (notRun) return `<section class="panel vn-notrun"><div class="panel-h"><h2>Not checked</h2></div><div class="panel-b"><p class="steel">${model.totals(feed.state).devices == null ? (he?.() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : `${fmt(model.totals(feed.state).devices)} ${model.pl(model.totals(feed.state).devices, 'device was', 'devices were')} found.`} ${model.capFirst(model.uncheckedWhy(feed.state))}. There are no known-vulnerability levels, known-exploited counts or products to show. That is not the same as nothing found.</p></div></section>` + view.coverage({ feed, model, ui, he });

    const w = (k) => (100 * k / maxL).toFixed(1);
    const lvlHTML = lvRows.map((l) => { const o = lvl[l], un = o.n - o.sure;
      return `<button class="vn-row lv" data-fl="${l}" aria-pressed="${f.lvl === l}"><span class="vn-lab">${sevMark(l, LV_WORD[l])}</span><span class="vn-bar"><i style="width:${w(o.sure)}%;background:${SEVC[l]}"></i><i class="hatch" style="width:${w(un)}%;--c:${SEVC[l]}"></i></span><b>${fmt(o.n)}</b></button>`; }).join('');

    const kevOff = model.kevNotChecked(feed.meta.knowledge_base, T.kev);   // NEXT 354 M2: the KB has no CISA list: not checked, never 0 and never "none matched"
    const kevHTML = kevOff ? `<div class="vn-big"><span class="n">—</span><span class="l">${esc(model.KEV_MISSING_WORDS)}</span></div>` : `<div class="vn-big"><span class="n">${fmt(T.kev ?? 0)}</span><span class="l">${model.pl(T.kev, 'match', 'matches')} on ${fmt(kevDevs)} device${kevDevs === 1 ? '' : 's'}<small>${fmt(kevCves.length)} different CVE${kevCves.length === 1 ? '' : 's'} on the public CISA list of vulnerabilities known to be exploited</small>${T.possibleKev ? `<small class="possible">${fmt(T.possibleKev)} more possible: known exploited, version banner only or not confirmed; check these first</small>` : ''}</span></div>`
      + (kevCves.length ? `<ul class="vn-kev">${kevCves.slice(0, 4).map((x) => `<li><button class="linkish mono" data-cve="${esc(x.id)}">${esc(x.id)}</button><span class="muted small">${x.n} match${x.n === 1 ? '' : 'es'}</span>${model.cvssNum(x.cvss) ? `<span class="mono steel small">CVSS ${model.cvssNum(x.cvss)}</span>` : ''}</li>`).join('')}</ul>
        <button class="btn small" id="vn-kevbtn" aria-pressed="${f.kev}">${f.kev ? 'Showing known exploited only' : 'Show only these'}</button>` : '<p class="steel small">None matched so far.</p>');

    const tBar = TIERS.map((t) => tier[t.id] ? `<i class="t-${t.id}" style="flex-grow:${tier[t.id]}" title="${t.label}: ${fmt(tier[t.id])}"></i>` : '').join('');
    const tHTML = `<div class="vn-stack" role="img" aria-label="${TIERS.map((t) => `${fmt(tier[t.id])} ${t.label.toLowerCase()}`).join(', ')}">${tBar}</div>`
      + TIERS.map((t) => `<div class="vn-tier"><span class="vn-dot t-${t.id}"></span><span class="vn-lab">${t.label}<small>${t.hint}</small></span><b>${fmt(tier[t.id])}</b></div>`).join('');   // NEXT 252: no 'N of M not confirmed' line (always 0)

    const pHTML = top.length ? top.map(([p, c]) => `<button class="vn-row pr" data-fp="${esc(p)}" aria-pressed="${f.prod === p}"><span class="vn-lab">${esc(p)}</span><span class="vn-bar"><i style="width:${(100 * c / maxP).toFixed(1)}%;background:var(--signal)"></i></span><b>${fmt(c)}</b></button>`).join('') + '<p class="vn-foot">Matches per product, from the services found.</p>' : '<p class="steel small">No product matched yet.</p>';

    return `
      <section class="panel"><div class="panel-h"><h2>By level</h2><span class="muted small">matches</span></div><div class="panel-b">${lvlHTML}<p class="vn-foot"><span class="sw"></span>confirmed <span class="sw hatch"></span>not confirmed</p></div></section>
      <section class="panel vn-kevcard"><div class="panel-h"><h2>Known exploited</h2></div><div class="panel-b">${kevHTML}</div></section>
      <section class="panel"><div class="panel-h"><h2>How sure we are</h2></div><div class="panel-b">${tHTML}</div></section>
      <section class="panel"><div class="panel-h"><h2>Top products affected</h2><span class="muted small">select to filter</span></div><div class="panel-b">${pHTML}</div></section>`;
  },

  // 3B (08-stop-findings-stopped): when the check for known vulnerabilities did not run, the list shows what the scan did find
  // (its findings, by level; Info as "Good to know") and a dashed block that says the vulnerabilities were not checked
  findingRows({ feed, model, ui, he }) {
    const { esc, sevMark, fmt } = ui, { LEVEL_LABEL, LEVELS, nameOf, capFirst, uncheckedWhy } = model;
    const fs = feed.state.findings || [], order = [...LEVELS, 'unknown', 'info'];   // review 3B MUST: a finding with no level is listed (No score), never dropped
    const who = (f) => { const ds = (f.devices || []).map((h) => { const v = feed.device(h.id); return v ? nameOf(v) : h.name || h.id; }); return `${ds.slice(0, 3).join(', ')}${ds.length > 3 ? ` +${ds.length - 3} more` : ''}`; };
    const groups = order.map((lv) => [lv, fs.filter((f) => (f.severity || 'info') === lv)]).filter(([, l]) => l.length).map(([lv, l]) => {
      const head = lv === 'info' ? '<tr class="vn-grp"><td colspan="5"><span class="conf">Info</span><span class="vn-gn">Good to know · not a problem on its own</span></td></tr>'
        : `<tr class="vn-grp"><td colspan="5">${sevMark(lv, LEVEL_LABEL[lv])}<span class="vn-gn">${fmt(l.length)} ${model.pl(l.length, 'kind', 'kinds')}</span></td></tr>`;
      return head + l.map((f) => `<tr><td><span class="sr">${esc(LEVEL_LABEL[lv] || 'Info')}: </span><b class="vn-t">${esc(model.clientText(f.title))}</b><div class="vn-meta"><span class="mono">finding</span><span>${esc(who(f))}</span></div></td><td class="num">${fmt((f.devices || []).length)}</td><td class="num hide-sm">—</td><td class="num hide-sm mono">—</td><td class="hide-sm"></td></tr>`).join(''); }).join('');
    // pen 30 Nov (ui-2's coverage check): an area still 'waiting' or 'being checked' is listed apart (Reports' running-now / later
    // split), never as "not checked in this scan": a not-yet word never reads as final
    const rest = Object.entries(feed.state.coverage || {}).filter(([a, c]) => AREA_WORDS[a] && !['vulns', 'agent', 'findings', 'devices', 'ports'].includes(a) && !DONE.includes(c?.word));
    const also = rest.filter(([, c]) => !SOON.includes(c?.word)).map(([a]) => AREA_WORDS[a]);
    const later = soonFirst(rest).map(([a, c]) => (c.word === 'being checked' ? `${AREA_WORDS[a]} (running now)` : AREA_WORDS[a]));
    return groups + `<tr class="vn-kvrow"><td colspan="5"><div class="vn-kv"><div class="vn-kv-h"><h2>Known vulnerabilities</h2><span class="vn-nc">Not checked in this scan.</span></div>
      <p>${esc(capFirst(uncheckedWhy(feed.state)))}. An empty list here means not checked, not safe.</p>${also.length ? `<p class="muted">Also not checked in this scan: ${esc(also.join(' · '))}.</p>` : ''}${later.length ? `<p class="muted">${soonHead(he)}: ${esc(later.join(' · '))}.</p>` : ''}</div></td></tr>`;
  },
  // 3B: the right column of a run that did not check for known vulnerabilities: what this scan checked and what it did not
  coverage({ feed, model, ui, he }) {
    const { esc } = ui, cov = Object.entries(feed.state.coverage || {}).filter(([a]) => AREA_WORDS[a] && a !== 'agent' && a !== 'findings');
    const ok = cov.filter(([, c]) => DONE.includes(c?.word)), no = cov.filter(([, c]) => ![...DONE, ...SOON].includes(c?.word));
    const soon = soonFirst(cov);   // pen 30 Nov: a not-yet area has its own panel, outside the final heading
    const end = he?.() ?? { stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', partial: 'Partly finished' }[feed.state.run?.state];   // T08b
    const li = ([a, c]) => `<li><span>${esc(AREA_WORDS[a])}</span><span class="steel">${esc(c?.word || 'not checked in this scan')}</span></li>`;
    return (ok.length ? `<section class="panel vn-cov"><div class="panel-h"><h2>Checked</h2></div><div class="panel-b"><ul>${ok.map(li).join('')}</ul></div></section>` : '')
      + (no.length ? `<section class="panel vn-cov"><div class="panel-h"><h2>Not checked in this scan</h2>${end ? `<span class="vn-end">${esc(end)}</span>` : ''}</div><div class="panel-b"><ul>${no.map(li).join('')}</ul></div></section>` : '')
      + (soon.length ? `<section class="panel vn-cov"><div class="panel-h"><h2>${soonHead(he)}</h2></div><div class="panel-b"><ul>${soon.map(li).join('')}</ul></div></section>` : '');
  },
  // the note above the summary: '' hides it
  note(sd, { feed, model, he }) {
    const { matchingRan, matchingDone } = model, { n } = sd;
    if (sd.none && !sd.notRun) return he?.() ? 'No device has been checked for known vulnerabilities so far. An empty list is not the same as safe.' : `No device was fully checked: ${model.noneCheckedWhy(feed.state)}. An empty list here means not checked, not safe.`;   // NEXT 258
    if (!matchingRan(feed.state) && matchingDone(feed.state)) return `${model.capFirst(model.uncheckedWhy(feed.state))}. An empty list here means not checked, not safe.`;
    if (!n && !matchingDone(feed.state)) return 'Known vulnerabilities appear here as the scan matches what it found. An empty list is not the same as safe.';
    return '';
  },

  chips({ model, ui, f }) {
    const { esc } = ui, { LEVELS, LEVEL_LABEL } = model;
    const chip = (k, label, on) => `<button class="filter" data-f="${k}" aria-pressed="${on}">${label}</button>`;
    return chip('all', 'All levels', f.lvl === 'all') + LEVELS.map((x) => chip(x, LEVEL_LABEL[x], f.lvl === x)).join('')
      + chip('kev', 'Known exploited', f.kev) + chip('sure', 'Has a confirmed match', f.sure === 'sure') + chip('notc', 'Not confirmed', f.sure === 'notc')
      + (f.prod ? `<button class="filter" data-fp="" aria-pressed="true">Product: ${esc(f.prod)} <span aria-hidden="true">&times;</span><span class="sr">remove</span></button>` : '');
  },

  // possible-tier CVEs: the tier word instead of a level, no count, no Patch button
  possibleRows: (poss, { model, ui }) => (poss.length ? `<tr class="vn-grp poss"><td colspan="5"><span class="conf">Possible</span><span class="vn-gn">listed apart, never counted, each with its reason (known exploited first)</span></td></tr>` : '') + poss.map((x) => {
    const { esc } = ui;
    const short = [...x.short].join(', ');   // note 2: a short plain title (model.cvePlainTitle), one short product + version per device; the NVD text is in the panel
    return `<tr class="click vn-poss" data-cve="${esc(x.id)}" tabindex="0" role="button"><td><b class="vn-t">${esc(model.cvePlainTitle(x.id, [...x.names], x.cvss))}</b><div class="vn-meta"><span class="mono">${esc(x.id)}</span>${short ? `<span>${esc(short)}</span>` : ''}${x.kev ? ui.kevTag() : ''}<span class="muted">${esc([...x.why].join('; '))}</span></div></td><td class="num">${x.devs.size}</td><td class="num hide-sm">—</td><td class="num hide-sm mono">—</td><td class="hide-sm"><span class="conf">Possible</span></td></tr>`; }).join(''),

  // the list, grouped by level (the order is CVSS first, so a level's rows sit together); each group row carries the level's
  // shape and word, and each row repeats the word for screen readers
  rows(list, d, k) {
    const { feed, model, ui, f } = k, { esc, sevMark, kevTag, fmt } = ui, { levelOf, cveInfo, matchingRan, matchingDone, LEVEL_LABEL } = model;
    const LV_WORD = { ...LEVEL_LABEL, unknown: 'No score' };
    // NEXT 248: the 0.0 rows are their own group in the grey bucket ("CVSS 0.0: no impact rated"), apart from those with no score
    const grpOf = (c) => (c === 0 ? 'zero' : levelOf(c)), grpWord = (g) => (g === 'zero' ? model.ZERO_WORD : LV_WORD[g]);   // the list's LV_WORD keeps 'No score' for null; only the panel row says both
    let at = '';
    const body = list.map((x) => { const lv = levelOf(x.cvss), g = grpOf(x.cvss), short = [...x.short].join(', ');
      let grp = '';
      if (g !== at) { at = g; const n = list.filter((y) => grpOf(y.cvss) === g).length; grp = `<tr class="vn-grp"><td colspan="5">${sevMark(lv, grpWord(g))}<span class="vn-gn">${fmt(n)} ${model.pl(n, 'CVE', 'CVEs')} listed</span></td></tr>`; }
      return `${grp}<tr class="click" data-cve="${esc(x.id)}" tabindex="0" role="button"><td><span class="sr">${esc(model.rowWord(x.cvss))}: </span><b class="vn-t">${esc(model.cvePlainTitle(x.id, [...x.names], x.cvss))}</b><div class="vn-meta"><span class="mono">${esc(x.id)}</span>${short ? `<span>${esc(short)}</span>` : ''}${x.kev ? kevTag() : ''}</div></td><td class="num">${x.devs.size}</td><td class="num hide-sm">${x.n}</td><td class="num hide-sm mono">${model.cvssNum(x.cvss) ?? '—'}</td><td class="hide-sm">${x.sure ? `<span class="conf yes">${x.sure} confirmed</span>` : '<span class="conf">Not confirmed</span>'}</td></tr>`; }).join('');
    if (!d.cves.length && !matchingRan(feed.state) && matchingDone(feed.state) && (feed.state.findings || []).length) return view.findingRows(k);   // 3B
    return body + view.possibleRows(possibleList(d, f), k)
      || `<tr><td colspan="5" class="steel">${d.cves.length ? 'No vulnerability matches. Clear the filters or the search.' : !matchingRan(feed.state) && matchingDone(feed.state) ? `${model.capFirst(model.uncheckedWhy(feed.state))}: see the panel beside the list.` : !feed.state.phase?.live && !k.wd?.() && model.noneChecked(feed.state) ? `Not checked for known vulnerabilities: no device was fully checked (${esc(model.noneCheckedWhy(feed.state))}).`   // review a7f80fd8 MUST-2
        : 'No known vulnerabilities yet. They appear when the scan matches versions against the knowledge base.'}</td></tr>`;
  },

  sub(list, d, { feed, model, ui, wd }) {
    const { fmt } = ui, { matchingRan, matchingDone } = model;
    const fs = feed.state.findings || [], nDev = new Set(fs.flatMap((x) => (x.devices || []).map((h) => h.id))).size;
    const how = wd?.() ? (wd().how ? `, ${wd().how}` : '') : { stopped: ', which was stopped part way', interrupted: ', which was interrupted part way', failed: ', which could not finish', partial: ', which partly finished' }[feed.state.run?.state] || '';
    if (!d.rows.length && !matchingRan(feed.state) && matchingDone(feed.state) && fs.length) return `${fmt(fs.length)} ${model.pl(fs.length, 'finding', 'findings')} on ${fmt(nDev)} ${model.pl(nDev, 'device', 'devices')}, from this scan${how}`;   // 3B
    if (!d.rows.length) return !matchingRan(feed.state) && matchingDone(feed.state) ? 'Not checked in this scan.' : (d.possible.length ? `No known vulnerability matched with confidence. ${fmt(model.totals(feed.state).possible ?? d.possible.length)} possible, listed apart: ${model.totals(feed.state).possibleWhy || 'not confirmed'}.` : !feed.state.phase?.live && !wd?.() && model.noneChecked(feed.state) ? `Not checked for known vulnerabilities: no device was fully checked (${model.noneCheckedWhy(feed.state)}).`   // pen 30 Nov (review 856f583d SHOULD-3)
      : 'No known vulnerability matched yet. Every one we match will be listed here, with how sure we are.');
    const T = model.totals(feed.state); return `${fmt(T.matches)} ${model.pl(T.matches, 'match', 'matches')} (${fmt(T.unique)} different ${model.pl(T.unique, 'CVE', 'CVEs')})${list.length !== d.cves.length ? `, ${fmt(list.length)} ${model.pl(list.length, 'CVE', 'CVEs')} shown` : ''}. Every one is listed, with how sure we are.`;
  },
};
