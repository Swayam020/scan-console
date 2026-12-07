import { readSlot, whyNot, heldEnd } from './unconfirmed.js';
import { words } from './unconfirmed.js';   // NEXT 251 follow-up: a held Stop's why on the not-checked row
// Devices page (build-out, 24 Nov; T09 27 Nov: the Telemetry frame): a side panel (by type, by worst level, checked or not)
// beside the searchable table.
// Everything comes from feed.state / feed.devices() / ctx.model. Nothing is invented. Contract: BUILDOUT-BRIEF.md.
// Seam (T04, 27 Nov): the data functions (rowsInfo, summaryData, listData) count and filter; the view functions below
// only turn their results into markup or words; mount() wires the events and the live schedule. A reskin swaps view
// (and devices.css), never the data functions.

const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--info)', none: 'var(--faint)' };
// NEXT 496: the engine's reason order (feed.js UNKNOWN_WHY is the twin), so the panel reads the same way round.
const UNKNOWN_WHY_ORDER = ['no open ports', 'locally assigned MAC (privacy or virtual)',
  'locally assigned MAC (virtual)', 'fragile: not probed', 'services seen, no matching rule'];

const stRows = (model, feed) => [
  { id: 'done', label: 'Checked', hint: 'Probed and matched against known vulnerabilities' },
  { id: 'checking', label: 'Being checked', hint: 'Found, results still coming in' },
  { id: 'not-checked', label: 'Not checked', get hint() { return model.capFirst(model.uncheckedWhy(feed.state)); } },
  { id: 'fragile', label: 'Left alone on purpose', hint: 'Fragile devices are found but never probed' },
];

// ----- data: counts and lists, no markup
export function rowsInfo(feed, model, ui) {
  const ds = feed.devices(), s = feed.state;
  return ds.map((v) => { const r = { v, st: model.deviceStatus(v, s), mk: model.deviceMark(v), cls: ui.classOf(v) }; r.g = guessOfRow(r, model); return r; });
}
/** NEXT 299 C: a device not identified that carries a guess (NEXT 270 role_likely) goes under "Partially identified", by the map's
 *  plain group name (model.guessShort); null otherwise. "Not identified yet" then counts only the devices with no guess (the map's). */
export const guessOfRow = (r, model) => (r.cls === 'unknown' && r.v.role_likely?.label ? model.guessShort(r.v.role_likely.label) : null);
/** a row's type: a guess by its plain singular name (the drawer keeps the long label and its reason), else the role label.
 *  NEXT 496: an unguessed unknown row adds the fixed reason ("Not identified yet — no open ports"),
 *  which the engine computed; a caller that supplied no reason still reads exactly "Not identified yet". */
export const roleOfRow = (r, model, ui) => (r.g ? model.guessOne(r.v.role_likely.label)
  : ui.roleLabel(r.v)) + (!r.g && r.cls === 'unknown' && r.v.role === 'unknown'
  ? (r.v.seen && !r.v.role_likely ? ` — ${model.seenWords(r.v.seen)}`      // NEXT 495c: the listener's hint
    : r.v.unknown_why ? ` — ${r.v.unknown_why}` : '') : '');   // NEXT 496 r1 (nit 8): an em dash, never "…: fragile: not probed"
/** NEXT 496: per-reason counts for the side panel, in the engine's order. Every device whose role is unknown is
 *  counted, a partially-identified guess too (its role is still unknown), so the counts sum to the unknown total. */
export const unknownWhyData = (rows, order) => {
  const n = new Map();
  for (const r of rows) if (r.cls === 'unknown' && r.v.role === 'unknown' && r.v.unknown_why) n.set(r.v.unknown_why, (n.get(r.v.unknown_why) || 0) + 1);
  return (order || []).filter((w) => n.has(w)).map((w) => [w, n.get(w)]);
};
/** the table's type cell (pen r2, 1 Dec): a guess is marked the map's way, never as fact: a dashed underline (dv-guess), the caption as
 *  its title, " (a guess)" for screen readers only; a confirmed or unguessed row is the plain label */
export const roleCell = (r, model, ui) => (r.g
  ? `<span class="dv-role dv-guess" title="${ui.esc(model.GUESS_CAPTION)}">${ui.esc(roleOfRow(r, model, ui))}<span class="dv-vh"> (a guess)</span></span>`
  : `<span class="dv-role">${ui.esc(roleOfRow(r, model, ui))}</span>`);

/** the legend's word for each Worst bucket (the side panel and, for a device with no level, its row: demo walk item 13) */
const lvWord = (model) => ({ ...model.LEVEL_LABEL, none: 'Nothing found', unknown: 'No score', possible: 'Possible matches: check first' });

/** the legend row and filter a checked device goes under: a device with only possible matches is never "Nothing found" (map.js bucket) */
export const bucketOf = (r) => (r.mk.level === 'none' && r.v.possible?.length ? 'possible' : r.mk.level);

export function summaryData(rows, feed, model, ST) {
  const { LEVELS, CLASSES } = model;
  const LV = [...LEVELS, 'unknown', 'possible', 'none'];   // review 90e14a3e S2: possible-only devices get their own row, as the map's (b9 S5)
  const s = feed.state, noDev = !s.phase.live && model.totals(s).devices == null;   // the run never listed devices: "not checked", never 0
  const byCls = CLASSES.map((c) => ({ c, n: rows.filter((r) => r.cls === c.id && !r.g).length })).filter((x) => x.n);
  const gm = new Map(); for (const r of rows) if (r.g) gm.set(r.g, (gm.get(r.g) || 0) + 1);
  const byGuess = [...gm].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));   // the map's order: the biggest first, then by name
  const maxC = Math.max(1, ...byCls.map((x) => x.n));
  const done = rows.filter((r) => r.st === 'done');
  const lvl = Object.fromEntries(LV.map((l) => [l, { n: 0, sure: 0 }]));
  for (const r of done) { const o = lvl[bucketOf(r)] || lvl.none; o.n++; if (r.mk.sure) o.sure++; }
  const maxL = Math.max(1, ...LV.map((l) => lvl[l].n));
  const noCheck = !model.matchingRan(s) && model.matchingDone(s);        // the vulnerability check did not run: a level row reads "—", never 0
  const lvRows = LV.filter((l) => lvl[l].n || LEVELS.includes(l) || l === 'none');
  const st = Object.fromEntries(ST.map((x) => [x.id, rows.filter((r) => r.st === x.id).length]));
  const ended = ['stopped', 'partial'].includes(s.run.state) && !s.phase.live;
  const byWhy = unknownWhyData(rows, UNKNOWN_WHY_ORDER);
  return { s, noDev, byCls, byGuess, byWhy, maxC, done, lvl, maxL, noCheck, lvRows, st, ended };
}

export function chipData(rows, feed, model) {
  const counts = Object.fromEntries(model.CLASSES.map((c) => [c.id, rows.filter((r) => r.cls === c.id && !r.g).length]));
  const noDev = !feed.state.phase.live && model.totals(feed.state).devices == null;       // no device list: no "All 0" chip
  return { counts, noDev };
}

export function listData(rows, f, model, ui) {
  const { LEVEL_RANK, hasKev } = model, { nameOf } = ui;
  const q = f.q;
  return rows.filter(({ v, st, mk, cls, g }) => (f.cls === 'all' || (cls === f.cls && !g)) && (!f.g || g === f.g) && (!f.kev || hasKev(v)) && (!f.lvl || (st === 'done' && bucketOf({ v, mk }) === f.lvl)) && (!f.st || st === f.st)
    && (!q || `${nameOf(v)} ${v.ip} ${[...v.vulns, ...v.possible].map((r) => r.cve).join(' ')}`.toLowerCase().includes(q)))
    .sort((a, b) => LEVEL_RANK[b.mk.level] - LEVEL_RANK[a.mk.level] || b.v.vulns.length - a.v.vulns.length || a.v.ip.localeCompare(b.v.ip, 'en', { numeric: true }));
}

// ----- view: markup and words only (k = { feed, model, ui, f, ST })
// T09 (27 Nov): design 3's Telemetry frame (5-devices.png, carbon): the head row (title, the device figure from model.totals,
// the left-alone and not-checked figures from the same status counts the side panel lists), the search and chips, then a
// side panel of filters (what it is, worst problem, was it checked) beside the table (device, address, ports, known
// vulnerabilities, worst, flags). No "new since", "from the internet" or "what runs" column: the feed carries none of them yet.
export const view = {
  page: () => `<div class="page pg-devices">
    <div class="page-head dv-head"><div><h1>Devices</h1><p id="dv-sub"></p></div><div class="dv-figs" id="dv-figs"></div>
      <span class="refresh" id="dv-refresh"><span class="live-dot"></span>New results <button class="btn small" id="dv-refresh-btn">Show them</button></span></div>
    <div class="toolbar"><input class="search" id="dv-q" placeholder="Name, address or CVE id" aria-label="Search devices">
      <span id="dv-chips" class="dv-chips"></span>
      <button class="btn small ghost" id="dv-clear" hidden>Clear filters</button></div>
    <p class="dv-note" id="dv-note" hidden></p>
    <div class="dv-grid"><aside class="dv-sum" id="dv-sum" aria-label="Filters"></aside>
    <section class="panel" data-testid="list-view"><div class="table-wrap"><table class="t"><thead><tr><th>Device</th><th class="dv-addr">Address</th><th class="num hide-sm">Ports</th><th>Known vulnerabilities</th><th>Worst</th><th class="hide-sm">Flags</th></tr></thead><tbody id="dv-rows"></tbody></table></div></section></div></div>`,

  // the head figures: the device count is the snapshot's (model.totals); left alone and not checked are the status counts of the side panel
  figs(d, { feed, model, ui, he }) {
    const { fmt } = ui, { noDev, st } = d, n = model.totals(feed.state).devices;
    const fig = (cls, v, label) => `<div class="dv-fig ${cls}"><b>${v}</b><span>${label}</span></div>`;
    return fig('', noDev ? '—' : fmt(n), noDev ? (he?.() ? 'devices: not checked yet' : 'devices: not checked in this scan') : model.pl(n, 'device', 'devices'))
      + (!noDev && st.fragile ? fig('frag', fmt(st.fragile), 'left alone, not probed') : '')
      + (!noDev && st['not-checked'] ? fig('nc', fmt(st['not-checked']), 'not checked for known vulnerabilities') : '');
  },

  minibar(v, { model }) {
    const { LEVELS } = model;
    const c = {}; for (const r of v.vulns) { const l = model.levelOf(r.cvss); const o = c[l] || (c[l] = { sure: 0, un: 0 }); if (model.honesty(r).confirmed) o.sure++; else o.un++; }
    const seg = (l) => { const o = c[l]; if (!o) return ''; return (o.sure ? `<i style="flex:${o.sure};background:${SEVC[l]}"></i>` : '') + (o.un ? `<i class="hatch" style="flex:${o.un};--c:${SEVC[l]}"></i>` : ''); };
    return `<div class="devcell"><span class="mono">${v.vulns.length}</span><div class="minibar">${LEVELS.map(seg).join('')}</div></div>`;
  },

  // the side panel: three filter groups, each row a label and its count (the same data-fc / data-fl / data-fs buttons as before)
  summary(d, { feed, model, ui, f, ST }) {
    const { esc, sevMark, svgIcon, fmt } = ui;
    const LV_WORD = lvWord(model);
    const { noDev, byCls, byGuess = [], byWhy = [], done, lvl, noCheck, lvRows, st } = d;
    const typeHTML = byCls.length ? byCls.map((x) => `<button class="dv-row" data-fc="${x.c.id}" aria-pressed="${f.cls === x.c.id}"><span class="devico">${svgIcon(x.c.id)}</span><span class="dv-lab">${esc(x.c.label)}</span><b>${fmt(x.n)}</b></button>`).join('') : `<p class="steel">${noDev ? 'Not checked in this scan.' : 'No device found yet.'}</p>`;

    const lvlHTML = lvRows.map((l) => {
      const o = lvl[l], unsure = o.n - o.sure;
      return `<button class="dv-row lv" data-fl="${l}" aria-pressed="${f.lvl === l}"><span class="dv-lab">${l === 'none' || l === 'possible' ? `<span class="sev ${l}">${LV_WORD[l]}</span>` : sevMark(l, LV_WORD[l])}</span><b>${noCheck ? '—' : fmt(o.n)}</b>${unsure ? `<small>${unsure} not confirmed</small>` : ''}</button>`;
    }).join('');

    const stBar = ST.map((x) => st[x.id] ? `<i class="st-${x.id}" style="flex-grow:${st[x.id]}" title="${esc(x.label)}: ${st[x.id]}"></i>` : '').join('');
    // T09 stop legend (pen 17:1x): nothing is being checked once a run has ended, so that row (and its live dot) shows only while live or while a device still is (then a still dot, R4)
    const live = Boolean(feed.state.phase?.live);
    const stHTML = ST.filter((x) => x.id !== 'checking' || live || st.checking).map((x) => `<button class="dv-row st" data-fs="${x.id}" aria-pressed="${f.st === x.id}"><span class="dv-dot st-${x.id}"></span><span class="dv-lab">${x.id === 'checking' ? (live ? '<span class="live-dot"></span>' : '<span class="stat-dot idle"></span>') : ''}${esc(x.label)}<small>${esc(x.hint)}</small></span><b>${noDev ? '—' : fmt(st[x.id])}</b></button>`).join('');

    return `
      <section class="dv-grp"><h2>What it is</h2>${typeHTML}${byWhy.length ? `<h3 class="dv-sub">Why not identified yet</h3>${byWhy.map(([w, n]) => `<div class="dv-row"><span class="dv-lab">${esc(w)}</span><b>${fmt(n)}</b></div>`).join('')}` : ''}${byGuess.length ? `<h3 class="dv-sub">Partially identified</h3><p class="dv-foot">${esc(model.GUESS_CAPTION)}.</p>${byGuess.map(([g, n]) => `<button class="dv-row dv-gsum" data-fg="${esc(g)}" aria-pressed="${f.g === g}" aria-label="${esc(`${g} (a guess): ${n}`)}"><span class="devico">${svgIcon('unknown')}</span><span class="dv-lab">${esc(g)}</span><b>${fmt(n)}</b></button>`).join('')}` : ''}</section>
      <section class="dv-grp"><h2>Worst problem <small>checked devices</small></h2>${lvlHTML}
        ${done.length ? '' : '<p class="dv-foot">No device has been checked yet, so there is no level to show. This is not the same as nothing found.</p>'}<p class="dv-foot"><span class="sw solid"></span>confirmed <span class="sw hatch"></span>not confirmed. "Nothing found" is not the same as safe: we cannot see inside a device.</p></section>
      <section class="dv-grp"><h2>Was it checked? <small>${noDev ? 'not checked' : `${fmt(model.totals(feed.state).devices)} ${model.pl(model.totals(feed.state).devices, 'device', 'devices')}`}</small></h2>
        <div class="dv-stack" role="img" aria-label="${noDev ? 'not checked' : ST.map((x) => `${st[x.id]} ${x.label.toLowerCase()}`).join(', ')}">${stBar}</div>${stHTML}</section>`;
  },

  // the note above the table: '' hides it
  note(d, { model, ui }) {
    const { fmt } = ui, { s, ended, st } = d;
    // pen 30 Nov 3b: a finished run whose lookup ran can still leave devices not checked (no version was read): the same note
    if ((ended || (!s.phase.live && model.matchingRan(s))) && (st['not-checked'] || st.checking)) return `${model.capFirst(model.uncheckedWhy(s))}. ${fmt(st['not-checked'])} device${st['not-checked'] === 1 ? ' was' : 's were'} not checked for known vulnerabilities; "none found" would be wrong for them, so they say "Not checked".`;
    if (st.fragile) return `${fmt(st.fragile)} fragile device${st.fragile === 1 ? ' was' : 's were'} found and left alone on purpose: not probed, so no result either way.`;
    return '';
  },

  chips(rows, d, { model, f }) {
    const { CLASSES } = model, { counts, noDev } = d;
    const chip = (key, label, c, on) => `<button class="filter" data-f="${key}" aria-pressed="${on}">${label}${c == null ? '' : `<span class="c">${c}</span>`}</button>`;
    return (noDev ? '' : chip('all', 'All', rows.length, f.cls === 'all' && !f.kev))
      + CLASSES.filter((c) => counts[c.id]).map((c) => chip(c.id, c.label, counts[c.id], f.cls === c.id)).join('')
      + chip('kev', 'Known exploited', null, f.kev);
  },

  // the flags: known exploited (a CISA-listed match) and left alone (fragile, never probed)
  flags(v, st, { model, ui }, mk) {   // mk: the row's own mark, from rows() (NEXT 259)
    return `${model.hasKev(v) ? ui.kevTag(model.kevWord(v.vulns, mk.level)) : ''}${st === 'fragile' ? '<span class="dv-flag frag">Left alone</span>' : ''}`;
  },

  // item 4 (phones): under 860 px the Flags column is hidden, so the known-exploited tag sits under the name; under 560 px the
  // Address column is hidden too, so a named device shows its address there (an unnamed one is already named by it)
  small(v, { model, ui }, mk) {
    const ip = ui.nameOf(v) !== v.ip ? `<span class="mono steel dv-sm-ip">${ui.esc(v.ip)}</span>` : '', kev = model.hasKev(v) ? ui.kevTag(model.kevWord(v.vulns, mk.level)) : '';
    return ip || kev ? `<div class="dv-sm">${ip}${kev}</div>` : '';
  },

  // demo walk 30 Nov item 13 (pen): a Worst cell is never blank. A checked device with no level says its legend bucket's word
  // ("Nothing found", or the possible-only row's); one not checked says the "Was it checked?" row it is counted under
  worstWord(r, { model, ui }) {
    if (r.st === 'done') { const b = bucketOf(r); return `<span class="sev ${b}">${ui.esc(lvWord(model)[b])}</span>`; }   // b: 'none' or 'possible', the legend's marks
    const row = stRows(model, { state: {} }).find((x) => x.id === r.st);
    return row ? `<span class="muted">${ui.esc(row.label)}</span>` : '';
  },

  rows(list, { feed, model, ui, he, hw }) {
    const { esc, sevMark, svgIcon, nameOf, roleLabel } = ui;
    const nc = (mk) => (mk.sure ? '' : ' nc');
    return list.map((r) => { const { v, st, mk, cls } = r; const named = st !== 'fragile' && st !== 'done' && v.findings.some((x) => x.severity !== 'info');   // 3B note 1: a finding names it
      return `<tr class="click" data-dev="${esc(v.id)}" tabindex="0" role="button"><td><div class="devcell"><span class="devico">${svgIcon(cls)}</span><span class="name">${esc(nameOf(v))}</span>${roleCell(r, model, ui)}</div>${view.small(v, { model, ui }, mk)}</td><td class="mono steel dv-addr">${esc(v.ip)}</td><td class="num hide-sm">${st !== 'fragile' && model.portsChecked(feed.state) ? v.open_ports : '—'}</td><td>${
      st === 'fragile' ? '<span class="muted">Not probed, on purpose</span>' : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked</span>' : st === 'not-checked' ? `<span class="muted">${esc(model.notCheckedWord(v, feed.state, hw?.()))}</span>` : v.vulns.length ? view.minibar(v, { model }) : `<span class="muted">${v.possible.length ? 'No confirmed or likely vulnerability' : 'None found'}</span>`
    }</td><td>${(st === 'done' || named) && mk.level !== 'none' ? `<span class="${nc(mk).trim()}">${sevMark(mk.level)}</span>${model.wordSure(v, mk) ? '' : '<div class="conf">not confirmed</div>'}${named ? '<div class="conf">from a finding</div>' : ''}` : view.worstWord({ v, st, mk }, { model, ui })}</td><td class="hide-sm"><div class="dv-flags">${view.flags(v, st, { model, ui }, mk)}</div></td></tr>`; }).join('')
      || `<tr><td colspan="6" class="steel">${model.totals(feed.state).devices == null && !feed.state.phase.live ? (he?.() ? 'Not checked yet.' : 'Not checked in this scan.') : 'No device matches. Clear the filters or the search.'}</td></tr>`;
  },

  sub(list, rows, { feed, model, ui, he }) {
    return model.totals(feed.state).devices == null && !feed.state.phase.live ? (he?.() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : `${ui.fmt(model.totals(feed.state).devices)} device${model.totals(feed.state).devices === 1 ? '' : 's'} found${list.length !== rows.length ? `, ${list.length} shown` : ''}. Select one to see every known vulnerability on it.`;
  },
};

export function mount(host, feed, ctx) {
  const { ui } = ctx;
  // SAFETY T08b: this page's model reads model.uncheckedWhy through whyNot, so a Stop out never says the scan ended (pages/unconfirmed.js)
  const model = { ...ctx.model, uncheckedWhy: (st) => whyNot(ctx, ctx.model, st) };
  // pen 30 Nov 3b: once the lookup ran, the one reason a device here is not checked is that no version was read (model.noVersionRead);
  // the Stop's words still come first (whyNot): the status hint and the note read this
  const pm = { ...model, uncheckedWhy: (st) => whyNot(ctx, { ...ctx.model, uncheckedWhy: (x) => (ctx.model.matchingRan(x) ? ctx.model.noVersionWhy(x) : ctx.model.uncheckedWhy(x)) }, st) };
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./devices.css', import.meta.url).href;
  document.head.appendChild(link);

  const ST = stRows(pm, feed);
  const f = { cls: 'all', kev: false, lvl: '', st: '', q: '', g: '' };
  const k = { feed, model, ui, f, ST, he: () => heldEnd(ctx) };   // F3 (pen 30 Nov): he, a hold on the end words (a Stop out, not confirmed, or the slot not read)
  k.hw = () => words(ctx)?.why;   // NEXT 251 follow-up: a held Stop's why for the not-checked row (rows)

  host.innerHTML = view.page();
  const $ = (s) => host.querySelector(s);
  const info = () => rowsInfo(feed, model, ui);

  // ----- summary (the visual lead of the page)
  function drawSummary(rows) {
    const d = summaryData(rows, feed, model, ST);
    $('#dv-sum').innerHTML = view.summary(d, k);
    $('#dv-figs').innerHTML = view.figs(d, k);
    const note = $('#dv-note'), text = view.note(d, { ...k, model: pm });   // 3b: the note says the device reason (pm)
    note.hidden = !text;
    if (text) note.textContent = text;
  }

  function drawChips(rows) {
    $('#dv-chips').innerHTML = view.chips(rows, chipData(rows, feed, model), k);
    $('#dv-clear').hidden = f.cls === 'all' && !f.kev && !f.lvl && !f.st && !f.q && !f.g;
  }

  function drawTable(rows) {
    const list = listData(rows, f, model, ui);
    $('#dv-rows').innerHTML = view.rows(list, k);
    $('#dv-sub').textContent = view.sub(list, rows, k);
    $('#dv-refresh').classList.remove('on');
  }

  function drawAll() { const rows = info(); drawSummary(rows); drawChips(rows); drawTable(rows); }
  function drawLive() {                               // the head figures and the side panel always; the table only when it is not in use
    const rows = info(); drawSummary(rows); drawChips(rows);
    if (tableBusy) $('#dv-refresh').classList.add('on'); else drawTable(rows);
  }

  let tableBusy = false, timer = 0, dirty = false;
  const wrap = $('.table-wrap');
  wrap.addEventListener('mouseenter', () => { tableBusy = true; });
  wrap.addEventListener('mouseleave', () => { tableBusy = wrap.contains(document.activeElement); });
  wrap.addEventListener('focusin', () => { tableBusy = true; });
  wrap.addEventListener('focusout', () => { tableBusy = false; });
  const schedule = () => { dirty = true; if (!timer) timer = setTimeout(() => { timer = 0; if (dirty) { dirty = false; drawLive(); } }, 500); };

  host.addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b || !host.contains(b)) return;
    if (b.dataset.f) { f.cls = b.dataset.f === 'kev' ? f.cls : b.dataset.f; if (b.dataset.f === 'kev') f.kev = !f.kev; else { f.g = ''; if (b.dataset.f === 'all') { f.cls = 'all'; f.kev = false; } } }
    else if (b.dataset.fc) { f.cls = f.cls === b.dataset.fc ? 'all' : b.dataset.fc; f.g = ''; }
    else if (b.dataset.fg) { f.g = f.g === b.dataset.fg ? '' : b.dataset.fg; f.cls = 'all'; }   // NEXT 299 C: one guessed group
    else if (b.dataset.fl) f.lvl = f.lvl === b.dataset.fl ? '' : b.dataset.fl;
    else if (b.dataset.fs) f.st = f.st === b.dataset.fs ? '' : b.dataset.fs;
    else if (b.id === 'dv-clear') { Object.assign(f, { cls: 'all', kev: false, lvl: '', st: '', q: '', g: '' }); $('#dv-q').value = ''; }
    else if (b.id === 'dv-refresh-btn') { /* redraw below */ }
    else return;
    tableBusy = false; drawAll();
  });
  $('#dv-q').addEventListener('input', (e) => { f.q = e.target.value.trim().toLowerCase(); tableBusy = false; const rows = info(); drawChips(rows); drawTable(rows); });
  $('#dv-rows').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });   // NEXT 169 K8 (and item 11: no Enter activation on the drawer's Close)

  const offs = ['reset', 'device', 'update', 'vuln', 'finding', 'run'].map((ev) => feed.on(ev, ev === 'reset' ? drawAll : schedule));
  let lastTick = 0;
  offs.push(feed.on('tick', () => { const t = performance.now(); if (t - lastTick > 1000 && feed.state.phase.live) { lastTick = t; schedule(); } }));
  drawAll();
  const unslot = readSlot(ctx, drawAll);   // T08b r2 MUST-1: a stop out on a run this view does not show

  return { destroy() { unslot(); clearTimeout(timer); offs.forEach((o) => o()); link.remove(); }, stopChanged() { drawAll(); unslot.again(); } };   // T08b
}
