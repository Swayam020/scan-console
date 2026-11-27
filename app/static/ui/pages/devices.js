// Devices page (build-out, 24 Nov): a summary row (by type, by worst level, checked or not) over the searchable table.
// Everything comes from feed.state / feed.devices() / ctx.model. Nothing is invented. Contract: BUILDOUT-BRIEF.md.
// Seam (T04, 27 Nov): the data functions (rowsInfo, summaryData, listData) count and filter; the view functions below
// only turn their results into markup or words; mount() wires the events and the live schedule. A reskin swaps view
// (and devices.css), never the data functions.

const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--info)', none: 'var(--faint)' };
const stRows = (model, feed) => [
  { id: 'done', label: 'Checked', hint: 'Probed and matched against known vulnerabilities' },
  { id: 'checking', label: 'Being checked', hint: 'Found, results still coming in' },
  { id: 'not-checked', label: 'Not checked', get hint() { return model.capFirst(model.uncheckedWhy(feed.state)); } },
  { id: 'fragile', label: 'Left alone on purpose', hint: 'Fragile devices are found but never probed' },
];

// ----- data: counts and lists, no markup
export function rowsInfo(feed, model, ui) {
  const ds = feed.devices(), s = feed.state;
  return ds.map((v) => ({ v, st: model.deviceStatus(v, s), mk: model.deviceMark(v), cls: ui.classOf(v) }));
}

export function summaryData(rows, feed, model, ST) {
  const { LEVELS, CLASSES } = model;
  const LV = [...LEVELS, 'unknown', 'none'];
  const s = feed.state, noDev = !s.phase.live && model.totals(s).devices == null;   // the run never listed devices: "not checked", never 0
  const byCls = CLASSES.map((c) => ({ c, n: rows.filter((r) => r.cls === c.id).length })).filter((x) => x.n);
  const maxC = Math.max(1, ...byCls.map((x) => x.n));
  const done = rows.filter((r) => r.st === 'done');
  const lvl = Object.fromEntries(LV.map((l) => [l, { n: 0, sure: 0 }]));
  for (const r of done) { const o = lvl[r.mk.level] || lvl.none; o.n++; if (r.mk.sure) o.sure++; }
  const maxL = Math.max(1, ...LV.map((l) => lvl[l].n));
  const noCheck = !model.matchingRan(s) && model.matchingDone(s);        // the vulnerability check did not run: a level row reads "—", never 0
  const lvRows = LV.filter((l) => lvl[l].n || LEVELS.includes(l) || l === 'none');
  const st = Object.fromEntries(ST.map((x) => [x.id, rows.filter((r) => r.st === x.id).length]));
  const ended = ['stopped', 'partial'].includes(s.run.state) && !s.phase.live;
  return { s, noDev, byCls, maxC, done, lvl, maxL, noCheck, lvRows, st, ended };
}

export function chipData(rows, feed, model) {
  const counts = Object.fromEntries(model.CLASSES.map((c) => [c.id, rows.filter((r) => r.cls === c.id).length]));
  const noDev = !feed.state.phase.live && model.totals(feed.state).devices == null;       // no device list: no "All 0" chip
  return { counts, noDev };
}

export function listData(rows, f, model, ui) {
  const { LEVEL_RANK, hasKev } = model, { nameOf } = ui;
  const q = f.q;
  return rows.filter(({ v, st, mk, cls }) => (f.cls === 'all' || cls === f.cls) && (!f.kev || hasKev(v)) && (!f.lvl || (st === 'done' && mk.level === f.lvl)) && (!f.st || st === f.st)
    && (!q || `${nameOf(v)} ${v.ip} ${[...v.vulns, ...v.possible].map((r) => r.cve).join(' ')}`.toLowerCase().includes(q)))
    .sort((a, b) => LEVEL_RANK[b.mk.level] - LEVEL_RANK[a.mk.level] || b.v.vulns.length - a.v.vulns.length || a.v.ip.localeCompare(b.v.ip, 'en', { numeric: true }));
}

// ----- view: markup and words only (k = { feed, model, ui, f, ST })
export const view = {
  page: () => `<div class="page pg-devices">
    <div id="dv-totals"></div>
    <div class="page-head"><div><h1>Devices</h1><p id="dv-sub"></p></div>
      <span class="refresh" id="dv-refresh"><span class="live-dot"></span>New results <button class="btn small" id="dv-refresh-btn">Show them</button></span></div>
    <div class="dv-sum" id="dv-sum"></div>
    <p class="dv-note" id="dv-note" hidden></p>
    <div class="toolbar"><input class="search" id="dv-q" placeholder="Search a name, an address or a CVE id" aria-label="Search devices">
      <span id="dv-chips" class="dv-chips"></span>
      <button class="btn small ghost" id="dv-clear" hidden>Clear filters</button></div>
    <section class="panel" data-testid="list-view"><div class="table-wrap"><table class="t"><thead><tr><th>Device</th><th>Address</th><th class="hide-sm">Type</th><th class="num hide-sm">Open ports</th><th>Known vulnerabilities</th><th>Worst</th></tr></thead><tbody id="dv-rows"></tbody></table></div></section></div>`,

  minibar(v, { model }) {
    const { LEVELS } = model;
    const c = {}; for (const r of v.vulns) { const l = model.levelOf(r.cvss); const o = c[l] || (c[l] = { sure: 0, un: 0 }); if (model.honesty(r).confirmed) o.sure++; else o.un++; }
    const seg = (l) => { const o = c[l]; if (!o) return ''; return (o.sure ? `<i style="flex:${o.sure};background:${SEVC[l]}"></i>` : '') + (o.un ? `<i class="hatch" style="flex:${o.un};--c:${SEVC[l]}"></i>` : ''); };
    return `<div class="devcell"><div class="minibar">${LEVELS.map(seg).join('')}</div><span class="mono">${v.vulns.length}</span></div>`;
  },

  summary(d, { feed, model, ui, f, ST }) {
    const { esc, sevMark, svgIcon, fmt } = ui;
    const { LEVELS, LEVEL_LABEL } = model;
    const LV_WORD = { ...LEVEL_LABEL, none: 'Nothing found', unknown: 'No score' };
    const { noDev, byCls, maxC, done, lvl, maxL, noCheck, lvRows, st } = d;
    const typeHTML = byCls.length ? byCls.map((x) => `<button class="dv-row" data-fc="${x.c.id}" aria-pressed="${f.cls === x.c.id}"><span class="devico">${svgIcon(x.c.id)}</span><span class="dv-lab">${esc(x.c.label)}</span><span class="dv-bar"><i style="width:${(100 * x.n / maxC).toFixed(1)}%"></i></span><b>${fmt(x.n)}</b></button>`).join('') : `<p class="steel">${noDev ? 'Not checked in this scan.' : 'No device found yet.'}</p>`;

    const lvlHTML = lvRows.map((l) => {
      const o = lvl[l], unsure = o.n - o.sure;
      const w = (k) => (100 * k / maxL).toFixed(1);
      return `<button class="dv-row lv" data-fl="${l}" aria-pressed="${f.lvl === l}"><span class="dv-lab">${l === 'none' ? `<span class="sev none">${LV_WORD[l]}</span>` : sevMark(l, LV_WORD[l])}</span><span class="dv-bar"><i class="solid" style="width:${w(o.sure)}%;background:${SEVC[l]}"></i><i class="hatch" style="width:${w(unsure)}%;--c:${SEVC[l]}"></i></span><b>${noCheck ? '—' : fmt(o.n)}</b>${unsure ? `<small>${unsure} not confirmed</small>` : ''}</button>`;
    }).join('');

    const stBar = ST.map((x) => st[x.id] ? `<i class="st-${x.id}" style="flex-grow:${st[x.id]}" title="${esc(x.label)}: ${st[x.id]}"></i>` : '').join('');
    const stHTML = ST.map((x) => `<button class="dv-row st" data-fs="${x.id}" aria-pressed="${f.st === x.id}"><span class="dv-dot st-${x.id}"></span><span class="dv-lab">${x.id === 'checking' ? (feed.state.phase?.live ? '<span class="live-dot"></span>' : '<span class="stat-dot idle"></span>') : ''}${esc(x.label)}<small>${esc(x.hint)}</small></span><b>${noDev ? '—' : fmt(st[x.id])}</b></button>`).join('');

    return `
      <section class="panel"><div class="panel-h"><h2>By type</h2><span class="muted small">select to filter</span></div><div class="panel-b">${typeHTML}</div></section>
      <section class="panel"><div class="panel-h"><h2>Worst level per device</h2><span class="muted small">checked devices</span></div><div class="panel-b">${lvlHTML}
        ${done.length ? '' : '<p class="dv-foot">No device has been checked yet, so there is no level to show. This is not the same as nothing found.</p>'}<p class="dv-foot"><span class="sw solid"></span>confirmed <span class="sw hatch"></span>not confirmed. "Nothing found" is not the same as safe: we cannot see inside a device.</p></div></section>
      <section class="panel"><div class="panel-h"><h2>Was it checked?</h2><span class="muted small">${noDev ? 'not checked' : `${fmt(model.totals(feed.state).devices)} ${model.pl(model.totals(feed.state).devices, 'device', 'devices')}`}</span></div><div class="panel-b">
        <div class="dv-stack" role="img" aria-label="${noDev ? 'not checked' : ST.map((x) => `${st[x.id]} ${x.label.toLowerCase()}`).join(', ')}">${stBar}</div>${stHTML}</div></section>`;
  },

  // the note above the toolbar: '' hides it
  note(d, { model, ui }) {
    const { fmt } = ui, { s, ended, st } = d;
    if (ended && (st['not-checked'] || st.checking)) return `${model.capFirst(model.uncheckedWhy(s))}. ${fmt(st['not-checked'])} device${st['not-checked'] === 1 ? ' was' : 's were'} not checked for known vulnerabilities; "none found" would be wrong for them, so they say "Not checked".`;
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

  rows(list, { feed, model, ui }) {
    const { esc, sevMark, kevTag, svgIcon, nameOf, roleLabel } = ui, { hasKev } = model;
    const nc = (mk) => (mk.sure ? '' : ' nc');
    return list.map(({ v, st, mk, cls }) => `<tr class="click" data-dev="${esc(v.id)}" tabindex="0"><td><div class="devcell"><span class="devico">${svgIcon(cls)}</span><span class="name">${esc(nameOf(v))}</span></div></td><td class="mono steel">${esc(v.ip)}</td><td class="hide-sm">${esc(roleLabel(v))}</td><td class="num hide-sm">${model.portsChecked(feed.state) ? v.open_ports : '—'}</td><td>${
      st === 'fragile' ? '<span class="muted">Not probed, on purpose</span>' : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked</span>' : st === 'not-checked' ? '<span class="muted">Not checked</span>' : v.vulns.length ? `${view.minibar(v, { model })}${hasKev(v) ? ` ${kevTag()}` : ''}` : `<span class="muted">${v.possible.length ? 'No confirmed or likely vulnerability' : 'None found'}</span>`
    }</td><td>${st === 'done' && mk.level !== 'none' ? `<span class="${nc(mk).trim()}">${sevMark(mk.level)}</span>${mk.sure ? '' : '<div class="conf">not confirmed</div>'}` : ''}</td></tr>`).join('')
      || `<tr><td colspan="6" class="steel">${model.totals(feed.state).devices == null && !feed.state.phase.live ? 'Not checked in this scan.' : 'No device matches. Clear the filters or the search.'}</td></tr>`;
  },

  sub(list, rows, { feed, model, ui }) {
    return model.totals(feed.state).devices == null && !feed.state.phase.live ? 'Devices: not checked in this scan.' : `${ui.fmt(model.totals(feed.state).devices)} device${model.totals(feed.state).devices === 1 ? '' : 's'} found${list.length !== rows.length ? `, ${list.length} shown` : ''}. Select one to see every known vulnerability on it.`;
  },
};

export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./devices.css', import.meta.url).href;
  document.head.appendChild(link);

  const ST = stRows(model, feed);
  const f = { cls: 'all', kev: false, lvl: '', st: '', q: '' };
  const k = { feed, model, ui, f, ST };

  host.innerHTML = view.page();
  const $ = (s) => host.querySelector(s);
  const info = () => rowsInfo(feed, model, ui);

  // ----- summary (the visual lead of the page)
  function drawSummary(rows) {
    const d = summaryData(rows, feed, model, ST);
    $('#dv-sum').innerHTML = view.summary(d, k);
    const note = $('#dv-note'), text = view.note(d, k);
    note.hidden = !text;
    if (text) note.textContent = text;
  }

  function drawChips(rows) {
    $('#dv-chips').innerHTML = view.chips(rows, chipData(rows, feed, model), k);
    $('#dv-clear').hidden = f.cls === 'all' && !f.kev && !f.lvl && !f.st && !f.q;
  }

  function drawTable(rows) {
    const list = listData(rows, f, model, ui);
    $('#dv-rows').innerHTML = view.rows(list, k);
    $('#dv-sub').textContent = view.sub(list, rows, k);
    $('#dv-refresh').classList.remove('on');
  }

  function drawTotals() { $('#dv-totals').innerHTML = ui.totalsBlock(); }
  function drawAll() { const rows = info(); drawTotals(); drawSummary(rows); drawChips(rows); drawTable(rows); }
  function drawLive() {                               // summary and totals always; the table only when it is not in use
    const rows = info(); drawTotals(); drawSummary(rows); drawChips(rows);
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
    if (b.dataset.f) { f.cls = b.dataset.f === 'kev' ? f.cls : b.dataset.f; if (b.dataset.f === 'kev') f.kev = !f.kev; else if (b.dataset.f === 'all') { f.cls = 'all'; f.kev = false; } }
    else if (b.dataset.fc) f.cls = f.cls === b.dataset.fc ? 'all' : b.dataset.fc;
    else if (b.dataset.fl) f.lvl = f.lvl === b.dataset.fl ? '' : b.dataset.fl;
    else if (b.dataset.fs) f.st = f.st === b.dataset.fs ? '' : b.dataset.fs;
    else if (b.id === 'dv-clear') { Object.assign(f, { cls: 'all', kev: false, lvl: '', st: '', q: '' }); $('#dv-q').value = ''; }
    else if (b.id === 'dv-refresh-btn') { /* redraw below */ }
    else return;
    tableBusy = false; drawAll();
  });
  $('#dv-q').addEventListener('input', (e) => { f.q = e.target.value.trim().toLowerCase(); tableBusy = false; const rows = info(); drawChips(rows); drawTable(rows); });
  $('#dv-rows').addEventListener('keydown', (e) => { if (e.key === 'Enter') e.target.closest('tr')?.click(); });

  const offs = ['reset', 'device', 'update', 'vuln', 'finding', 'run'].map((ev) => feed.on(ev, ev === 'reset' ? drawAll : schedule));
  let lastTick = 0;
  offs.push(feed.on('tick', () => { const t = performance.now(); if (t - lastTick > 1000 && feed.state.phase.live) { lastTick = t; schedule(); } }));
  drawAll();

  return { destroy() { clearTimeout(timer); offs.forEach((o) => o()); link.remove(); } };
}
