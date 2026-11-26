// pages/reports.js: Reports. The run's report card, the scans the feed actually has, what was and was not checked,
// and scheduled reports (Soon). Never invents a past scan.
import { AREA_WORDS } from '../catalog.js';
import { postForm } from '../net.js';
export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, sevMark, svgIcon, fmtTime } = ui;
  const { matchingRan, clientPhase, clientText, LEVELS, LEVEL_LABEL } = model;
  const base = `/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}`;
  const have = ctx.report;                                // { html, pdf }: null = not asked yet; the frame asks the real routes with HEAD (one probe for the top bar and this page)

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./reports.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-reports');
  host.innerHTML = '<div class="page"><div id="rp"></div></div>';
  const root = host.querySelector('#rp');
  let dirty = true, last = '', making = false;          // making: a print is running (NEXT 95 m-b1)
  const plural = (n, a, b) => (n == null ? `— ${b}` : `${n} ${n === 1 ? a : b}`);
  const fmtN = (n) => (n == null ? '—' : String(n));
  const PROFILE = { standard: 'Standard', external: 'Internet-facing', quick: 'Quick', deep: 'Deep' };
  const profile = (p) => PROFILE[p] || (p ? p[0].toUpperCase() + p.slice(1) : '—');
  const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--info)' };
  const dur = (a, b) => { const m = Math.round((new Date(b) - new Date(a)) / 60000); return Number.isFinite(m) && m > 0 ? (m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`) : ''; };

  // Report and PDF are real links. LAN: links only (a run with no report says so). Loopback: "Make report" posts the token.
  const actions = (what, current = true) => {
    if (!current) return '<div class="row rp-act"><button class="btn small ghost" data-soon="Comparing two scans comes with a later release.">Compare</button></div>';
    const pdf = have.pdf ? `<a class="btn small" href="${base}/report.pdf" target="_blank" rel="noopener">PDF</a>` : '';
    const mk = ctx.lan || have.html === null ? '' : `<button class="btn small primary" data-make-report${making ? ' disabled' : ''}>${svgIcon('reports')}Make report</button>`;
    const rep = have.html ? `<a class="btn small primary" href="${base}/report" target="_blank" rel="noopener">${svgIcon('reports')}Report</a>${pdf}` : have.html === false ? `${mk}<span class="muted small rp-none-yet">No report yet</span>` : '';
    return `<div class="row rp-act">${rep}<button class="btn small ghost" data-soon="Comparing two scans comes with a later release.">Compare</button></div>`;
  };
  async function makeReport() {                          // loopback only: the form token goes in the POST body
    if (making) return;                                  // a second click must not start a second print
    making = true; last = ''; dirty = true;              // the button reads disabled on the next draw (within 250 ms)
    try {
      const body = new URLSearchParams({ token: ctx.token });
      const ok = await postForm(`/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}/report`, body);
      ctx.toast(ok === 'busy' ? '<b>A report is already being made for this run.</b> This page checks again in a minute.' : ok === 'slow' ? '<b>The report is taking longer than usual.</b> This page checks again in a minute.' : ok ? '<b>Report made.</b> It is ready to open.' : '<b>The report could not be made.</b> Try again, or check the scan.');
      await ctx.markReport(ok === true);                 // every outcome: a failed print may still have written report.html
      if (ok === 'busy') setTimeout(() => ctx.markReport(false), 60000);   // another print (a second tab) is under way
      if (ok === 'slow') setTimeout(() => ctx.markReport(false), 60000);   // the server may still be printing after the 120 s abort (NEXT 94 m-b)
    } finally { making = false; last = ''; dirty = true; }   // success, failure and abort all enable it again
  }
  const onClick = (e) => { if (e.target.closest('[data-make-report]')) { e.preventDefault(); makeReport(); } };
  host.addEventListener('click', onClick);

  // One count: the figures come from state.totals (model.totals); no row of a vulnerability list is counted for a total.
  function stats(devices) {
    const t = model.totals(feed.state), rows = t.matches, unsure = t.notConfirmed;
    return { n: t.devices, ports: t.ports, c: t.byLevel || { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, rows, sure: rows != null && unsure != null ? rows - unsure : null, unsure, kev: t.kev, fragile: devices.filter((v) => v.fragile).length, cves: t.unique, possible: t.possible };
  }
  function levelBar(st, ran) {
    if (!ran) return '<p class="rp-none">Not checked. The check for known vulnerabilities did not run in this scan. That is not the same as nothing found.</p>';
    const sum = LEVELS.reduce((n, x) => n + st.c[x], 0) + (st.c.unknown || 0) || 1;
    return `<div class="sevbar" role="img" aria-label="${LEVELS.map((x) => `${fmtN(st.c[x])} ${x}`).join(', ')}">${LEVELS.map((x) => `<i style="flex-grow:${st.c[x] / sum};background:${SEVC[x]}"></i>`).join('')}</div>
      <div class="sevlegend">${LEVELS.map((x) => `<span class="sev ${x}"><b>${fmtN(st.c[x])}</b>${LEVEL_LABEL[x].toLowerCase()}</span>`).join('')}${st.c.unknown ? `<span class="sev info"><b>${fmtN(st.c.unknown)}</b>no score</span>` : ''}</div>`;
  }
  function confBar(st, ran) {
    if (!ran || !st.rows) return `<p class="rp-none">${ran ? 'No matches to confirm.' : 'Nothing to confirm: the known-vulnerability check did not run.'}</p>`;
    return `<div class="rp-conf" role="img" aria-label="${fmtN(st.sure)} confirmed, ${fmtN(st.unsure)} not confirmed"><i class="yes" style="flex-grow:${Number(st.sure) || 0}"></i><i class="no" style="flex-grow:${Number(st.unsure) || 0}"></i></div>
      <div class="rp-conf-key"><span><i class="yes"></i><b>${fmtN(st.sure)}</b> confirmed by the installed version</span><span><i class="no"></i><b>${fmtN(st.unsure)}</b> not confirmed, from the version a service shows</span></div>`;
  }

  function render() {
    const s = feed.state, live = s.phase.live, all = feed.devices();
    const lan = stats(all.filter((v) => v.service !== 'external')), ext = null;
    const ran = (live || matchingRan(s)) && lan.rows != null;   // not checked in this scan: the figures read "Not checked", never 0
    const run = feed.meta.run, ended = !live && s.run.state !== 'idle';
    const result = live ? '<span class="rp-state live"><span class="live-dot"></span>Running</span>' : s.run.state === 'idle' ? '<span class="rp-state">Waiting to start</span>' : `<span class="rp-state ${s.run.state === 'done' ? 'ok' : 'warn'}">${esc(clientPhase(s))}</span>`;
    const notes = s.notes.filter((n) => n.kind !== 'import'), imports = s.notes.filter((n) => n.kind === 'import');
    const cov = Object.entries(s.coverage || {}), said = (w) => cov.filter(([, c]) => c?.word === w).map(([a]) => (AREA_WORDS[a] || a));
    const checkedList = said('checked'), partlyList = said('partly checked'), notList = cov.filter(([a, c]) => c?.word === 'not checked in this scan' && a !== 'agent').map(([a]) => (AREA_WORDS[a] || a));
    const took = ended && s.run.finished ? dur(run.started, s.run.finished) : '';
    const kv = (k, v) => `<div><dt>${k}</dt><dd>${v}</dd></div>`;

    const hero = `<section class="panel rp-card" aria-label="This scan's report">
      <div class="rp-card-h"><div><span class="rp-eyebrow">This scan · your networks</span><h2>${esc(fmtTime(run.started))}</h2></div>${result}</div>
      <div class="rp-card-b">
        <dl class="rp-kv">${kv('Profile', esc(profile(run.profile)))}${kv('Started', esc(fmtTime(run.started)))}${kv('Finished', ended && s.run.finished ? esc(fmtTime(s.run.finished)) + (took ? ` <span class="muted">· ${took}</span>` : '') : '<span class="muted">Not yet</span>')}
          ${kv('Devices', `${lan.n == null ? '— <span class="muted">not checked in this scan</span>' : fmtN(lan.n)}${lan.fragile ? ` <span class="muted">· ${fmtN(lan.fragile)} not probed, on purpose</span>` : ''}`)}${kv('Open ports', lan.ports == null ? '— <span class="muted">not checked in this scan</span>' : fmtN(lan.ports))}${kv('Known exploited', live ? `${fmtN(lan.kev)} <span class="muted">so far</span>` : lan.kev ? `<b class="kev">${fmtN(lan.kev)}</b> <span class="muted">${lan.kev === 1 ? 'match' : 'matches'}</span>` : ran ? '0' : '<span class="muted">Not checked</span>')}</dl>
        <div class="rp-vis"><div><h3>Known vulnerabilities by level ${ran ? `<span class="muted">· ${live ? 'so far: ' : ''}${plural(lan.rows, 'match', 'matches')} <small>(${fmtN(lan.cves)} different ${model.pl(lan.cves, 'CVE', 'CVEs')})</small></span>` : ''}</h3>${levelBar(lan, ran)}</div>
          <div><h3>Confirmed or not</h3>${confBar(lan, ran)}</div></div>
      </div>
      ${lan.possible ? `<p class="rp-together">${fmtN(lan.possible)} possible: the distribution has most likely patched these.</p>` : ''}
      <div class="rp-card-f">${actions('this scan\'s')}<span class="muted small">${live ? 'The report is written as the scan runs and is ready when it finishes.' : 'The report lists every device and every match, with what to do.'}</span></div>
    </section>`;

    const pv = s.diff && s.diff.previous, pvStamp = pv ? (/^(\d{4})(\d\d)(\d\d)_(\d\d)(\d\d)/.exec(pv) || []) : [];
    const pvText = pvStamp.length ? new Date(Date.UTC(+pvStamp[1], +pvStamp[2] - 1, +pvStamp[3], +pvStamp[4], +pvStamp[5])).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) : '';
    const rows = [`<tr><td class="name">${esc(fmtTime(run.started))}<div class="muted small">This scan</div></td><td>${esc(profile(run.profile))}</td><td class="num">${lan.n == null ? '<span class="muted">Not checked</span>' : fmtN(lan.n)}</td><td class="num hide-sm">${ran ? fmtN(lan.rows) : '<span class="muted">Not checked</span>'}</td><td>${result}</td><td class="rp-r">${actions('this scan\'s')}</td></tr>`];
    if (pvText) rows.push(`<tr><td class="name">${esc(pvText)}<div class="muted small">Previous scan</div></td><td class="muted">—</td><td class="num muted">—</td><td class="num hide-sm muted">—</td><td><span class="muted">Compared on the <a href="#/changes" class="rp-tlink">Changes</a> page</span></td><td class="rp-r">${actions('previous', false)}</td></tr>`);
    const history = `<section class="panel rp-hist"><div class="panel-h"><h2>Scans in this view</h2><button class="btn small" data-soon="Comparing two scans comes with a later release.">Compare two scans</button></div>
      <div class="table-wrap"><table class="t"><thead><tr><th>Scan</th><th>Profile</th><th class="num">Devices</th><th class="num hide-sm">Matches</th><th>Result</th><th></th></tr></thead><tbody>${rows.join('')}</tbody></table></div>
      <div class="panel-b rp-tl"><div class="rp-line" aria-hidden="true"><i class="now"></i><i class="ghost"></i><i class="ghost"></i></div><p class="muted small">${s.diff && s.diff.previous === null ? 'This is the first scan of this site. ' : pv ? 'These are the scans this view knows about. ' : 'No earlier scan is known to this view. '}Later scans are added to this list as they happen; a comparison needs two.</p></div></section>`;

    const cover = `<section class="panel rp-cover"><div class="panel-h"><h2>What this report checked, and what it did not</h2></div><div class="panel-b rp-cols">
      <div class="yes"><h3>Checked</h3><p>${checkedList.length ? esc(`${checkedList.join(', ')}.`) : 'Nothing was fully checked in this scan.'}${partlyList.length ? ` Partly: ${esc(partlyList.join(', '))}.` : ''}</p></div>
      <div class="no"><h3>Not checked</h3><p>${notList.length ? `${esc(notList.join(', '))}. ` : ''}Inside the devices (patches, antivirus), cloud services${lan.fragile ? `, and ${plural(lan.fragile, 'fragile device', 'fragile devices')} left alone on purpose` : ''}.</p></div>
      ${notes.length ? `<div class="part"><h3>Partial</h3>${notes.map((n) => `<p>${esc(clientText(n.text))}</p>`).join('')}</div>` : ''}
      ${imports.length ? `<div class="part imp"><h3>Recorded by an import</h3>${imports.map((n) => `<p>${esc(clientText(n.text))}</p>`).join('')}</div>` : ''}</div></section>`;

    const sched = `<section class="panel rp-sched"><div class="panel-h"><h2>Scheduled reports <span class="pill planned">Soon</span></h2><button class="btn small soon" data-soon="Sends a report on a schedule you set. Needs repeating scans (Monitoring) and a mail account.">Add a scheduled report</button></div>
      <div class="panel-b"><div class="rp-form" aria-label="Scheduled report (not available yet)">
        <div class="f"><label>How often</label><div class="seg" role="group"><button data-soon="Sends the report every week." >Weekly</button><button data-soon="Sends the report every month.">Monthly</button><button data-soon="Sends the report after every scan.">After each scan</button></div></div>
        <div class="f"><label>Send to</label><button class="rp-field" data-soon="Your security lead and anyone you add, by email.">name@company.example</button></div>
        <div class="f"><label>Format</label><div class="seg" role="group"><button data-soon="A PDF report." >PDF</button>${ctx.lan ? '' : '<button data-soon="Every match as a CSV file.">CSV</button>'}</div></div></div>
        <p class="rp-empty">No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here.</p></div></section>`;

    // P2b (UI-TABS-26N, compliance): one honest line, no pack and no number until findings are mapped to a framework (CMP1, Later)
    const comply = `<section class="panel rp-comply"><div class="panel-h"><h2>Compliance packs</h2><span class="pill planned">Later</span></div>
      <div class="panel-b"><p class="steel">Not set up yet. A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim.</p></div></section>`;

    const html = `<div class="page-head"><div><h1>Reports</h1><p>The report for each scan of this site, to open, download or compare.</p></div>
      <button class="btn small soon" data-soon="Downloads every report of this site as one bundle.">Download all</button></div>
      ${hero}${history}<section class="panel rp-runs"><div class="panel-h"><h2>Scans of this site</h2></div><div class="panel-b">${ui.runList() || '<p class="muted">No scan folders yet.</p>'}</div></section><div class="rp-grid">${cover}${sched}</div>${comply}`;
    if (html === last) return; last = html; root.innerHTML = html;
  }

  const offs = ['reset'].map((ev) => feed.on(ev, () => { dirty = true; }));
  const onProbed = () => { last = ''; dirty = true; };
  window.addEventListener('report-probed', onProbed);
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  render(); dirty = false;
  return { destroy() { clearInterval(timer); window.removeEventListener('report-probed', onProbed); host.removeEventListener('click', onClick); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-reports'); } };
}
