// pages/reports.js: Reports (design round 5, frame 03-reports; paper). The shown scan's report card with page 1 of its report
// in preview, the scans of this site, what the report checked and what it did not, and two features that are not set up yet
// (scheduled reports, compliance packs). Every figure goes through model.totals; a value this page's data does not have is
// a grey bar in the preview, never invented text. Report and PDF are real links (LAN too); the CSV of every CVE the lookup
// decided is loopback only (the LAN view does not serve it). Never invents a past scan.
import { AREA_WORDS } from '../catalog.js';
import { getJSON, postForm } from '../net.js';
import { createFeed } from '../feed.js';
import { unconfirmed, stopping as isStopping, readSlot, failedRun, holdOf, holdWords, heldSaid, words, perRun } from './unconfirmed.js';
import { UNCONF, END_UNCONF } from './unconfirmed.js';   // NEXT 217: the one stop word (the line above is pinned)

const END = { done: 'Finished', partial: 'Partly finished', stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Could not be read' };
const LIVE = ['running', 'starting'];
const CUT = ['stopped', 'interrupted', 'failed'];                // ended part way: "not all checked"
const CUT_HEAD = { stopped: 'stopped part way', interrupted: 'was interrupted', failed: 'failed' };
const HELD = 'held';                                            // the run on screen while its stop is not confirmed
const CUT_CHIP = { stopped: 'Stopped part way', interrupted: 'Interrupted', failed: 'Failed' };
const LIST_RUNS = 5;
// SAFETY NEXT 178 (pen 28 Nov 02:4x, as history.js): on LAN a listed finished run whose own feed this page has not read says
// "Not read", never run.json's end word (every listed run is read today: toRead() covers the list; this holds if that changes)
// NEXT 188 N1: 'imported' and 'unreadable' are left out on purpose: the stop-not-confirmed marker is written only by this console's
// own stop (manager.py _mark_stop_unconfirmed), and an imported run or an unreadable folder was never stopped by it.
const NOT_READ = ['done', 'partial', 'stopped', 'interrupted', 'failed'];
const dayOf = (iso) => { const d = new Date(iso); return iso && !Number.isNaN(d.getTime()) ? d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', timeZone: 'Asia/Kolkata' }) : ''; };

export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, fmt, fmtTime } = ui;
  const { matchingRan, clientText, LEVELS, LEVEL_LABEL } = model;
  const base = `/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}`;
  const have = ctx.report;                                // { html, pdf, annex }: null = not asked yet (annex: loopback only, NEXT 168); the frame asks the real routes with HEAD (one probe for the top bar and this page)
  const site = (ctx.sites || []).find((x) => x.site === ctx.site) || null;
  const runs = ctx.runs || [];
  const runHref = (id) => `?site=${encodeURIComponent(ctx.site)}&run=${encodeURIComponent(id)}#/reports`;

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./reports.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-reports');
  host.innerHTML = '<div class="page rp-page" id="rp"></div>';
  const root = host.querySelector('#rp');
  let dirty = true, last = '', making = false, gone = false;   // making: a print is running (NEXT 95 m-b1)
  // a stop that did not confirm (pen 17:58 sweep): the run on screen is 'held', never read as stopped, ended or finished, and no
  // report is made from it while its tool may still write.
  // The test is pages/unconfirmed.js, the one copy every page reads (ui-2 T08b r2; pen 18:57 + 19:0x): the frame's test, its DOM
  // test, or the manager's slot (readSlot below: a ?run= or ?site= view has no Stop band of its own). r3 SHOULD-2: a stop under way
  // holds too: no "stopped part way" and no Make report yet
  const stopFailed = () => unconfirmed(ctx);
  const stopping = () => isStopping(ctx);
  // r4 MUST-1 (round 3): once the slot frees, nothing says which run the Stop is about, and a failed stop's run can read done or
  // partial (manager.py: the stop fails when a tool outlives the wait, before the run's state is read). So, failing closed: while a
  // Stop is out, the site's NEWEST run is held whatever its state (a shown run missing from the boot list is newer than the list);
  // r2's rule stays: when the frame's own Stop signal says so, the shown run is held too. Older runs keep their report.
  const ownStop = () => Boolean((typeof ctx.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx.stopping === 'function' && ctx.stopping()));
  // B1 r5 (r6 MUST-1's class, pen 27 Nov): before the first slot read answers nothing says a Stop is not out, so the newest run is
  // held then too (heldNewest: no Make report, no CSV, no "Finished"); its word is heldEnd's "Checking…" and the first answer draws
  // again. LAN: slotRead() is true there, so the LAN view is unchanged.
  let heldIds = new Map(), heldFailed = false;                     // NEXT 162 b: run id -> its hold (holdOf)
  const heldWord = (id = ctx.runId) => { const k = heldIds.get(id); return k === 'failed' ? END_UNCONF : holdWords(ctx, k)?.end ?? 'Stopping…'; };   // Stopping… / Checking…
  const checking = () => !heldSaid(ctx) && Boolean(words(ctx));   // r7: the slot not read yet, no Stop known: words(ctx) is the checking set
  // SAFETY NEXT 162 b MUST-1: each run's hold through holdOf; on LAN per run, from its own feed's stop flag (the shown run's from
  // the frame's feed, every listed run's from the feed this page read for it, undefined until read); loopback as before
  const markOf = (id) => { if (id === ctx.runId) return feed.meta.stop_unconfirmed === true; const v = snaps.get(id); return v && v !== 'failed' ? v.mark === true : undefined; };
  // the listed runs whose feeds this page reads (the shown run's is the frame's); NEXT 162 c SHOULD-1: on LAN each is 'checking'
  // until its own flag is known (not read yet, or its read failed)
  const toRead = () => runs.filter((x) => x.id !== ctx.runId && !LIVE.includes(x.state)).slice(0, LIST_RUNS);
  function heldNow() {
    // SAFETY (pen, after ui-1's history.js N2 0a06b3a2): with a stale or foreign ctx.runId (a run missing from the site list) loopback
    // held only the shown run and nothing held the list's newest, runs[0], before the first slot read. Loopback now holds runs[0]
    // whatever the list holds, and the unlisted shown run too (likely newer than the list read); LAN as before (its per-run reads)
    const listed = runs.some((r) => r.id === ctx.runId);
    const newest = new Set(ctx.lan ? [listed ? runs[0].id : ctx.runId] : [runs[0]?.id, listed ? null : ctx.runId].filter(Boolean));
    const reads = perRun(ctx) ? new Set(toRead().map((r) => r.id)) : null;   // NEXT 187: loopback too, while a stop is not confirmed
    const ids = new Map();
    for (const r of [...runs.filter((x) => x.id !== ctx.runId), { id: ctx.runId, state: feed.state.run.state }]) {
      const k = holdOf(ctx, { newest: newest.has(r.id) && (!ctx.lan || !LIVE.includes(r.state)), shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });
      if (k) ids.set(r.id, k);
    }
    return ids.size ? { ids, failed: stopFailed() || ids.get(ctx.runId) === 'failed' } : null;
  }
  const plural = (n, a, b) => (n == null ? `— ${b}` : `${n} ${n === 1 ? a : b}`);
  const fmtN = (n) => (n == null ? '—' : String(n));
  const num = (n) => (n == null ? '—' : fmt(n));
  const PROFILE = { standard: 'Standard', external: 'Internet-facing', quick: 'Quick', deep: 'Deep' };
  const profile = (p) => PROFILE[p] || (p ? p[0].toUpperCase() + p.slice(1) : '—');
  const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--info)' };
  const dur = ctx.model.tookWords;   // demo walk B13: one formatter, as Home and History (under a minute read nothing here)

  async function makeReport() {                          // loopback only: the form token goes in the POST body
    if (making) return;                                  // a second click must not start a second print
    if (heldNow()?.ids.has(ctx.runId)) { last = ''; dirty = true; return; }   // r5: a click drawn before a hold (a Stop, the first read) prints nothing
    making = true; last = ''; dirty = true;              // the button reads disabled on the next draw (within 250 ms)
    try {
      const body = new URLSearchParams({ token: ctx.token });
      const ok = await postForm(`/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}/report`, body);
      ctx.toast(ok === 'busy' ? '<b>A report is already being made for this run.</b> This page checks again in a minute.' : ok === 'slow' ? '<b>The report is taking longer than usual.</b> This page checks again in a minute.' : ok === true ? '<b>Report made.</b> It is ready to open.' : ok && typeof ok.detail === 'string' ? `<b>The report could not be made:</b> ${esc(ok.detail)}` : '<b>The report could not be made.</b> Try again, or check the scan.');   // NEXT 458a: the server's own reason, escaped
      await ctx.markReport(ok === true);                 // every outcome: a failed print may still have written report.html
      if (ok === 'busy') setTimeout(() => ctx.markReport(false), 60000);   // another print (a second tab) is under way
      if (ok === 'slow') setTimeout(() => ctx.markReport(false), 60000);   // the server may still be printing after the 120 s abort (NEXT 94 m-b)
    } finally { making = false; last = ''; dirty = true; }   // success, failure and abort all enable it again
  }
  const onClick = (e) => { if (e.target.closest('[data-make-report]')) { e.preventDefault(); makeReport(); } };
  host.addEventListener('click', onClick);

  // the other scans in the list: each one's own feed, read once, for its devices, its matches and whether its folder holds a report
  const snaps = new Map();                               // run id -> { t, ran, report } | 'failed' | null while it loads
  const got = (id) => { const v = snaps.get(id); return v && v !== 'failed' ? v : null; };
  let gen = 0;                                           // the reads' generation (reread() moves it)
  async function load(run) {
    if (snaps.has(run.id)) return;
    snaps.set(run.id, null);
    const g = gen;
    try {
      const snap = await getJSON(`/api/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(run.id)}/feed`);
      const f = createFeed({ snapshot: snap });
      snaps.set(run.id, { t: model.totals(f.state), ran: matchingRan(f.state) && !model.noneChecked(f.state), report: snap?.run?.report || {}, mark: f.meta.stop_unconfirmed === true });   // NEXT 162 b: its LAN stop flag
    } catch { snaps.set(run.id, 'failed'); }
    if (g !== gen) { snaps.delete(run.id); if (!gone) load(run); return; }   // begun before the Stop moved: read it again
    if (!gone) { last = ''; dirty = true; }
  }

  // One count: the figures come from state.totals (model.totals); no row of a vulnerability list is counted for a total.
  function stats(devices) {
    const t = model.totals(feed.state), rows = t.matches;   // review 3b336c8f MUST-1: sure is model.totals' confirmed, never every match
    // NEXT 496: the unknown-role count, one per fixed reason (feed.js UNKNOWN_WHY order), for the report preview's
    // devices tile. Every unknown role counts, a partially-identified guess too (its role is still unknown).
    const unknown = {};
    for (const v of devices) if (v.role === 'unknown' && v.unknown_why) unknown[v.unknown_why] = (unknown[v.unknown_why] || 0) + 1;
    return { n: t.devices, ports: t.ports, c: t.byLevel || { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, rows, sure: t.confirmed, kev: t.kev, fragile: devices.filter((v) => v.fragile).length, cves: t.unique, possible: t.possible, possibleWhy: t.possibleWhy, unknown };
  }
  const WHY_ORDER = ['no open ports', 'locally assigned MAC (privacy or virtual)',
    'locally assigned MAC (virtual)', 'fragile: not probed', 'services seen, no matching rule'];
  const whyLine = (u) => WHY_ORDER.filter((w) => u[w]).map((w) => `${u[w]} ${w}`).join('; ');
  function levelBar(st, ran, live, none = '', noneHeld = false) {
    if (noneHeld) return '<p class="rp-none">Not checked yet: no device has been checked for known vulnerabilities so far.</p>';
    if (none) return `<p class="rp-none">Not checked: no device was fully checked (${esc(none)}). That is not the same as nothing found.</p>`;   // pen 30 Nov
    if (!ran) return live ? '<p class="rp-none">Not checked yet: devices are checked for known vulnerabilities later in this scan.</p>'
      : '<p class="rp-none">Not checked. The check for known vulnerabilities did not run in this scan. That is not the same as nothing found.</p>';
    const sum = LEVELS.reduce((n, x) => n + st.c[x], 0) + (st.c.unknown || 0) || 1;
    return `<div class="sevbar" role="img" aria-label="${LEVELS.map((x) => `${fmtN(st.c[x])} ${x}`).join(', ')}">${LEVELS.map((x) => `<i style="flex-grow:${st.c[x] / sum};background:${SEVC[x]}"></i>`).join('')}</div>
      <div class="sevlegend">${LEVELS.map((x) => `<span class="sev ${x}"><b>${fmtN(st.c[x])}</b>${LEVEL_LABEL[x]}</span>`).join('')}${st.c.unknown ? `<span class="sev info"><b>${fmtN(st.c.unknown)}</b>no score</span>` : ''}</div>`;
  }
  function confBar(st, ran, live, none = '', noneHeld = false) {
    if (noneHeld) return '<p class="rp-plain">Nothing to confirm yet.</p>';
    if (none) return '<p class="rp-plain">Nothing to confirm: no device was fully checked.</p>';   // pen 30 Nov
    if (!ran || !st.rows) return `<p class="rp-plain">${ran ? 'No matches to confirm.' : live ? 'Nothing to confirm yet.' : 'Nothing to confirm: the known-vulnerability check did not run.'}</p>`;
    // fmtN prints "—" when the confirmed figure is unknown (model.totals confirmed: null; review 3b336c8f MUST-1)
    return `<div class="rp-conf" role="img" aria-label="${fmtN(st.sure)} confirmed"><i class="yes" style="flex-grow:${Number(st.sure) || 0}"></i></div>
      <div class="rp-conf-key"><span><b>${fmtN(st.sure)}</b> confirmed from the operating system vendor's security data</span></div>`;
  }

  // the head: a sentence that states where this scan's report stands, with one highlighted phrase
  function headline(state, live, ran, run) {
    const day = esc(dayOf(run.started)) || 'this';
    if (state === HELD && checking()) return ['<span class="hl">Checking…</span> the state of this scan.',
      `Make report waits: ${esc(words(ctx).first)}. What was found so far is below; the steps not reached read “not checked”, never zero.`];
    if (state === HELD && !heldFailed) return ['This scan is <span class="hl">stopping</span>.',
      'Its report can be made once the stop is confirmed. What was found so far is below; the steps not reached read “not checked”, never zero.'];
    if (state === HELD) return [`<span class="hl">${UNCONF}</span>: it may still be running.`,
      'Nothing here counts it as over until the stop is confirmed. What was found so far is below; the steps not reached read “not checked”, never zero.'];
    if (live) return ['The report is <span class="hl">written as the scan runs</span>.', 'It is ready when the scan finishes. The figures below say “so far” until then.'];
    if (state === 'idle') return ['This scan <span class="hl">has not started yet</span>.', 'Its report is written as it runs and is ready when it finishes.'];
    if (!ran && CUT.includes(state)) return [`This scan ${CUT_HEAD[state]}: <span class="hl">known vulnerabilities were not checked</span>.`,
      `Its report covers what was found${state === 'stopped' ? ' before the stop' : ''}. The steps not finished read “not checked”, never zero.`];
    if (!ran) return [`The ${day} scan <span class="hl">did not check known vulnerabilities</span>.`, 'Its report lists every device it found; the steps not run read “not checked”, never zero.'];
    // a run that ended part way, or partly finished, says so in the head too, before what its report holds (review B1-hr SHOULD 2)
    const cut = CUT.includes(state) ? `This scan ${CUT_HEAD[state]}; ` : state === 'partial' ? 'This scan partly finished; ' : '';
    const sub = 'Its report covers what was found; the steps not finished read “not checked”, never zero.';
    if (cut && have.html === false) return [`${cut}it has <span class="hl">no report yet</span>.`, ctx.lan
      ? 'Once it is made on the console that ran the scan, it opens here and downloads as a PDF.'
      : 'Make report writes it from this scan’s folder; it then opens here and downloads as a PDF.'];
    if (cut && have.html) return [`${cut}its report is <span class="hl">ready to open</span> and download.`, sub];
    if (cut) return [`${cut}this is its report.`, sub];
    if (have.html === false) return [`The ${day} scan has <span class="hl">no report yet</span>.`, ctx.lan
      ? 'Once it is made on the console that ran the scan, it opens here and downloads as a PDF.'
      : 'Make report writes it from this scan’s folder; it then opens here and downloads as a PDF.'];
    if (have.html) return [`The ${day} report is <span class="hl">ready to open</span> and download.`, 'The report lists every device and every match, with what to do.'];
    return [`The ${day} report.`, 'The report lists every device and every match, with what to do.'];
  }

  // Report and PDF are real links. LAN: links only (a run with no report says so). Loopback: "Make report" posts the token.
  const actions = (live, ran, state) => {
    if (state === HELD) return `${have.html ? `<a class="btn rp-btn solid" href="${base}/report" target="_blank" rel="noopener">Report</a>` : ''}<a class="btn rp-btn" href="#/history">Compare in History</a><span class="rp-note">${checking() ? `Make report waits: ${esc(words(ctx).why)}.` : 'Make report waits until the stop is confirmed: the scan may still be running.'}</span>`;
    if (live) return '<span class="btn rp-btn" aria-disabled="true">Report</span><span class="rp-note">The report is written as the scan runs and is ready when it finishes.</span>';
    const mk = ctx.lan || have.html === null ? '' : `<button class="btn rp-btn solid" data-make-report${making ? ' disabled' : ''}>Make report</button>`;
    const pdf = have.pdf ? `<a class="btn rp-btn" href="${base}/report.pdf" target="_blank" rel="noopener">PDF</a>` : '';
    const annex = !ctx.lan && have.annex ? `<a class="btn rp-btn" href="${base}/annex" target="_blank" rel="noopener">Annex</a>` : '';   // NEXT 168: loopback only
    const rep = have.html ? `<a class="btn rp-btn solid" href="${base}/report" target="_blank" rel="noopener">Report</a>${pdf}${annex}` : have.html === false ? `${mk}<span class="rp-quiet rp-none-yet">No report yet</span>` : '';
    const csv = !ctx.lan && ran ? `<a class="btn rp-btn" href="${base}/cves.csv" download>CSV</a>` : '';   // every CVE the lookup decided (loopback only)
    // NEXT 458a (pen Q2, Q4): what only the old run page linked, loopback only: the analyst page (until 458c) and the run's raw
    // data files, only the names the feed says this run wrote (feedview RUN_FILES; the route serves that allow-list only)
    const analystLink = ctx.lan ? '' : `<a class="btn rp-btn" href="${base}/analyst">Analyst notes</a>`;
    const names = ctx.lan ? [] : [...new Set((feed.state.files || []).map((f) => f && f.name).filter((n) => typeof n === 'string' && /^[a-z][a-z.-]*\.json$/.test(n)))];
    const data = names.length ? `<span class="rp-note rp-files">Download run data: ${names.map((n) => `<a href="${base}/files/${encodeURIComponent(n)}" download>${esc(n)}</a>`).join(' · ')}</span>` : '';
    const note = CUT.includes(state) ? 'The report of what was found before the stop.' : 'The report lists every device and every match, with what to do.';
    return `${rep}${csv}${analystLink}<a class="btn rp-btn" href="#/history">Compare in History</a><span class="rp-note">${note}</span>${data}`;
  };

  // page 1 of the client report, as scanengine/templates/report-main.html lays out its cover and page 2: only what this page's
  // data has is written; every other value (the report's own organisation name, authority, finding counts) is a grey bar
  const gb = (w) => `<i class="rp-gb" style="width:${w}px"></i>`;
  function preview(live, lan, state) {
    const r = feed.meta.run || {}, s = feed.state;
    const mv = (k, v, cls) => `<div><span>${k}</span><b${cls ? ` class="${cls}"` : ''}>${v}</b></div>`;
    const win = live || state === HELD || !s.run.finished ? gb(130) : esc(`${fmtTime(r.started)} to ${fmtTime(s.run.finished)}`);
    // SAFETY item 4 #27 (UI-EFFORT-1 authorisation words): the one sentence the report cover prints for a free run (D-24a), from the
    // feed's free_authorisation block exactly as Settings reads it (no engagement id and that record); a free run without that
    // record (the LAN view of a free run: authorisation is not in LAN_TOP), a missing record or an engagement that could not be read
    // reads "Not read" (fail closed); a grey bar while the scan runs and for a read engagement (below; on the LAN view too)
    // final review N1 (ui-polish 7f0535a2..67b7d25e): an engagement run whose engagement was read (an id and a window, Settings'
    // engUnread rule) is authorised by that engagement, which the report cover prints from its own record and this page does not
    // hold: a grey bar, like every other value the page lacks; an id with no window (an unreadable file) stays "Not read"
    const eng = feed.meta.engagement || {}, engRead = !!(eng.id && eng.from);
    const free = !eng.id && feed.meta.authorisation ? feed.meta.authorisation : null;
    const auth = live || engRead ? gb(120) : free ? esc(free.sentence) : '<span class="muted">Not read</span>';
    const why = whyLine(lan.unknown || {});
    const tiles = [[live || lan.n == null ? gb(40) : esc(num(lan.n)), `Devices found${why ? `; ${esc(why)}` : ''}`], [gb(34), 'High and critical findings'], [gb(34), 'Findings, all severities']];
    const label = live ? 'Preview · when it finishes' : have.pdf ? 'Preview · page 1 of the PDF' : 'Preview · page 1 of the report';
    return `<div class="rp-prev-l">${label}</div>
      <div class="rp-sheet${live ? ' dim' : ''}" aria-label="A preview of page 1 of this scan's report">
        <div class="rp-sh-t">Internal Network Scan</div><div class="rp-sh-org">${gb(96)} · site ${esc(ctx.site)}</div>
        <div class="rp-sh-meta">${mv('Run', esc(ctx.runId))}${mv('Range scanned', r.range ? esc(r.range) : gb(90))}${mv('Profile', r.profile ? esc(r.profile) : gb(60))}${mv('Authorisation', auth, 'rp-sh-wrap')}
          ${mv('Scanner address', r.scanner_ip ? esc(r.scanner_ip) : gb(80))}${mv('Run window', win, 'rp-sh-wrap')}${mv('Site folder', esc(ctx.site))}${mv('Report generated', gb(110))}</div>
        <div class="rp-sh-h">1 Executive summary</div>
        <div class="rp-sh-kpi">${tiles.map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join('')}</div>
        <div class="rp-sh-lines">${gb(250)}${[300, 330, 280, 310, 240].map((w) => `<p><i class="dot"></i>${gb(w)}</p>`).join('')}</div>
      </div>`;
  }

  // the scans of this site (newest first; a running one is on History and in the top bar): each opens its own Reports page
  function list() {
    const shown = runs.filter((r) => !LIVE.includes(r.state) || r.id === ctx.runId).filter((r) => !(r.id === ctx.runId && feed.state.phase.live)).slice(0, LIST_RUNS);
    if (!shown.length) return '<p class="rp-quiet rp-nolist">No other scan of this site yet.</p>';
    return `<table class="rp-t"><tbody>${shown.map((r) => {
      const cur = r.id === ctx.runId, state = heldIds.has(r.id) ? HELD : cur ? feed.state.run.state : r.state;
      const s = cur ? { t: model.totals(feed.state), ran: matchingRan(feed.state) && !(!feed.state.phase.live && model.noneChecked(feed.state)), report: have } : got(r.id);   // none checked: "—" (review 856f583d SHOULD-3)
      const why = CUT.includes(state) ? '<span class="rp-why"> · not all checked</span>' : state === 'partial' ? '<span class="rp-why"> · partly</span>' : '';
      const word = perRun(ctx) && !cur && NOT_READ.includes(state) && !s ? '<b class="rp-end">Not read</b>'   // SAFETY NEXT 178 (NEXT 187: loopback too)
        : state === 'done' ? 'Finished' : state === HELD ? `<b class="rp-end">${esc(heldWord(r.id))}</b>` : `<b class="rp-end">${esc(END[state] || state)}</b>${why}`;
      const rb = `/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(r.id)}`;
      const rep = !s || s.report.html === null ? '' : s.report.html ? `<a href="${rb}/report" target="_blank" rel="noopener">Report</a>` : '<span class="rp-quiet">No report yet</span>';   // null: not looked at yet, so nothing is said
      const pdf = s && s.report.pdf ? `<a href="${rb}/report.pdf" target="_blank" rel="noopener">PDF</a>` : '';
      return `<tr${cur ? ' class="cur"' : ''}><td><a class="rp-day" href="${runHref(r.id)}"${cur ? ' aria-current="true"' : ''}>${esc(fmtTime(r.started))}</a></td><td>${word}</td>
        <td class="num">${s ? num(s.t.devices) : '—'}</td><td class="num">${s && s.ran ? num(s.t.matches) : '—'}</td><td class="rp-l">${rep}</td><td class="rp-l">${pdf}</td></tr>`;
    }).join('')}</tbody></table>`;
  }

  function render() {
    if (gone) return;
    const s = feed.state, live = s.phase.live, all = feed.devices();
    const lan = stats(all.filter((v) => v.service !== 'external'));
    const ran0 = (live || matchingRan(s)) && lan.rows != null;   // not checked in this scan: the figures read "Not checked", never 0
    const hn = heldNow();
    heldIds = hn ? hn.ids : new Map(); heldFailed = Boolean(hn && hn.failed);
    const run = feed.meta.run, sf = heldIds.has(ctx.runId), state = sf ? HELD : s.run.state, ended = !live && !sf && state !== 'idle';
    // pen 30 Nov (review 856f583d SHOULD-3): ended, not held, not one device checked: no match figure, the reason instead
    const none = ran0 && !live && !sf && model.noneChecked(s) ? model.noneCheckedWhy(s) : '';
    // NEXT 258 + review 1e46f807 SHOULD-2: a held Stop over none checked, or before the check ran: not-yet words, never 0, never "did not run"
    const noneHeld = !live && sf && (!ran0 || model.noneChecked(s)), ran = ran0 && !none && !noneHeld;
    const kevOff = (live ? ran0 : ran) && model.kevNotChecked(feed.meta.knowledge_base, lan.kev);   // NEXT 354 M2: no CISA list in the KB: not checked, never 0
    const stages = s.stages || [], k = stages.filter((x) => x.state === 'done').length;
    const result = sf ? `<span class="rp-state warn">${esc(heldWord())}</span>` : live ? '<span class="rp-state live"><span class="live-dot"></span>Running</span>' : state === 'idle' ? '<span class="rp-state">Waiting to start</span>'
      : state === 'done' ? '<span class="rp-state ok">Finished</span>'
        : `<span class="rp-state warn">${esc(CUT_CHIP[state] || END[state] || state)}${CUT.includes(state) && stages.length ? ` · ${esc(`${k} of ${stages.length}`)} steps finished` : ''}</span>`;
    const notes = s.notes.filter((n) => n.kind !== 'import' && !(sf && (n.kind === 'stopped' || n.kind === 'failed'))), imports = s.notes.filter((n) => n.kind === 'import');
    const cov = Object.entries(s.coverage || {}), said = (w) => cov.filter(([, c]) => c?.word === w).map(([a]) => (AREA_WORDS[a] || a));
    const checkedList = said('checked'), partlyList = said('partly checked'), notList = cov.filter(([a, c]) => c?.word === 'not checked in this scan' && a !== 'agent').map(([a]) => (AREA_WORDS[a] || a));
    const nowList = said('being checked').map((a) => `${a} (running now)`), laterList = said('waiting');
    const took = ended && s.run.finished ? dur(run.started, s.run.finished) : '';
    const kv = (k2, v) => `<div><dt>${k2}</dt><dd>${v}</dd></div>`;
    const soFar = live ? ' <span class="muted">so far</span>' : '';
    const [h, sub] = headline(state, live, ran, run);
    const name = site?.display_name || ctx.site || 'this network';

    const head = `<header class="rp-head"><p class="rp-kick">Reports · ${esc(name)}</p><h1>${h}</h1><p class="rp-sub">${sub}</p></header>`;

    const hero = `<section class="rp-card" aria-label="This scan's report">
      <div class="rp-card-h"><div><span class="rp-eyebrow">This scan · your networks</span><h2>${esc(fmtTime(run.started))}</h2></div>${result}</div>
      <div class="rp-card-b">
        <dl class="rp-kv">${kv('Profile', esc(profile(run.profile)))}${kv('Started', esc(fmtTime(run.started)))}${kv(sf ? (checking() ? 'State' : 'Stop') : CUT.includes(state) ? 'Ended' : 'Finished', sf ? `<span class="muted">${heldFailed ? 'Not confirmed: it may still be running' : checking() ? 'Checking…' : 'Under way: not confirmed yet'}</span>` : ended && s.run.finished ? esc(fmtTime(s.run.finished)) + (took ? ` <span class="muted">· ${esc(took)}</span>` : '') : '<span class="muted">Not yet</span>')}
          ${kv('Devices', `${lan.n == null ? (live ? '<span class="muted">Not checked yet</span>' : '— <span class="muted">not checked in this scan</span>') : esc(num(lan.n)) + soFar}${lan.fragile && !live ? ` <span class="muted">· ${fmtN(lan.fragile)} not probed, on purpose</span>` : ''}`)}${kv('Open ports', lan.ports == null ? (live ? '<span class="muted">Not checked yet</span>' : '— <span class="muted">not checked in this scan</span>') : esc(num(lan.ports)) + soFar)}${kv('Known exploited', kevOff ? `— <span class="muted">${esc(model.KEV_MISSING_LOWER)}</span>` : live && lan.kev == null ? '<span class="muted">Not checked yet</span>' : live ? `${fmtN(lan.kev)} <span class="muted">so far</span>` : lan.kev ? `<b class="kev">${fmtN(lan.kev)}</b> <span class="muted">${lan.kev === 1 ? 'match' : 'matches'}</span>` : ran ? '0' : '<span class="muted">Not checked</span>')}</dl>
        <div class="rp-vis"><div><h3>Known vulnerabilities by level ${ran ? `<span class="muted">· ${live ? 'so far: ' : ''}${plural(lan.rows, 'match', 'matches')} <small>(${fmtN(lan.cves)} different ${model.pl(lan.cves, 'CVE', 'CVEs')})</small></span>` : ''}</h3>${levelBar(lan, ran, live, none, noneHeld)}</div>
          <div><h3>Confirmed or not</h3>${confBar(lan, ran, live, none, noneHeld)}</div></div>
      </div>
      ${lan.possible ? `<p class="rp-together">${fmtN(lan.possible)} possible, listed apart and not counted${lan.possibleWhy ? `: ${esc(lan.possibleWhy)}` : ''}.</p>` : ''}
      <div class="rp-card-f">${actions(live, ran, state)}</div>
    </section>`;

    const all9 = runs.length ? `<a class="rp-tlink" href="#/history">All ${fmt(runs.length)} in History</a>` : '';
    const scans = `<section class="rp-scans"><div class="rp-sec-h"><h2>Scans of this site</h2>${all9}</div>${list()}</section>`;

    const cover = `<section class="rp-cover"><h2>What this report checked, and what it did not</h2>
      <div class="yes${checkedList.length ? '' : ' none'}"><h3>${live ? 'Checked so far' : 'Checked'}</h3><p>${checkedList.length ? esc(`${checkedList.join(', ')}.`) : live ? 'Nothing yet.' : 'Nothing was fully checked in this scan.'}${partlyList.length ? ` Partly: ${esc(partlyList.join(', '))}.` : ''}</p></div>
      <div class="no"><h3>${live ? 'Not checked yet' : 'Not checked'}</h3><p>${live && nowList.concat(laterList).length ? `${esc(nowList.concat(laterList).join(', '))}. ` : ''}${notList.length ? `${esc(notList.join(', '))}. ` : ''}Inside the devices (patches, antivirus), cloud services${lan.fragile ? `, and ${plural(lan.fragile, 'fragile device', 'fragile devices')} left alone on purpose` : ''}.</p></div>
      ${notes.length ? `<div class="part"><h3>Partial</h3>${notes.map((n) => `<p>${esc(clientText(n.text))}</p>`).join('')}</div>` : ''}
      ${imports.length ? `<div class="part imp"><h3>Recorded by an import</h3>${imports.map((n) => `<p>${esc(clientText(n.text))}</p>`).join('')}</div>` : ''}</section>`;

    // features the product does not have yet: a dashed "Not set up yet" chip, what it would do, and what it needs (no form, no control)
    const sched = `<section class="rp-nsy"><div class="rp-nsy-h"><h2>Scheduled reports</h2><span class="rp-chip">Not set up yet</span></div>
      <p>No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here.</p><p class="rp-next">Next: needs repeating scans (Monitoring) and a mail account.</p></section>`;
    // P2b (UI-TABS-26N, compliance): one honest line, no pack and no number until findings are mapped to a framework (CMP1, Later)
    const comply = `<section class="rp-nsy"><div class="rp-nsy-h"><h2>Compliance packs</h2><span class="rp-chip">Not set up yet</span></div>
      <p>A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim.</p><p class="rp-next">Next: a pack for the framework you follow.</p></section>`;

    const html = `${head}${hero}<aside class="rp-prev">${preview(live, lan, state)}</aside><div class="rp-low">${scans}${cover}</div><div class="rp-side">${sched}${comply}</div>`;
    if (html === last) return; last = html; root.innerHTML = html;
  }

  // SAFETY (pen 29 Nov, NEXT 201's class, as history.js): when the Stop's signal moves (a stop fails, goes out or clears, or a
  // second failed stop names another run: failedRun), every run this page read with no marker is read again: a marker can land
  // after this page read that run, and an open page never read it again. Until the new read lands the run is unread, so held per
  // run ('checking' / "Not read"), never its end word; a read already on its way when the signal moved is read again too (gen).
  const stopSig = () => `${stopFailed()}|${stopping()}|${failedRun(ctx)}`;
  let lastStop = stopSig();
  const reread = () => { if (gone || stopSig() === lastStop) return; lastStop = stopSig(); gen += 1;
    for (const [id, v] of [...snaps]) if (v && (v === 'failed' || v.mark !== true)) snaps.delete(id);
    for (const r of toRead()) load(r); };
  let obsSig = stopSig();
  const slot = readSlot(ctx, () => { if (!gone) { obsSig = stopSig(); reread(); last = ''; dirty = true; } });   // the manager's slot changed, and its first answer (r5)
  // r4 SHOULD-1: a run that ends (reset) or a report probe while this page is open reads the slot again, so another tab's stop
  // that fails in the finishing gap is read before Make report shows (the slot's idle 'stopping' keeps it reading)
  const offs = ['reset'].map((ev) => feed.on(ev, () => { slot.again(); dirty = true; }));
  const onProbed = () => { slot.again(); last = ''; dirty = true; };
  window.addEventListener('report-probed', onProbed);
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  const box = document.querySelector('.ui-stop');
  const obs = box ? new MutationObserver(() => {                  // the Stop's lines changed what a page says: draw again (NIT-3)
    const sig = stopSig();
    if (sig !== obsSig) { obsSig = sig; slot.again(); reread(); last = ''; dirty = true; }
  }) : null;
  obs?.observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });
  for (const r of toRead()) load(r);
  render(); dirty = false;
  return { destroy() { gone = true; slot(); clearInterval(timer); obs?.disconnect(); window.removeEventListener('report-probed', onProbed); host.removeEventListener('click', onClick); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-reports'); } };
}
