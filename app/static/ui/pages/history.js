// pages/history.js: History (UI-TABS-26N, UI-PICKS-26N option A; B1 design 3, frames design-round5-pages/02-history*.png, paper).
// Every scan of the shown network: a sentence head, a chart of the confirmed and likely matches by level per finished scan,
// the list of scans, and a compare of the two that are ticked (the latest two finished scans to start). Every figure is a
// feed's own, through model.totals (the one count); a scan that did not check for known vulnerabilities draws a dash, never a
// bar or a 0, and is never compared on them; nothing is drawn for a scan that has not finished.
import { getJSON } from '../net.js';
import { createFeed } from '../feed.js';
import { unconfirmed, stopping as isStopping, readSlot, slotRead, failedRun, actionsOff, holdOf, holdWords, heldSaid, words, CHECKING, perRun } from './unconfirmed.js';
import { UNCONF, END_UNCONF, STEP_UNCONF } from './unconfirmed.js';   // NEXT 217: the one stop word (the line above is pinned)

const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];
const LIVE = ['running', 'starting'];
const PARTIAL = ['partial', 'stopped', 'interrupted', 'failed'];
const CUT = ['stopped', 'interrupted'];
const LEVELS = ['critical', 'high', 'medium', 'low'];
const END = { done: 'Finished', partial: 'Partly finished', stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Could not be read' };
const CHART_RUNS = 12;
// SAFETY NEXT 178 (pen 28 Nov 02:4x; the 162 c rule, as frame.js's no-snapshot run list in 99b2fdcd): on LAN a finished row whose
// own feed this page has not read (past the chart's reads, still loading, or its read failed) says NOT_READ_WORD in place of its
// end word: the list's state is run.json's, and only the row's own feed carries its stop flag. Its figures stay dashes.
// NEXT 188 N1: 'imported' and 'unreadable' are left out on purpose: the stop-not-confirmed marker is written only by this console's
// own stop (manager.py _mark_stop_unconfirmed), and an imported run or an unreadable folder was never stopped by it.
const NOT_READ = ['done', 'partial', 'stopped', 'interrupted', 'failed'];
const NOT_READ_WORD = 'Not read';
const BAR_H = 150;

// a day as the frames write it ("29 Sep" under a bar, "29 September" in a sentence); a time that does not read is a dash
const dayOf = (iso, month) => { const d = new Date(iso); return iso && !Number.isNaN(d.getTime()) ? d.toLocaleDateString('en-GB', { day: 'numeric', month, timeZone: 'Asia/Kolkata' }) : '—'; };

export function mount(host, feed, ctx) {
  const { esc, fmt, fmtTime, sevMark } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./history.css', import.meta.url).href; document.head.appendChild(link);
  const site = (ctx.sites || []).find((s) => s.site === ctx.site) || null;
  // the frame's site list is read at boot: the run on screen takes its state from its own feed, so a scan stopped in this load
  // reads as stopped here, not running (rehearsal 27 Nov 17:1x)
  // ... except after a failed stop (the feed and the list can read stopped while the tool lives on): then the run on screen is
  // 'held': "Stop not confirmed", never "Stopped" or finished, not charted, not compared, not counted as ended (pen 17:3x, 17:58).
  // The test is pages/unconfirmed.js, the one copy every page reads (ui-2 T08b r2; pen 18:57 + 19:0x): the frame's test
  // (ctx.stopFailed / ctx.stopping since T07b), frame.js's DOM test, or the manager's slot (readSlot below: a ?run= or ?site= view
  // has no Stop band of its own), read again whenever the Stop's lines or the slot change. r3 SHOULD-2: a stop under way holds
  // too: the run is "Stopping…", not "Stopped"
  const stopFailed = () => unconfirmed(ctx);
  const stopping = () => isStopping(ctx);
  // r4 MUST-1 (round 3): once the slot frees nothing says which run the Stop is about, and a failed stop's run can read done or
  // partial (manager.py: the stop fails when a tool outlives the wait, before the run's state is read). So, failing closed: while a
  // Stop is out, this site's NEWEST run is held whatever its state, whichever run is on screen (?run=, ?site=); a shown run missing
  // from the boot list is newer than the list, so it is the newest. r2's rule stays: when the frame's own Stop signal says so, the
  // shown run is held too. Older runs keep their state.
  // B1 r5 (r6 MUST-1's class, pen 27 Nov): before the first slot read answers nothing says a Stop is not out, so the newest run is
  // held then too (heldNewest), its end word is heldEnd's "Checking…", no "finished" head or sub is said and no Scan link shows
  // (actionsOff); the first answer draws again. LAN: slotRead() is true there, so the LAN view is unchanged.
  const HELD = 'held';
  const cap = (t) => (t ? t[0].toUpperCase() + t.slice(1) : t);
  const ownStop = () => Boolean((typeof ctx.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx.stopping === 'function' && ctx.stopping()));
  let runs = [], done = [], running = false, held = false, heldFailed = false;
  const picked = new Set();
  const checking = () => !heldSaid(ctx) && Boolean(words(ctx));   // r7: the slot not read yet, no Stop known: words(ctx) is the checking set
  const holdSig = () => `${stopFailed()}|${stopping()}|${slotRead(ctx)}|${failedRun(ctx)}`;
  const snaps = new Map();                                        // run id -> { state, t, mark } | 'failed' | null while it loads
  // SAFETY NEXT 162 b MUST-1: each run's hold through holdOf (r.hold: 'failed' | 'stopping' | 'checking'); on LAN per run, from
  // the stop flag of the feed this page read for it (undefined until read); loopback as before (newest + the shown run's own Stop)
  const markOf = (id) => { const v = snaps.get(id); return v && v !== 'failed' ? v.mark === true : undefined; };
  function compute() {
    const fed = feed.state?.run, fedEnded = fed && fed.state && !feed.state.phase?.live;
    runs = (site ? site.runs || [] : []).map((r) => (r.id === ctx.runId && fedEnded && r.state !== fed.state ? { ...r, state: fed.state, finished: fed.finished || r.finished } : r));
    const listed = runs.some((r) => r.id === ctx.runId);                           // runs are newest first
    // NEXT 162 c SHOULD-1: on LAN the chart's finished runs are read (toLoad), so each is 'checking' until its own flag is known
    const reads = perRun(ctx) ? new Set(runs.filter((r) => FINISHED.includes(r.state)).slice(0, CHART_RUNS).map((r) => r.id)) : null;   // NEXT 187: loopback too
    // N2 (opus medium read of e8ca4b6d): loopback holds the site's newest whatever the list holds (a shown run missing from it
    // held nothing before the first slot read, and the default ticks fired at once); LAN as before (listed, finished)
    runs = runs.map((r, i) => { const hold = holdOf(ctx, { newest: i === 0 && (ctx.lan ? listed && FINISHED.includes(r.state) : true), shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });
      return hold ? { ...r, state: HELD, hold, was: r.state } : r; });
    heldFailed = stopFailed() || runs.some((r) => r.hold === 'failed');
    held = actionsOff(ctx) || runs.some((r) => r.state === HELD);                  // a Stop out, the slot not read yet (r5), or a held run
    done = runs.filter((r) => FINISHED.includes(r.state));
    running = runs.some((r) => LIVE.includes(r.state));
    // NEXT 201 b (S1): a pick whose run is only waiting on its read again ('checking', a finished run) is kept; it compares once read
    for (const id of [...picked]) if (!done.some((r) => r.id === id) && !runs.some((r) => r.id === id && r.hold === 'checking' && FINISHED.includes(r.was))) picked.delete(id);
  }
  compute();
  const name = site?.display_name || ctx.site || 'this network';
  // the two newest finished scans, ticked to start (batch 1 answer 6); NEXT 162 b: on LAN once no run waits on its feed's flag
  let byHand = false;
  // item 4 (28 Nov, real run): loopback waited for nothing, so a mount before the first slot read ticked the two OLDER scans (the
  // newest held 'checking') and never ticked again, while the head compared the newest. Every view now waits for no run to be
  // 'checking'; redo() ticks after the slot read. A run held 'failed' or 'stopping' stays out of the ticks (fail closed).
  // NEXT S1 (opus medium read of e8ca4b6d): a first answer of a failed or stopping Stop held the newest, so the ticks went to the
  // older pair and stayed there once it confirmed. The default ticks now follow the two newest finished scans until the user
  // ticks by hand (byHand, set in onChange): a hand pick is never moved.
  const tick = () => { if (byHand || runs.some((r) => r.hold === 'checking')) return; picked.clear(); for (const r of done.slice(0, 2)) picked.add(r.id); };
  tick();
  // the feeds read: the chart's runs, and on LAN every held finished run too (its own flag says whether it stays held)
  // NEXT 201 b (S2): a picked run past the chart's twelve is read again too (it was read when ticked)
  const toLoad = () => [...done.slice(0, CHART_RUNS), ...(perRun(ctx) ? runs.filter((r) => r.state === HELD && FINISHED.includes(r.was)) : []),
    ...runs.filter((r) => picked.has(r.id) && FINISHED.includes(r.state === HELD ? r.was : r.state))];
  let gone = false, last = '', gen = 0;
  const got = (id) => { const v = snaps.get(id); return v && v !== 'failed' ? v : null; };
  const unread = (r) => perRun(ctx) && NOT_READ.includes(r.state) && !got(r.id);   // SAFETY NEXT 178: never its run.json word (NEXT 187: loopback too)
  // pen 30 Nov (review 856f583d SHOULD-3): a scan that ended with not one device checked has no match count (no trend to or from 0)
  const checked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null && !ctx.model.noneChecked(r.state);
  // "checked in full": the vulnerability check ran over every device it was meant to (not "partly checked")
  const full = (r) => checked(r) && r.state.coverage?.vulns?.word === 'checked';
  const runHref = (id) => `?site=${encodeURIComponent(ctx.site)}&run=${encodeURIComponent(id)}#/dashboard`;
  const loading = () => done.slice(0, CHART_RUNS).some((r) => snaps.get(r.id) === null || !snaps.has(r.id));

  async function load(run) {
    if (snaps.has(run.id)) return;
    snaps.set(run.id, null);
    const g = gen;                                                // NEXT 201: the read's generation (reread() moves it)
    try {
      const f = createFeed({ snapshot: await getJSON(`/api/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(run.id)}/feed`) });
      const t = ctx.model.totals(f.state);   // NEXT 379: a positive count is shown even without the CISA list
      snaps.set(run.id, { state: f.state, t, kevOff: ctx.model.kevNotChecked(f.meta.knowledge_base, t.kev), mark: f.meta.stop_unconfirmed === true });   // NEXT 162 b: its stop flag (NEXT 187: loopback too)
    } catch { snaps.set(run.id, 'failed'); }
    if (g !== gen) { snaps.delete(run.id); if (!gone) load(run); return; }   // NEXT 201: begun before the Stop moved: read it again
    if (gone) return;
    // NEXT 162 b: a read flag holds or frees that run; SAFETY NEXT 187: on loopback a run whose feed carries its marker is held too
    if (perRun(ctx) || snaps.get(run.id)?.mark === true) { compute(); tick(); for (const r of toLoad()) load(r); }
    render();
  }

  // the head says the finding as a sentence: the newest checked scan's matches against the oldest checked one shown
  function headline() {
    if (!slotRead(ctx)) return esc(CHECKING);                     // r5: no "no finished scan" before the first read
    if (!done.length) return 'No finished scan of this network yet.';
    const ck = done.filter((r) => checked(got(r.id)));
    if (!ck.length) return loading() ? 'Reading the scans…' : 'Known vulnerabilities were not checked in these scans.';
    const now = ck[0], n = got(now.id).t.matches;
    const at = now === done[0] ? '' : ` at the ${esc(dayOf(now.started, 'long'))} scan`;
    const open = `${fmt(n)} ${ctx.model.pl(n, 'match', 'matches')} open${at}`;
    if (ck.length < 2) return `${open}.`;
    const then = ck[ck.length - 1], m = got(then.id).t.matches, d = m - n, on = esc(dayOf(then.started, 'long'));
    // a partly checked end only saw less: never "fewer" / "more", never highlighted; both counts are said, each end marked (pen MUST, 16:52)
    const pc = (r) => (full(got(r.id)) ? '' : ' (partly checked)');
    if (pc(now) || pc(then)) return `${open}${pc(now)}, against ${fmt(m)} on ${on}${pc(then)}.`;
    return d > 0 ? `${open}, <span class="hl">${fmt(d)} fewer</span> than on ${on}.` : d < 0 ? `${open}, <span class="hl">${fmt(-d)} more</span> than on ${on}.`
      : `${open}, the same as on ${on}.`;
  }

  function chart() {
    const cols = done.slice(0, CHART_RUNS).reverse().map((r) => ({ r, s: got(r.id) }));
    if (!cols.length) return `<div class="hi-chart hi-ghost" aria-hidden="true">${'<div class="hi-col"><div class="hi-bar ghost"></div></div>'.repeat(9)}</div>`;
    const max = Math.max(1, ...cols.map(({ s }) => (checked(s) ? s.t.matches : 0)));
    return `<div class="hi-chart" role="img" aria-label="Confirmed and likely matches per finished scan, by level">${cols.map(({ r, s }) => {
      const by = s && checked(s) ? s.t.byLevel || {} : null, n = by ? s.t.matches : null, now = r === done[0] ? ' now' : '';
      const bar = !s ? '<div class="hi-bar wait"></div>' : !by ? '<div class="hi-bar nc" title="Not checked in this scan"></div>'
        : `<div class="hi-bar ${PARTIAL.includes(r.state) ? 'part' : ''}" style="height:${Math.max(2, Math.round((n / max) * BAR_H))}px">${LEVELS.map((l) => (by[l] ? `<i class="${l}" style="flex:${by[l]}"></i>` : '')).join('')}</div>`;
      return `<div class="hi-col${now}"><span class="hi-n">${n == null ? '—' : fmt(n)}</span>${bar}<span class="hi-day">${esc(dayOf(r.started, 'short'))}</span></div>`;
    }).join('')}</div>`;
  }

  // r5 + r7: Checking… and the checking set's why after a dot; no why, no dot (B1 r5b NIT: never a bare "· ")
  function checkingEnd() {
    const c = holdWords(ctx, 'checking');
    return `<b class="hi-end">${esc(c.end)}</b>${c.why ? ` <span class="hi-why">· ${esc(c.why)}</span>` : ''}`;
  }
  // how a run ended, word for word; anything but Finished is drawn in the high colour, its reason after a dot when the feed has one
  function ended(r, s) {
    if (LIVE.includes(r.state)) return '<span class="hi-live"><span class="live-dot"></span>Running</span>';
    if (r.state === HELD) return r.hold === 'failed' ? `<b class="hi-end">${END_UNCONF}</b> <span class="hi-why">· it may still be running</span>`
      : r.hold === 'stopping' ? '<b class="hi-end">Stopping…</b> <span class="hi-why">· not confirmed yet</span>'
      : checkingEnd();                                  // r5 + r7: Checking… · the checking set's why
    // NEXT 188 N2: a row whose read is on its way says Checking… (it changes once read), not "Not read", which then flickered to
    // its word at first paint; a row never read or whose read failed says Not read. Both hold the end word back (SAFETY NEXT 178)
    if (unread(r)) return `<b class="hi-end">${esc(snaps.get(r.id) === null ? CHECKING : NOT_READ_WORD)}</b>`;   // SAFETY NEXT 178
    const word = esc(END[r.state] || r.state);
    if (r.state === 'done') return word;
    const st = s ? s.state.stages || [] : [], k = st.filter((x) => x.state === 'done').length;
    const why = CUT.includes(r.state) && k > 0 ? ` <span class="hi-why">· after step ${fmt(k)}</span>` : '';
    return `<b class="hi-end">${word}</b>${why}`;
  }

  function table() {
    const dash = '<td class="num"><span class="muted">—</span></td>';
    const row = (r) => {
      const s = got(r.id), live = LIVE.includes(r.state), fin = FINISHED.includes(r.state), ok = checked(s);
      const cell = (n) => (n == null ? dash : `<td class="num">${fmt(n)}</td>`);
      const took = s && fin ? ctx.model.tookWords(r.started, s.state.run?.finished) : '';   // demo walk B13: one formatter, as Home and Reports
      return `<tr${live ? ' class="hi-running"' : ''}><td>${fin ? `<input type="checkbox" data-pick="${esc(r.id)}" aria-label="Compare the scan of ${esc(fmtTime(r.started))}" ${picked.has(r.id) ? 'checked' : ''}>` : ''}</td>
        <td>${esc(fmtTime(r.started))}</td><td>${ended(r, s)}</td>
        ${live || !s ? `${dash}${dash}${dash}${dash}` : `${cell(s.t.devices)}${ok ? cell(s.t.matches) : dash}${ok && s.kevOff ? `<td class="num" title="${esc(ctx.model.KEV_MISSING_WORDS)}"><span class="muted">—</span></td>` : ok ? cell(s.t.kev) : dash}<td class="num took">${took ? esc(took) : '<span class="muted">—</span>'}</td>`}
        <td class="go"><a href="${runHref(r.id)}">${live ? 'Watch it live' : 'Open its dashboard'}</a></td></tr>`;
    };
    return `<table class="t hi-t"><thead><tr><th><span class="sr-only">Compare</span></th><th>Started</th><th>How it ended</th><th class="num">Devices</th><th class="num">Matches</th><th class="num">Known-exploited</th><th class="num">Took</th><th></th></tr></thead><tbody>${runs.map(row).join('')}</tbody></table>`;
  }

  // "9 scans · 7 finished, 1 partly finished, 1 stopped": the END words in their own order, counted from the run list
  function tally() {
    if (!runs.length) return 'none yet';
    const parts = [...Object.keys(END), 'running'].map((k) => {
      const n = k === 'running' ? runs.filter((r) => LIVE.includes(r.state)).length : runs.filter((r) => r.state === k && !unread(r)).length;   // SAFETY NEXT 178
      return n ? `${fmt(n)} ${k === 'running' ? 'running' : END[k].toLowerCase()}` : '';
    }).filter(Boolean);
    for (const [k, w] of [['failed', STEP_UNCONF], ['stopping', 'stopping'], ['checking', 'being checked']]) {   // NEXT 162 b: per hold
      const nHeld = runs.filter((r) => r.state === HELD && r.hold === k).length;
      if (nHeld) parts.push(`${fmt(nHeld)} ${w}`);
    }
    const nUnread = runs.filter(unread).length;                       // SAFETY NEXT 178: counted apart, never as their end words
    if (nUnread) parts.push(`${fmt(nUnread)} ${NOT_READ_WORD.toLowerCase()}`);
    return `${fmt(runs.length)} ${ctx.model.pl(runs.length, 'scan', 'scans')} · ${parts.join(', ')}`;
  }

  // the two ticked scans, older first: devices that came and went (by address), and the confirmed or likely matches that are new,
  // no longer found or still open (by device and CVE), only when both scans checked for known vulnerabilities (pen-notes 10:44)
  function compare() {
    if (!slotRead(ctx)) return `<p class="steel">${esc(CHECKING)}</p>`;   // r5: the compare waits for the first read
    if (runs.some((r) => picked.has(r.id) && r.hold === 'checking')) return '<p class="quiet">Reading the two scans…</p>';   // NEXT 201 b: a pick being read again
    const ids = done.filter((r) => picked.has(r.id)).map((r) => r.id).reverse();
    const first = done.length < 2 ? '<p class="quiet">A compare needs two finished scans of this network; the first one becomes the start of this page.</p>' : '';
    if (ids.length !== 2) return `<p class="steel">Tick two finished scans in the list to compare them.</p>${first}`;
    const [a, b] = ids.map(got), [ra, rb] = ids.map((id) => done.find((r) => r.id === id));
    if (!a || !b) return '<p class="quiet">Reading the two scans…</p>';
    const big = (n, words, hl) => `<div class="hi-big"><b>${hl && n > 0 ? `<span class="hl">${fmt(n)}</span>` : fmt(n)}</b><span>${esc(words)}</span></div>`;   // never a highlighted 0
    const devA = new Set(a.state.devices.keys()), devB = new Set(b.state.devices.keys());
    const came = [...devB].filter((d) => !devA.has(d)), went = [...devA].filter((d) => !devB.has(d));
    const head = `<p class="steel">${esc(fmtTime(ra.started))} compared with the later ${esc(fmtTime(rb.started))}.</p>`;
    // demo walk 30 Nov item 1 (pen): a scan whose devices were never listed (totals devices null) has nothing to
    // compare by address, so the device counts are dashes with the reason, never "0 new / 0 gone"
    const noDevs = [[a, ra], [b, rb]].find(([x]) => x.t.devices == null);
    const dashBig = (words) => `<div class="hi-big"><b><span class="muted">—</span></b><span>${esc(words)}</span></div>`;
    const devs = noDevs ? `${dashBig('devices new')}${dashBig('devices gone')}`
      : `${big(came.length, `${ctx.model.pl(came.length, 'device', 'devices')} new`)}${big(went.length, `${ctx.model.pl(went.length, 'device', 'devices')} gone`)}`;
    const devWhy = !noDevs ? '' : a.t.devices == null && b.t.devices == null ? '<p class="quiet">Devices are not compared: neither scan checked for devices.</p>'
      : `<p class="quiet">Devices are not compared: the ${esc((END[noDevs[1].state] || noDevs[1].state).toLowerCase())} scan of ${esc(fmtTime(noDevs[1].started))} did not check for devices.</p>`;
    const unchecked = done.find((r) => { const s = got(r.id); return s && !checked(s); });
    const notCmp = `<p class="quiet">Known vulnerabilities are not compared when one of the two scans did not check for them${unchecked ? `, as with the ${esc((END[unchecked.state] || unchecked.state).toLowerCase())} ${esc(dayOf(unchecked.started, 'short'))} scan` : ''}.</p>`;
    if (!checked(a) || !checked(b)) return `${head}<div class="hi-cmp">${devs}</div>${devWhy}${notCmp}`;
    const key = (row) => `${row.device}|${row.cve}`;
    const va = new Set(a.state.headline.map(key)), vb = new Set(b.state.headline.map(key));
    // "no longer found" only on a device the later scan saw again and checked in full: not left alone as fragile, and not
    // a scan whose check ran only partly; every other match gone from the later scan is said apart, never counted (never "fixed")
    const devOf = (k) => k.slice(0, k.lastIndexOf('|'));
    const seenFull = (d) => full(b) && devB.has(d) && !b.state.devices.get(d)?.fragile;
    const goneRows = [...va].filter((k) => !vb.has(k));
    const fresh = [...vb].filter((k) => !va.has(k)).length, noLonger = goneRows.filter((k) => seenFull(devOf(k))).length;
    const apart = goneRows.length - noLonger, open = [...vb].filter((k) => va.has(k)).length;
    // either scan only partly checked: the match counts are said with "(partly checked)" and nothing is highlighted (pen MUST, 16:52)
    const both = full(a) && full(b), pc = both ? '' : ' (partly checked)';
    return `${head}<div class="hi-cmp">${devs}${big(fresh, `new ${ctx.model.pl(fresh, 'match', 'matches')}${pc}`)}${big(noLonger, `no longer found${pc}`, both)}${big(open, `still open${pc}`)}</div>${devWhy}
      <p class="quiet">A match is one known vulnerability on one device, confirmed or likely. “No longer found” counts only devices the later scan saw again and checked in full; a device left alone as fragile, or seen by a scan that was only partly checked, is said apart (${apart ? `${fmt(apart)} ${ctx.model.pl(apart, 'match', 'matches')} in these two scans, not counted` : 'none in these two scans'}).</p>${notCmp}`;
  }

  function render() {
    if (gone) return;
    const kick = `History · ${esc(name)}${runs.length ? ` · ${fmt(runs.length)} ${ctx.model.pl(runs.length, 'scan', 'scans')} since ${esc(dayOf(runs[runs.length - 1].started, 'long'))}` : ''}`;
    const sub = checking() ? `${esc(cap(words(ctx).first))}. The list below follows once that is read.`
      : !done.length ? 'Every scan of this network is listed here, with a chart across them and a compare of any two.'
      : held && heldFailed ? `${UNCONF.replace(/^The/, 'One')} (its row says ${END_UNCONF}): it may still be running. It joins the chart and the compare once it has ended.`
      : held && !ctx.lan ? 'A scan is stopping. It joins the chart and the compare once the stop is confirmed.'   // NEXT 162 b: LAN has no stopping; its other hold (checking) lasts one read
      : running ? 'A scan is running now. It joins the chart and the compare when it finishes.'
        : `Every scan of ${esc(name)}. Tick two to compare them; each one opens as it was, read only.`;
    const none = ctx.lan || actionsOff(ctx) ? '<p class="steel hi-none">No scan of this network yet.</p>'
      : '<p class="steel hi-none">No scan of this network yet. <a href="#/scan">Scan this network</a> starts the first one.</p>';
    const html = `<div class="page pg-history"><div class="hi-main">
      <div class="hi-head"><p class="hi-kick">${kick}</p><h1>${headline()}</h1><p class="hi-sub">${sub}</p></div>
      <section class="hi-sec"><div class="hi-sec-h"><h2>Across finished scans</h2><span class="hi-key">${LEVELS.map((l) => sevMark(l)).join('')}</span></div>${chart()}
        <p class="quiet">Confirmed and likely matches per scan, by level. Hatched: not every step of the scan finished. A dash: it did not check for known vulnerabilities.</p></section>
      <section class="hi-sec"><div class="hi-sec-h"><h2>Scans</h2><span class="quiet">${esc(tally())}</span></div><div class="hi-table">${runs.length ? table() : none}</div></section>
    </div><aside class="hi-side"><h2>Compare two scans</h2>${compare()}</aside></div>`;
    if (html !== last) { last = html; host.innerHTML = html; }
  }
  const onChange = (e) => {
    const box = e.target.closest('[data-pick]'); if (!box) return;
    byHand = true;                                                                     // NEXT S1: the default ticks stop here
    const run = done.find((r) => r.id === box.dataset.pick); if (run) load(run);      // a scan past the chart's twelve is read when ticked
    if (box.checked) { picked.add(box.dataset.pick); while (picked.size > 2) picked.delete([...picked].find((id) => id !== box.dataset.pick)); } else picked.delete(box.dataset.pick);
    render();
  };
  host.addEventListener('change', onChange);
  // the Stop's lines change after this page is drawn (a stop fails, or is confirmed): read the run list again, then draw
  const box = document.querySelector('.ui-stop');
  let sig = holdSig();
  // SAFETY NEXT 201: when the Stop's signal moves (a stop fails, goes out or clears; the slot's own answer), every run this page
  // read with no marker is read again: a marker can land after this page read that run (a failed stop of the console's run), and
  // an open page never read it again. Until the new read lands the run is unread, so held per run ('checking' / "Not read"),
  // never its end word; a read already on its way when the signal moved is read again too (gen). Holds only show sooner.
  const stopSig = () => `${stopFailed()}|${stopping()}|${failedRun(ctx)}`;   // NEXT 201 edge: a second failed stop (another run) moves it too
  let lastStop = stopSig();
  const reread = () => { if (stopSig() === lastStop) return; lastStop = stopSig(); gen += 1; for (const [id, v] of [...snaps]) if (v && (v === 'failed' || v.mark !== true)) snaps.delete(id); };
  const redo = () => { if (gone || holdSig() === sig) return; sig = holdSig(); reread(); compute(); tick(); for (const r of toLoad()) load(r); render(); };
  const slot = readSlot(ctx, redo);                               // the manager's slot changed: the same re-read
  const obs = box ? new MutationObserver(() => { if (gone || holdSig() === sig) return; slot.again(); redo(); }) : null;
  obs?.observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });
  for (const r of toLoad()) load(r);
  render();
  return { destroy() { gone = true; slot(); obs?.disconnect(); host.removeEventListener('change', onChange); link.remove(); } };
}
