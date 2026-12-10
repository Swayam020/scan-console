// pages/home.js: the Overview, the page the console opens on (Swayam 26 Nov: a home dashboard separate from the scan's signal
// flow; UI-PICKS-26N option A), drawn as design 3's Broadsheet frame (T08, 27 Nov: 1-overview.png, paper): a head line and a
// headline for the scan shown, the score slot (not measured yet, SCORE-FIRST-26N), then three columns: what to fix first, the
// numbers, and every network this console scans (one card each, from that network's latest finished scan, with a link into
// its signal flow). The running scan shows as a strip with a link into its live signal flow.
// Every figure is a feed's own (totals, coverage, run stamps): nothing is computed that the engine did not give, a figure
// a scan did not check is "not checked", a latest finished scan that did not end done says how it ended (T01 N1), and there
// is no "next scan", date or deadline, because scheduled scans and fix tracking are not set up.
import { getJSON } from '../net.js';
import { createFeed } from '../feed.js';
import { AREA_WORDS } from '../catalog.js';
import { said, words, holdOf, holdWords, heldEnd, actionsOff, readSlot, whyNot } from './unconfirmed.js';
import { CHECKING_WHY } from './unconfirmed.js';   // add80d62 SHOULD-1 (the line above is pinned by T08b)
import { UNCONF } from './unconfirmed.js';   // NEXT 217: the one stop word (the line above is pinned)
import { siteWhere } from './where.js';

const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];
const LIVE = ['running', 'starting'];
const LEVELS = ['critical', 'high', 'medium', 'low'];
const LEVEL_WORD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const LIST_MS = 5000;               // SAFETY demo walk A5: how often the site list is read again while a run is live or a Stop is out
const LAN_FOLLOW_MS = 180000;        // review d14f9ce3 SHOULD-2: frame.js LAN_SLOW_FOR_MS, the LAN view's follow after a run ends
const SPARK_RUNS = 6;                 // the trend reads at most this many finished scans per network
// how a run ended, word for word as History says it (pages/history.js END)
const END = { done: 'Finished', partial: 'Partly finished', stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Could not be read' };
const endWord = (st) => (st === 'done' ? '' : (END[st] || 'Could not be read'));
// a run that stopped short of its last check (stopped, partial, interrupted, failed), in the lede's words (review d4d5693c SHOULD-1)
const SHORT_WORD = { stopped: 'Stopped early', partial: 'Partly finished', interrupted: 'Interrupted', failed: 'Failed' };
const SHORT = Object.keys(SHORT_WORD);
const WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve'];
const numWord = (n) => WORDS[n] || String(n);
// 3B (BATCH3B-APPROVED-27N): a run the operator stopped reads as stopped, in the feed's own note (feed.js notes(): its kind 'stopped')
const STOPPED = ['stopped', 'interrupted'];
// the client's five steps (08-stop-overview: Find devices · Open ports · What runs · Known vulnerabilities · Report), each from its engine stages
const STEPS = [['Find devices', ['discover']], ['Open ports', ['ports']], ['What runs on each device', null], ['Known vulnerabilities', ['vulns']], ['Report', ['analyse', 'report']]];
const NAMED = STEPS.flatMap(([, n]) => n || []);   // "What runs" is every other stage of the run
const STEP_WORD = { done: 'done', partial: 'partly done', stopped: 'stopped', failed: 'could not finish', skipped: 'skipped', running: 'running', queued: 'not started', interrupted: 'interrupted', off: 'not part of this scan' };
// NEXT 351 (pen 3 Dec): a stage the site's settings leave out (scanengine/area_words.py CONFIGURED_OFF's keys, the stage's WHOLE
// reason; the same test as configured_off) is not part of this scan: a step's word leaves it out, and a step made of nothing else
// says so, never "skipped" (tests/test_next351_nosiem_words.py ties the list to the Python keys)
const CONFIGURED_OFF = ['site has no SIEM configured', 'fragile mode leave-alone: this site leaves every device judged fragile alone'];
const offStage = (x) => x.state === 'skipped' && CONFIGURED_OFF.includes(x.reason);

export function mount(host, feed, ctx) {
  const { esc, fmt, fmtTime } = ctx.ui;
  // SAFETY T08b (r2): while a Stop is out (not confirmed, or its answer still coming), no run reads stopped / ended / finished and
  // nothing offers a scan; fail closed: every site's newest run, whatever its state, reads the Stop's words (r5; pages/unconfirmed.js)
  const W = () => said(ctx);   // r2: one signal (frame, DOM or slot), the run shown or not
  const newest = (s, r) => Boolean(s && r) && (s.runs || [])[0]?.id === r.id;   // /api/sites: runs newest first (web_ui.py)
  // SAFETY NEXT 162 b MUST-1: on LAN the hold is per run, from the stop flag of the feed this page read for it (holdOf)
  const markOf = (s, r) => { const v = s && r ? snaps.get(keyOf(s.site, r.id)) : null; return v && v !== 'failed' ? v.mark === true : undefined; };
  const kindOf = (s, r) => holdOf(ctx, { newest: newest(s, r), shown: Boolean(ctx.lan && s && r) && s.site === ctx.site && r.id === ctx.runId, mark: markOf(s, r) });
  const held = (s, r) => Boolean(kindOf(s, r));   // r6 (NEXT 164): also before the first slot read answers
  const endOf = (s, r, st) => { const k = kindOf(s, r); return k ? holdWords(ctx, k).end : endWord(st); };
  const anyHeld = () => sites.some((s) => held(s, finished(s)[0]));   // NEXT 162 b: a held card: no "finished" in the heads
  const H = () => Boolean(heldEnd(ctx));
  // ui-1 walk 29 Nov: "finished" in FINISHED means ended any way, so a head reading "from its latest finished scan" above a stopped
  // scan was wrong. The word now follows how the shown latest scans really ended: all done -> "finished"; one other end for all ->
  // that end said after it; mixed ends -> no word (each card says its own end). Under a hold (H, anyHeld) no end word at all.
  const SINCE = { stopped: 'which was stopped', partial: 'which finished partly', interrupted: 'which was interrupted', failed: 'which failed', imported: 'which was imported' };
  const lastEnds = () => [...new Set(sites.map((s) => finished(s)[0]?.state).filter(Boolean))];
  // demo walk 30 Nov item 2 (pen): while a scan runs the page shows that scan, so a finished scan's end word is said as the previous scan's
  const PREV = { stopped: 'was stopped', partial: 'finished partly', interrupted: 'was interrupted', failed: 'failed', imported: 'was imported' };
  const fromHead = () => { if (H() || anyHeld()) return 'from its latest scan.'; const e = lastEnds();
    // review 3ed5f4d6 2-S1: a run going on any site (its card says "Scanning now"), not only the shown one; 2-N1: one network only
    if (feed.state.phase.live || sites.some((x) => liveRun(x))) return e.length === 1 && sites.length === 1 && PREV[e[0]] ? `from its latest scan (the previous scan ${PREV[e[0]]}).` : 'from its latest scan.';
    return e.length === 1 && e[0] === 'done' ? 'from its latest finished scan.' : e.length === 1 && SINCE[e[0]] ? `from its latest scan, ${SINCE[e[0]]}.` : 'from its latest scan.'; };
  const fromEach = () => { const e = lastEnds(); return !H() && !anyHeld() && e.length === 1 && e[0] === 'done' ? 'each from its latest finished scan' : 'each from its latest scan'; };
  const checking = () => !W() && Boolean(words(ctx));   // r7 MUST-1: the slot not read yet (no Stop known): no stopped / ended sentence   // r6: the shown run's end word is held (a Stop out, or the slot not read yet)
  const pl = ctx.model.pl;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./home.css', import.meta.url).href; document.head.appendChild(link);
  const snaps = new Map();            // "site/run" -> { state, t } (the run's feed state and model.totals of it), 'failed', or null while it loads
  let gone = false, planMod = null, last = '';
  // SAFETY demo walk A5: the site list this page reads (/api/sites, newest run first); the frame's boot list until a re-read answers
  let sites = ctx.sites || [];
  const seenLive = new Set();         // "site/run" of every run any list this page read said was live (A5: held under a Stop out)
  // NEXT 195 G04: every Scan button on this page is the top button's copy, its words and its off state, so it is never a live-looking
  // button that does nothing while a run is live (it only clicks #scan-btn, frame.js). No top button: off (fail closed).
  const topBtn = document.getElementById('scan-btn');
  const mirror = () => host.querySelectorAll('[data-scan-now]').forEach((b) => {
    b.disabled = !topBtn || topBtn.disabled;
    const say = (topBtn && topBtn.textContent.trim()) || 'Scan this network';
    if (b.textContent.trim() !== say) b.textContent = say;   // same words: left alone (Home's button is text only; the empty view's, with its icon, is scanmirror.js's)
  });
  const topWatch = topBtn ? new MutationObserver(mirror) : null;
  topWatch?.observe(topBtn, { attributes: true, attributeFilter: ['disabled'], childList: true, characterData: true, subtree: true });

  const finished = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state));
  const liveRun = (s) => (s.runs || []).find((r) => LIVE.includes(r.state)) || null;
  const keyOf = (site, id) => `${site}/${id}`;
  const snapOf = (site, id) => { const v = snaps.get(keyOf(site, id)); return v && v !== 'failed' ? v : null; };
  const runHref = (site, id) => `?site=${encodeURIComponent(site)}&run=${encodeURIComponent(id)}#/dashboard`;
  // the one count (P0): every figure through model.totals of a feed state, as every other page reads them
  const matchesChecked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;
  // how long a run took, from its own stamps ("52 s", "2 min", "1 h"; no-break spaces); '' when a stamp is missing
  const took = ctx.model.tookWords;   // demo walk B13: one formatter, as History and Reports

  // again (A5 review SHOULD-2): read once more, the last value stands meanwhile; r1 SHOULD-1: one again-read per run at a time, and
  // a stop flag read true stays true for this mount (a slower, older answer never frees the run: fail closed)
  const again = new Set();
  async function load(site, run, more = false) {
    const k = keyOf(site, run.id);
    if (snaps.has(k) && !more) return;
    if (more && again.has(k)) return;
    if (more) again.add(k);
    if (!snaps.has(k)) snaps.set(k, null);
    try {
      const f = createFeed({ snapshot: await getJSON(`/api/runs/${encodeURIComponent(site)}/${encodeURIComponent(run.id)}/feed`) });
      snaps.set(k, { state: f.state, t: ctx.model.totals(f.state), kb: f.meta.knowledge_base, scope: Array.isArray(f.meta.scope?.allow) ? f.meta.scope.allow : [], mark: f.meta.stop_unconfirmed === true || snapOf(site, run.id)?.mark === true });   // NEXT 162 b: the run's own LAN stop flag
    } catch { if (!more || !snaps.get(k)) snaps.set(k, 'failed'); }
    if (more) again.delete(k);   // r2 NIT-1: a first read never drops an again-read's guard
    if (!gone) render();
  }

  // the worst level of any device (pen, sweep 2 #30): model.deviceMark, its findings and its confirmed or likely matches, as Live's
  // card, the lights, the drawer and the map count it (fragile devices too); the feed's by_severity counts matches only, so 9 cameras
  // with a Medium finding read "None found". null: no device has a level (or the devices are not a Map: never "None found" then)
  const markLevel = (snap) => {
    const d = snap.state.devices;
    if (!(d instanceof Map)) return undefined;
    const lv = new Set([...d.values()].map((v) => ctx.model.deviceMark(v).level));
    return LEVELS.find((l) => lv.has(l)) || (lv.has('unknown') ? 'unknown' : null);   // review b34060f7 MUST-1: unscored matches: 'unknown'
  };
  // the pen 30 Nov (review 8e19da78 NIT 1): devices were found but none was checked at all (all fragile, no version read, or both);
  // the worst cell and the card's bar both follow it, in Live's words
  const NONE_CHECKED = 'No known vulnerability or finding; no device was fully checked';
  // pen 30 Nov (ui-2's 0-row walk): the one rule is model.noneChecked; a card's snap is a finished run's
  const noneChecked = (snap) => ctx.model.noneChecked(snap.state);
  // the match check did not run: Live's card names the findings' level, Home says it is a floor (review 1c5c2763 SHOULD-2, the pen's
  // words: "At least Medium · matches not checked"); with no finding level it stays "Not checked", never "None found"
  // critical-words SHOULD-2 (pen 29 Nov): the card passes checked = false while a Stop hold is on its newest run (tools may still run)
  // pen 30 Nov (ui-3's render walk): a held card's worst level says the card's own held words (heldWord), never a floor or "Not checked"
  function worst(snap, checked = matchesChecked(snap), heldWord = '') {
    if (heldWord) return `<span class="muted">${esc(heldWord[0].toUpperCase() + heldWord.slice(1))}</span>`;
    const w = markLevel(snap);
    if (w === undefined) return '<span class="muted">Not checked</span>';
    if (w === 'unknown') return checked ? ctx.ui.sevMark('unknown', 'No score') : '<span class="muted">Not checked</span>';   // never "None found"
    if (!checked) return w ? `<span class="hm-least">At least ${ctx.ui.sevMark(w, LEVEL_WORD[w])} <span class="muted">· matches not checked</span></span>` : '<span class="muted">Not checked</span>';
    if (w) return ctx.ui.sevMark(w, LEVEL_WORD[w]);
    // 3b NIT 2 + the pen 30 Nov (review 8e19da78 NIT 1): scoped when a device was not checked; none checked at all: Live's words
    if (noneChecked(snap)) return '<span class="muted">None found; no device was fully checked</span>';
    // NEXT 253 (pen 30 Nov): a fragile device was left alone, never checked: the cell is scoped to the checked devices, and says
    // the fragile ones as Home's fragile line does ("N fragile devices were left alone"), never an unscoped "None found"
    const ds = [...snap.state.devices.values()], left = ds.filter((v) => v.fragile).length;
    const nc = ds.some((v) => ctx.model.deviceStatus(v, snap.state) === 'not-checked');
    return `<span class="hm-clean">${nc || left ? 'None found on the devices checked' : 'None found'}${left ? `; ${fmt(left)} fragile ${ctx.model.pl(left, 'device was', 'devices were')} left alone` : ''}</span>`;
  }
  // critical-reviewer 65ced90f SHOULD-1: a held run (a Stop out on it; its tools may still run) is no point and is not called finished
  function spark(site, runs) {
    const so = sites.find((x) => x.site === site);
    const pts = runs.slice(0, SPARK_RUNS).filter((r) => !held(so, r)).reverse().map((r) => snapOf(site, r.id)).filter((s) => s && matchesChecked(s) && !noneChecked(s)).map((s) => s.t.matches);   // NEXT 257: a scan with no device checked is no point
    if (!pts.length) return '';
    const max = Math.max(1, ...pts), step = pts.length > 1 ? 100 / (pts.length - 1) : 0;
    const xy = pts.map((n, i) => [pts.length > 1 ? 10 + i * step : 60, 26 - (n / max) * 20]);
    const label = pts.length > 1 ? `Matches over the last ${pts.length} finished scans: ${pts.join(', ')}` : `Matches in one scan shown: ${pts[0]}`;
    return `<svg class="hm-spark" viewBox="0 0 120 32" role="img" aria-label="${esc(label)}"><line x1="0" y1="31" x2="120" y2="31"/>${pts.length > 1 ? `<polyline points="${xy.map((p) => p.join(',')).join(' ')}"/>` : ''}${xy.map(([x, y]) => `<circle cx="${x}" cy="${y}" r="3"/>`).join('')}</svg><span class="quiet">${pts.length > 1 ? `${fmt(pts.length)} scans` : '1 scan so far'}</span>`;
  }

  // ----- the head: the score slot, the head line, the headline and the lede (the scan shown on the dashboard) -----
  // SCORE-FIRST-26N: no grade and no score until the engine measures one and explains it (b3 card.md, "The Overview under the menus")
  function stopNote() { return STOPPED.includes(feed.state.run.state) && !feed.state.phase.live ? (feed.state.notes || []).find((x) => x.kind === 'stopped') : null; }
  // 3B: a stopped run's head panel is the run itself: its five steps (loopback, from the stages) or its coverage words (LAN, no stages)
  function thisScan() {
    const s = feed.state, t = ctx.model.totals(s), run = s.run || {};
    const count = { 'Find devices': t.devices == null ? '' : `${fmt(t.devices)} ${pl(t.devices, 'device', 'devices')}`, 'Open ports': t.ports == null ? '' : `${fmt(t.ports)} open ${pl(t.ports, 'port', 'ports')}` };
    const byName = new Map((s.stages || []).map((x) => [x.name, x]));
    let cutInt = false;   // NEXT 205 review N1: the note names 'interrupted' only when a row shows it
    const rows = byName.size ? STEPS.map(([label, names]) => { const all = names ? names.map((n) => byName.get(n)).filter(Boolean) : [...byName.values()].filter((x) => !NAMED.includes(x.name));
      const st = all.filter((x) => !offStage(x)).map((x) => x.state);   // NEXT 351
      const w = !all.length ? '' : !st.length ? 'off' : st.includes('stopped') ? 'stopped' : st.includes('failed') ? 'failed' : st.includes('running') ? 'interrupted' : st.every((x) => x === 'done' || x === 'skipped') ? (st.every((x) => x === 'skipped') ? 'skipped' : 'done') : st.includes('partial') || st.includes('done') ? 'partial' : 'queued';   // review a8d69fe4 SHOULD-1: a combined step that partly ran is never "not started"
      // SAFETY NEXT 205: the panel shows an ended run only, so a stage still 'running' is one a dead engine left (no end written):
      // it reads 'interrupted', marked as a cut-short step, with a stopped step's holds; never "running"
      cutInt = cutInt || w === 'interrupted';
      return w ? `<li class="st-${w === 'interrupted' ? 'stopped' : w === 'off' ? 'skipped' : w}"><span class="dot"></span><b>${label}</b><span>${(w === 'stopped' || w === 'interrupted') && words(ctx) ? words(ctx).step : STEP_WORD[w]}${w === 'done' && count[label] ? ` · ${esc(count[label])}` : ''}</span></li>` : ''; }).join('')
      : Object.entries(s.coverage || {}).filter(([a]) => AREA_WORDS[a] && a !== 'agent').map(([a, c]) => { const ok = ['checked', 'partly checked'].includes(c?.word);
        return `<li class="st-${ok ? 'done' : 'stopped'}"><span class="dot"></span><b>${esc(AREA_WORDS[a])}</b><span>${esc(c?.word || 'not checked in this scan')}</span></li>`; }).join('');
    return `<aside class="hm-score hm-run" aria-label="This scan"><h2>This scan</h2><p class="quiet"><b class="hm-end">${esc(heldEnd(ctx) ?? endWord(run.state))}</b> · ${esc(fmtTime(run.started))}</p>
      <ul class="hm-steps">${rows}</ul>${byName.size && W() ? `<p class="quiet small">${W().step === 'stopping' ? 'The Stop is waiting for its answer: a step marked stopping' : `${UNCONF}: a step marked ${W().step}`} may still be running, and what it would have found is not checked, never none.</p>` : byName.size && !words(ctx) ? `<p class="quiet small">A step marked stopped${cutInt ? ' or interrupted' : ''} was cut short ${run.state === 'interrupted' ? 'when the scan was interrupted' : 'by the Stop'}: what it would have found is not checked, never none.</p>` : ''}<a class="hm-go" href="#/history">Open it in History</a></aside>`;
  }
  function scoreSlot() {
    if (stopNote()) return thisScan();
    return `<aside class="hm-score" aria-label="The score: not measured yet"><div class="hm-score-h"><span>The score</span><span class="nsy">Not measured yet</span></div>
      <div class="hm-score-f"><p>A score for this network will show here, measured from what the scan finds and explained.</p><p class="quiet">It is not built yet, so no grade is shown or guessed.</p></div></aside>`;   // Swayam 29 Nov: the big "?" read as broken
  }
  function kicker() {
    const run = feed.state.run || {};
    const where = `${esc(siteWhere(ctx, feed))}.`;   // Q8: a range said once; "range not read" for an unread scope (pages/where.js)
    if (H() && run.started) return `<p class="hm-kicker">${where} Started ${esc(fmtTime(run.started))}. <b class="hm-end">${esc(heldEnd(ctx))}</b></p>`;   // before live: fail closed (r6: and before the first slot read)
    if (feed.state.phase.live) return `<p class="hm-kicker">${where} Scanning now, started ${esc(fmtTime(run.started))}.</p>`;
    if (run.state === 'idle' || !run.started) return `<p class="hm-kicker">${where}</p>`;
    const t = run.finished ? took(run.started, run.finished) : '';
    return `<p class="hm-kicker">${where} Scanned ${esc(fmtTime(run.started))}${t ? `, in ${esc(t)}` : ''}.${endWord(run.state) ? ` <b class="hm-end">${esc(endWord(run.state))}</b>` : ''}</p>`;
  }
  // the plan's own count (plan.js, the one Fix-first plan); the known-exploited half only when the check for them ran
  const hl = (t) => `<span class="hl">${esc(t)}</span>`;   // card.md: one highlighted phrase per page
  // ui-4's honesty sweep item 11 (pen 29 Nov): "Nothing to fix" never covers the fragile devices, which were never probed;
  // '' when none was left alone (the caller keeps its words)
  const nothingLeft = (soFar) => {
    // NEXT 232: "checked" is Live's count (model.deviceChecked), never every device not left alone: on a run whose matching never
    // ran or is still running, a device with nothing found was not checked
    const devs = [...feed.state.devices.values()], left = devs.filter((v) => v.fragile).length,
      checked = devs.filter((v) => ctx.model.deviceChecked(v, feed.state)).length,
      // pen 30 Nov 3b: probed, but no port had a product or a CPE (model.noVersionRead): Live's "not checked" (unlit), said with its reason
      nover = devs.filter((v) => ctx.model.noVersionRead(v, feed.state) && !ctx.model.deviceChecked(v, feed.state)).length;
    if (!left && !nover) return '';
    const leftWords = [left ? `${fmt(left)} fragile ${pl(left, 'device was', 'devices were')} left alone.` : '',
      // NEXT 251 follow-up (pen 30 Nov): the reason follows a hold (a Stop out or failed, the slot not read) as the map's card does
      nover ? `${fmt(nover)} ${pl(nover, 'device was', 'devices were')} not checked: ${whyNot(ctx, ctx.model.legendNoVersion(ctx.model), feed.state)}.` : ''].filter(Boolean).join(' ');
    // review b846d60c MUST-1: devices were probed but none fully checked (matching did not run; rule checks may have) is Live's
    // "no device was fully checked", in the present while the scan runs or a Stop is out; "No device was checked" only when
    // every device was left alone
    return checked ? `Nothing to fix${soFar ? ' so far' : ''} on the ${fmt(checked)} ${pl(checked, 'device', 'devices')} checked; ${leftWords}`
      : left < devs.length ? `${soFar ? 'No device has been fully checked yet' : 'No device was fully checked'}; ${leftWords}`
        : `${soFar ? 'No device has been checked for problems yet' : 'No device was checked for problems'}; ${leftWords}`;   // NEXT 232 follow-up
  };
  function headline() {
    // NEXT 232 review N3: before the first slot read (checking(), the band says "Checking…") the head holds a finished scan's
    // words as the other heads do (r7 MUST-1): the so-far forms, as while the scan runs
    const live = feed.state.phase.live || checking(), ran = ctx.model.matchingRan(feed.state);
    if (feed.state.run.state === 'idle') return '<h1 class="hm-h">No scan to show yet.</h1>';
    if (W()) return `<h1 class="hm-h">${esc(W().head.slice(0, 9))}${hl(`${W().head.slice(9)}.`)}</h1>`;   // "The scan " + the Stop's words
    if (!planMod) return '<h1 class="hm-h">Reading the plan…</h1>';
    const sn = checking() ? null : stopNote();
    if (sn) { const first = (String(sn.text).match(/^[^.]*\./) || [String(sn.text)])[0], m = /^(\S+ \S+ \S+ )(.*)$/.exec(first);
      return `<h1 class="hm-h">${m ? `${esc(m[1])}${hl(m[2])}` : esc(first)}</h1>`; }
    if (!ran && !feed.state.findings.length) return `<h1 class="hm-h">${live ? 'The scan has not checked for problems yet.' : 'This scan did not check for problems.'}</h1>`;
    // review 067f10ef SHOULD-1 (pen 30 Nov): under a hold the known-exploited figures are not shown (lede, numbers), so neither is this
    const items = planMod.buildPlan(feed, ctx.model), n = items.length, k = ran && !H() ? items.kevFixes : 0, h = ran && !H() ? items.kevHeld : 0, kp = ran && !H() ? items.kevPossible : 0;   // NEXT 325b: plan.js counts; NEXT 641a r4/r5: kp = possible-KEV items a fix clears
    // ui-4's honesty sweep item 11 (pen 29 Nov): "Nothing to fix" never covers the fragile devices, which were never probed
    if (!n && nothingLeft(live)) return `<h1 class="hm-h">${esc(nothingLeft(live))}</h1>`;
    if (!n) return `<h1 class="hm-h">${live ? 'Nothing to fix so far.' : SHORT.includes(feed.state.run.state) ? 'Nothing to fix was found in what was checked.' : 'Nothing to fix was found.'}</h1>`;
    const first = `${numWord(n)} ${pl(n, 'fix', 'fixes')} ${live ? 'so far' : 'from this scan'}.`;
    const second = !k ? '' : k === n ? (n === 1 ? ' It is for a flaw attackers already use.' : ` ${n === 2 ? 'Both' : 'All'} are for flaws attackers already use.`)
      : ` ${numWord(k)} ${k === 1 ? 'is for a flaw' : 'are for flaws'} attackers already use.`;
    // NEXT 641a r4: possible clause when there are KEV items that are not confirmed-tier
    const possible = !kp ? '' : ` ${numWord(kp)} may be for ${kp === 1 ? 'a flaw' : 'flaws'} attackers already use (not confirmed).`;   // NEXT 641a r4/r5: One/Two/N may be, as the is-for clause numbers
    return `<h1 class="hm-h">${hl(first)}${esc(second + planMod.heldWords(n, k, h, numWord) + possible)}</h1>`;
  }
  // what is listed apart is the possible tier, each row with its reason (VULN-ACCURACY-29N: banner only, distro-patched, SSH
  // client-side, disputed; model.totals possibleWhy, the same split the Reports page prints)
  // NEXT 252 (pen 30 Nov): no 'not confirmed' figure or words: banner rows are tier possible (VULN-ACCURACY-29N); the engine's
  // old banner-in-head count left in NEXT 263, which gives the likely count instead (model.totals likely)
  // build 10 item 1 (pen 29 Nov; ui-4 render check 931f4baf item 2): the known-exploited count is of the matches above; possible
  // rows (listed apart, not counted) can be known-exploited too, so a 0 never stands alone: it says how many more, in the KEV
  // warning colour, "check first" (the report's and the Vulns page's words); none: Home as before
  const pkOf = (t) => Number(t.possibleKev) || 0;
  const pkMore = (t) => `${fmt(pkOf(t))} more among the possible matches: check ${pkOf(t) === 1 ? 'it' : 'them'} first`;
  function lede() {
    if (feed.state.run.state === 'idle') return '';
    // build 10 (pen 30 Nov; review f00a0df8 note): under a hold the match, known-exploited and possible figures are dashes in
    // numbers() and the card, so the lede gives none either and says they are not shown, in numbers()'s words (held, not unchecked)
    const t = ctx.model.totals(feed.state), live = feed.state.phase.live, ran = !H() && ctx.model.matchingRan(feed.state) && t.matches != null;
    const nc = H() && !W() ? `not shown while ${CHECKING_WHY}` : live || W() ? 'not checked yet' : 'not checked in this scan';   // review 067f10ef NIT-1: numbers()'s words
    // pen 30 Nov (ui-2's 0-row walk, item 3): the run ended with not one device checked: no match figure, only that and the reason
    const noneC = ran && !live && ctx.model.noneChecked(feed.state), noneSay = noneC ? `No device was fully checked: ${ctx.model.noneCheckedWhy(feed.state)}.` : '';
    const devs = t.devices == null ? `Devices: ${nc}.` : `${fmt(t.devices)} ${pl(t.devices, 'device', 'devices')} found${live || checking() ? ' so far' : ''}.`;   // review 5b3e143b NIT-1
    const vul = noneC ? ` ${noneSay}` : !ran ? ` Known vulnerabilities: ${nc}.`
      : ` ${fmt(t.matches)} confirmed or likely vulnerability ${pl(t.matches, 'match', 'matches')}${t.kev ? `; ${fmt(t.kev)} ${pl(t.kev, 'known-exploited match', 'known-exploited matches')}` : ''}.${t.possible ? ` ${fmt(t.possible)} more ${pl(t.possible, 'is', 'are')} possible, listed apart and not counted${t.possibleWhy ? `: ${t.possibleWhy}` : ''}.${pkOf(t) > (Number(t.possibleKevNamed) || 0) ? ` Of the ${fmt(t.possible)} possible, ${fmt(pkOf(t))} ${pl(pkOf(t), 'is', 'are')} known-exploited: check ${pkOf(t) === 1 ? 'it' : 'those'} first.` : ''}` : ''}`;
    if (W()) return `<p class="hm-lede">${esc(`${t.devices == null ? 'Devices: not checked.' : `${fmt(t.devices)} ${pl(t.devices, 'device', 'devices')} found so far.`} ${W().note}`)}</p>`;
    const none = planMod && ran && !noneC && !live && !planMod.buildPlan(feed, ctx.model).length ? ' That is not a promise the network is safe: the scan cannot see inside devices.' : '';
    const sn = checking() ? null : stopNote();
    if (sn) { const rest = String(sn.text).replace(/^[^.]*\.\s*/, '');   // "The results are partial."
      const found = t.devices == null ? `Devices: ${nc}` : `It found ${fmt(t.devices)} ${pl(t.devices, 'device', 'devices')}${t.ports == null ? '' : ` and ${fmt(t.ports)} open ${pl(t.ports, 'port', 'ports')}`}`;
      return `<p class="hm-lede">${esc(`${rest ? `${rest} ` : ''}${found}${ran ? `.${vul}` : `; ${whyNot(ctx, ctx.model, feed.state)}.`}`)}</p>`; }
    const short = !live && !checking() && SHORT.includes(feed.state.run.state) ? ` ${SHORT_WORD[feed.state.run.state]}, so not everything was checked.` : '';
    return `<p class="hm-lede">${esc(devs + vul + short + none)}</p>`;
  }

  // ----- the columns -----
  // the numbers of the scan shown; a figure the scan did not check is a dash, never 0
  // NEXT 220: the shown scan's columns say "so far" while it runs or while a Stop is out on it (its tools may still run).
  // N3 (pen 30 Nov) replaces 07db4d2c MUST-1: under checking() the words hold as 'so far' (before the first slot read the console
  // does not know whether the run ended or a Stop failed; unknown never reads as final)
  const fromShown = () => (feed.state.phase.live ? 'the running scan, so far' : W() || checking() ? 'the scan shown on the dashboard, so far' : 'the scan shown on the dashboard');
  // pen 29 Nov: under a hold (a Stop out, or the slot not read yet) the shown run's match figures are dashes, never final numbers
  function numbers() {
    const t = ctx.model.totals(feed.state), live = feed.state.phase.live, ran = !H() && ctx.model.matchingRan(feed.state) && t.matches != null;
    // review 5b3e143b SHOULD-1: under a Stop out (W) the tools may still run: 'not checked yet', as the Fix first tail says
    const nc = H() && !W() ? `not shown while ${CHECKING_WHY}` : live || W() ? 'not checked yet' : 'not checked in this scan';   // add80d62 SHOULD-1
    // pen 30 Nov (ui-2's 0-row walk, item 2): the run ended with not one device checked: "—" and the reason, as mid-scan, never 0
    const noneC = ran && !live && ctx.model.noneChecked(feed.state), got = ran && !noneC, ncN = noneC ? `not checked: ${esc(ctx.model.noneCheckedWhy(feed.state))}` : nc;
    const s = sites.find((x) => x.site === ctx.site), runs = s ? finished(s) : [];
    const kevOff = ran && ctx.model.kevNotChecked(feed.meta.knowledge_base, t.kev);   // NEXT 354 M2: the KB has no CISA list: not checked, never 0
    const row = (label, n, sub, trend = '') => `<div class="hm-row"><div><b>${label}</b><small>${sub}</small></div><span class="hm-n${n == null ? ' hm-nc' : ''}">${n == null ? '—' : fmt(n)}</span><span class="hm-trend">${trend}</span></div>`;
    return row('Devices', t.devices, t.devices == null ? nc : t.ports == null ? `open ports: ${nc}` : `${fmt(t.ports)} open ${pl(t.ports, 'port', 'ports')}`)
      + row('Vulnerability matches', got ? t.matches : null, got ? `confirmed or likely · ${fmt(t.unique)} different ${pl(t.unique, 'CVE', 'CVEs')}` : ncN, got && runs.length > 1 ? spark(ctx.site, runs) : '')   // a trend needs two finished scans
      + row('Known-exploited', got && !kevOff ? t.kev : null, !got ? ncN : kevOff ? esc(ctx.model.KEV_MISSING_LOWER) : pkOf(t) ? `on the CISA KEV list, of these matches · <span class="hm-kev">${pkMore(t)}</span>` : 'on the CISA KEV list');   // review f00a0df8 MUST-1: the colour on its own span (.hm-row small is faint)
  }
  function card(s) {
    const runs = finished(s), latest = runs[0] || null, snap = latest ? snapOf(s.site, latest.id) : null;
    const name = esc(s.display_name || s.site);
    if (!latest) return `<section class="hm-card"><div class="hm-card-h"><h3>${name}</h3></div><p class="steel">No finished scan of this network yet.</p></section>`;
    if (!snap) return `<section class="hm-card"><div class="hm-card-h"><h3>${name}</h3></div><p class="steel">${snaps.get(keyOf(s.site, latest.id)) === 'failed' ? 'Its latest scan could not be read.' : 'Reading its latest scan…'}</p></section>`;
    const kevOffC = ctx.model.matchingRan(snap.state) && !ctx.model.noneChecked(snap.state) && ctx.model.kevNotChecked(snap.kb, snap.t.kev);   // NEXT 354 M2
    const t = snap.t, by = t.byLevel || {}, ok = !held(s, latest) && matchesChecked(snap), run = snap.state.run || {};
    const cnt = ok && !noneChecked(snap);   // pen 30 Nov (ui-2's 0-row walk, item 4): none checked: the two counts are "—"; the worst cell keeps its words
    const num = (n) => (n == null ? '<b class="hm-nc">—</b>' : `<b>${fmt(n)}</b>`);
    const levels = ok ? LEVELS.filter((l) => Number(by[l]) > 0).map((l) => `${fmt(by[l])} ${l}`).join(' · ') : '';
    // pen 30 Nov (review 6ec40c33 NIT-1): the counts and the bar's label name the matches with no score too ("1 high · 2 no score")
    const levelsAll = [levels, ok && Number(by.unknown) > 0 ? `${fmt(by.unknown)} no score` : ''].filter(Boolean).join(' · ');
    // F1 (pen 30 Nov, N3 ruling a): under a hold (a Stop out, or the slot not read yet) the card's unshown figures are "not checked
    // yet", never the finished "not checked in this scan": unknown never reads as final; follow-up (pen 30 Nov): before the first
    // slot read ('checking') the card says the head's words (numbers(), lede)
    const kind = kindOf(s, latest);
    const nc = kind === 'checking' ? `not shown while ${CHECKING_WHY}` : kind ? 'not checked yet' : 'not checked in this scan';
    // pen 30 Nov (render walk, checking-1366-home.png): the card's narrow cells (worst level, "confirmed or likely") take the short
    // held form; the bar's title keeps the full words
    const short = kind === 'checking' ? 'not shown yet: still checking' : nc;
    const bar = !ok ? `<span class="hm-bar nc" title="${esc(nc[0].toUpperCase() + nc.slice(1))}"></span>`
      : levels ? `<span class="hm-bar" role="img" aria-label="${esc(levelsAll)}">${LEVELS.filter((l) => Number(by[l]) > 0).map((l) => `<i class="${l}" style="flex-grow:${Number(by[l])}"></i>`).join('')}</span>` : markLevel(snap) === null ? (noneChecked(snap) ? `<span class="hm-bar nc" title="${esc(NONE_CHECKED)}"></span>` : '<span class="hm-bar clean" title="None found"><i></i></span>')   // NIT 1: never a green bar
        : Number(by.unknown) > 0 || markLevel(snap) === 'unknown' ? '<span class="hm-bar nm" title="Matches with no score"></span>'   // review 0c1074d8 SHOULD-1
        : '<span class="hm-bar nm" title="No vulnerability matches"></span>';   // review 1c5c2763 SHOULD-1: a finding has a level, so never "None found" here
    // B9 item 6 (Swayam 29 Nov 22:40, "When a scan starts"; pen option c): while this network has a run going (its strip, stripOf),
    // the card leads with the new run and keeps the last finished scan's figures dimmed under their own heading, never beside live
    // words as if current; a Stop out says the Stop's word (the strip's), never "Scanning now"; no run going: today's card
    // review 245bb919 MUST-1: under a Stop the re-read lists the run being stopped as stopped, so it can be `latest` itself: the
    // "before this one" block is only for an earlier run (prior); SHOULD-3: "finished" only for a run that ended done (ui-1's walk)
    const going = stripOf(s), prior = Boolean(going) && going.run.id !== latest.id;
    const now = going ? `<p class="hm-now">${esc(going.stop || 'Scanning now: figures when this scan finishes')}</p>${prior ? `<div class="hm-prev"><p class="hm-prev-h">${latest.state === 'done' ? 'Last finished scan' : 'Last scan'} (before this one)</p>` : ''}` : '';
    return `<section class="hm-card${prior ? ' hm-going' : ''}" data-site="${esc(s.site)}">${now}<div class="hm-card-h"><h3>${name}</h3>${bar}<span class="hm-devs">${num(t.devices)} ${pl(t.devices, 'device', 'devices')}</span></div>
      <div class="hm-nums">
        <div>${worst(snap, ok, kind ? short : '')}<small>worst level</small></div>
        <div>${cnt ? num(t.matches) : '<b class="hm-nc">—</b>'}<small>confirmed or likely${levelsAll ? `<br>${esc(levelsAll)}` : ok ? '' : `<br>${esc(short)}`}</small></div>
        <div>${cnt && !kevOffC ? `<b class="${Number(t.kev) > 0 ? 'hm-kev' : ''}">${fmt(t.kev)}</b>` : '<b class="hm-nc">—</b>'}<small>${kevOffC ? esc(ctx.model.KEV_MISSING_LOWER) : 'known-exploited (CISA KEV)'}${cnt && !kevOffC && pkOf(t) ? `<br><span class="hm-kev">${pkMore(t)}</span>` : ''}</small></div>
      </div>
      <div class="hm-card-f"><span class="quiet">${snap.scope.length ? `${esc(snap.scope.join(' · '))} · ` : ''}${prior ? 'Scan of' : `${held(s, latest) || run.state !== 'done' ? 'Latest scan' : 'Latest finished scan'}`} ${esc(fmtTime(run.started))}${endOf(s, latest, run.state) ? ` · <b class="hm-end">${esc(endOf(s, latest, run.state))}</b>` : ''}</span>
        <span class="hm-trend">${runs.length > 1 ? spark(s.site, runs) : ''}</span><a class="hm-go" href="${runHref(s.site, latest.id)}">Open its dashboard</a></div>${prior ? '</div>' : ''}</section>`;
  }
  // SAFETY demo walk A5: the run a site's strip is about: its listed live run, or, while a Stop is out (stopping, or not confirmed),
  // its newest run if a list this page read said it was live (the re-read lists a stopped run as stopped while its tools may live
  // on: it keeps its strip, in the Stop's words, until the Stop is settled; "Checking…" while its state is not known yet: before
  // the first slot read, or on LAN before its own feed's flag is read); null: no strip
  const stripOf = (s) => {
    const r = liveRun(s), top = (s.runs || [])[0], run = r || (top && seenLive.has(keyOf(s.site, top.id)) ? top : null);
    // review d14f9ce3 SHOULD-1: 'checking' too, but only for a run no longer listed live (r1 MUST-1: on LAN a listed live run is
    // 'checking' for its whole run, its feed is never read here: it keeps its live words)
    const k = run ? kindOf(s, run) : null, stop = k === 'stopping' || k === 'failed' || (k === 'checking' && !r);
    return run && (r || stop) ? { run, stop: stop ? holdWords(ctx, k).end : '' } : null;
  };
  // review d14f9ce3 SHOULD-1 (SAFETY): no strip, but the site's newest run is held (a Stop out or not confirmed, after a reload too;
  // before the first slot read; on LAN before its own flag is read): "Running now" says the hold's word, never "Nothing"
  const nowHeld = (s) => { const k = s ? kindOf(s, (s.runs || [])[0]) : null; return k ? holdWords(ctx, k).end : ''; };
  function liveStrip() {
    return sites.map((s) => { const x = stripOf(s); if (!x) return ''; const r = x.run;
      const shown = !x.stop && ctx.site === s.site && ctx.runId === r.id && feed.state.phase.live;
      const line = x.stop || (shown ? [feed.state.phase.text, feed.state.step].filter(Boolean).join(' · ') : 'Running now');
      return `<section class="hm-live"><span class="live-dot"></span><div class="hm-grow"><b>Scanning ${esc(s.display_name || s.site)}</b><p class="quiet">${esc(line)}</p></div>${shown && feed.state.progressKnown !== false ? `<div class="hm-gate"><i style="width:${Math.round(Math.max(0, Math.min(1, feed.state.progress)) * 100)}%"></i></div>` : ''}<a class="btn small" href="${runHref(s.site, r.id)}">Watch it live</a></section>`; }).join('');
  }
  // the first three steps of the one plan (plan.js): a rank number, never a tick box (no fix is tracked here)
  function attention() {
    if (!planMod) return '<p class="quiet">Reading…</p>';
    // NEXT 232 review N3: a Stop out or failed, or the slot not read yet, holds a finished scan's words, as the head does
    const soFar = Boolean(W()) || feed.state.phase.live || checking();
    if (!ctx.model.matchingRan(feed.state) && !feed.state.findings.length) return `<p class="steel">${soFar ? 'The scan has not checked for problems yet.' : 'This scan did not check for problems.'}</p>`;
    const all = planMod.buildPlan(feed, ctx.model), items = all.slice(0, 3);
    if (!items.length && nothingLeft(soFar)) return `<p class="steel">${esc(nothingLeft(soFar))}</p>`;   // item 11
    // NEXT 238: a scan that ended short says the head's own words, never "in this scan" as if all of it ran
    if (!items.length) return `<p class="steel">${soFar ? 'Nothing to fix so far.' : SHORT.includes(feed.state.run.state) ? 'Nothing to fix was found in what was checked.' : 'Nothing to fix in this scan.'}</p>`;   // review 07db4d2c NIT-2; NEXT 225: live too, as the head
    return `<ol class="hm-att">${items.map((x, i) => `<li><span class="hm-rank">${i + 1}</span><div><b>${esc(x.title || x.text)}</b><div class="hm-tags">${ctx.ui.sevMark(x.level, x.zero ? ctx.model.ZERO_WORD : LEVEL_WORD[x.level] || 'No score')}${x.kev && !H() ? ctx.ui.kevTag(x.kevWord) : ''}${x.sure ? '' : '<span class="conf">not confirmed</span>'}</div></div><span class="hm-reach">${fmt(x.devs.size)} ${pl(x.devs.size, 'device', 'devices')}</span></li>`).join('')}</ol>
      ${ctx.model.matchingRan(feed.state) || feed.state.phase.live ? `<p class="hm-all"><b>All ${fmt(all.length)} ${pl(all.length, 'fix', 'fixes')}</b> <span class="quiet">ranked on the whole plan</span></p>`
        : `<p class="hm-all"><b>All ${fmt(all.length)} ${pl(all.length, 'fix', 'fixes')}</b> reach ${fmt(new Set(all.flatMap((x) => [...x.devs.keys()])).size)} of ${fmt(ctx.model.totals(feed.state).devices)} ${pl(ctx.model.totals(feed.state).devices, 'device', 'devices')}. <span class="quiet">Only findings are ranked: known vulnerabilities ${H() && !W() ? `are not shown while ${CHECKING_WHY}` : soFar ? 'are not checked yet' : 'were not checked in this scan'}.</span></p>`}`;   // review 067f10ef SHOULD-2
  }
  function scans() {
    const s = sites.find((x) => x.site === ctx.site), runs = s ? finished(s) : [], lastRun = runs[0], snap = lastRun ? snapOf(s.site, lastRun.id) : null, live = s ? stripOf(s) : null;
    const sr = snap ? snap.state.run || {} : {}, t = snap && sr.finished ? took(sr.started, sr.finished) : '';
    const mine = held(s, lastRun);   // T08b r5: the site's newest run, whatever its state, while a Stop is out
    // ui-3 29 Nov (review ed0344c2 NIT 2): "finished" only for a run that ended done; a stopped/partial run's end word follows its time
    const st = snap ? sr.state : lastRun?.state, notDone = st !== 'done';   // review 72304cf6 NIT 1: fails closed, as the card
    return `<dl class="hm-dl"><dt>${mine || notDone ? 'Last scan' : 'Last finished'}</dt><dd>${snap ? `${esc(fmtTime(sr.started))}${t && !mine ? ` · took ${esc(t)}` : ''}${endOf(s, lastRun, sr.state) ? ` · <b class="hm-end">${esc(endOf(s, lastRun, sr.state))}</b>` : ''}` : lastRun ? 'Reading…' : 'None yet'}</dd>
      <dt>Running now</dt><dd>${live ? `${live.stop ? `<b class="hm-end">${esc(live.stop)}</b> · started` : 'Started'} ${esc(fmtTime(live.run.started))}` : nowHeld(s) ? `<b class="hm-end">${esc(nowHeld(s))}</b>` : 'Nothing'}</dd>
      <dt>Next</dt><dd class="steel">Not scheduled: scheduled scans are not set up yet</dd></dl>`;
  }
  function render() {
    if (gone) return;
    const site = sites.find((x) => x.site === ctx.site), many = sites.length > 1;
    const html = `<div class="page pg-home">
      <div class="page-head"><div><h1>Home</h1><p>Every network this console scans, ${fromHead()}</p></div>${ctx.lan || actionsOff(ctx) ? '' : '<button class="btn primary es-go" type="button" data-scan-now>Scan this network</button>'}</div>
      <div class="hm-top"><div class="hm-head">${kicker()}${headline()}${lede()}</div>${scoreSlot()}</div>
      ${liveStrip()}
      <div class="hm-cols">
        <section class="hm-col hm-fix"><h2>Fix first</h2><p class="quiet hm-from">${esc(site?.display_name || ctx.site)} · ${fromShown()}</p>${attention()}<a class="btn small" href="#/fix">The whole plan</a></section>
        <section class="hm-col hm-numbers"><h2>The numbers</h2><p class="quiet hm-from">${fromShown()}</p>${numbers()}</section>
        <section class="hm-col hm-net"><h2>${many ? 'The networks' : 'The network'}</h2><p class="quiet hm-from">${fromEach()}</p><div class="hm-cards">${sites.map(card).join('')}
        ${ctx.lan ? '' : '<section class="panel hm-card hm-more"><b>Another network</b><p class="quiet">Plug this machine into another network and scan it: it gets its own card here.</p></section>'}</div>
          <div class="hm-scans"><h3>Scans</h3>${scans()}</div></section></div></div>`;
    if (html !== last) { last = html; host.innerHTML = html; }
    mirror();
  }

  // SAFETY demo walk A5 (was "until a reload": Stop, then Overview read "Running now · Watch it live" under "The scan was stopped"):
  // the list is read again at mount while a listed run reads live, every LIST_MS while one does or a Stop is out, and at once on
  // the Stop's line (stopChanged), a slot change and the feed's done / reset. One read at a time; a call that comes while one is
  // out reads again when it lands. A read that fails or is not a list keeps the last list (never "Nothing" running on a guess).
  // review d14f9ce3 SHOULD-2 (LAN): a run seen live that a list now says ended is read again on every list read for LAN_FOLLOW_MS
  // (frame.js LAN_SLOW_FOR_MS): its stop flag (the marker) can land after the list says stopped; one read would fix its flag at false
  let listBusy = false, listAgain = false, listTimer = 0;
  const endedAt = new Map();   // "site/run" -> when a list first said a run seen live had ended
  const following = () => ctx.lan && [...endedAt.values()].some((t) => Date.now() - t < LAN_FOLLOW_MS);
  const seen = () => { for (const s of sites) for (const r of s.runs || []) if (LIVE.includes(r.state)) seenLive.add(keyOf(s.site, r.id)); };
  async function reread() {
    if (gone) return;
    if (listBusy) { listAgain = true; return; }
    listBusy = true; clearTimeout(listTimer); listTimer = 0;
    try {
      const body = await getJSON('/api/sites'), list = Array.isArray(body) ? body : body?.sites;
      if (!gone && Array.isArray(list)) {
        sites = list; seen();
        for (const s of sites) for (const r of finished(s).slice(0, SPARK_RUNS)) {
          const k = keyOf(s.site, r.id);
          if (seenLive.has(k) && !endedAt.has(k)) endedAt.set(k, Date.now());
          load(s.site, r, ctx.lan && endedAt.has(k) && Date.now() - endedAt.get(k) < LAN_FOLLOW_MS);
        }
        last = ''; render();
      }
    } catch { /* the last list stands */ }
    listBusy = false;
    if (gone) return;
    if (listAgain) { listAgain = false; reread(); return; }
    if (sites.some((s) => liveRun(s)) || said(ctx) || following()) listTimer = setTimeout(reread, LIST_MS);
  }
  seen();
  for (const s of sites) for (const r of finished(s).slice(0, SPARK_RUNS)) load(s.site, r);
  import('./plan.js').then((m) => { planMod = m; render(); }).catch((e) => console.warn('plan.js', e));
  const offs = ['reset', 'tick', 'done', 'finding', 'vuln'].map((ev) => feed.on(ev, render)).concat(['reset', 'done'].map((ev) => feed.on(ev, reread)));
  render();
  if (sites.some((s) => liveRun(s)) || said(ctx)) reread();
  const unslot = readSlot(ctx, () => { last = ''; render(); reread(); });   // T08b r2 MUST-1: a stop out on a run this view does not show
  return { destroy() { unslot(); gone = true; clearTimeout(listTimer); topWatch?.disconnect(); offs.forEach((o) => o()); link.remove(); }, stopChanged() { last = ''; render(); unslot.again(); reread(); } };   // T08b: the frame calls it when the Stop's line changes
}
