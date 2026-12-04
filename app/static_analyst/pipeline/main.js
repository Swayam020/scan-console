// analyst/pipeline/main.js: Analyst portal, Option 2 "Stage pipeline" (BRIEF-options.md), with the approved controls
// (CONTROLS-DESIGN.md, 24 Nov 2026).
// Structure is the organising idea. The run's stages sit on one left-to-right line (scan stages, then the steps after
// the scan), alternating above and below a centre band. The centre band is the device inventory (width = devices found);
// each stage taps it with a band whose width = the devices or services the engine says that stage took in (its counts).
// Select a stage (default: the running one) and the detail below shows its control block, guard audit lines, log,
// failure reason, counts, files, limits and tools.
// Data: only `feed` (+ ctx.model helpers). The scanner reports no live request rates yet, so the rate panels say so
// (the rate helpers below are off). Every control is "Later": nothing here acts on a run.
// Served at /static/ui/analyst/pipeline/main.js on the loopback console only; the LAN console never mounts it.
const CEILINGS = {};
const canDerive = () => false;
const deriveRates = () => null;
const presetByValues = () => null;
const rateKeyFor = () => null;

const AFTER = new Set(['vulns', 'analyse', 'analyst', 'report']);            // grouping only: "after the scan" steps
import { said, words, heldEnd, readSlot } from '/static/ui/pages/unconfirmed.js';
const ENDED = ['done', 'failed', 'skipped', 'stopped'];
const WORD = { queued: 'Queued', running: 'Running', done: 'Done', failed: 'Failed', skipped: 'Skipped', stopped: 'Stopped' };
const RUN_WORD = { idle: 'Waiting to start', running: 'Running', done: 'Done', partial: 'Finished, partly', stopped: 'Stopped' };
// A stage or run state as it may sit in an attribute (class, data-s): a known word, else 'unknown'. Never the raw value (XSS audit F4).
const STATE_KEYS = new Set([...Object.keys(WORD), ...Object.keys(RUN_WORD)]);
const stKey = (st) => (typeof st === 'string' && STATE_KEYS.has(st) ? st : 'unknown');
const MAXLOG = 500;                     // log lines kept in the DOM (the rest are counted, not drawn)
const PAINT_MS = 250;                   // at most ~4 repaints a second on ticks
// count key that says how much a stage took in, and its unit (engine counts as written; missing = no band)
const BAND = { ports: ['hosts', 'devices'], versions: ['probed', 'devices'], smb: ['hosts', 'devices'], web: ['candidates', 'web services'],
  tls: ['targets', 'TLS services'], ssh: ['targets', 'SSH hosts'], vulns: ['services', 'services'], analyse: ['devices', 'devices'] };
// which later stages read a stage's output (UI assumption for the stop-stage confirm; the scanner side should confirm it)
const READS = { discover: ['ports', 'versions', 'smb', 'web', 'tls', 'ssh', 'wazuh', 'vulns', 'analyse'], ports: ['versions', 'smb', 'web', 'tls', 'ssh', 'vulns', 'analyse'],
  versions: ['web', 'vulns', 'analyse'], smb: ['analyse'], web: ['analyse'], tls: ['analyse'], ssh: ['analyse'], wazuh: ['analyse'], vulns: ['analyse', 'report'],
  analyse: ['report'], analyst: ['report'] };
const STEP = { web_rps: 10, port_rate: 50, web_concurrency: 1, tls_parallel: 1 };

const num = (n) => Number(n).toLocaleString('en-IN');
const pad2 = (n) => String(n).padStart(2, '0');
const clock = (t) => { t = Math.max(0, t || 0); return `${Math.floor(t / 60)}:${pad2(Math.floor(t % 60))}`; };
const clockD = (t) => { t = Math.max(0, t || 0); const s = t % 60; return `${Math.floor(t / 60)}:${pad2(Math.floor(s))}.${Math.floor((s * 10) % 10)}`; };
const dur = (d) => (d == null ? '' : d < 10 ? `${d.toFixed(1)} s` : d < 90 ? `${Math.round(d)} s` : `${Math.floor(d / 60)} min ${Math.round(d % 60)} s`);
const plural = (n, one, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`;
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const raw = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
const minN = (...xs) => { const v = xs.filter((x) => x != null); return v.length ? Math.min(...v) : null; };
const setH = (el, h) => { if (el._h === h) return false; el.innerHTML = h; el._h = h; return true; };   // skip the write when the HTML is unchanged (keeps focus)
// b3 card 32: "Later" + "not on a live scan yet", no bare Soon and no plan id (the controls wait on the scanner work, ANALYST-CTL-1)
const SOON = '<span class="ap-soon" title="Later: the scanner cannot do this on a live scan yet.">Later</span>';
const SOON_FULL = '<span class="ap-soon full">Later</span><span class="ap-dim">not on a live scan yet</span>';
const fmtRate = (r) => (r >= 100 ? num(Math.round(r)) : r >= 10 ? num(Math.round(r)) : (Math.round(r * 10) / 10).toString());

export function mount(host, feed, ctx) {
  const M = ctx.model, esc = M.esc;
  // SAFETY T08b (r2): while a Stop is out (not confirmed, or its answer still coming; pages/unconfirmed.js said(), which holds the
  // frame's DOM test for a view mounted without ctx.stopFailed), this run never reads stopped / ended / finished
  const W = () => said(ctx), unc = () => Boolean(W());
  // r6 (NEXT 164): the run's end words are held until the first slot read answers too (Checking…; pages/unconfirmed.js heldEnd)
  const HE = () => heldEnd(ctx), held = () => Boolean(HE());
  // r7 MUST-1: a stage's words (its stopped word, the engine's text, "ended at") follow words(): the Stop's, or the checking set
  const WD = () => words(ctx);
  const eng = (r) => (WD() && r ? `What the engine wrote: ${r}` : r);   // SHOULD-3: the engine's own text, labelled, never a UI "stopped"
  const runWord = (st) => (held() && st !== 'running' && st !== 'idle' ? HE() : RUN_WORD[st] || st);
  const stWord = (st) => (WD() && st === 'stopped' ? WD().step.charAt(0).toUpperCase() + WD().step.slice(1) : WORD[st] || st);
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./style.css', import.meta.url).href; document.head.appendChild(link);
  const offs = [];
  const timers = new Set();
  const meta = feed.meta;
  // NEXT 466(a): the counts no reader prints (scanengine/run.py COUNTS_NOT_SHOWN), as the server's list in the feed
  // (meta.counts_not_shown): this file never names a key itself, so there is one source. The Counts panel skips them.
  const hiddenCounts = new Set(meta.counts_not_shown || []);
  const limits = meta.run.limits || {};
  const ratesOn = canDerive(feed);
  const canAct = Boolean(meta.sample);          // controls act on a replay of a sample recording only; elsewhere they are "Later"

  // ---------- DOM ----------
  host.innerHTML = '';
  const root = document.createElement('div');
  root.className = 'a-pipeline';
  root.innerHTML = `
    <header class="ap-run" data-testid="run-header">
      <div class="ap-run-a"><span class="ap-pill ap-runstate"></span><b class="ap-where"></b><span class="ap-clock mono" title="Run clock of this recording"></span><span class="ap-stopscan"></span></div>
      <div class="ap-now" data-testid="current-command"></div>
      <div class="ap-probs" data-testid="failures"></div>
      <div class="ap-scanconfirm" hidden></div>
      <div class="ap-next" hidden data-testid="next-up"></div>
      <div class="ap-load" data-testid="load"></div>
      <div class="ap-meta"></div>
    </header>
    <div class="ap-note" hidden></div>
    <section class="ap-flow" aria-label="Stage pipeline">
      <div class="ap-flow-h"><h2>Stages</h2><span class="ap-flow-sub"></span></div>
      <div class="ap-wrap"><svg class="ap-svg" aria-hidden="true"></svg><div class="ap-nodes" role="toolbar" aria-label="Stages: select one to see its commands and log"></div></div>
      <div class="ap-legend"></div>
    </section>
    <section class="ap-detail" data-testid="stage-detail">
      <div class="ap-d-main">
        <div class="ap-d-head"></div>
        <div class="ap-d-sec ap-ctlsec" data-testid="control"></div>
        <div class="ap-d-sec ap-cmdsec"><div class="ap-sec-h"><h3>Commands the guard approved</h3><span class="ap-cmdn"></span></div><ol class="ap-cmds" data-testid="audit"></ol></div>
        <div class="ap-d-sec ap-logsec">
          <div class="ap-sec-h"><h3>Log</h3><span class="ap-logn"></span>
            <div class="ap-seg" role="group" aria-label="Which lines">${['all', 'tool', 'engine', 'analyst'].map((x) => `<button type="button" data-stream="${x}" aria-pressed="${x === 'all'}">${{ all: 'All', tool: 'Tool output', engine: 'Engine', analyst: 'Analyst' }[x]}</button>`).join('')}</div>
            <button type="button" class="ap-jump" hidden>Paused · jump to newest</button></div>
          <div class="ap-log mono" role="log" aria-live="off" tabindex="0" data-testid="log"></div>
        </div>
      </div>
      <aside class="ap-d-side"></aside>
    </section>`;
  host.appendChild(root);
  const $ = (s) => root.querySelector(s);
  const E = { state: $('.ap-runstate'), where: $('.ap-where'), clock: $('.ap-clock'), stopscan: $('.ap-stopscan'), now: $('.ap-now'), probs: $('.ap-probs'),
    scanconfirm: $('.ap-scanconfirm'), next: $('.ap-next'), load: $('.ap-load'), meta: $('.ap-meta'),
    note: $('.ap-note'), sub: $('.ap-flow-sub'), wrap: $('.ap-wrap'), svg: $('.ap-svg'), nodes: $('.ap-nodes'), legend: $('.ap-legend'),
    head: $('.ap-d-head'), ctl: $('.ap-ctlsec'), cmds: $('.ap-cmds'), cmdn: $('.ap-cmdn'), log: $('.ap-log'), logn: $('.ap-logn'), jump: $('.ap-jump'), side: $('.ap-d-side'),
    seg: $('.ap-seg') };

  const ihd = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');       // header boxes: skip a write when the HTML is unchanged (keeps focus)
  for (const k of ['stopscan', 'scanconfirm', 'now', 'probs', 'load', 'meta', 'next']) Object.defineProperty(E[k], 'innerHTML', { configurable: true, get() { return ihd.get.call(this); }, set(h) { if (this._h === h) return; this._h = h; ihd.set.call(this, h); } });

  // ---------- ui state + analyst actions (on this view of the replay) ----------
  const ui = { pinned: null, stream: 'all', follow: true, confirm: null, pending: {}, hold: false, pickOpen: false, pick: new Set(), leave: null };
  const newActs = () => ({ scan: null, stage: new Map(), cmd: new Map(), restarts: new Map(), changes: [], lines: [], records: [],
    skip: new Map(), held: [], released: new Map(), dropped: new Map(), narrowed: new Map(), exclude: [] });   // before-it-runs controls (design addition)
  let acts = newActs();
  let S = feed.state;                         // the feed's state, replaced on every reset
  let V = null;                               // the view: S with the analyst's actions folded in (built on every paint)
  const linesMemo = new Map();                // linesOf per paint
  let logIdx = null;                          // { cursor, by: Map(stage|'run' -> lines[]) }
  let drawnLog = { key: null, n: 0 };         // what the log box shows now
  const nodeEls = new Map();
  let geo = null;

  // ---------- the view ----------
  const cutFor = (stage) => (acts.skip.has(stage) ? -1 : minN(acts.scan?.t, acts.stage.get(stage)));
  const keyOf = (a) => `${a.stage}|${a.t}|${a.tool}`;
  function stageV(s) {
    const sk = acts.skip.get(s.name);
    if (sk != null) {                          // skipped by the analyst while it was still queued
      if (s.started_t != null || ENDED.includes(s.state)) return { ...s, state: 'skipped', reason: `skipped by analyst at ${clock(sk)}`, started_t: null, finished_t: s.started_t ?? s.finished_t, counts: {}, files: [], byAnalyst: true };
      if (acts.scan) return { ...s, state: 'stopped', reason: 'run stopped before this stage', counts: {}, files: [], byAnalyst: true };
      return { ...s, skipPending: sk };
    }
    const own = acts.stage.get(s.name) ?? null, scan = acts.scan?.t ?? null;
    const cut = minN(own, scan); if (cut == null) return s;
    if (s.finished_t != null && s.finished_t <= cut && ENDED.includes(s.state)) return s;      // it had ended before the stop
    const files = S.files.filter((f) => f.stage === s.name && f.t <= cut).map((f) => f.name);
    if (s.started_t != null && s.started_t <= cut) {
      const byStage = own != null && own <= (scan ?? Infinity);
      return { ...s, state: 'stopped', reason: byStage ? `stopped by analyst at ${clock(own)}` : `scan stopped by analyst at ${clock(scan)}`, finished_t: cut, counts: {}, files, byAnalyst: true };
    }
    if (scan != null) return { ...s, state: 'stopped', reason: 'run stopped before this stage', started_t: null, finished_t: null, counts: {}, files: [], byAnalyst: true };
    return s;
  }
  function buildView() {
    S = feed.state;
    const scanT = acts.scan?.t ?? null;
    const stages = S.stages.map(stageV);
    const audit = [...S.audit.filter((a) => { const c = cutFor(a.stage); return c == null || a.t <= c; }), ...acts.records].sort((a, b) => a.t - b.t);
    const run = scanT != null ? { ...S.run, state: 'stopped', finished: null, stopT: scanT } : S.run;
    const files = S.files.filter((f) => { const c = cutFor(f.stage); return c == null || f.t <= c; });
    const lan = scanT != null ? feed.devices().filter((v) => v.service === 'lan' && v.found_t <= scanT).length : (S.counts.lan_devices || 0);
    V = { stages, audit, run, files, lan, clock: scanT != null ? Math.min(S.clock, scanT) : S.clock };
    V.noGuard = !S.audit.length && !['running', 'idle'].includes(S.run.state);      // the RUN ended with no guard line: the recording lacks the log (review 2: a live run with none yet is only 'not yet')
    V.noGuardYet = !S.audit.length && S.run.state === 'running' && S.stages.some((x) => ENDED.includes(x.state));   // live, a stage ended, still no guard line: say so plainly, keep hold on
    V.rates = ratesOn && !V.noGuard ? computeRates() : null;
    linesMemo.clear();
  }
  const valueAt = (key, t) => { let v = Number(limits[key]?.value); for (const c of acts.changes) if (c.key === key && c.t <= t) v = c.to; return v; };
  function commandsOf(name) {                  // the stage's guard lines (not the analyst's), with their end times
    const s = V.stages.find((x) => x.name === name);
    const list = V.audit.filter((a) => a.stage === name && !a.analyst);
    return list.map((a, j) => {
      if (isHeld(a) || acts.dropped.has(keyOf(a))) return null;
      let end = j + 1 < list.length ? list[j + 1].t : (s?.finished_t ?? null);
      const stop = acts.cmd.get(keyOf(a)); if (stop != null) end = end == null ? stop : Math.min(end, stop);
      if (end == null && s && s.state !== 'running') end = s.finished_t ?? V.clock;
      return { key: keyOf(a), stage: name, tool: a.tool, t: a.t, end, targets: targetCount(a), restarts: acts.restarts.get(keyOf(a)) || [], line: a };
    }).filter(Boolean);
  }
  // ---- targets of a guard line: IPs named in its args + inventory devices inside an elided range "a … b" (never fragile)
  const IPRE = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
  const ipNum = (ip) => ip.split('.').reduce((x, y) => x * 256 + Number(y), 0);
  const tgCache = new Map();
  function targetsOf(a) {
    const k = keyOf(a); if (tgCache.has(k)) return tgCache.get(k);
    const named = new Set(); let file = null;
    const args = a.args || [];
    args.forEach((arg, i) => {
      const str = String(arg);
      for (const m of str.matchAll(/(\d{1,3}(?:\.\d{1,3}){3})\s*…\s*(\d{1,3}(?:\.\d{1,3}){3})/g)) {
        const lo = ipNum(m[1]), hi = ipNum(m[2]);
        for (const v of feed.devices()) if (v.service === 'lan' && !v.fragile && v.found_t <= a.t && ipNum(v.ip) >= lo && ipNum(v.ip) <= hi) named.add(v.ip);
      }
      for (const m of str.matchAll(IPRE)) named.add(m[1]);
      if (['-l', '--file', '-iL'].includes(String(args[i - 1] || ''))) file = str;
    });
    named.delete(meta.run.scanner_ip);               // the scanner's own address is not a target
    const out = { ips: [...named].sort((x, y) => ipNum(x) - ipNum(y)), file };
    tgCache.set(k, out); return out;
  }
  const isHeld = (a) => acts.held.includes(keyOf(a));
  // a leave-out applies to every command launched after it (a held command launches when it is released)
  const launchT = (a) => (isHeld(a) ? Infinity : acts.released?.get(keyOf(a)) ?? a.t);
  const excludedFor = (a) => { const lt = launchT(a); const ips = acts.exclude.filter((e) => e.t <= lt).map((e) => e.ip); return targetsOf(a).ips.filter((ip) => ips.includes(ip)); };
  function targetCount(a) {
    if (!isNum(a.targets)) return a.targets;
    const removed = acts.narrowed.get(keyOf(a))?.ips.length || 0;
    return Math.max(0, a.targets - removed - excludedFor(a).filter((ip) => !(acts.narrowed.get(keyOf(a))?.ips || []).includes(ip)).length);
  }
  function computeRates() { return deriveRates(V.stages.flatMap((s) => commandsOf(s.name)), limits, valueAt, V.clock); }
  const liveCmd = (name) => { const s = V.stages.find((x) => x.name === name); if (!s || s.state !== 'running') return null; const c = commandsOf(name).slice(-1)[0]; return c && (c.end == null || c.end > V.clock) ? c : null; };

  // ---------- derived facts ----------
  const idxOf = (name) => S.stages.findIndex((s) => s.name === name);
  const stg = (name) => V.stages[idxOf(name)];
  const runLive = () => V.run.state === 'running' || V.run.state === 'idle';
  const ranFor = (s) => (s.started_t == null ? null : Math.max(0, (s.finished_t ?? V.clock) - s.started_t));
  const auditOf = (name) => V.audit.filter((a) => a.stage === name);
  const isWarning = (l) => l.stream === 'engine' && /^scan: warning/.test(l.text);
  const toolKeys = (s) => Object.keys(meta.run.tools || {}).filter((k) => String(s.tool || '').includes(k));
  const limitApplies = (lim, s) => String(lim.applies_to || '').split(',').map((p) => p.trim().split(/\s+/)[0]).filter(Boolean).some((t) => String(s.tool || '').includes(t));
  const running = () => V.stages.filter((s) => s.state === 'running').sort((a, b) => (b.started_t ?? 0) - (a.started_t ?? 0));
  function focusName() {                       // what the detail shows: pinned, else running, else the best guess
    if (ui.pinned === 'run' || (ui.pinned && idxOf(ui.pinned) >= 0)) return ui.pinned;
    const r = running(); if (r.length) return r[0].name;
    const ended = V.stages.filter((s) => ENDED.includes(s.state) && s.finished_t != null).sort((a, b) => a.finished_t - b.finished_t);
    if (runLive()) return ended.length ? ended[ended.length - 1].name : V.stages[0]?.name || 'run';
    return (V.stages.find((s) => s.state === 'failed' || s.state === 'stopped') || ended[ended.length - 1] || V.stages[V.stages.length - 1])?.name || 'run';
  }
  // engine lines carry no stage: a line belongs to the stage it names ("web  failed  ...") or to the stage that was
  // running when it was written (recorded timings); the rest are run-wide lines (shown under "Run")
  function stageOfLine(l) {
    if (l.stage) return l.stage;
    const m = /^([a-z]+)\s+(done|failed|skipped|stopped)\b/.exec(l.text);
    if (m && idxOf(m[1]) >= 0) return m[1];
    const at = S.stages.filter((s) => s.started_t != null && s.started_t <= l.t && (s.finished_t == null || l.t <= s.finished_t));
    return at.length ? at[at.length - 1].name : 'run';
  }
  function ingest() {
    if (!logIdx) logIdx = { cursor: 0, by: new Map() };
    let n = 0;
    for (; logIdx.cursor < S.logs.length; logIdx.cursor++) {
      const l = S.logs[logIdx.cursor], k = stageOfLine(l);
      if (!logIdx.by.has(k)) logIdx.by.set(k, []);
      logIdx.by.get(k).push(l); n++;
    }
    return n;
  }
  function linesOf(k) {                        // the bucket's lines up to its cut, plus the analyst's lines (once per paint)
    if (!linesMemo.has(k)) linesMemo.set(k, linesOf1(k));
    return linesMemo.get(k);
  }
  function linesOf1(k) {
    let base = logIdx?.by.get(k) || [];
    const cut = k === 'run' ? acts.scan?.t ?? null : cutFor(k);
    if (cut != null) base = base.filter((l) => l.t <= cut);
    const hide = hiderFor(k); if (hide) base = base.filter((l) => !hide(l));
    const seen = new Set();             // under "Run": every analyst line of the run (the action trail), once each
    const extra = k === 'run' ? acts.lines.filter((l) => { const id = `${l.t}|${l.text}`; if (seen.has(id)) return false; seen.add(id); return true; }) : acts.lines.filter((l) => l.stage === k);
    return extra.length ? [...base, ...extra].sort((a, b) => a.t - b.t) : base;
  }

  const reMemo = new Map();
  const ipRe = (ips) => { const id = ips.join('|'); if (!reMemo.has(id)) reMemo.set(id, new RegExp(`(?:^|[^0-9.])(?:${ips.map((i) => i.replace(/\./g, '\\.')).join('|')})(?![0-9])`)); return reMemo.get(id); };
  function windowEnd(a) {                      // a recorded command's log window: up to the stage's next command or its end
    const nx = S.audit.find((x) => x.stage === a.stage && x.t > a.t);
    return nx ? nx.t : (S.stages[idxOf(a.stage)]?.finished_t ?? Infinity);
  }
  function hiderFor(k) {                       // lines the analyst's before-it-runs actions take out of the view
    const tests = [];
    const mine = S.audit.filter((a) => a.stage === k);
    const held = mine.filter(isHeld); if (held.length) { const t0 = Math.min(...held.map((a) => a.t)); tests.push((l) => l.t >= t0); }
    for (const a of mine) {
      const k2 = keyOf(a), end = windowEnd(a);
      if (acts.dropped.has(k2)) tests.push((l) => l.t >= a.t && l.t < end);
      const nr = acts.narrowed.get(k2); if (nr?.ips.length) { const re = ipRe(nr.ips); tests.push((l) => l.t >= a.t && l.t < end && re.test(l.text)); }
    }
    if (acts.exclude.length) { const t0 = Math.min(...acts.exclude.map((e) => e.t)); tests.push((l) => { if (l.t < t0) return false; const ips = acts.exclude.filter((e) => e.t <= l.t).map((e) => e.ip); return ips.length > 0 && ipRe(ips).test(l.text); }); }
    return tests.length ? (l) => tests.some((f) => f(l)) : null;
  }

  function summary(s, short) {                  // short words for the node: the engine's counts, or live activity
    const c = s.counts || {}, h = (k) => isNum(c[k]);
    const out = [];
    switch (s.name) {
      case 'discover': if (h('live')) out.push(short ? `${num(c.live)}/${num(c.targets)} answered` : `${num(c.live)} of ${num(c.targets)} answered`); break;
      case 'ports': if (h('open_ports')) out.push(short ? `${num(c.open_ports)} ports · ${num(c.with_open ?? c.hosts)} hosts` : `${num(c.open_ports)} open ports on ${num(c.with_open ?? c.hosts)}`); break;
      case 'versions': if (h('probed')) out.push(short ? `${num(c.probed)} probed` : `${num(c.probed)} devices probed`); break;
      case 'smb': if (h('hosts')) out.push(short ? `${num(c.fingerprinted ?? c.hosts)}/${num(c.hosts)} read` : `${num(c.fingerprinted ?? c.hosts)} of ${num(c.hosts)} read`); if (h('fragile_skipped') && c.fragile_skipped) out.push(short ? `${num(c.fragile_skipped)} fragile` : `${num(c.fragile_skipped)} fragile left alone`); break;
      case 'web': if (h('candidates')) out.push(short ? `${num(c.confirmed)}/${num(c.candidates)} confirmed` : `${num(c.confirmed)} of ${num(c.candidates)} confirmed`); if (h('findings') && !short) out.push(plural(c.findings, 'finding')); break;
      case 'tls': case 'ssh': if (h('targets')) out.push(short ? `${num(c.checked)}/${num(c.targets)} checked` : `${num(c.checked)} of ${num(c.targets)} checked`); if (h('with_failures')) out.push(`${num(c.with_failures)} weak`); if (h('failed') && c.failed) out.push(`${num(c.failed)} failed`); break;
      case 'wazuh': if (h('agents')) out.push(short ? `${num(c.agents_active)}/${num(c.agents)} agents up` : `${num(c.agents_active)} of ${num(c.agents)} agents active`); if (h('alerts_from_scan') && !short) out.push(plural(c.alerts_from_scan, 'alert')); break;
      case 'vulns': {                          // item 4 #28: the engine counts `matches` (vulns.py STAGE_TOTALS); `rows` is the older name
        const m = h('matches') ? c.matches : h('rows') ? c.rows : null;
        if (m != null) out.push(short ? `${plural(m, 'match', 'matches')}${h('devices') ? ` · ${num(c.devices)} dev.` : ''}` : `${plural(m, 'match', 'matches')}${h('devices') ? ` on ${plural(c.devices, 'device')}` : ''}`);
        if (h('kev') && c.kev && !short) out.push(`${num(c.kev)} KEV`); break;
      }
      case 'analyse': if (h('findings')) out.push(plural(c.findings, 'finding')); if (h('rule_errors') && c.rule_errors) out.push(plural(c.rule_errors, 'rule error')); break;
      default: break;
    }
    if (!out.length) for (const [k, v] of Object.entries(c)) if (isNum(v) && out.length < 2) out.push(`${k.replace(/_/g, ' ')} ${num(v)}`);
    if (!out.length && s.state === 'running' && s.name === 'discover' && S.sweep.total) out.push(short ? `${num(S.sweep.probed)}/${num(S.sweep.total)} asked` : `${num(S.sweep.probed)} of ${num(S.sweep.total)} asked · ${plural(V.lan, 'device')}`);
    return out.join(' · ');
  }
  function band(s) {
    if (s.name === 'discover') {
      if (s.state === 'queued') return null;
      const n = isNum(s.counts?.live) ? s.counts.live : V.lan;
      return n ? { n, unit: s.state === 'running' ? 'found so far' : 'devices found', out: true } : null;
    }
    const b = BAND[s.name]; if (!b) return null;
    const v = s.counts?.[b[0]];
    return isNum(v) && v > 0 ? { n: v, unit: b[1] } : null;
  }
  // rate words: "50 req/s · limit 50" while live, "2,410 requests" when ended (sample data only)
  function rateOf(o) { return Object.entries(o).map(([u, n]) => `${fmtRate(n)} ${u}`).join(' + '); }
  const engineTotal = (s) => { const k = Object.keys(s.counts || {}).find((x) => /total_requests$/.test(x) && isNum(s.counts[x])); return k ? { n: s.counts[k], part: k.replace(/_?total_requests$/, '').replace(/_/g, ' ').replace(/\bpass ([a-z])\b/, (m, x) => `pass ${x.toUpperCase()}`) } : null; };   // the engine's own count and which part it covers (pass_a_total_requests = pass A only)   // the engine's own request count, where the stage wrote one
  function stageRate(s, short) {
    if (!V.rates) return '';
    const r = V.rates.stage.get(s.name);
    if (!r) return s.state === 'queued' || s.started_t == null ? '' : 'no guard calls';
    if (s.state === 'running' && Object.keys(r.rate).length) {
      const us = Object.keys(r.rate);
      return short ? us.map((u) => `${fmtRate(r.rate[u])}/${fmtRate(r.cap[u])} ${u}`).join(' + ') : us.length === 1 ? `${rateOf(r.rate)} · limit ${fmtRate(r.cap[us[0]])}` : `${rateOf(r.rate)} · limit ${rateOf(r.cap)}`;
    }
    if (s.state === 'running' && r.uncappedLive.length) return short ? 'rate not modelled' : `${r.uncappedLive[0]}: rate not modelled`;
    const et = engineTotal(s);
    if (et != null && s.state !== 'running') return short ? `${num(et.n)} requests${et.part ? ` (${et.part})` : ''}` : `${num(et.n)} requests · engine count${et.part ? `, ${et.part} only` : ''}`;
    return r.total ? (short ? `~${num(r.total)} requests` : `${num(r.total)} requests · modelled`) : (s.state === 'running' ? 'counting' : '0 requests');
  }

  // ---------- small marks (one per state, always with the word) ----------
  function mark(st, x, y, r = 6) {
    switch (st) {
      case 'done': return `<circle cx="${x}" cy="${y}" r="${r}" style="fill:var(--ok)"/><path d="M${x - r * 0.45},${y + 0.2}l${r * 0.32},${r * 0.32}l${r * 0.58},${-r * 0.62}" style="stroke:var(--bg)" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/>`;
      case 'running': return `<circle cx="${x}" cy="${y}" r="${r - 0.8}" fill="none" style="stroke:var(--signal)" stroke-width="1.6"/><circle class="ap-live" cx="${x}" cy="${y}" r="${r * 0.42}" style="fill:var(--signal)"/>`;
      case 'failed': return `<path d="M${x},${y - r - 0.6}L${x + r + 0.6},${y}L${x},${y + r + 0.6}L${x - r - 0.6},${y}Z" style="fill:var(--bad)"/><path d="M${x - r * 0.33},${y - r * 0.33}l${r * 0.66},${r * 0.66}m0,${-r * 0.66}l${-r * 0.66},${r * 0.66}" style="stroke:var(--bg)" stroke-width="1.5" stroke-linecap="round"/>`;
      case 'stopped': return `<rect x="${x - r + 0.8}" y="${y - r + 0.8}" width="${2 * r - 1.6}" height="${2 * r - 1.6}" rx="2" style="fill:var(--warn)"/>`;
      case 'skipped': return `<circle cx="${x}" cy="${y}" r="${r - 0.8}" fill="none" style="stroke:var(--idle)" stroke-width="1.4" stroke-dasharray="2.2 1.8"/><path d="M${x - r * 0.45},${y + r * 0.45}L${x + r * 0.45},${y - r * 0.45}" style="stroke:var(--idle)" stroke-width="1.4" stroke-linecap="round"/>`;
      default: return `<circle cx="${x}" cy="${y}" r="${r - 1}" fill="none" style="stroke:var(--faint)" stroke-width="1.2" opacity=".75"/>`;
    }
  }
  const markHTML = (st, size = 14) => `<svg class="ap-mk" width="${size}" height="${size}" viewBox="0 0 14 14" aria-hidden="true">${mark(st, 7, 7, 5.6)}</svg>`;
  const pill = (st, word = stWord(st)) => `<span class="ap-pill" data-s="${stKey(st)}">${markHTML(st === 'idle' ? 'queued' : st === 'partial' ? 'failed' : st, 13)}${esc(word)}</span>`;

  // ---------- layout ----------
  function layout() {
    const W = Math.max(280, Math.round(E.wrap.getBoundingClientRect().width));
    const n = S.stages.length, pad = 12, gap = 12;
    const avail = W - pad * 2;
    let nodeW = Math.min(232, Math.floor((2 * avail - gap * (n - 1)) / (n + 1)));
    const vertical = nodeW < 120 || n < 2;
    root.dataset.w = W >= 1060 ? 'wide' : W >= 760 ? 'mid' : 'narrow';
    // short nodes: the tool text may wrap to 2 lines (15), and so may the counts and the calls line (30: Swayam 29 Nov, alignment
    // pass: a card's words were cut off with '…' on a 1920 screen)
    const short = !vertical && nodeW < 168;                     // review 7c5f8fd5 #1: the down layout keeps its +15, its cards are full width
    const NH = (ratesOn ? 126 : 106) + (short ? 45 : vertical ? 15 : 0);
    root.classList.toggle('ap-short', short);
    const g = { W, vertical, pad, nodes: [], short: nodeW < 168 };
    if (!vertical) {
      const top = 30, reach = 40;                    // room for the group captions, branch length
      const ty = top + NH + reach + 16;              // trunk centre
      const H = ty + 16 + reach + NH + 6;
      const p = (avail - nodeW) / (n - 1);
      S.stages.forEach((s, i) => {
        const cx = pad + nodeW / 2 + i * p, up = i % 2 === 0;
        g.nodes.push({ name: s.name, i, cx, x: cx - nodeW / 2, y: up ? top : ty + 16 + reach, w: nodeW, h: NH, up });
      });
      Object.assign(g, { H, ty, top, NH, reach, nodeW, p, x0: pad + 6, x1: W - pad - 6 });
    } else {
      const gapV = 10, tx = 26, top = 78;
      nodeW = W - 56 - 4; g.short = false;
      S.stages.forEach((s, i) => g.nodes.push({ name: s.name, i, cx: 56 + nodeW / 2, x: 56, y: top + i * (NH + gapV), w: nodeW, h: NH, cy: top + i * (NH + gapV) + NH / 2 }));
      Object.assign(g, { H: top + n * (NH + gapV) + 40, tx, top, NH, nodeW, y0: top - 32, y1: top + n * (NH + gapV) + 14 });
    }
    return g;
  }

  // ---------- render: the pipeline ----------
  function renderFlow() {
    if (!geo || Math.abs(geo.W - E.wrap.getBoundingClientRect().width) > 1 || geo.n !== S.stages.length) { geo = layout(); geo.n = S.stages.length; }
    const g = geo, W = g.W, H = g.H, ST = V.stages;
    E.wrap.style.height = `${H}px`;
    E.svg.setAttribute('viewBox', `0 0 ${W} ${H}`); E.svg.setAttribute('width', W); E.svg.setAttribute('height', H);
    const trunkN = V.lan;
    const bands = ST.map(band);
    const maxN = Math.max(trunkN, ...bands.map((b) => b?.n || 0), 1);
    const k = Math.min(1.2, 26 / maxN);
    const th = Math.max(4, trunkN * k);
    const sel = focusName();
    let svg = `<defs><linearGradient id="ap-grad" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="${g.vertical ? 0 : W}" y2="${g.vertical ? H : 0}"><stop offset="0" style="stop-color:var(--blue)"/><stop offset="1" style="stop-color:var(--signal)"/></linearGradient>
      <pattern id="ap-hatch" patternUnits="userSpaceOnUse" width="5" height="5" patternTransform="rotate(45)"><rect width="1.4" height="5" style="fill:var(--warn)" opacity=".55"/></pattern></defs>`;
    const segState = (s) => (['done', 'failed', 'running'].includes(s.state) ? 'lit' : s.state === 'stopped' ? 'stopped' : s.state === 'skipped' ? 'skipped' : 'queued');
    const endSt = V.run.state === 'done' ? 'done' : V.run.state === 'partial' ? 'partial' : V.run.state === 'stopped' ? 'stopped' : 'open';
    const endWord = runLive() ? 'Not reached yet' : V.run.stopT != null ? `Stopped by analyst · ${clock(V.run.stopT)}` : `${runWord(V.run.state)}${V.run.finished && !held() ? ` · ${fmtClockTime(V.run.finished)}` : ''}`;
    if (!g.vertical) {
      const { ty, nodes } = g;
      const firstAfter = ST.findIndex((s) => AFTER.has(s.name));
      const split = firstAfter > 0 ? (nodes[firstAfter - 1].cx + nodes[firstAfter].cx) / 2 : null;
      const nScan = firstAfter > 0 ? firstAfter : ST.length, nAfter = ST.length - nScan;
      svg += `<path class="ap-brk" d="M${g.pad},20V14H${(split ?? W - g.pad) - 8}V20"/><text class="ap-cap" x="${g.pad + 8}" y="11">Scan stages<tspan class="ap-cap-d"> · ${nScan}</tspan></text>`;
      if (split != null && nAfter) svg += `<path class="ap-brk" d="M${split + 8},20V14H${W - g.pad}V20"/><text class="ap-cap" x="${split + 16}" y="11">After the scan<tspan class="ap-cap-d"> · ${nAfter}</tspan></text><path class="ap-split" d="M${split},${ty - th / 2 - 10}V${ty + th / 2 + 10}"/>`;
      ST.forEach((s, i) => {
        const a = i === 0 ? g.x0 : (nodes[i - 1].cx + nodes[i].cx) / 2, b = i === ST.length - 1 ? g.x1 : (nodes[i].cx + nodes[i + 1].cx) / 2;
        svg += `<rect class="ap-seg-${segState(s)}" x="${a}" y="${ty - th / 2}" width="${Math.max(0, b - a - 1)}" height="${th}" rx="${Math.min(3, th / 2)}"/>`;
      });
      svg += `<circle class="ap-capc" cx="${g.x0}" cy="${ty}" r="${th / 2 + 5}"/><circle class="ap-capc end ${endSt}" cx="${g.x1}" cy="${ty}" r="${th / 2 + 5}"/>`;
      svg += `<text class="ap-endl" x="${g.x1 + 4}" y="${ty - th / 2 - 26}" text-anchor="end">End<tspan class="ap-endw ${endSt}" x="${g.x1 + 4}" dy="14" text-anchor="end">${esc(endWord)}</tspan></text>`;
      nodes.forEach((nd, i) => {
        const s = ST[i], b = bands[i], up = nd.up;
        const yN = up ? nd.y + nd.h : nd.y, yT = up ? ty - th / 2 : ty + th / 2;
        if (b) {
          const w = Math.max(2, b.n * k), x = nd.cx - w / 2, f = Math.min(7, Math.abs(yT - yN) / 3), dir = up ? 1 : -1;
          svg += `<path class="ap-br ${stKey(s.state)}" d="M${x},${yN}V${yT - dir * f}Q${x},${yT} ${x - f},${yT}H${x + w + f}Q${x + w},${yT} ${x + w},${yT - dir * f}V${yN}Z"><title>${esc(`${s.name}: ${num(b.n)} ${b.unit}`)}</title></path>`;
          svg += `<text class="ap-brl" x="${nd.cx + w / 2 + 6}" y="${(yN + yT) / 2 + 4}"><tspan class="n">${num(b.n)}</tspan> ${esc(b.unit)}</text>`;
        } else {
          svg += `<path class="ap-br0 ${stKey(s.state)}" d="M${nd.cx},${yN}V${yT}"/>`;
          if (s.state === 'running') svg += `<text class="ap-brl live" x="${nd.cx + 6}" y="${(yN + yT) / 2 + 4}">working</text>`;
        }
        if (s.name === sel) svg += `<path class="ap-selbr" d="M${nd.cx},${yN}V${yT}"/>`;
      });
    } else {
      const { tx, nodes } = g;
      svg += `<text class="ap-cap" x="${tx - 12}" y="14">${plural(trunkN, 'device')} found<tspan class="ap-cap-d"> · centre line = inventory</tspan></text>`;
      ST.forEach((s, i) => {
        const a = i === 0 ? g.y0 : (nodes[i - 1].cy + nodes[i].cy) / 2, b = i === ST.length - 1 ? g.y1 : (nodes[i].cy + nodes[i + 1].cy) / 2;
        svg += `<rect class="ap-seg-${segState(s)}" x="${tx - th / 2}" y="${a}" width="${th}" height="${Math.max(0, b - a - 1)}" rx="${Math.min(3, th / 2)}"/>`;
        const bd = bands[i], w = bd ? Math.max(2, bd.n * k) : 0;
        if (bd) svg += `<rect class="ap-br ${stKey(s.state)}" x="${tx + th / 2}" y="${nodes[i].cy - w / 2}" width="${56 - tx - th / 2}" height="${w}"/>`;
        else svg += `<path class="ap-br0 ${stKey(s.state)}" d="M${tx + th / 2},${nodes[i].cy}H56"/>`;
      });
      svg += `<circle class="ap-capc" cx="${tx}" cy="${g.y0}" r="${th / 2 + 4}"/>`;
      svg += `<circle class="ap-capc end ${endSt}" cx="${tx}" cy="${g.y1}" r="${th / 2 + 4}"/><text class="ap-endl" x="${tx + 16}" y="${g.y1 + 5}">End · <tspan class="ap-endw ${endSt}">${esc(endWord)}</tspan></text>`;
    }
    E.svg.innerHTML = svg;
    renderNodes(sel);
  }
  function fmtClockTime(iso) { try { return new Date(iso).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'Asia/Kolkata' }) + ' IST'; } catch { return ''; } }

  function renderNodes(sel) {
    const g = geo, ST = V.stages;
    const durs = ST.map(ranFor), maxD = Math.max(1, ...durs.filter((d) => d != null));
    const seen = new Set();
    let runBtn = nodeEls.get('run');
    if (!runBtn) { runBtn = document.createElement('button'); runBtn.type = 'button'; runBtn.className = 'ap-runbtn'; runBtn.dataset.stage = 'run'; E.nodes.appendChild(runBtn); nodeEls.set('run', runBtn); }
    seen.add('run');
    const gaps = (meta.run.pre_run_gaps || []).length;
    runBtn.innerHTML = `<b>Run</b><span>${gaps ? `setup · <em>${plural(gaps, 'gap')}</em>` : 'setup, scope'}</span>`;
    runBtn.title = 'The run itself: scope, gaps found before it started, limits, tools and the engine lines that belong to no stage';
    if (!g.vertical) Object.assign(runBtn.style, { left: `${g.pad - 2}px`, top: `${g.ty + 16}px`, width: `${Math.max(70, g.nodes[1] ? g.nodes[1].x - g.pad - 10 : 90)}px` });
    else Object.assign(runBtn.style, { left: '54px', top: '24px', width: 'auto' });
    runBtn.classList.toggle('sel', sel === 'run');
    runBtn.setAttribute('aria-pressed', String(sel === 'run'));

    g.nodes.forEach((nd, i) => {
      const s = ST[i]; seen.add(s.name);
      let el = nodeEls.get(s.name);
      if (!el) { el = document.createElement('button'); el.type = 'button'; el.className = 'ap-node'; el.dataset.stage = s.name; E.nodes.appendChild(el); nodeEls.set(s.name, el); }
      el.style.left = `${nd.x}px`; el.style.top = `${nd.y}px`; el.style.width = `${nd.w}px`; el.style.height = `${nd.h}px`;
      el.dataset.s = s.state; el.classList.toggle('sel', s.name === sel); el.setAttribute('aria-pressed', String(s.name === sel));
      el.dataset.an = String(Boolean(s.byAnalyst || s.skipPending != null));
      const d = durs[i], calls = auditOf(s.name).filter((a) => !a.analyst).length, lines = linesOf(s.name).length;
      const problem = (['failed', 'skipped', 'stopped'].includes(s.state) && (s.state === 'stopped' ? eng(s.reason) : s.reason)) || (s.skipPending != null ? `will be skipped (analyst, ${clock(s.skipPending)})` : '');
      const sumLong = summary(s, false), sum = g.short ? summary(s, true) : sumLong;
      el.title = `${s.plain}. ${s.does}${sumLong ? `\n${sumLong}` : ''}`;
      const act = [calls ? plural(calls, 'call') : '', lines ? plural(lines, 'line') : ''].filter(Boolean).join(' · ') || (V.noGuard && s.state !== 'queued' ? 'Guard log not in this recording' : '');
      // item 4 #28: a skipped stage never ran, so it shows no time ('0.0 s' for one, 'at 0:00' for another before), as the strip below
      const time = s.state === 'skipped' ? '' : s.state === 'running' ? dur(d ?? 0) : d != null ? dur(d) : s.state === 'queued' ? '' : (s.finished_t != null ? `at ${clock(s.finished_t)}` : '');
      const rate = stageRate(s, g.short);
      el.innerHTML = `<span class="ap-n-top"><span class="ap-n-i mono">${pad2(i + 1)}</span><b class="ap-n-name">${esc(s.name)}</b><span class="ap-n-st">${markHTML(s.state, 13)}</span></span>
        <span class="ap-n-tool mono" title="${esc(s.tool || '')}">${esc(g.short ? String(s.tool || '').replace(/\s*\([^)]*\)\s*$/, '') : s.tool || '')}</span>
        ${problem ? `<span class="ap-n-why" title="${esc(problem)}" data-s="${s.skipPending != null ? 'skipped' : stKey(s.state)}">${esc(problem)}</span>` : `<span class="ap-n-sum">${esc(sum || (s.state === 'queued' ? 'Not started' : s.state === 'running' ? 'Working' : (g.short ? 'No counts' : 'No counts recorded')))}</span>`}
        ${problem ? '' : `<span class="ap-n-act">${esc(act || (s.state === 'queued' ? '' : 'No commands or lines'))}</span>`}
        ${V.rates ? `<span class="ap-n-rate${s.state === 'running' ? ' live' : ''}" title="Sample data: ${/requests/.test(rate) && !/engine/.test(rate) && s.state !== 'running' ? 'modelled from the sample recording (~ means modelled)' : 'derived from the sample recording; the engine count is used where the stage wrote one'}">${esc(rate)}</span>` : ''}
        <span class="ap-n-bar"><span class="ap-trk"><i style="width:${d != null ? Math.max(2, (d / maxD) * 100) : 0}%"></i></span><em><b>${esc(stWord(s.state))}</b>${time ? ` · ${esc(time)}` : ''}</em></span>`;
      el.setAttribute('aria-label', `Stage ${i + 1}, ${s.name}: ${stWord(s.state)}${problem ? `, ${problem}` : ''}`);
    });
    for (const [k, el] of nodeEls) if (!seen.has(k)) { el.remove(); nodeEls.delete(k); }
  }

  // ---------- render: run header (state, stop scan, executing now, problems, load) ----------
  function renderHead() {
    const st = V.run.state, run = running(), total = V.stages.length;
    E.state.dataset.s = st;
    E.state.innerHTML = `${markHTML(st === 'idle' ? 'queued' : st === 'partial' ? 'failed' : st, 13)}${esc(runWord(st))}`;
    if (st === 'running') {
      E.where.textContent = run.length > 1 ? `${run.length} stages running: ${run.map((s) => s.name).reverse().join(', ')}` : run.length ? `Stage ${idxOf(run[0].name) + 1} of ${total} · ${run[0].name}` : `Between stages · ${V.stages.filter((s) => ENDED.includes(s.state)).length} of ${total} ended`;
    } else if (st === 'idle') E.where.textContent = `${total} stages queued`;
    else E.where.textContent = `${V.stages.filter((s) => s.state === 'done').length} of ${total} stages done`;
    E.clock.textContent = clock(V.clock);
    // P2b: on a real run the one Stop is the top bar's (scan/uistop.js, the real stop); this header's button acts on a sample
    // replay only, so a live run never shows a Stop that would only mark the picture stopped
    E.stopscan.innerHTML = st === 'running' ? (canAct ? `<button type="button" class="ap-btn stop" data-ask="scan" aria-expanded="${ui.confirm?.kind === 'scan'}">${markHTML('stopped', 11)}Stop scan</button>` : '<span class="ap-dim">Stop scan is on the top bar</span>') : '';
    // the stop-scan confirm says what it will do before it does it
    if (ui.confirm?.kind === 'scan' && st === 'running') {
      const lc = run.map((s) => liveCmd(s.name)).filter(Boolean);
      const notStarted = V.stages.filter((s) => s.state === 'queued').length;
      E.scanconfirm.hidden = false;
      E.scanconfirm.innerHTML = `<div class="ap-confirm" role="alertdialog" aria-label="Stop the scan"><p><b>Stop the scan now, at ${clock(V.clock)}?</b> ${lc.length ? `The running command${lc.length > 1 ? 's' : ''} (${lc.map((c) => `<span class="mono">${esc(c.tool)}</span>`).join(', ')}) stop${lc.length > 1 ? '' : 's'}. ` : ''}${run.length ? `${run.map((s) => `<span class="mono">${esc(s.name)}</span>`).join(', ')} and ` : ''}${plural(notStarted, 'stage')} not started yet are marked stopped; no report is built. The guard record and the log get an analyst line.</p>
        <p class="ap-replay-l">Stop scan stops the whole scan.</p>
        <div class="ap-cbtns"><button type="button" class="ap-btn stop solid" data-do="scan">Stop the scan</button><button type="button" class="ap-btn" data-cancel>Cancel</button></div></div>`;
    } else { E.scanconfirm.hidden = true; E.scanconfirm.innerHTML = ''; }
    renderNext();
    const lc = run.map((s) => liveCmd(s.name)).filter(Boolean).sort((a, b) => b.t - a.t)[0];
    const cmd = lc?.line;
    if (cmd) {
      E.now.innerHTML = `<span class="ap-now-k">${cmd.result === 'ALLOWED' ? 'Executing now' : 'Refused now'}</span><code class="ap-now-c mono" title="${esc(cmdText(cmd))}"><b>${esc(cmd.tool)}</b> ${esc(argsText(cmd))}</code><span class="ap-now-t">${isNum(cmd.targets) ? plural(targetCount(cmd), 'target') : ''} · ${esc(cmd.stage)} · at ${clock(cmd.t)}</span>`;
    } else if (st === 'running' && acts.held.length) {
      const h = S.audit.find((x) => keyOf(x) === acts.held[0]);
      E.now.innerHTML = `<span class="ap-now-k">Waiting for you</span><span class="ap-now-none"><span class="mono">${esc(h?.tool || '')}</span> is held before it runs (Next up, below); the replay is paused</span>`;
    } else if (V.noGuard) {
      E.now.innerHTML = `<span class="ap-now-k">${st === 'running' ? 'Executing now' : held() ? HE() : 'Run ended'}</span><span class="ap-now-none">Guard log not in this recording: the commands are not listed</span>`;
    } else if (st === 'running') {
      E.now.innerHTML = `<span class="ap-now-k">Executing now</span><span class="ap-now-none">${run.length ? `No command running for ${esc(run[0].name)}` : 'Waiting for the next stage'}</span>`;
    } else if (st === 'idle') {
      E.now.innerHTML = `<span class="ap-now-k">Executing now</span><span class="ap-now-none">Nothing yet: the run has not started</span>`;
    } else {
      const fin = V.run.stopT != null ? `${clock(V.run.stopT)}, stopped by analyst` : V.run.finished ? fmtTime(V.run.finished) : '';
      E.now.innerHTML = `<span class="ap-now-k">${held() ? HE() : 'Run ended'}</span><span class="ap-now-none">${fin && !held() ? `at ${esc(fin)} · ` : ''}${plural(V.audit.filter((a) => !a.analyst).length, 'command')} approved</span>`;
    }
    const chips = [];
    for (const s of V.stages.filter((x) => x.state === 'failed')) chips.push(`<button type="button" class="ap-chip" data-s="failed" data-go="${esc(s.name)}" title="${esc(s.reason || '')}">${markHTML('failed', 12)}<b>${esc(s.name)}</b> failed</button>`);
    const stopped = V.stages.filter((x) => x.state === 'stopped');
    if (stopped.length) {
      const by = stopped.find((x) => !/before this stage/.test(x.reason || '')) || stopped[0], rest = stopped.length - 1;
      chips.push(`<button type="button" class="ap-chip" data-s="stopped" data-go="${esc(by.name)}" title="${esc(eng(by.reason) || '')}">${markHTML('stopped', 12)}<b>${esc(by.name)}</b> ${esc(WD() ? eng(by.reason) || WD().step : by.reason || 'stopped')}${rest ? ` · ${rest} more` : ''}</button>`);
    }
    for (const s of V.stages.filter((x) => x.state === 'skipped')) chips.push(`<button type="button" class="ap-chip" data-s="skipped" data-go="${esc(s.name)}" title="${esc(s.reason || '')}">${markHTML('skipped', 12)}<b>${esc(s.name)}</b> skipped</button>`);
    const guard = V.audit.filter((a) => !a.analyst), refused = guard.filter((a) => a.result !== 'ALLOWED');
    if (refused.length) chips.push(`<button type="button" class="ap-chip" data-s="failed" data-go="${esc(refused[refused.length - 1].stage)}">${markHTML('failed', 12)}${plural(refused.length, 'refused call')}</button>`);
    const gaps = meta.run.pre_run_gaps || [];
    if (gaps.length) chips.push(`<button type="button" class="ap-chip" data-s="gap" data-go="run">${plural(gaps.length, 'gap')} before the run</button>`);
    E.probs.innerHTML = `${chips.join('') || `<span class="ap-calm">${st === 'idle' ? 'No problems yet' : WD() ? 'No stage failed or was skipped so far' : 'No stage failed, stopped or skipped so far'}</span>`}<span class="ap-guard">${V.noGuard ? 'Guard log not in this recording' : V.noGuardYet ? 'No guard line recorded yet' : `Guard: ${num(guard.length - refused.length)} allowed · ${num(refused.length)} refused`}${acts.records.length ? ` · ${plural(acts.records.length, 'analyst action')}` : ''}</span>`;
    renderLoad();
    const r = meta.run;
    E.meta.innerHTML = [`Run <span class="mono">${esc(r.id)}</span>`, esc(meta.site?.display_name || meta.site?.id || r.site || ''), `range <span class="mono">${esc(r.range || '')}</span>`, `started ${esc(fmtTime(r.started))}`, `scanner <span class="mono">${esc(r.scanner_ip || '')}</span>`, r.privileged ? 'privileged' : 'not privileged'].filter(Boolean).map((x) => `<span>${x}</span>`).join('<i>·</i>');
  }
  // the guard's hold queue (on the replay): the command it is about to run, with Run it / Drop it / Remove IPs
  function renderNext() {
    const a = acts.held.length ? S.audit.find((x) => keyOf(x) === acts.held[0]) : null;
    if (!a) { E.next.hidden = true; E.next.innerHTML = ''; return; }
    const tg = targetsOf(a), ex = excludedFor(a), k = keyOf(a);
    const list = tg.ips.filter((ip) => !ex.includes(ip));
    const named = tg.ips.length ? `${plural(tg.ips.length, 'target')} named in the recorded args${isNum(a.targets) && a.targets > tg.ips.length ? ` (the guard counts ${num(a.targets)}; the recording elides the rest)` : ''}` : tg.file ? `targets come from the file <span class="mono">${esc(tg.file)}</span>; the recording does not list them` : 'no target address in the args';
    const chips = list.slice(0, 14).map((ip) => `<code class="mono">${esc(ip)}</code>`).join('') + (list.length > 14 ? `<span class="ap-dim">+${list.length - 14} more</span>` : '');
    const pick = ui.pickOpen ? `<div class="ap-pick" role="group" aria-label="Pick targets to take out">
        <p class="ap-dim">Tick the addresses to take out of this command. Targets can only be taken out, never added.</p>
        <div class="ap-pick-g">${list.map((ip) => { const v = feed.device(ip); return `<label><input type="checkbox" data-pick="${esc(ip)}" ${ui.pick.has(ip) ? 'checked' : ''}><span class="mono">${esc(ip)}</span>${v ? `<em>${esc(M.nameOf(v) !== ip ? M.nameOf(v) : M.roleLabel(v))}</em>` : ''}</label>`; }).join('') || '<p class="ap-empty">No address is named in this command, so none can be picked.</p>'}</div>
        <div class="ap-cbtns"><button type="button" class="ap-btn solid" data-next="narrow" data-key="${esc(k)}" ${ui.pick.size ? '' : 'disabled'}>Run without <span class="ap-pickn">${num(ui.pick.size)}</span> IP${ui.pick.size === 1 ? '' : 's'}</button><button type="button" class="ap-btn" data-next="pickclose">Back</button></div></div>` : '';
    E.next.hidden = false;
    E.next.innerHTML = `<div class="ap-nextc" role="region" aria-label="Next up">
      <div class="ap-next-h"><span class="ap-hold">${markHTML('stopped', 11)}Held</span><b>Next up</b><span class="mono">${esc(a.stage)}</span><span class="ap-dim">held at ${clockD(a.t)} · the replay is paused${acts.held.length > 1 ? ` · ${acts.held.length - 1} more waiting` : ''}</span><span class="ap-replay">Acts on the replay only</span></div>
      <code class="ap-next-c mono"><b>${esc(a.tool)}</b> ${esc(argsText(a))}</code>
      <div class="ap-next-t"><span><b>${isNum(a.targets) ? num(targetCount(a)) : '?'}</b> target${targetCount(a) === 1 ? '' : 's'}</span><span class="ap-dim">${named}</span>${ex.length ? `<span class="ap-tag stop">${plural(ex.length, 'IP')} left out by analyst</span>` : ''}${tg.file && acts.exclude.length ? '<span class="ap-tag stop">Leave-out: targets not listed in the recording; the scanner applies it</span>' : ''}</div>
      ${chips ? `<div class="ap-next-ips">${chips}</div>` : ''}
      <div class="ap-next-b">
        <div><button type="button" class="ap-btn solid" data-next="run" data-key="${esc(k)}">Run it</button>${SOON}<span class="ap-dim">runs it as shown; the replay goes on</span></div>
        <div><button type="button" class="ap-btn stop" data-next="drop" data-key="${esc(k)}">Drop it</button>${SOON}<span class="ap-dim">it never runs; its log lines are hidden; the stage goes on</span></div>
        <div><button type="button" class="ap-btn" data-next="pick" aria-expanded="${ui.pickOpen}" ${list.length ? '' : 'disabled'}>Remove IPs…</button>${SOON}<span class="ap-dim">${list.length ? 'pick targets to take out, then run it' : 'no named address to take out'}</span></div>
      </div>${pick}</div>`;
  }
  function presetWords() {
    const now = Object.fromEntries(Object.keys(limits).map((k) => [k, { value: valueAt(k, V.clock) }]));
    const p = presetByValues(now), changed = acts.changes.length;
    return p ? `speed preset <b>${p}</b> <span class="ap-dim">(by its values)</span>` : `speed <b>custom</b>${changed ? ' <span class="ap-dim">(analyst changed it)</span>' : ''}`;
  }
  const reqTotal = (R) => V.stages.reduce((t, s) => { const et = s.state === 'running' ? null : engineTotal(s); return et == null ? t : t + et.n - (V.rates.stage.get(s.name)?.total || 0); }, R.total);
  function renderLoad() {
    const prof = `<span><b>${esc(meta.run.profile || '')}</b> profile</span><span>${presetWords()}</span>`;
    if (!V.rates) {
      E.load.innerHTML = `<span class="ap-load-k">Load</span><span class="ap-load-none">The scanner does not report live rates yet</span>${prof}`;
      return;
    }
    const R = V.rates.run, units = Object.keys(R.rate), live = runLive() && V.run.state === 'running';
    const fill = units.length ? Math.min(100, Math.max(...units.map((u) => (R.rate[u] / R.cap[u]) * 100))) : 0;
    const capKeys = running().map((s) => liveCmd(s.name)).filter(Boolean).map((c) => V.rates.cmd.get(c.key)).filter((r) => r?.capped).map((r) => r.limitKey);
    const nowH = !live ? '<span class="ap-load-n">0</span><span>now</span>'
      : units.length ? `<span class="ap-load-n">${esc(rateOf(R.rate))}</span><span>now</span><span class="ap-gauge" title="Rate against the limit in force"><i style="width:${fill}%"></i></span><span>of <b>${esc(rateOf(R.cap))}</b> limit <span class="mono ap-dim">${esc([...new Set(capKeys)].join(', '))}</span></span>`
        : `<span class="ap-load-n">—</span><span>${R.uncappedLive.length ? `${esc(R.uncappedLive.join(', '))} running, rate not modelled` : 'no command running'}</span>`;
    E.load.innerHTML = `<span class="ap-load-k">Load</span><span class="ap-sample" title="Derived by rework/analyst/pipeline/sample-rates.js from the recording's guard lines, limits and timings. The scanner does not report rates yet.">Sample data</span>${nowH}${live && units.length && R.uncappedLive.length ? `<span class="ap-dim">+ ${esc(R.uncappedLive.join(', '))} (rate not modelled)</span>` : ''}<span title="Modelled from the sample recording; where a stage's counts carry the engine's own request total, that number is used"><b>${num(reqTotal(R))}</b> requests so far <span class="ap-dim">(modelled; engine count where recorded)</span></span>${prof}`;
  }
  function fmtTime(iso) { try { return new Date(iso).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'Asia/Kolkata' }).replace(',', '') + ' IST'; } catch { return iso || ''; } }
  const argsText = (a) => (a.args || []).map((x) => (/\s/.test(String(x)) ? `"${x}"` : String(x))).join(' ');
  const cmdText = (a) => `${a.tool} ${argsText(a)}`;

  // ---------- render: the detail of the selected stage ----------
  function renderDetail() {
    const name = focusName();
    if (name === 'run') return renderRunDetail();
    const s = stg(name); if (!s) return;
    const i = idxOf(name), d = ranFor(s);
    const follow = ui.pinned && runLive() && running().length && running()[0].name !== name;
    const times = [s.started_t != null ? `started at ${clockD(s.started_t)}` : (s.state === 'queued' ? 'not started yet' : 'no start recorded'), s.finished_t != null ? `${WD() ? 'last seen at' : 'ended at'} ${clockD(s.finished_t)}` : '', d != null ? `${s.state === 'running' ? 'running for' : 'took'} <span class="ap-dur">${dur(d)}</span>` : ''].filter(Boolean).join(' · ');
    const why = s.reason && ['failed', 'skipped', 'stopped'].includes(s.state)
      ? `<div class="ap-reason" data-s="${stKey(s.state)}"><b>${{ failed: 'Why it failed', skipped: 'Why it was skipped', stopped: WD() ? 'What the engine wrote' : 'Why it stopped' }[s.state]}</b><span class="mono">${esc(s.reason)}</span></div>` : '';
    E.head.innerHTML = `<div class="ap-d-title"><span class="ap-n-i mono">${pad2(i + 1)}</span><h2 class="mono">${esc(s.name)}</h2>${pill(s.state)}<span class="ap-d-grp">${AFTER.has(s.name) ? 'After the scan' : 'Scan stage'}</span>
        ${ui.pinned ? `<button type="button" class="ap-follow">${follow ? 'Follow the running stage' : 'Back to following the run'}</button>` : `<span class="ap-auto">${s.state === 'running' ? 'Following the running stage' : 'Selected by the run'}</span>`}</div>
      <p class="ap-d-plain"><b>${esc(s.plain)}</b> · <span class="mono">${esc(s.tool)}</span></p>
      <p class="ap-d-does">${esc(s.does)}</p>
      <p class="ap-d-time">${times}${V.rates && stageRate(s, false) ? ` · <span class="ap-srate" data-rs="${esc(name)}">${esc(stageRate(s, false))}</span> <span class="ap-sample sm">Sample data</span>` : ''}</p>${why}`;
    renderControl(s);
    const cmds = auditOf(name);
    const lc = liveCmd(name);
    const guardN = cmds.filter((a) => !a.analyst).length;
    E.cmdn.textContent = cmds.length ? `${plural(guardN, 'call')}${cmds.length > guardN ? ` · ${plural(cmds.length - guardN, 'analyst action')}` : ''}` : '';
    let lastSeen = false;
    E.cmds.innerHTML = cmds.length ? cmds.slice().reverse().map((a) => {
      if (a.analyst || isHeld(a) || acts.dropped.has(keyOf(a))) return cmdRow(a, '');
      const tag = lc && keyOf(a) === lc.key ? 'now' : !lastSeen ? 'last' : ''; lastSeen = true;
      return cmdRow(a, tag);
    }).join('')
      : `<li class="ap-empty">${V.noGuard ? 'Guard log not in this recording: no command is listed.' : s.state === 'queued' ? 'No command yet. Each command the guard approves for this stage appears here.' : s.state === 'running' ? 'No command yet for this stage.' : 'The guard recorded no command for this stage.'}</li>`;
    renderSide(s);
  }
  function cmdRate(k) {
    const r = V.rates?.cmd.get(k); if (!r) return '';
    if (r.capped) return r.live ? `${fmtRate(r.rate)} ${r.unit} · ${num(r.total)} requests` : `${num(r.total)} requests at ${fmtRate(r.lastRate)} ${r.unit} (modelled)`;
    return r.live ? `rate not modelled · ${plural(r.targets, 'target')}` : `${plural(r.targets, 'request')} (one per target)`;
  }
  function cmdRow(a, tag) {
    if (a.analyst) return `<li class="ap-cmd an"><div class="ap-cmd-m"><span class="ap-res an">ANALYST</span><span>at ${clockD(a.t)}</span>${focusName() === 'run' && a.stage !== 'run' ? `<span class="mono">${esc(a.stage)}</span>` : ''}<span class="ap-replay-l">on the replay</span></div><code class="mono">${esc(a.text)}</code></li>`;
    const ok = a.result === 'ALLOWED', k = keyOf(a), stopT = acts.cmd.get(k);
    const asking = ui.confirm?.kind === 'cmd' && ui.confirm.key === k;
    const held = isHeld(a), dropT = acts.dropped.get(k), nr = acts.narrowed.get(k), ex = excludedFor(a), tc = targetCount(a);
    const tgf = targetsOf(a), fileLeave = tgf.file && acts.exclude.some((e) => e.t <= launchT(a));
    const extraTags = `${fileLeave ? '<span class="ap-tag stop">Leave-out: targets not listed in the recording; the scanner applies it</span>' : ''}${held ? '<span class="ap-tag hold">Held: waiting for you (Next up)</span>' : ''}${dropT != null ? `<span class="ap-tag stop">Dropped by analyst at ${clock(dropT)}: never ran</span>` : ''}${nr ? `<span class="ap-tag stop" title="${esc(nr.ips.join(', '))}">Narrowed by analyst: ${plural(nr.ips.length, 'IP')} removed</span>` : ''}${ex.length ? `<span class="ap-tag stop" title="${esc(ex.join(', '))}">Excluded: ${esc(ex.slice(0, 3).join(', '))}${ex.length > 3 ? ` +${ex.length - 3}` : ''}</span>` : ''}`;
    const canStop = canAct && tag === 'now' && runLive(), soonCmd = !canAct && tag === 'now' && runLive();
    return `<li class="ap-cmd${tag === 'now' ? ' now' : ''}${dropT != null ? ' dropped' : ''}${held ? ' held' : ''}" data-ok="${ok}"><div class="ap-cmd-m"><span class="ap-res" data-ok="${ok}">${esc(a.result || 'no result')}</span>${tag === 'now' ? '<span class="ap-tag now">Executing now</span>' : tag === 'last' ? '<span class="ap-tag">Last command</span>' : ''}${stopT != null ? `<span class="ap-tag stop">Stopped by analyst at ${clock(stopT)}</span>` : ''}${extraTags}<span>at ${clockD(a.t)}</span>${isNum(a.targets) ? `<span>${tc !== a.targets ? `<s>${num(a.targets)}</s> ` : ''}${plural(tc, 'target')}</span>` : ''}${a.stage && focusName() === 'run' ? `<span class="mono">${esc(a.stage)}</span>` : ''}${V.rates && !held && dropT == null ? `<span class="ap-crate" data-rk="${esc(k)}">${esc(cmdRate(k))}</span>` : ''}
      ${canStop ? `<button type="button" class="ap-btn stop small" data-ask="cmd" data-key="${esc(k)}" aria-expanded="${asking}">Stop this command</button>${SOON}` : soonCmd ? `<button type="button" class="ap-btn stop small" disabled>Stop this command</button>${SOON_FULL}` : ''}</div><code class="mono"><b>${esc(a.tool)}</b> ${esc(argsText(a))}</code>
      ${asking && canStop ? `<div class="ap-confirm in" role="alertdialog" aria-label="Stop this command"><p><b>Stop <span class="mono">${esc(a.tool)}</span> now, at ${clock(V.clock)}?</b> Its process ends; what it wrote so far stays. The stage <span class="mono">${esc(a.stage)}</span> goes on with its next command (in the replay: the next one recorded). The guard record and the log get an analyst line.</p><div class="ap-cbtns"><button type="button" class="ap-btn stop solid" data-do="cmd" data-key="${esc(k)}">Stop the command</button><button type="button" class="ap-btn" data-cancel>Cancel</button></div></div>` : ''}</li>`;
  }

  // ---------- the control block (CONTROLS-DESIGN.md): speed per limit, stop this stage ----------
  function maxFor(key) {                       // the + stops at the engagement's stated value if the feed carries one, else at the recording's own ceiling
    const stated = meta.engagement?.intensity?.[key], rec = Number(limits[key]?.ceiling), today = CEILINGS[key];
    const base = { today: isNum(today) ? today : null };
    if (isNum(stated)) return { ...base, max: Math.min(stated, isNum(rec) ? rec : stated), kind: 'engagement limit', stated };
    if (isNum(rec) && rec > 0) return { ...base, max: rec, kind: 'ceiling in this recording', stated: null };
    return { ...base, max: Number(limits[key]?.value) || 0, kind: 'no ceiling in this recording', stated: null };
  }
  const todayNote = (key, mx) => (mx.today != null ? `scanner today: ${num(mx.today)} (intensity.py)` : '');
  function renderControl(s) {
    const live = V.run.state === 'running';
    const lims = Object.entries(limits).filter(([, l]) => limitApplies(l, s));
    const lc = liveCmd(s.name);
    let speed;
    if (!canAct && lims.length) speed = lims.map(([key, l]) => `<div class="ap-spd ro" data-key="${esc(key)}"><div class="ap-spd-l"><b class="mono">${esc(key)}</b><span>${esc(l.unit || '')} · <span class="mono">${esc(l.applies_to || '')}</span></span></div><div class="ap-spd-m"><span>value <b>${num(valueAt(key, V.clock))}</b></span>${isNum(Number(l.ceiling)) && l.ceiling != null ? `<span class="ap-lim" data-kind="scan">ceiling <b>${num(l.ceiling)}</b> · as reported</span>` : ''}<span class="ap-dim">as the scanner reports it</span>${SOON_FULL}</div></div>`).join('');
    else if (!lims.length) speed = `<p class="ap-empty">No speed setting applies to this stage's tools (<span class="mono">${esc(s.tool)}</span>): the scanner takes no rate for them.</p>`;
    else speed = lims.map(([key, l]) => {
      const cur = valueAt(key, V.clock), mx = maxFor(key), pend = ui.pending[key];
      const shown = pend ?? cur, step = STEP[key] || 1;
      const atMax = shown >= mx.max, atMin = shown <= 1;
      const users = String(l.applies_to || '').split(',').map((p) => p.trim().split(/\s+/)[0]).filter(Boolean);
      const lcKey = lc ? rateKeyFor(lc.tool, limits) : null;
      const runsOld = lc && lcKey === key && V.rates?.cmd.get(lc.key)?.capped && V.rates.cmd.get(lc.key).rate !== cur;
      return `<div class="ap-spd" data-key="${esc(key)}">
        <div class="ap-spd-l"><b class="mono">${esc(key)}</b><span>${esc(l.unit || '')} · <span class="mono">${esc(l.applies_to || '')}</span></span>${SOON}</div>
        <div class="ap-spd-c" role="group" aria-label="${esc(key)}"><button type="button" class="ap-step" data-spd="-" data-key="${esc(key)}" ${!live || atMin ? 'disabled' : ''} aria-label="Lower ${esc(key)} by ${step}">−</button><output class="mono${pend != null ? ' pend' : ''}">${num(shown)}</output><button type="button" class="ap-step" data-spd="+" data-key="${esc(key)}" ${!live || atMax ? 'disabled' : ''} aria-label="Raise ${esc(key)} by ${step}">+</button></div>
        <div class="ap-spd-m"><span>now <b>${num(cur)}</b></span><span class="ap-lim" data-kind="${mx.kind === 'engagement limit' ? 'eng' : 'scan'}">limit <b>${num(mx.max)}</b> · ${mx.kind}</span><span class="ap-dim">${mx.stated != null ? '' : 'engagement limit not in this recording'}${mx.stated == null && todayNote(key, mx) ? ' · ' : ''}${esc(todayNote(key, mx))}</span></div>
        ${atMax ? `<p class="ap-spd-x">+ stops here: ${num(mx.max)} is the ${mx.kind}${mx.kind === 'engagement limit' ? ' (stated in the engagement; a hard limit)' : ''}${mx.today != null && mx.today !== mx.max ? `. The scanner today allows up to ${num(mx.today)} (intensity.py).` : '.'}</p>` : ''}
        ${pend != null && pend !== cur ? `<div class="ap-spd-p"><p>Will ${pend < cur ? 'lower' : 'raise'} <span class="mono">${esc(key)}</span> ${num(cur)} → <b>${num(pend)}</b> at ${clock(V.clock)}. It applies to the next <span class="mono">${esc(users.join(' / '))}</span> command${lc && lcKey === key ? `; the running <span class="mono">${esc(lc.tool)}</span> keeps ${num(cur)} unless you restart it` : ''}. The guard record and the log get an analyst line.</p><div class="ap-cbtns"><button type="button" class="ap-btn solid" data-apply="${esc(key)}">Apply ${num(pend)}</button><button type="button" class="ap-btn" data-unpend="${esc(key)}">Cancel</button></div></div>` : ''}
        ${!pend && runsOld && live ? `<div class="ap-spd-r"><p>The running <span class="mono">${esc(lc.tool)}</span> still runs at ${num(V.rates.cmd.get(lc.key).rate)}. Restarting stops it and starts it again at ${num(cur)}; what it wrote so far stays.</p><button type="button" class="ap-btn" data-restart="${esc(lc.key)}" data-key="${esc(key)}">Restart now at the new rate (${num(cur)})</button></div>` : ''}
      </div>`;
    }).join('');
    const asking = ui.confirm?.kind === 'stage' && ui.confirm.name === s.name;
    const later = (READS[s.name] || []).map(stg).filter((x) => x && !ENDED.includes(x.state));
    const canStop = canAct && live && s.state === 'running';
    const stop = !canAct && (live || V.run.state === 'idle') ? `<div class="ap-stoprow"><button type="button" class="ap-btn stop" disabled>${markHTML('stopped', 11)}Stop this stage</button>${SOON_FULL}</div><div class="ap-stoprow"><button type="button" class="ap-btn stop" disabled>${markHTML('skipped', 11)}Skip this stage</button>${SOON_FULL}</div>`
      : canStop ? `<div class="ap-stoprow"><button type="button" class="ap-btn stop" data-ask="stage" data-name="${esc(s.name)}" aria-expanded="${asking}">${markHTML('stopped', 11)}Stop this stage</button>${SOON}<span class="ap-dim">Ends <span class="mono">${esc(s.name)}</span> now; the scan goes on with the next stage.</span></div>
      ${asking ? `<div class="ap-confirm" role="alertdialog" aria-label="Stop this stage"><p><b>Stop <span class="mono">${esc(s.name)}</span> now, at ${clock(V.clock)}?</b> Skipped: ${lc ? `the running command (<span class="mono">${esc(lc.tool)}</span>) and ` : ''}any <span class="mono">${esc(s.name)}</span> command not started yet; it writes no counts. ${later.length ? `Later stages that read its output get less: ${later.map((x) => `<span class="mono">${esc(x.name)}</span>`).join(', ')}.` : 'No later stage reads its output.'} The guard record and the log get an analyst line.</p><p class="ap-replay-l">In the replay the next stage still starts at its recorded time.</p><div class="ap-cbtns"><button type="button" class="ap-btn stop solid" data-do="stage" data-name="${esc(s.name)}">Stop ${esc(s.name)}</button><button type="button" class="ap-btn" data-cancel>Cancel</button></div></div>` : ''}`
      : (live || V.run.state === 'idle') && s.state === 'queued' ? skipBlock(s)
      : `<div class="ap-stoprow"><button type="button" class="ap-btn stop" disabled>${markHTML('stopped', 11)}Stop this stage</button><span class="ap-dim">${!live ? (unc() ? `${W().head}.` : held() ? HE() : 'The run has ended.') : s.skipPending != null ? `Set to be skipped at ${clock(s.skipPending)}.` : 'This stage is not running.'}</span></div>`;
    const qf = document.activeElement?.matches?.('.ap-leave-q') ? document.activeElement.selectionStart : null;
    const ctlH = `<div class="ap-sec-h"><h3>Control</h3><span class="ap-replay" title="CONTROLS-DESIGN.md: the scanner side (live limit change, stop one command, stop one stage, rate telemetry) is still to be built">Acts on the replay only</span><span class="ap-dim">needs the scanner work in the controls design before it can act on a live scan</span></div>
      ${!live ? `<p class="ap-empty">${V.run.state === 'idle' ? 'The run has not started.' : unc() ? `${W().head}. ${W().note}` : held() ? HE() : 'The run has ended: nothing left to control.'}</p>` : ''}
      <div class="ap-spds">${speed}</div>${stop}${runWide()}`;
    if (setH(E.ctl, ctlH) && qf != null) { const q = E.ctl.querySelector('.ap-leave-q'); if (q) { q.focus(); q.setSelectionRange(qf, qf); } }
  }
  // skip a stage that has not started yet (design addition 1)
  function skipBlock(s) {
    const asking = ui.confirm?.kind === 'skip' && ui.confirm.name === s.name;
    const later = (READS[s.name] || []).map(stg).filter((x) => x && !ENDED.includes(x.state) && x.skipPending == null);
    return `<div class="ap-stoprow"><button type="button" class="ap-btn stop" data-ask="skip" data-name="${esc(s.name)}" aria-expanded="${asking}">${markHTML('skipped', 11)}Skip this stage</button>${SOON}<span class="ap-dim">Not started yet: skipping it means it never runs; the run moves past it.</span></div>
      ${asking ? `<div class="ap-confirm" role="alertdialog" aria-label="Skip this stage"><p><b>Skip <span class="mono">${esc(s.name)}</span>?</b> It will not run: no command, no counts, no files. ${later.length ? `Later stages that read its output get less input: ${later.map((x) => `<span class="mono">${esc(x.name)}</span>`).join(', ')}.` : 'No later stage reads its output.'} It shows "skipped by analyst" when its turn comes. The guard record and the log get an analyst line.</p><p class="ap-replay-l">In the replay its recorded time still passes, with nothing run.</p><div class="ap-cbtns"><button type="button" class="ap-btn stop solid" data-do="skip" data-name="${esc(s.name)}">Skip ${esc(s.name)}</button><button type="button" class="ap-btn" data-cancel>Cancel</button></div></div>` : ''}`;
  }
  // run-wide, before it runs (design additions 2 and 3): hold before each command, leave IPs out
  function runWide() {
    const open = V.run.state === 'running' || V.run.state === 'idle';
    const out = acts.exclude;
    const lv = ui.leave;
    let picker = '';
    if (lv && open) {
      const devs = feed.devices().filter((v) => v.service === 'lan' && v.found_t <= V.clock).sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
      const q = lv.filter.trim().toLowerCase();
      picker = `<div class="ap-leave" role="group" aria-label="Leave IPs out">
        <input type="search" class="ap-leave-q" placeholder="Filter by address or name" value="${esc(lv.filter)}" aria-label="Filter devices">
        <div class="ap-leave-l">${devs.map((v) => { const was = out.find((e) => e.ip === v.ip); const name = M.nameOf(v); const hit = !q || v.ip.includes(q) || name.toLowerCase().includes(q); return `<label ${hit ? '' : 'hidden'} data-row="${esc(v.ip.toLowerCase())} ${esc(name.toLowerCase())}"><input type="checkbox" data-leave="${esc(v.ip)}" ${was || lv.sel.has(v.ip) ? 'checked' : ''} ${was ? 'disabled' : ''}><span class="mono">${esc(v.ip)}</span><em>${esc(name !== v.ip ? name : M.roleLabel(v))}${v.fragile ? ' · fragile (never probed anyway)' : ''}${was ? ` · left out at ${clock(was.t)}` : ''}</em></label>`; }).join('') || '<p class="ap-empty">No device found yet.</p>'}</div>
        <p class="ap-leave-say">Leave <b class="ap-leaven">${num(lv.sel.size)}</b> device${lv.sel.size === 1 ? '' : 's'} out from ${clock(V.clock)}: every later command shows them as excluded and the guard does not touch them again in this scan. Addresses can only be taken out, never added.</p>
        <div class="ap-cbtns"><button type="button" class="ap-btn stop solid" data-do="leave" ${lv.sel.size ? '' : 'disabled'}>Leave them out</button><button type="button" class="ap-btn" data-leaveclose>Cancel</button></div></div>`;
    }
    return `<div class="ap-wide"><div class="ap-wide-h"><h4>Before it runs</h4><span class="ap-dim">for the whole run</span></div>
      <label class="ap-switch"><input type="checkbox" role="switch" data-hold ${ui.hold ? 'checked' : ''} ${open && canAct && !V.noGuard ? '' : 'disabled'}><span class="ap-sw" aria-hidden="true"></span><b>Hold before each command</b>${canAct ? SOON : SOON_FULL}</label>
      <p class="ap-dim ap-sw-say">${V.noGuard ? 'Needs the guard log: this recording has none, so no command can be held, dropped or narrowed.' : ui.hold ? 'On: the replay pauses at each guard command and shows it under Next up (Run it, Drop it, Remove IPs).' : 'Off: commands run on their own, as today (the one-click scan never holds). On: the replay pauses before each guard command so you can run, drop or narrow it.'}</p>
      <div class="ap-stoprow"><button type="button" class="ap-btn" data-leaveopen aria-expanded="${Boolean(lv)}" ${open && canAct ? '' : 'disabled'}>Leave IPs out…</button>${canAct ? SOON : SOON_FULL}<span class="ap-dim">${out.length ? `${plural(out.length, 'IP')} left out: ${esc(out.slice(0, 4).map((e) => e.ip).join(', '))}${out.length > 4 ? ` +${out.length - 4}` : ''}` : 'pick devices the rest of the run must not touch'}</span></div>${picker}</div>`;
  }
  function sec(title, body, n = '') { return `<section class="ap-card"><div class="ap-sec-h"><h3>${title}</h3>${n ? `<span>${n}</span>` : ''}</div>${body}</section>`; }
  // NEXT 466(a): one stage's counts as its panel shows them: every key the engine wrote but the ones scanengine/run.py
  // COUNTS_NOT_SHOWN names (hiddenCounts: the feed's meta.counts_not_shown, never a copy here), as the run page and the
  // report leave them out. All-hidden is said as that, never as "no counts": the engine did write some.
  function countsList(c, state, byAnalyst) {
    c = c || {};
    const all = Object.keys(c), keys = all.filter((k) => !hiddenCounts.has(k));
    if (keys.length) return { keys, html: `<dl class="ap-kv">${keys.map((k) => `<dt class="mono">${esc(k)}</dt><dd class="mono">${esc(isNum(c[k]) ? num(c[k]) : raw(c[k]))}</dd>`).join('')}</dl>` };
    return { keys, html: `<p class="ap-empty">${state === 'queued' || state === 'running' ? 'The engine writes its counts when the stage ends.' : byAnalyst ? 'Stopped by the analyst before it wrote its counts.' : all.length ? 'The engine recorded only counts this page does not show.' : 'The engine recorded no counts for this stage.'}</p>` };
  }
  function renderSide(s) {
    const { keys, html } = countsList(s.counts, s.state, s.byAnalyst);
    const files = V.files.filter((f) => f.stage === s.name);
    const filesH = files.length ? `<ul class="ap-files">${files.map((f) => `<li><span class="mono">${esc(f.name)}</span><em>${clock(f.t)}</em></li>`).join('')}</ul>` : `<p class="ap-empty">${s.state === 'queued' || s.state === 'running' ? 'None written yet.' : 'No file recorded for this stage.'}</p>`;
    const lims = Object.entries(limits).filter(([, l]) => limitApplies(l, s));
    const tools = toolKeys(s);
    E.side.innerHTML = sec('Counts', html, keys.length ? 'as the engine wrote them' : '')
      + sec('Files written', filesH, files.length ? num(files.length) : '')
      + (lims.length ? sec('Limits', limitsH(lims)) : '')
      + (tools.length ? sec('Tools', toolsH(tools)) : '');
  }
  function limitsH(lims) {
    return `<ul class="ap-lims">${lims.map(([k, l]) => {
      const cur = V ? valueAt(k, V.clock) : Number(l.value), mx = maxFor(k), cap = canAct ? mx.max : Number(l.ceiling);
      const pc = cap > 0 ? Math.max(0, Math.min(100, (cur / cap) * 100)) : 0;
      const of = canAct ? `of ${num(mx.max)} ${esc(l.unit || '')} · ${mx.kind}` : (cap > 0 ? `of ceiling ${num(cap)} ${esc(l.unit || '')}` : esc(l.unit || ''));
      const today = canAct && todayNote(k, mx) ? ` · ${todayNote(k, mx)}` : '';
      return `<li><div><span class="mono">${esc(k)}</span><b>${num(cur)}</b><span class="ap-of">${of}</span></div><span class="ap-lbar"><i style="width:${pc}%"></i></span><em class="mono">${esc(l.applies_to || '')}${today}${cur !== Number(l.value) ? ` · run started at ${num(l.value)}` : ''}</em></li>`;
    }).join('')}</ul>`;
  }
  function toolsH(keys) {
    return `<ul class="ap-tools">${keys.map((k) => { const t = meta.run.tools[k]; const bad = t.missing || t.rejected; return `<li data-bad="${Boolean(bad)}"><b class="mono">${esc(k)}</b><span class="mono">${esc(t.version || '')}</span>${t.privileged ? '<span class="ap-tag">privileged</span>' : ''}<em class="mono">${esc(bad || t.path || '')}</em></li>`; }).join('')}</ul>`;
  }
  function renderRunDetail() {
    const r = meta.run, sc = meta.scope || {};
    E.head.innerHTML = `<div class="ap-d-title"><h2>Run</h2>${pill(V.run.state === 'partial' ? 'failed' : V.run.state === 'idle' ? 'queued' : V.run.state, runWord(V.run.state))}<span class="ap-d-grp mono">${esc(r.id)}</span>${ui.pinned ? `<button type="button" class="ap-follow">Back to following the run</button>` : ''}</div>
      <p class="ap-d-plain"><b>${esc(meta.site?.display_name || meta.site?.id || r.site || '')}</b> · engagement <span class="mono">${esc(meta.engagement?.id || r.engagement || '')}</span> · ${esc(r.profile || '')} profile · range <span class="mono">${esc(r.range || '')}</span></p>
      <p class="ap-d-does">Started ${esc(fmtTime(r.started))}${V.run.stopT != null ? ` · stopped by analyst at ${clock(V.run.stopT)}` : V.run.finished && !held() ? ` · finished ${esc(fmtTime(V.run.finished))}` : ''} · scanner <span class="mono">${esc(r.scanner_ip || '')}</span> · ${r.privileged ? 'privileged' : 'not privileged'}</p>
      <div class="ap-scope">${[['Allowed', sc.allow], ['Denied', sc.deny], ['Fragile: found, never probed', sc.fragile]].map(([l, v]) => `<div><span>${l}</span>${(v || []).length ? v.map((x) => `<code class="mono">${esc(x)}</code>`).join('') : '<em>none</em>'}</div>`).join('')}</div>`;
    setH(E.ctl, `<div class="ap-sec-h"><h3>Control</h3><span class="ap-replay">Acts on the replay only</span></div><p class="ap-empty">Select a stage for its speed settings, stop and skip. Stop scan is in the header.</p>${runWide()}`);
    E.cmdn.textContent = V.audit.length ? `${plural(V.audit.length, 'entry', 'entries')} in the whole run` : '';
    E.cmds.innerHTML = V.audit.length ? V.audit.slice().reverse().slice(0, 60).map((a) => cmdRow(a, '')).join('') : `<li class="ap-empty">${V.noGuard ? 'Guard log not in this recording: no command is listed.' : 'No command recorded yet.'}</li>`;
    const gaps = r.pre_run_gaps || [], gc = new Map(); for (const g of gaps) gc.set(g, (gc.get(g) || 0) + 1);
    const kb = meta.knowledge_base;
    E.side.innerHTML = sec('Gaps found before the run', gc.size ? `<ul class="ap-gaps">${[...gc].map(([g, n]) => `<li>${esc(g)}${n > 1 ? ` <em>×${n}</em>` : ''}</li>`).join('')}</ul>` : '<p class="ap-empty">None recorded.</p>', gaps.length ? num(gaps.length) : '')
      + sec('Knowledge base', kb ? `<p class="ap-kb">${esc(kb.line || '')}</p>` : '<p class="ap-empty">No vulnerability knowledge base for this run.</p>')
      + sec('Limits', limitsH(Object.entries(limits)))
      + sec('Tools', toolsH(Object.keys(r.tools || {})));
  }

  // ---------- render: the log of the selected stage (windowed, follows the tail) ----------
  const passes = (l) => ui.stream === 'all' || l.stream === ui.stream;
  function lineHTML(l) {
    const warn = isWarning(l), bad = l.stream === 'engine' && /^[a-z]+\s+(failed|stopped)\b/.test(l.text), an = l.stream === 'analyst';
    return `<div class="ap-l${l.stream === 'engine' ? ' eng' : ''}${an ? ' an' : ''}${warn ? ' warn' : ''}${bad ? ' bad' : ''}"><span class="ap-lt">${clockD(l.t)}</span><span class="ap-ls">${an ? 'analyst' : l.stream === 'engine' ? 'engine' : 'tool'}</span><span class="ap-lx">${esc(an ? l.text.replace(/^analyst /, '') : l.text)}</span></div>`;
  }
  function renderLog(full) {
    const f = focusName(), key = `${f}|${ui.stream}|${acts.lines.length}|${cutFor(f)}`;
    const all = linesOf(f).filter(passes);
    if (full || drawnLog.key !== key) {
      const show = all.slice(-MAXLOG);
      const cut = all.length - show.length;
      E.log.innerHTML = (cut ? `<div class="ap-lcut">${plural(cut, 'earlier line')} not drawn here (the newest ${num(MAXLOG)} are shown)</div>` : '')
        + (show.length ? show.map(lineHTML).join('') : `<div class="ap-empty">${emptyLog()}</div>`);
      drawnLog = { key, n: all.length };
      ui.follow = true; E.jump.hidden = true;
      E.log.scrollTop = E.log.scrollHeight;
    } else if (all.length > drawnLog.n) {
      const add = all.slice(drawnLog.n);
      if (!drawnLog.n) E.log.innerHTML = '';
      E.log.insertAdjacentHTML('beforeend', add.map(lineHTML).join(''));
      drawnLog.n = all.length;
      let extra = E.log.querySelectorAll('.ap-l').length - MAXLOG;
      while (extra-- > 0) E.log.querySelector('.ap-l')?.remove();
      const hidden = all.length - E.log.querySelectorAll('.ap-l').length;
      let note = E.log.querySelector('.ap-lcut');
      if (hidden > 0) { if (!note) { note = document.createElement('div'); note.className = 'ap-lcut'; E.log.prepend(note); } note.textContent = `${plural(hidden, 'earlier line')} not drawn here (the newest ${num(MAXLOG)} are shown)`; }
      if (ui.follow) E.log.scrollTop = E.log.scrollHeight; else E.jump.hidden = false;
    }
    const total = linesOf(f).length;
    E.logn.textContent = `${plural(all.length, 'line')}${ui.stream !== 'all' ? ` of ${num(total)}` : ''} · ${f === 'run' ? 'run-wide' : f}`;
  }
  function emptyLog() {
    const name = focusName(), s = name === 'run' ? null : stg(name);
    if (name === 'run') return 'No run-wide line yet.';
    if (!s || s.state === 'queued') return 'No lines yet: the stage has not started.';
    if (ui.stream !== 'all' && linesOf(name).length) return `No ${{ tool: 'tool output', engine: 'engine', analyst: 'analyst' }[ui.stream]} lines for this stage. Choose "All".`;
    if (s.state === 'running') return 'No lines yet for this stage.';
    return 'No log lines were recorded for this stage.';
  }
  E.log.addEventListener('scroll', () => {
    const atEnd = E.log.scrollTop + E.log.clientHeight >= E.log.scrollHeight - 8;
    ui.follow = atEnd; if (atEnd) E.jump.hidden = true;
  }, { passive: true });
  E.jump.addEventListener('click', () => { ui.follow = true; E.jump.hidden = true; E.log.scrollTop = E.log.scrollHeight; });
  E.seg.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-stream]'); if (!b) return;
    ui.stream = b.dataset.stream;
    for (const x of E.seg.querySelectorAll('button')) x.setAttribute('aria-pressed', String(x === b));
    renderLog(true);
  });

  // ---------- data-set note (honest about what the recording holds) ----------
  function renderNote() {
    const ended = S.stages.some((s) => ENDED.includes(s.state));
    const tool = S.logs.some((l) => l.stream === 'tool');
    if (ended && !tool && !S.files.length) {
      E.note.hidden = false;
      E.note.innerHTML = `<b>${feed.meta.sample ? 'This sample set has no run log.' : 'This recording has no run log.'}</b> It records the stage states${S.stages.some((s) => s.counts && Object.keys(s.counts).length) ? ' and their counts' : ''}, ${plural(S.audit.length, 'guard audit line')} and ${plural(S.logs.length, 'engine line')}; not in it: ${['tool output', S.stages.some((s) => s.counts && Object.keys(s.counts).length) ? '' : 'stage counts', S.files.length ? '' : 'files', 'request rates'].filter(Boolean).join(', ')}. Stages show what the recording has, nothing more.`;   // list only what is really missing (24 Nov real feed has counts)
    } else E.note.hidden = true;
  }
  function renderLegend() {
    E.legend.innerHTML = ['done', 'running', 'failed', 'stopped', 'skipped', 'queued'].map((st) => `<span>${markHTML(st, 12)}${esc(stWord(st))}</span>`).join('')
      + '<span class="ap-lg-trunk"><i></i>Centre band: devices found, by how far the run got</span><span class="ap-lg-band"><i></i>Branch width: devices or services a stage took in (engine counts; the label says which)</span><span class="ap-lg-bar"><i></i>Bar: time against the longest stage</span>'
      + (V.rates ? '<span class="ap-lg-rate"><b>50 req/s</b> Rate line: derived from the sample recording (Sample data)</span>' : '<span class="ap-lg-rate">Request rates: the scanner does not report them yet</span>');
    E.sub.textContent = `${plural(S.stages.length, 'stage')} in this run's order · select one to see its commands, log and controls`;
  }

  // ---------- paint scheduling ----------
  const dirty = { flow: true, head: true, detail: true, log: true, full: true };
  let pending = 0, lastPaint = 0, raf = 0, lastFocus = null;
  function paint() {
    raf = 0; lastPaint = performance.now();
    S = feed.state;
    if (ingest()) { dirty.flow = true; dirty.log = true; linesMemo.clear(); }
    buildView();
    const f = focusName(); if (f !== lastFocus) { lastFocus = f; dirty.detail = dirty.log = dirty.flow = true; }
    if (dirty.flow) renderFlow();
    if (dirty.head) renderHead();
    if (dirty.detail) renderDetail();
    else if (dirty.time) liveBits();
    if (dirty.log || dirty.detail) renderLog(dirty.full);
    if (dirty.full) { renderNote(); renderLegend(); }
    else if (dirty.note) renderNote();
    Object.keys(dirty).forEach((k) => { dirty[k] = false; });
  }
  function liveBits() {                         // the few numbers that move on ticks, without redrawing the detail
    const s = stg(focusName());
    const el = E.head.querySelector('.ap-dur'); if (el && s) el.textContent = dur(ranFor(s));
    const sr = E.head.querySelector('.ap-srate'); if (sr && s) sr.textContent = stageRate(s, false);
    for (const x of E.cmds.querySelectorAll('[data-rk]')) x.textContent = cmdRate(x.dataset.rk);
  }
  function kick(now) {
    if (now) { clearTimeout(pending); timers.delete(pending); pending = 0; if (!raf) raf = requestAnimationFrame(paint); return; }
    if (pending || raf) return;
    const wait = Math.max(0, PAINT_MS - (performance.now() - lastPaint));
    pending = setTimeout(() => { timers.delete(pending); pending = 0; if (!raf) raf = requestAnimationFrame(paint); }, wait); timers.add(pending);
  }
  const all = () => Object.assign(dirty, { flow: true, head: true, detail: true, log: true });

  offs.push(feed.on('reset', () => {              // a restart or a jump: the analyst's actions on the old replay are cleared
    S = feed.state; logIdx = null; linesMemo.clear(); drawnLog = { key: null, n: 0 }; geo = null; acts = newActs(); ui.confirm = null; ui.pending = {};
    ui.hold = false; ui.pickOpen = false; ui.pick.clear(); ui.leave = null; tgCache.clear();
    if (ui.pinned && ui.pinned !== 'run' && idxOf(ui.pinned) < 0) ui.pinned = null;
    Object.assign(dirty, { flow: true, head: true, detail: true, log: true, full: true });
    lastFocus = null; kick(true);
  }));
  offs.push(feed.on('stage', () => { dirty.flow = dirty.head = dirty.note = dirty.detail = true; kick(); }));
  offs.push(feed.on('run', () => { all(); kick(); }));
  offs.push(feed.on('audit', (e) => {            // hold before each command: pause the replay at the guard line, show it as Next up
    if (canAct && ui.hold && !acts.scan && cutFor(e.stage) == null && e.line && !acts.held.includes(keyOf(e.line))) { acts.held.push(keyOf(e.line)); feed.pause(); dirty.log = true; }   // every guard line of a frame is queued, even when the frame goes on after pause()
    dirty.flow = dirty.head = dirty.detail = true; kick(acts.held.length > 0);
  }));
  let releasing = false;
  const resume = () => { releasing = true; feed.play(); releasing = false; };
  offs.push(feed.on('playstate', (e) => {        // the frame's Play while a command is held = run the held commands as shown
    if (!e.playing || releasing || !acts.held.length) return;
    buildView();
    for (const k of acts.held) { const a = S.audit.find((x) => keyOf(x) === k); if (a) { acts.released.set(k, V.clock); record(a.stage, `analyst ran held command ${a.tool} (${a.stage}) at ${clock(V.clock)} (replay resumed)`); } }
    acts.held = []; ui.pick.clear(); ui.pickOpen = false; all(); drawnLog.key = null; kick(true);
  }));
  offs.push(feed.on('file', () => { dirty.flow = dirty.note = dirty.detail = true; kick(); }));
  offs.push(feed.on('log', () => { dirty.log = true; kick(); }));
  offs.push(feed.on('device', () => { dirty.flow = true; kick(); }));
  offs.push(feed.on('sweep', () => { dirty.flow = true; kick(); }));
  offs.push(feed.on('tick', () => { if (S.run.state === 'running' && !acts.scan) { dirty.flow = dirty.head = dirty.time = true; kick(); } }));
  offs.push(feed.on('done', () => { all(); kick(); }));

  // ---------- analyst actions (each writes a log line + a guard-record line) ----------
  function record(stage, text, extraStages = []) {
    const t = V.clock;
    for (const k of [stage, ...extraStages]) acts.lines.push({ t, stage: k, stream: 'analyst', text });
    acts.records.push({ t, stage, result: 'ANALYST', tool: 'analyst', args: [], text, analyst: true });
  }
  function doAction(kind, el) {
    buildView();
    const t = V.clock, at = clock(t), focus = focusName();
    const bail = () => { ui.confirm = null; all(); kick(true); };         // a stale or repeated click: nothing recorded
    if (!canAct) return bail();                                           // P2b: a real run records no analyst act here (controls: ANALYST-CTL-1)
    let wasHeld = acts.held.length > 0;
    if (kind === 'skip') {
      const name = el.dataset.name, s = stg(name);
      if (acts.skip.has(name) || !s || s.state !== 'queued' || s.started_t != null || s.skipPending != null) return bail();     // only a stage still queued
      acts.skip.set(name, t);
      record(name, `analyst skipped stage ${name} at ${at}, before it ran`);
    } else if (kind === 'leave') {
      const ips = [...(ui.leave?.sel || [])].filter((ip) => !acts.exclude.some((e) => e.ip === ip)).sort((x, y) => ipNum(x) - ipNum(y)); ui.leave = null;
      if (!ips.length) return bail();
      for (const ip of ips) acts.exclude.push({ ip, t });
      record('run', `analyst left ${plural(ips.length, 'IP')} out of the rest of the run at ${at}: ${ips.join(', ')}`, focus !== 'run' ? [focus] : []);
    } else if (kind === 'scan') {
      if (acts.scan || V.run.state !== 'running') return bail();
      const run = running().map((s) => s.name);
      acts.held = []; ui.pickOpen = false;
      acts.scan = { t };
      record(run[0] || 'run', `analyst stopped the scan at ${at}`, run.length ? ['run', ...run.slice(1)] : []);
    } else if (kind === 'stage') {
      const name = el.dataset.name, s = stg(name);
      if (acts.stage.has(name) || !s || s.state !== 'running') return bail();                                                     // only a stage that is running
      acts.stage.set(name, t);
      acts.held = acts.held.filter((k) => !k.startsWith(`${name}|`));
      record(name, `analyst stopped stage ${name} at ${at}`);
    } else if (kind === 'cmd') {
      const k = el.dataset.key, c = V.audit.find((a) => keyOf(a) === k);
      if (!c || acts.cmd.has(k) || liveCmd(c.stage)?.key !== k) return bail();                                                    // only the command running now
      acts.cmd.set(k, t);
      record(c.stage, `analyst stopped command ${c.tool} (${c.stage}) at ${at}`);
    } else if (kind === 'apply') {
      const key = el.dataset.apply, from = valueAt(key, t), to = ui.pending[key]; delete ui.pending[key];
      if (to == null || to === from) return bail();
      acts.changes.push({ key, t, from, to });
      record(focus === 'run' ? 'run' : focus, `analyst ${to < from ? 'lowered' : 'raised'} ${key} ${from} -> ${to} at ${at}`);
    } else if (kind === 'restart') {
      const k = el.dataset.restart, key = el.dataset.key, c = V.audit.find((a) => keyOf(a) === k);
      const lc = c && liveCmd(c.stage), r = lc && lc.key === k ? V.rates?.cmd.get(k) : null;
      if (!c || !r || !r.capped || r.rate === valueAt(key, t)) return bail();                                                     // only a running command still on the old rate
      if (!acts.restarts.has(k)) acts.restarts.set(k, []);
      acts.restarts.get(k).push(t);
      record(c.stage, `analyst restarted ${c.tool} at ${key} ${valueAt(key, t)} at ${at}`);
    }
    if (wasHeld && !acts.held.length) resume();       // a stop emptied the hold queue: the replay goes on (as after Run it)
    ui.confirm = null; all(); drawnLog.key = null; kick(true);
  }
  function releaseHead(kind, key) {             // Run it / Drop it / Remove IPs on the first held command (the button's own key)
    const k = acts.held[0], a = S.audit.find((x) => keyOf(x) === k);
    if (key !== k) { dirty.head = true; kick(true); return; }          // a stale button: not the command held now
    if (!a) { acts.held.shift(); return; }
    buildView();
    const t = V.clock, at = clock(t);
    if (kind === 'drop') { acts.dropped.set(k, t); record(a.stage, `analyst dropped command ${a.tool} (${a.stage}) at ${at}, before it ran`); }
    else if (kind === 'narrow') {
      const ips = [...ui.pick].sort((x, y) => ipNum(x) - ipNum(y)); if (!ips.length) return;
      acts.narrowed.set(k, { ips, t });
      record(a.stage, `analyst removed ${plural(ips.length, 'IP')} from ${a.tool} (${a.stage}) at ${at}: ${ips.join(', ')}`);
    } else record(a.stage, `analyst ran held command ${a.tool} (${a.stage}) at ${at}`);
    acts.held.shift(); acts.released.set(k, t); ui.pick.clear(); ui.pickOpen = false;
    if (!acts.held.length && !acts.scan) resume();
    all(); drawnLog.key = null; kick(true);
  }
  function setHold(on) {
    buildView();
    ui.hold = on;
    record('run', `analyst turned hold before each command ${on ? 'on' : 'off'} at ${clock(V.clock)}`);
    if (!on && acts.held.length) { for (const k of acts.held) { const a = S.audit.find((x) => keyOf(x) === k); if (a) { acts.released.set(k, V.clock); record(a.stage, `analyst ran held command ${a.tool} (${a.stage}) at ${clock(V.clock)} (hold turned off)`); } } acts.held = []; resume(); }
    all(); drawnLog.key = null; kick(true);
  }

  // ---------- interaction ----------
  function select(name) {
    const auto = !ui.pinned && name === focusName();
    ui.pinned = auto ? null : name; ui.confirm = ui.confirm?.kind === 'scan' ? ui.confirm : null;
    dirty.flow = dirty.detail = dirty.log = true; drawnLog.key = null;
    kick(true);
  }
  function unpin() { ui.pinned = null; dirty.flow = dirty.detail = dirty.log = true; drawnLog.key = null; kick(true); }
  const onClick = (e) => {
    const n = e.target.closest('[data-stage]'); if (n && E.nodes.contains(n)) { select(n.dataset.stage); return; }
    const c = e.target.closest('[data-go]'); if (c) { select(c.dataset.go); E.head.scrollIntoView({ block: 'nearest', behavior: M.reducedMotion() ? 'auto' : 'smooth' }); return; }
    if (e.target.closest('.ap-follow')) { unpin(); return; }
    const ask = e.target.closest('[data-ask]');
    if (ask && !ask.disabled) {
      const kind = ask.dataset.ask, same = ui.confirm?.kind === kind && (ui.confirm.key ?? ui.confirm.name) === (ask.dataset.key ?? ask.dataset.name);
      ui.confirm = same ? null : { kind, key: ask.dataset.key, name: ask.dataset.name };
      dirty.head = dirty.detail = true; kick(true); return;
    }
    if (e.target.closest('[data-cancel]')) { ui.confirm = null; dirty.head = dirty.detail = true; kick(true); return; }
    const d = e.target.closest('[data-do]'); if (d) { doAction(d.dataset.do, d); return; }
    const sp = e.target.closest('[data-spd]');
    if (sp && !sp.disabled && canAct) {
      buildView();
      const key = sp.dataset.key, cur = ui.pending[key] ?? valueAt(key, V.clock), step = STEP[key] || 1, mx = maxFor(key).max;
      const next = sp.dataset.spd === '+' ? Math.min(mx, cur + step) : Math.max(1, cur - step);
      if (next === valueAt(key, V.clock)) delete ui.pending[key]; else ui.pending[key] = next;
      dirty.detail = true; kick(true); return;
    }
    const nx = e.target.closest('[data-next]');
    if (nx && !nx.disabled) {
      const w = nx.dataset.next;
      if (w === 'pick') { ui.pickOpen = !ui.pickOpen; ui.pick.clear(); dirty.head = true; kick(true); return; }
      if (w === 'pickclose') { ui.pickOpen = false; ui.pick.clear(); dirty.head = true; kick(true); return; }
      releaseHead(w, nx.dataset.key); return;
    }
    if (e.target.closest('[data-leaveopen]')) { ui.leave = ui.leave ? null : { sel: new Set(), filter: '' }; dirty.detail = true; kick(true); return; }
    if (e.target.closest('[data-leaveclose]')) { ui.leave = null; dirty.detail = true; kick(true); return; }
    const ap = e.target.closest('[data-apply]'); if (ap) { doAction('apply', ap); return; }
    const un = e.target.closest('[data-unpend]'); if (un) { delete ui.pending[un.dataset.unpend]; dirty.detail = true; kick(true); return; }
    const rs = e.target.closest('[data-restart]'); if (rs) { doAction('restart', rs); }
  };
  root.addEventListener('click', onClick);
  const onChange = (e) => {
    const t = e.target;
    if (t.matches('[data-hold]')) { setHold(t.checked); return; }
    if (t.matches('[data-pick]')) {
      if (t.checked) ui.pick.add(t.dataset.pick); else ui.pick.delete(t.dataset.pick);
      const n = E.next.querySelector('.ap-pickn'); if (n) n.textContent = num(ui.pick.size);
      const b = E.next.querySelector('[data-next="narrow"]'); if (b) { b.disabled = !ui.pick.size; b.lastChild.textContent = ` IP${ui.pick.size === 1 ? '' : 's'}`; }
      return;
    }
    if (t.matches('[data-leave]') && ui.leave) {
      if (t.checked) ui.leave.sel.add(t.dataset.leave); else ui.leave.sel.delete(t.dataset.leave);
      const n = E.ctl.querySelector('.ap-leaven'); if (n) n.textContent = num(ui.leave.sel.size);
      const b = E.ctl.querySelector('[data-do="leave"]'); if (b) b.disabled = !ui.leave.sel.size;
    }
  };
  const onInput = (e) => {
    if (!e.target.matches('.ap-leave-q') || !ui.leave) return;
    ui.leave.filter = e.target.value; const q = e.target.value.trim().toLowerCase();
    for (const row of E.ctl.querySelectorAll('.ap-leave-l label')) row.hidden = Boolean(q) && !row.dataset.row.includes(q);
  };
  root.addEventListener('change', onChange);
  root.addEventListener('input', onInput);
  const onKey = (e) => {
    if (e.key === 'Escape') { if (ui.confirm) { ui.confirm = null; dirty.head = dirty.detail = true; kick(true); return; } if (ui.pinned) { unpin(); return; } }
    const n = e.target.closest?.('.ap-node'); if (!n || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
    e.preventDefault();
    const i = idxOf(n.dataset.stage) + (e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 1);
    const t = S.stages[Math.max(0, Math.min(S.stages.length - 1, i))]; if (!t) return;
    select(t.name); nodeEls.get(t.name)?.focus();
  };
  root.addEventListener('keydown', onKey);
  const ro = new ResizeObserver(() => { geo = null; dirty.flow = true; kick(true); });
  ro.observe(E.wrap);
  document.fonts?.ready.then(() => { if (root.isConnected) { geo = null; dirty.flow = true; kick(true); } });

  if (feed.state) { S = feed.state; kick(true); }
  const restop = () => { dirty.flow = dirty.head = dirty.detail = dirty.log = dirty.full = dirty.note = true; kick(true); };
  const unslot = readSlot(ctx, restop);   // T08b r2 MUST-1: a stop out on a run this view does not show

  return {
    destroy() {
      unslot();
      for (const off of offs) off();
      offs.length = 0;
      if (acts.held.length && !feed.playing) feed.play();      // never leave the shared replay paused by a held command
      for (const t of timers) clearTimeout(t);
      timers.clear(); clearTimeout(pending);
      if (raf) cancelAnimationFrame(raf);
      ro.disconnect();
      root.removeEventListener('click', onClick); root.removeEventListener('keydown', onKey);
      root.removeEventListener('change', onChange); root.removeEventListener('input', onInput);
      root.remove(); link.remove();
    },
    select,
    stopChanged() { restop(); unslot.again(); },   // SAFETY T08b
  };
}
