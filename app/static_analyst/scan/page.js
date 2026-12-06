// scan/page.js: "Scan this network" (P3, spec 2026-11-25 §5.3 and §6). Loopback only: it is served from the analyst
// bundle (/static/ui/analyst/scan/), which the LAN console never mounts, and only frame.js imports it, behind !LAN.
// The page shows what the engine answered and decides nothing: every value comes from the engine's own object
// (screen.lines verbatim, all through esc()), every click is one POST through send(), and nothing is ever resent.
import { getJSON, postAnswer } from '/static/ui/net.js';
import { esc } from '/static/ui/model.js';

const STEPS = ['Check network', 'Confirm', 'Scanning'];
const KIND = { created: 'created', modified: 'modified' };
// the clicks that answer the held engine answer, so they carry its id (P3-ANSWER-BIND-25N); `start` never does (B-1)
const ANSWER_BOUND = ['confirm', 'choose', 'use_site', 'new_site', 'cancel'];   // cancel: #34, it drops the shown proposal
// A1 (#32): the clicks that authorise a scan; one the server took starts the scan, so its start reads as that, never as step 1
const AUTHORISING = ['confirm', 'use_site', 'new_site'];
// ui-1 item 1: the top button's own word is this constant, never read from the template (which says "Checking…" until the first read)
const TOP_WORD = 'Scan this network';
const HOLD_WHY = 'Making sure the last scan has fully stopped';   // item 6: the settle hold's title (pen 29 Nov)
const MAX_SQ = 1024;                     // squares drawn at most (a /14 in /24 blocks); the rest is counted
let C = null;                            // the frame's page context (the form token)
let topBtn = null, topLabel = null, onState = null, onRefused = null, btnTimer = null;
let pending = false;                     // a call is on its way: one click = one POST (QSPN-DRAFT-2)
let calls = [];                          // what each call button of the shown screen posts (index = data-call)
let building = [];                       // the calls of the screen being built; draw() makes them the shown ones
let shownId = null;                      // the answer id of the shown screen (P3-ANSWER-BIND-25N)
let page = null;                         // the mounted page: { refresh }
// Swayam 30 Nov 15:10 ("when I go for another scan it skips the first page"): opening Scan shows the start screen, even when the
// slot still holds an earlier answer (a finished run, or a proposal left unconfirmed). That answer shows again only after a click
// on this page; a live scan (running / starting) always shows.
// SCAN-REPEAT-30N (Swayam 30 Nov, after a finished scan the top button "skips" the start screen "straight to acknowledgement": "I want
// whole Process to reapeat again"): the top button (and Home's, which frame.js forwards to it) sends nothing. It opens this start
// screen ('top': over any earlier answer, a refusal too), and only the start screen's own button sends the start, so every
// scan is start screen -> the network checked again -> what will be scanned + its own OK
let atEntry = false;                     // false | true (Scan opened) | 'top' (the top button opened it)
const entryStart = (st) => Boolean(atEntry) && st?.phase === 'answered'
  && (atEntry === 'top' || ['ran', 'ask', 'choose'].includes(st?.answer?.status))
  && !(st?.answer?.status === 'ran' && st.run && st.run.state === 'running');
let clickRefused = false;                // the last call was refused (a 409, or no 2xx): shown once, never resent
let refusedLine = '';                    // that refusal's own line from the server ('' = the out-of-date screen's own words)
// NEXT 468 r1 (MF3, 468-STOP-SHOWN-3D): a start refused for a run whose engine stopped while its recorded tool groups live on names
// that run (the server's site + run id, never the page's guess), and carries that run's Stop when the state route offers it
// (stop_ready names the same run: the manager arms it only for groups it read and can kill; an unreadable record gets none, m1).
// The offer stays while stop_ready names that run and goes when it does not; its Stop is one confirm, then one POST.
let refusedRun = null;                   // the run the last refused click named: { site, run_id }, names the server makes only
let shownNamed = null;                   // the run the shown refusal names (draw sets it each time)
let offer = null;                        // { site, run_id, line }: the Stop the refusal carries
let offerAsk = false;                    // its confirm is open
let offerOut = false;                    // its one POST is on its way
let stopSaid = null;                     // { text, bad }: what that Stop's answer said, shown (as text) until the next click
let onStopAsked = null;                  // frame.js: the top bar's Stop reads again after it (stopBox.update)
// item 9 (pen 28 Nov): a refused click says the server's reason, except the real stale case: a 409 whose line is the stale
// sentence (manager.py STALE_SCREEN, word for word), or a 403 (an old form token after a console restart). No body, no
// string detail, or no answer at all keeps the out-of-date screen as it was. One line, whitespace folded, capped, then esc()
const STALE_LINE = 'This screen is out of date: ask again';
const LINE_MAX = 200;
// item 31 c (R3: the 409 line under the heading starts lower case): a server sentence opens a heading or a paragraph here, so
// its first letter goes up on display only; the text the server sent (and refusalLine's stale-line test) is unchanged
const upFirst = (t) => (typeof t === 'string' && t ? t.charAt(0).toUpperCase() + t.slice(1) : t);
let lastPhase = null, lastStopping = false, lastFailed = false, lastSt = null;
// A1 (#32): an authorising click the server took (2xx or slow). Until the run is seen live its start reads "Authorised. Starting
// the scan…" at step 3; a start that ends before it is seen live says so at step 3 through the hold below, then shows the true
// state. Cleared once the run is seen running, on any stop or failed stop, or once nothing is starting and no hold is on
let launched = false;
// review 5ee339d9 NIT-a: a call answered (2xx or slow) and no read started since: the top button stays off, so a repaint from the
// Stop's lines with the old idle phase never offers a second start (it would be refused for this console's own call)
let callGen = 0, unread = false;
const readFrom = (gen) => { if (gen === callGen) unread = false; };   // a good read that was asked after the newest answer
// A3 second guard: this tab's Stop showed a line since the last read of a live run with no stop in it (a later run spends it)
let stopLine = false;
// SAFETY B1-scan r2 (review r1 MUST-1): on a real failed stop the engine exits, the slot frees and the state route reads idle with
// no stop fields for up to TOOLS_GONE_WAIT (2 s, manager.py) before stop_failed is set. So the button and this page also follow
// the Stop's own lines (the frame's test: ctx.stopFailed / ctx.stopping since T07b, else the same DOM test as frame.js), re-read
// on every change of those lines, and once a stop is seen they keep reading every 2 s, held, until the reads have shown no stop
// for SETTLE_MS (longer than that gap). The button is held until the first good read (SHOULD-1).
const SETTLE_MS = 4000;
let ready = false, stopSeen = false, seenWhy = '', cleanSince = 0, btnSeq = 0, stopObs = null, obsTimer = null, obsSig = '', wiredAt = 0;
const LIVE_PH = ['running', 'starting'];
// a load (or reload) inside that gap has seen no stop yet: it keeps reading every 2 s for SETTLE_MS too, so a stop_failed set then is seen
const justLoaded = () => Date.now() - wiredAt < SETTLE_MS;
// item 6 (Swayam 29 Nov, shot 13: "Checking…" after the scan finished; pen go (1)): while a run is live the button read the state
// route only every 10 s, so its end (and the r3 MUST-1 hold below) came up to 10 s after the card said complete. readNow (the frame,
// when the shown run's feed reads ended) asks for a read at once and, while the state route still reads live, every 2 s for up to
// END_FOLLOW_MS. It only asks sooner: the hold, SETTLE_MS and the two-read release are publish()'s, unchanged
const END_FOLLOW_MS = 30000;   // shorter than post_grace (120 s): a state route still live after that falls back to the 10 s reads, as before
let feedEndedAt = -Infinity;
const endFollow = () => LIVE_PH.includes(lastPhase) && Date.now() - feedEndedAt < END_FOLLOW_MS;
const shows = (sel) => [...document.querySelectorAll(sel)].some((l) => !l.hidden);
const domFailed = () => (typeof C?.stopFailed === 'function' ? C.stopFailed() : shows('.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]'));
const domStopping = () => (typeof C?.stopping === 'function' ? C.stopping() : shows('.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]'));
// r3 SHOULD-1: a fresh load at idle or answered holds too, for SETTLE_MS (a reload can land in that gap), unless no scan was ever
// run or the answer held is a proposal being read (ask / choose: its confirm is a start, which the server refuses in the gap)
let lastAsk = false;
// NEXT 250: the last click anywhere on the Scan page (Escape's Cancel too: its click has detail 0) or on the top Scan button came
// from a key (Enter or Space: a click with detail 0)
let keyLed = false;
const quietLoad = () => justLoaded() && (lastPhase === 'idle' || (lastPhase === 'answered' && !lastAsk)) && !firstRun();
const stopHeld = () => lastStopping || stopSeen || domStopping() || quietLoad();
// what a hold says: a stop seen (a read or the Stop's lines) is 'Stopping…'; a run that just ended or a fresh load is 'Checking…'
const holdWord = () => (lastStopping || domStopping() || seenWhy === 'stop' ? 'Stopping…' : 'Checking…');
function hold(why) { seenWhy = why === 'stop' || (stopSeen && seenWhy === 'stop') ? 'stop' : 'check'; stopSeen = true; cleanSince = 0; }
// any line of the Stop that follows a stop click (not its button, not "not yet"): a stop happened, so hold through the gap
const STOP_SEEN = '.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"], .ui-stop [data-stop-line="stopped"], .ui-stop [data-stop-line="done"], '
  + '.ui-stop [data-stop-line="stale"], .ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]';

const list = (x) => (Array.isArray(x) ? x : []);
const each = (xs, fn) => list(xs).map(fn).join('');
function style() {
  if (document.querySelector('link[data-scan-style]')) return;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.dataset.scanStyle = '1'; link.href = new URL('./style.css', import.meta.url).href;
  document.head.appendChild(link);
}

// ---------- times (the machine's own clock) ----------
const okDate = (iso) => Boolean(iso) && !Number.isNaN(new Date(iso).getTime());
const hhmm = (iso) => (okDate(iso) ? new Date(iso).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false }) : '—');
const dayTime = (iso) => (okDate(iso) ? [new Date(iso).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' }), hhmm(iso)].join(' ') : '—');
const mins = (run) => {
  const s = Number(run && run.elapsed_s);
  if (run && run.elapsed_s != null && Number.isFinite(s) && s >= 0) return Math.floor(s / 60);
  const t = Date.parse(run && run.started);
  return Number.isFinite(t) ? Math.max(0, Math.floor((Date.now() - t) / 60000)) : '—';
};

// ---------- addresses: the grid draws the screen's own values only ----------
const ipNum = (s) => {
  const p = String(s ?? '').split('.');
  if (p.length !== 4) return null;
  const n = p.map(Number);
  return n.every((x, i) => Number.isInteger(x) && x >= 0 && x <= 255 && String(x) === p[i]) ? ((n[0] * 256 + n[1]) * 256 + n[2]) * 256 + n[3] : null;
};
const ipText = (n) => [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
const cidrOf = (c) => {
  const cut = String(c ?? '').split('/'), base = ipNum(cut[0]), len = Number(cut[1]);
  if (cut.length !== 2 || base == null || !Number.isInteger(len) || len < 0 || len > 32) return null;
  const size = 2 ** (32 - len);
  return { start: base - (base % size), size, len };
};
// screen.binds.cidr and .fragile, and proposal.networks[] (this machine, the gateway): nothing else, no device.
// A square can be this machine, the gateway and fragile at once: k is its main mark (this machine, else the gateway,
// else fragile), f says fragile on every fragile square, g the gateway in this machine's square, marks names them all.
function gridOf(a) {
  const b = a?.screen?.binds, net = cidrOf(b?.cidr);
  if (!net) return null;
  const nw = list(a.proposal?.networks).find((n) => n && n.cidr === b.cidr) || {};
  const me = ipNum(nw.scanner_ip), gw = ipNum(nw.gateway_ip), frag = list(b.fragile).map(cidrOf).filter(Boolean);
  const per = net.len >= 24 ? 1 : 256, total = net.size / per, shown = Math.min(total, MAX_SQ);
  const squares = [];
  for (let j = 0; j < shown; j++) {
    const lo = net.start + j * per, hi = lo + per - 1, has = (x) => x != null && x >= lo && x <= hi;
    const isMe = has(me), isGw = has(gw), isF = frag.some((f) => f.start <= hi && f.start + f.size - 1 >= lo);
    const k = isMe ? 'me' : isGw ? 'gw' : isF ? 'fragile' : '';
    squares.push({ k, f: isF, g: isMe && isGw, lo, per, marks: [isMe && 'this machine', isGw && 'gateway', isF && 'fragile, not probed'].filter(Boolean) });
  }
  return { cidr: b.cidr, squares, blocks: per > 1, more: total - shown };
}

// ---------- calls: every call button is made here, and every click goes through send() ----------
function callBtn(label, fields, cls = '', sub = '') {
  const i = building.push(Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, String(v ?? '')]))) - 1;
  return `<button type="button" class="btn ${esc(cls)}" data-call="${esc(i)}">${sub ? `<b class="mono">${esc(label)}</b><small>${esc(sub)}</small>` : esc(label)}</button>`;
}
function disableCalls() {
  document.querySelectorAll('[data-call]').forEach((b) => { b.disabled = true; });
  // review S-a (a8ac94c2): Cancel too, so a Cancel or Escape after a taken Confirm (before the redraw) never sends a stale cancel
  // whose refusal would undo the authorised screen (A1); the redraw makes new buttons
  document.querySelectorAll('[data-sc-cancel]').forEach((b) => { b.disabled = true; });
  if (topBtn) topBtn.disabled = true;
}
async function send(fields) {
  if (pending) return null;
  pending = true;
  disableCalls();
  const body = new URLSearchParams({ ...fields, token: String(C?.token ?? '') });
  if (ANSWER_BOUND.includes(fields.action)) body.set('answer', String(shownId ?? ''));
  try { return await postAnswer('/ui/scan', body, 120000); } finally { pending = false; }
}
// The server's line for a refused click, or '' for the out-of-date words; r is send()'s answer: an
// object with status and json, 'slow' or false
function refusalLine(r) {
  if (!r || typeof r !== 'object' || r.status === 403) return '';
  // every control character or space folds to one space (no regex literal on this page)
  const d = r.json && typeof r.json === 'object' && typeof r.json.detail === 'string'
    ? Array.from(r.json.detail, (ch) => (ch <= ' ' ? ' ' : ch)).join('').split(' ').filter(Boolean).join(' ') : '';
  if (!d || d === STALE_LINE) return '';
  return d.length > LINE_MAX ? d.slice(0, LINE_MAX - 1) + '…' : d;
}
// After a call: read the state once (a 409 running shows the Scanning card; a refused click shows its line or "out of date").
// Anything but a 2xx or a slow answer is a refused click, a busy answer too.
function afterCall(r, action = '') {
  const ok = r === 'slow' || Boolean(r && typeof r === 'object' && r.status >= 200 && r.status < 300);
  clickRefused = !ok;
  launched = ok && AUTHORISING.includes(action);
  refusedLine = ok ? '' : refusalLine(r);
  refusedRun = ok ? null : namedRun(r);
  if (ok) { callGen += 1; unread = true; }
  // review 94dac4de NIT-1: a call the server refused (a 4xx) started nothing, so this tab's follow mark ends now, not CALL_SEEN_MS
  // later (a 409 for another tab's run on this console reads here: true at once, so the mark would be seen and could follow that run)
  if (onRefused && action !== 'cancel' && r && typeof r === 'object' && r.status >= 400 && r.status < 500) { try { onRefused(); } catch { /* the mark lapses as before */ } }
  if (page) page.refresh(); else readButton();
}
async function onClick(e) {
  keyLed = e.detail === 0;
  const x = e.target.closest('[data-sc-cancel]');
  if (x) { if (!x.disabled) cancel(); return; }   // off while a call is out or after one was taken (review S-a); send() also refuses a second
  // NEXT 468 r1 (MF3): the refusal's Stop: open its confirm, keep the tools (closes it, sends nothing), or stop them (one POST)
  const y = e.target.closest('[data-sc-oldstop-yes]');
  if (y) { if (!y.disabled && offer && offerAsk && !offerOut && !pending) stopEarlier(offer); return; }
  const k = e.target.closest('[data-sc-oldstop-keep]');
  if (k) { if (!k.disabled) { offerAsk = false; if (page) page.refresh(); } return; }
  const o = e.target.closest('[data-sc-oldstop]');
  if (o) { if (!o.disabled && offer && !offerOut) { offerAsk = true; stopSaid = null; if (page) page.refresh(); } return; }
  const b = e.target.closest('[data-call]');
  if (!b || b.disabled) return;
  const fields = calls[Number(b.dataset.call)];
  if (!fields) return;
  if (!pending) stopSaid = null;
  const r = await send(fields);
  if (r === null) return;
  atEntry = false;    // NEXT 287 r2 M2: only once the call went out and came back: a poll while it is out redraws the entry screen, never the old answer
  afterCall(r, fields.action);
}
// #34 (SAFETY): Cancel drops the shown proposal on the server (action=cancel with its answer id: it launches nothing), then leaves
// for Live as before, so Scan reopens on the true state. A refused or failed cancel changes nothing on the server, and Scan shows
// that state here at once, with the server's line when it gave one. One click is one POST (send), never resent
async function cancel() {
  stopSaid = null;
  const r = await send({ action: 'cancel' });
  if (r === null) return;
  // review S2: only a 2xx leaves; a refused, failed or unanswered cancel stays and shows the true state (and why)
  if (r && typeof r === 'object' && r.status >= 200 && r.status < 300) { location.hash = '#/dashboard'; return; }
  afterCall(r, 'cancel');
}
// NEXT 468 r1 (MF3): the refusal's Stop for the run it named: one POST (send: never a second while one is out), action=stop with
// that run id and the form token, nothing else. The answer is read allow-only: a 202 cleaned or nothing for exactly that run, with
// a cleanup that read the record (unchecked false), named no junk line and left no group, says what it cleared; any other answer
// (a 409, no answer, a 202 of another shape) says the tools were not confirmed stopped, with the server's own line when it gave one.
// Then the state is read again (the offer goes once stop_ready no longer names the run) and the top bar's Stop reads again too.
const CLEARED_WORDS = { cleaned: 'The tool processes the earlier scan left behind were stopped.', nothing: 'Nothing the earlier scan left behind was still running.' };
const count0 = (n) => Number.isInteger(n) && n >= 0;
function oldStopLine(r, run) {
  const j = r && typeof r === 'object' && r.json && typeof r.json === 'object' ? r.json : null;
  const c = j && j.cleanup && typeof j.cleanup === 'object' ? j.cleanup : null;
  const cleared = Boolean(c) && count0(c.cleared) && count0(c.already_gone) && c.left === 0 && c.junk === 0 && c.unchecked === false;
  const word = j && typeof j.status === 'string' && Object.hasOwn(CLEARED_WORDS, j.status) ? j.status : null;
  if (j && r.status === 202 && j.stopped === run && word && cleared && (word === 'cleaned') === (c.cleared > 0)) return { text: CLEARED_WORDS[word], bad: false };
  const why = r && typeof r === 'object' && r.status === 409 ? refusalLine(r) : '';
  return { text: "The earlier scan's tools were not confirmed stopped. " + (why ? upFirst(why) + '.' : 'Check by hand that none of them is still running.'), bad: true };
}
async function stopEarlier(o) {
  offerOut = true; offerAsk = false;
  let r = null;
  // r1 n6: the offer's own site goes with it, and the server acts only when its offer names exactly that (site, run)
  try { r = await send({ action: 'stop', run: o.run_id, site: o.site }); } finally { offerOut = false; }
  if (r === null) return;
  stopSaid = oldStopLine(r, o.run_id);
  if (onStopAsked) { try { onStopAsked(); } catch { /* the top bar reads at its own pace */ } }
  if (page) page.refresh(); else readButton();
}
// SCAN-REPEAT-30N: no POST here; the start screen it opens has the one start button (mount keeps 'top'; a page already shown redraws)
// (review N2: 'top' stays set when the page is left with no click; a later Scan visit then shows the start screen, over a refusal too.
// That fails safe (the start screen sends nothing by itself) and destroy leaves it, so a remount of this route keeps the top click's)
function onTopClick(e) {
  keyLed = e?.detail === 0;
  atEntry = 'top';
  if (location.hash !== '#/scan') { location.hash = '#/scan'; return; }
  if (page) page.refresh();
}

// ---------- the top-bar button and the dashboard card hook ----------
// a good read of the state route: what it says, and the Stop's own lines, together (a stop seen by either one holds the button)
function publish(st) {
  const was = lastPhase;
  lastPhase = st?.phase || null;
  lastAsk = ['ask', 'choose'].includes(st?.answer?.status);
  lastSt = st;
  if (LIVE_PH.includes(lastPhase) && st?.stopping !== true) stopLine = false;
  lastFailed = st?.stop_failed === true || domFailed();
  // the state route's stopping holds in every phase (fail closed): the stop's finishing window can read idle with stopping (T08b r3)
  lastStopping = !lastFailed && (st?.stopping === true || domStopping());
  if (lastFailed || lastStopping) hold('stop');
  // r3 MUST-1: a stop from another tab or console can be over between two reads (no read says stopping, this tab's Stop shows
  // nothing): any move from running or starting to idle or answered holds SETTLE_MS too, so the gap's stop_failed is still read
  // (a check that ends in a proposal, ask / choose, is no run: its confirm is a start, which the server refuses in the gap)
  else if (LIVE_PH.includes(was) && !LIVE_PH.includes(lastPhase) && !lastAsk) hold('check');
  // A3 (ui-1, frame.js PAGE_CTX.stopConfirmed): a stop this console's manager answered 202 `stopped` (only once the engine is
  // reaped, its tool groups are gone and run.json no longer reads running; a failure is set only on the other path, in the same
  // locked step), and the shown run's feed has ended: no stop_failed can follow, so the hold ends now, not SETTLE_MS later.
  // Exactly true only: a frame without the hook keeps the settle below. And only while this tab's own Stop line is newer than the
  // last read of a live run (stopLine): a confirmation left over from an earlier run never ends a later run's hold
  else if (stopSeen && stopLine && C?.stopConfirmed?.() === true && st?.stopping !== true && st?.stop_failed !== true) { stopSeen = false; seenWhy = ''; cleanSince = 0; }
  else if (stopSeen) { cleanSince = cleanSince || Date.now(); if (Date.now() - cleanSince >= SETTLE_MS) { stopSeen = false; seenWhy = ''; } }
  if (launched && (lastPhase === 'running' || lastFailed || seenWhy === 'stop' || (!LIVE_PH.includes(lastPhase) && !stopHeld()))) launched = false;
  ready = true;
  paint();
  if (onState) { try { onState(st); } catch (err) { console.warn('scan card', err); } }
}
// rehearsal 27 Nov Q4: the button follows the same phase as the bar; a stop under way or not confirmed never enables it (every
// start is refused then, manager.py), so it says why instead; held until the first good read
function paint() {
  observeStop();
  if (!topBtn) return;
  const running = lastPhase === 'running', starting = lastPhase === 'starting', failed = lastFailed || domFailed(), stopping = !failed && stopHeld();
  // SCAN-REPEAT-30N + SCAN-TOP-A-30N (settles NEXT 287 M3): the top button sends nothing, it opens the start screen, so it is on over
  // a held proposal too (a new proposal still needs its own OK on its own screen); A1 and ui-1 item 2 (B7): off while a call or a
  // scan is starting, running or stopping, each with its own words; held until the first good read
  topBtn.disabled = !ready || pending || unread || running || starting || failed || stopping;
  if (topLabel) topLabel.nodeValue = failed ? 'Stop not confirmed' : stopping || !ready || unread ? holdWord() : running ? 'Scan running'
    : starting ? (launched || lastSt?.here !== true || lastSt?.kind !== 'quickstart' ? 'Starting…' : 'Checking…') : TOP_WORD;
  // item 6 (pen go (2)): the settle hold says why on hover; the label stays "Checking…"
  if (!failed && stopping && holdWord() === 'Checking…') topBtn.title = HOLD_WHY; else topBtn.removeAttribute('title');
}
// one observer on the Stop's lines: a change paints at once, then reads the state route (the page's loop when it is shown)
function observeStop() {
  const box = document.querySelector('.ui-stop');
  if (!box || stopObs) return;
  stopObs = new MutationObserver(() => {
    const sig = domFailed() + '|' + domStopping() + '|' + shows(STOP_SEEN);     // NIT-3: a poll that changes no line reads nothing
    if (sig === obsSig) return;
    obsSig = sig;
    if (shows(STOP_SEEN)) { hold('stop'); stopLine = true; }
    paint(); clearTimeout(obsTimer); obsTimer = setTimeout(() => (page ? page.refresh() : readButton()), 300);
  });
  stopObs.observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });
}
const goodRead = (st) => st !== null && typeof st === 'object' && typeof st.phase === 'string';      // NIT-1: a 2xx with no phase is no read
async function readButton() {
  clearTimeout(btnTimer); btnTimer = null;
  const my = ++btnSeq, gen = callGen;   // NIT-4: an older read that answers late is dropped
  let ok = false;
  try { const st = await getJSON('/api/scan/state'); if (my !== btnSeq) return; if (goodRead(st)) { readFrom(gen); publish(st); ok = true; } } catch { /* kept as it was: read again below */ }
  if (my !== btnSeq || page) return;    // the page, when shown, reads for both
  const ms = !ok ? 5000 : lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000 : lastPhase === 'starting' || lastPhase === 'running' ? 10000 : 0;
  if (ms) btnTimer = setTimeout(readButton, ms);
}
export function wireButton(btn, ctx) {
  C = ctx; topBtn = btn; onState = typeof ctx?.onState === 'function' ? ctx.onState : null;
  onRefused = typeof ctx?.callRefused === 'function' ? ctx.callRefused : null;   // frame.js endTabCall (NIT-1)
  onStopAsked = typeof ctx?.stopAsked === 'function' ? ctx.stopAsked : null;     // frame.js stopBox.update (NEXT 468 r1)
  style();
  topLabel = [...btn.childNodes].reverse().find((n) => n.nodeType === 3 && n.nodeValue.trim()) || null;
  wiredAt = Date.now();
  btn.disabled = true;                  // SHOULD-1: held until the first good read (the template may start it disabled; this sets it from the first read)
  btn.addEventListener('click', onTopClick);
  paint();                              // ui-1 item 1: "Checking…", off, from the wiring on: no flash of the start word before the first read
  readButton();
}
// item 6: the frame saw the shown run's feed end. No button wired (LAN, a failed wiring): nothing. The page shown: its own refresh
// (it reads for both); else readButton. Each clears its own timer and drops an older read's late answer, so it is one loop, never two.
// endKey (pen read of 9d23f3e3): the frame calls this on every feed answer while the run reads ended; only the first call for a run
// (its site/run key) reads at once and starts END_FOLLOW_MS, so later ones never stretch the 2 s reads past it
let endKey = null;
export function readNow(key = '') {
  if (!topBtn || key === endKey) return;
  endKey = key;
  feedEndedAt = Date.now();
  if (page) page.refresh(); else readButton();
}

// ---------- the running scan (the page, and the dashboard while a run started anywhere is running) ----------
// "step 3 of 9, Checking which network doors are open, this step about 40 % (estimate)": each part only when the
// server sent it (P2 §7.4); past its estimate the step "is taking longer than estimated", with no figure. Plain text,
// put on the page only through esc() (so no template literal here: every ${} in this file is markup's)
function progressWords(run) {
  const parts = [];
  if (run.step != null && run.steps != null) parts.push('step ' + run.step + ' of ' + run.steps);
  if (run.step_name != null) parts.push(String(run.step_name));
  if (run.step_over === true) parts.push('this step is taking longer than estimated');
  else if (run.step_pct != null) parts.push(Number(run.step_pct) === 0 ? 'this step has just started' : 'this step about ' + run.step_pct + '% (estimate)');
  return parts.join(', ');
}
// a run started elsewhere (here false: another console's, a CLI run): what it is doing and how to stop it by hand;
// no Stop here (I-8)
export function scanningCard(st) {
  const run = st && st.run ? st.run : null;
  return `<section class="panel sc-card sc-out" data-testid="scanning-card"><div class="panel-b">
    <h2><span class="live-dot"></span>Scanning ${esc(run ? run.site_name : st?.site)}</h2>
    ${run ? `<p>${esc(progressWords(run))}</p><p>started ${esc(hhmm(run.started))}, running ${esc(mins(run))} min</p>` : "<p>This scan's folder is not there yet</p>"}
    <p class="muted sc-sm">refreshes every 10 s</p><p>Results appear when the scan finishes</p>
    <p><span class="sc-tag">Started outside this console</span></p>
    <p class="steel sc-sm">To stop it: use the console that started it, or check the run's folder under <code>runs/</code> and restart this console</p>
  </div></section>`;
}
// this console's own running scan: one line and its live dashboard, where its Stop is (P2-AFTER-START-26N, P2b)
function ownRunLine(st) {
  return `<section class="panel sc-card" data-testid="own-run"><div class="panel-b">
    <h2><span class="live-dot"></span>Your scan is running</h2>
    <a class="btn small" href="/ui?site=${esc(encodeURIComponent(st.site ?? ''))}&amp;run=${esc(encodeURIComponent(st.run_id ?? ''))}#/dashboard">Watch it live</a>
  </div></section>`;
}
// this console's own running scan on the Scan page itself (01-scan-running, B1): the run's own words, the step estimate as a bar
// only when the server sent a percent (never past its estimate), the same live link twice (Watch it live, Open the live map),
// and what Stop does: Stop itself is the top bar's (uistop.js), never a control here
const pctOf = (run) => {
  const n = Number(run && run.step_pct);
  return run && run.step_pct != null && run.step_over !== true && Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : null;
};
// the run's live page (the same href ownRunLine has), escaped for an attribute
function liveHref(st) {
  return `/ui?site=${esc(encodeURIComponent(st.site ?? ''))}&amp;run=${esc(encodeURIComponent(st.run_id ?? ''))}#/dashboard`;
}
// the frame mounts the top bar's Stop for the site and run it opened on (PAGE_CTX site, runId): when that is not this scan,
// the page says so and links to this scan's page instead of pointing at a Stop that is not there (render 27 Nov, Q to the pen)
const barHolds = (st) => !!C && C.site === st.site && C.runId === st.run_id;
function ownRunScreen(st) {
  const run = st && st.run ? st.run : null;
  return `<div class="sc-run" data-testid="own-run"><div class="sc-run-col">
    <section class="panel sc-runcard"><div class="panel-b">
      <p class="sc-livehead"><span class="live-dot"></span>Your scan is running</p>
      <h2 class="sc-hero">Scanning ${esc(run ? run.site_name : st.site)}</h2>
      ${run ? `<p class="sc-prog">${esc(progressWords(run))}</p>${pctOf(run) != null ? `<div class="sc-bar" aria-hidden="true"><i style="width:${esc(pctOf(run))}%"></i></div>` : ''}<p class="sc-meta"><span>started ${esc(hhmm(run.started))}, running ${esc(mins(run))} min</span><span>refreshes every 10 s</span></p>` : "<p class=\"sc-prog\">This scan's folder is not there yet</p>"}
      <div class="row sc-actions"><a class="btn primary" href="${liveHref(st)}">Watch it live</a><span class="sc-sm steel">Results appear when the scan finishes</span></div>
    </div></section>
    <section class="panel sc-stopnote"><div class="panel-b"><div class="sc-stopnote-h"><h2>Stop</h2><span class="mono sc-sm steel">top bar, every page, while this scan runs</span></div>
      <p>Stop scan asks first: <q>Stop this scan? The steps not finished will read 'not checked'.</q> <b>Yes, stop it</b> or <b>Keep scanning</b>. One click sends one stop, never resent.</p>
      ${barHolds(st) ? '' : `<p class="sc-barelse">The top bar's Stop is not this scan's: <a href="${liveHref(st)}">open this scan</a> to bring its Stop scan button into the top bar.</p>`}
      <p class="steel sc-sm">No second scan starts while this one runs: the Scan button is replaced by the live line and Stop until it ends.</p></div></section>
  </div>
  <section class="panel sc-mapcard"><span class="sc-mapcap">The live map: devices light up as they are found</span><a class="btn sc-mapbtn" href="${liveHref(st)}">Open the live map</a></section></div>`;
}
// the running scan's card: this console's own (here, its site known) is the line and the link, any other the card; on the
// Scan page itself (page = true) this console's own run is the page's running screen
export function runCard(st, page = false) {
  return st && st.here === true && st.site ? (page ? ownRunScreen(st) : ownRunLine(st)) : scanningCard(st);
}
// once per run id (a sessionStorage mark): this console's own run, its folder known, opens its live dashboard (P2b: the
// signal flow of that run, never the classic run page); back on #/scan
// the operator sees the line and the link, never a second jump (P5)
// NEXT 249 c: the manager keeps phase running after a failed stop (stop_failed), so a new tab on #/scan would land on Live: while the
// stop failed (the page's own test, screenHTML) it never jumps and never spends the mark; the page shows the stop-failed card
function jumpOnce(st) {
  if (!(st && st.phase === 'running' && st.here === true && st.site && st.run_id)) return false;
  if (st.stop_failed === true || domFailed()) return false;
  const mark = 'scan-run-opened:' + st.run_id;
  try {
    if (sessionStorage.getItem(mark)) return false;
    sessionStorage.setItem(mark, '1');
  } catch { return false; }
  location.assign('/ui?site=' + encodeURIComponent(st.site) + '&run=' + encodeURIComponent(st.run_id) + '#/dashboard');
  return true;
}

// ---------- the screens ----------
// A1 (#32): the hold after an authorised start that ended before it was seen live (a run-ended 'Checking…' hold, no stop in it)
const launchHold = (st) => launched && st?.phase !== 'running' && st?.phase !== 'starting' && stopHeld() && holdWord() === 'Checking…';
// A6 (#33): how a saved run ended, as the stepper's small word under "Scanning"
const ENDED_WORD = { stopped: 'stopped', interrupted: 'interrupted', failed: 'failed' };
// review M1: `partial` went to the end (a scan stage failed or the fragile block held; the report stages ran): finished, flagged
const RAN_TO_END = ['done', 'partial'];
function stepOf(st, refused) {
  const ph = st?.phase, a = st?.answer, s = a && a.status;
  if (st?.stop_failed === true || domFailed()) return { cur: 0, stop: false };
  if (launchHold(st)) return { cur: 3, stop: false };                    // A1: authorised, the scan's own step
  if (ph !== 'running' && stopHeld()) return { cur: 0, stop: false };     // NIT-3
  if (ph === 'running') return { cur: 3, stop: false };
  if (ph === 'starting') return { cur: launched && st?.here === true ? 3 : 1, stop: false };   // A1: an authorised start is step 3, never step 1 again
  if (refused) return { cur: 2, stop: false };
  if (entryStart(st)) return { cur: 0, stop: false };                     // NEXT 287 r2 N1: below refused, as screenHTML orders them
  if (ph !== 'answered') return { cur: 0, stop: false };
  if (!a) return { cur: 1, stop: true };
  if (s === 'ask') return { cur: 2, stop: false };
  if (s === 'choose') return { cur: 1, stop: false };
  // A6 (#33): every step done only for a run that went to the end (done, or partial: review M1); a stopped, interrupted or failed one stops at Scanning, with its word
  if (s === 'ran') return st.run && st.run.state === 'running' ? { cur: 3, stop: false } : st.run && RAN_TO_END.includes(st.run.state) ? { cur: 4, stop: false }
    : { cur: 3, stop: true, word: st.run ? ENDED_WORD[st.run.state] || 'ended' : 'stopped' };   // NEXT 172 (2): no saved state: Scanning stopped
  return { cur: 1, stop: true };                      // refused: step 1 stopped
}
function stepsHTML(st, refused) {
  const p = stepOf(st, refused);
  return `<ol class="sc-steps" aria-label="Steps">${each(STEPS, (w, i) => `<li data-s="${i + 1 < p.cur ? 'done' : i + 1 === p.cur ? (p.stop ? 'stopped' : 'now') : 'todo'}"${i + 1 === p.cur ? ' aria-current="step"' : ''}><span class="sc-n">${esc(i + 1)}</span>${esc(w)}${i + 1 === p.cur && p.stop ? `<small>${esc(p.word || 'stopped')}</small>` : ''}</li>`)}</ol>`;
}
function screenHTML(st, refused, line = '') {
  const ph = st?.phase, a = st?.answer, s = a && a.status;
  if (st?.stop_failed === true || domFailed()) return stopFailedScreen(st || {});
  // ^ a failed stop's tool lives on or cannot be checked (O-1): every start is refused, so no start button (P2 final I-2); the slot
  // can still read "running", or idle with no stop fields (r2: the gap after the engine exits): never any other screen over it.
  // A stop still under way (or inside that gap) shows its own card, never a start
  if (ph !== 'running' && ph !== 'starting' && stopHeld()) return launchHold(st) ? launchingScreen(false) : stoppingScreen(holdWord());
  return ph === 'running' ? runCard(st, true) : ph === 'starting' ? (launched && st?.here === true ? launchingScreen(true) : startingScreen(st))
    : offerOut ? oldStoppingScreen() : offer ? offerScreen(offer) : refused ? staleScreen(line) : ph !== 'answered' || entryStart(st) ? startScreen()
    : !a ? noAnswerScreen(st) : s === 'ask' && a.cover != null ? coverScreen(a) : s === 'ask' ? askScreen(a) : s === 'choose' ? chooseScreen(a)
      : s === 'ran' ? ranScreen(st) : refusedScreen(a);
}
// this console's own quickstart call, its own classic start, else another console's scan before its run folder (a
// marker): never "this machine's" check (NEXT 119)
// UI polish item 2 (A Horizon): this console's own check gets the landscape behind it (sc-hz); the other two words do not
function startingScreen(st) {
  const here = Boolean(st && st.here === true);
  return `<section class="panel sc-msg sc-starting${here && st.kind === 'quickstart' ? ' sc-hz' : ''}"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>${here && st.kind === 'quickstart' ? "Checking this machine's network" : here ? 'A scan is starting' : 'A scan is starting outside this console'}</h2>${here && st.kind === 'quickstart' ? "<p class=\"steel\">Reads this machine's own address, network and gateway. Nothing is scanned yet.</p>" : ''}<p class="sc-dots" aria-hidden="true"><i></i><i></i><i></i></p></div></section>`;
}
// A1 (#32): a start the operator authorised, from the click until its run is seen live (on: Live opens then, jumpOnce), or, when
// it ended before that, the run-ended hold after it (the true state shows once the hold is over). No call button in either
function launchingScreen(on) {
  return on
    ? '<section class="panel sc-msg sc-starting" data-testid="launching"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>Authorised. Starting the scan…</h2><p>Live opens as soon as the scan begins.</p></div></section>'
    : '<section class="panel sc-msg sc-starting" data-testid="launch-ended"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>Authorised. Checking how the scan started…</h2><p>The scan is no longer starting. What happened shows here in a moment.</p></div></section>';
}
// a stop under way, or just over and not yet confirmed either way: no call button
function stoppingScreen(word) {
  return word === 'Stopping…'
    ? '<section class="panel sc-msg sc-starting" data-testid="stopping"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>Stopping…</h2><p>The scan is stopping. A new scan can start once the stop is confirmed.</p></div></section>'
    : '<section class="panel sc-msg sc-starting" data-testid="checking"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>Checking…</h2><p>A new scan can start in a moment, once the console confirms no scan is still running.</p></div></section>';
}
// the server's own sentence (stop_note), and where to find the run; no call button while it holds
function stopFailedScreen(st) {
  return `<section class="panel sc-msg sc-bad" data-testid="stop-failed"><div class="panel-b"><h2>Stop not confirmed: the scan may still be running</h2><p>${esc(upFirst(st.stop_note) || 'The scan did not confirm it stopped: stop it by hand')}</p><p class="steel">No new scan starts until it is gone. ${byHand(st)}</p></div></section>`;
}
// item 6 (pen 00:2x): the new menu has no Runs entry. The by-hand step itself, in the Stop's own words
// (uistop.js), with a direct link to that run's live page when the state names the run; else the words alone
// item 6 b (review NIT): the path and the link only for a site name and a run id the server itself makes (scanengine/site.py
// NAME_RE, scanengine/run.py RUN_ID_RE + RUN_ID_MAX; the Advanced form holds the same two): never ".", "..", a slash or a non-string
// (strings, not regex literals: the page's escaping walker reads `/` as division)
const SITE_NAME = new RegExp('^[a-z0-9][a-z0-9-]{0,40}$'), RUN_NAME = new RegExp('^\\d{8}_\\d{6}(-\\d+)?$'), RUN_MAX = 128;
// NEXT 468 r1 (MF3): the run a refusal names, only when both names are ones the server makes (else none: no name, no Stop)
const okRun = (site, id) => typeof site === 'string' && SITE_NAME.test(site) && typeof id === 'string' && id.length <= RUN_MAX && RUN_NAME.test(id);
function namedRun(r) {
  const j = r && typeof r === 'object' && r.json && typeof r.json === 'object' ? r.json : null;
  return j && okRun(j.site, j.run_id) ? { site: j.site, run_id: j.run_id } : null;
}
// the state route offers that run's Stop: stop_ready names exactly it
const offers = (st, run) => Boolean(run && st && st.stop_ready && typeof st.stop_ready === 'object' && st.stop_ready.site === run.site && st.stop_ready.run_id === run.run_id);
function namedLine(run) {
  return run ? `<p class="steel" data-sc-named>The earlier scan: run <code>${esc(run.run_id)}</code> of site <code>${esc(run.site)}</code>.</p>` : '';
}
// the refusal with its Stop (MF3): the server's line, the run it names, then the Stop or its confirm; no start button
function offerScreen(o) {
  return `<section class="panel sc-msg sc-bad" data-testid="oldstop"><div class="panel-b"><h2>${esc(upFirst(o.line) || 'An earlier scan left a tool running')}</h2>${namedLine(o)}${offerAsk
    ? `<p>Stop the tool processes run <code>${esc(o.run_id)}</code> left behind? Only the process groups that run recorded are stopped. Nothing is scanned.</p><div class="row sc-actions"><button type="button" class="btn primary" data-sc-oldstop-yes>Stop them</button><button type="button" class="btn ghost" data-sc-oldstop-keep>Keep them</button></div>`
    : '<div class="row sc-actions"><button type="button" class="btn primary" data-sc-oldstop>Stop the earlier scan</button></div>'}<p class="steel">No new scan starts until its tools are gone.</p></div></section>`;
}
function oldStoppingScreen() {
  return '<section class="panel sc-msg sc-starting" data-testid="oldstop-out"><div class="panel-b"><h2 class="sc-wait"><span class="live-dot"></span>Stopping the earlier scan&#39;s tools…</h2></div></section>';
}
function byHand(st) {
  const site = typeof st.site === 'string' && SITE_NAME.test(st.site) ? st.site : null;
  const id = typeof st.run_id === 'string' && st.run_id.length <= RUN_MAX && RUN_NAME.test(st.run_id) ? st.run_id : null;
  if (!site || !id) return 'Stop it by hand, in that run\'s folder under <code>runs/</code>: only if <code>ps -o args= -p</code> on the pid in <code>engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid; else stop the process groups in <code>tool-pgids</code>.';
  return `Stop it by hand: only if <code>ps -o args= -p</code> on the pid in <code>runs/${esc(site)}/${esc(id)}/engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid; else stop the process groups in that run's <code>tool-pgids</code>.`;
}
// "nothing scanned yet": no site on this console has a run folder (ctx.sites, /api/sites); never guessed from one site
// review SHOULD-2: PAGE_CTX.sites is read once, at load; a scan seen running or ran in this load is a run too, so the first-run
// screen never comes back after it (ranHere is set by draw() from the server's own state, before any screen is built)
let ranHere = false;
const firstRun = () => !ranHere && !list(C?.sites).some((s) => list(s && s.runs).length > 0);
const FLOW = [
  ['Connect the scanner', 'This machine is on the network. The scanner finds the range itself: you never type one.'],
  ['Scan this network', "One click checks this machine's network, then shows what will be scanned. Nothing is scanned until you confirm."],
  ['Review what to fix first', 'After the first scan, the problems to fix come here, worst first, in plain words.'],
  ['Send the report', 'Each finished scan makes a report you can open here and download as a PDF.']];
const FILLS = ['Devices found', 'Vulnerability matches', 'Known exploited', 'Open ports'];
// before any scan (01-scan): what one click does, and what the first scan fills in; every figure a dash, never a zero
// UI polish item 2 (Swayam "Ok" 09:2x, frame item2/frame-b-first-run.png): A Horizon behind it too (sc-hz); the same words,
// the button and the Advanced link move out of step 2 to the middle, under the lede
function firstRunScreen() {
  return `<div class="sc-first sc-hz"><div class="sc-first-main">
    <p class="sc-kicker">First run · nothing scanned yet</p>
    <h1 class="sc-hero">See every device on this network and what to fix first.</h1>
    <p class="sc-lede">Four steps. The scanner does the finding; you confirm what it may scan, then read what it found.</p>
    <div class="row sc-actions">${callBtn('Scan this network', { action: 'start' }, 'primary')}<a class="sc-advlink" href="#/scan/advanced">Advanced: choose range, profile and stages</a></div>
    <ol class="sc-flow">${each(FLOW, (f, i) => `<li data-s="${i === 0 ? 'done' : i === 1 ? 'now' : 'todo'}"><span class="sc-n">${esc(i + 1)}</span><div><h3>${esc(f[0])}${i === 0 ? ' <span class="sc-ok">Done</span>' : ''}</h3><p>${esc(f[1])}</p></div></li>`)}</ol>
  </div><aside class="sc-first-side"><section class="panel sc-fills"><div class="sc-fills-h"><h2>What the first scan fills in</h2><p class="steel sc-sm">Every figure waits for a finished scan; none is a zero.</p></div>
    <div class="sc-tiles">${each(FILLS, (w) => `<div><b class="mono">—</b><span>${esc(w)}</span><small>after the first scan</small></div>`)}</div>
    <div class="sc-levels"><span>Known vulnerabilities (CVE) by level</span><p aria-hidden="true"><i></i><i></i><i></i><i></i></p><small>After the first scan.</small></div>
    <div class="sc-score"><b aria-hidden="true">?</b><div><span>Score: not measured yet</span><small>A score needs a finished scan. Until one is measured this slot stays empty: no grade is guessed.</small></div></div></section>
    <p class="sc-sm steel">Agentless: the scanner looks at devices from the network. It cannot see inside them yet; a logged-in scan is not set up (Settings).</p></aside></div>`;
}
function startScreen() {
  return firstRun() ? firstRunScreen() : `<section class="panel sc-msg sc-start sc-hz"><div class="panel-b"><p>One click checks this machine's network, then shows what will be scanned. Nothing is scanned until you confirm.</p><div class="row sc-actions">${callBtn('Scan this network', { action: 'start' }, 'primary')}<a class="sc-advlink" href="#/scan/advanced">Advanced: choose range, profile and stages</a></div></div></section>`;
}
function staleScreen(line = '') {
  return `<section class="panel sc-msg"><div class="panel-b"><h2>${esc(upFirst(line) || STALE_LINE)}</h2>${namedLine(shownNamed)}<p class="steel">If this comes back, reload the page.</p><div class="row sc-actions">${callBtn('Check again', { action: 'start' })}</div></div></section>`;
}
function noAnswerScreen(st) {
  return `<section class="panel sc-msg"><div class="panel-b"><h2>The scan command stopped before answering</h2>${st.log_tail ? `<p class="steel">The last lines of its log:</p><pre class="sc-log">${esc(st.log_tail)}</pre>` : ''}<div class="row sc-actions">${callBtn('Check again', { action: 'start' })}</div></div></section>`;
}
function refusedScreen(a) {
  return `<section class="panel sc-msg"><div class="panel-b"><h2>Nothing was scanned</h2>${list(a.refusals).length ? `<p class="steel">The engine's refusal, line by line, as it wrote it:</p><div class="sc-lines">${each(a.refusals, (line) => `<p class="mono sc-line">${esc(line)}</p>`)}</div>` : ''}<div class="row sc-actions">${callBtn('Check again', { action: 'start' })}</div></div></section>`;
}
function chooseScreen(a) {
  return `<section class="panel sc-msg sc-choose"><div class="panel-h"><h2>Pick the network to scan</h2></div><div class="panel-b"><p class="steel">This machine is on ${esc(list(a.choices).length)} ${list(a.choices).length === 1 ? 'network' : 'networks'}.${list(a.choices).length > 1 ? ` Each button scans one and leaves out the ${list(a.choices).length === 2 ? 'other' : 'others'}.` : ''}</p></div><div class="panel-b sc-choices">${each(a.choices, (ch) => callBtn((ch || {}).cidr, { action: 'choose', cidr: (ch || {}).cidr }, 'sc-choice', list((ch || {}).remove).length ? ['leaves out', list(ch.remove).join(', ')].join(' ') : ''))}</div><div class="panel-b"><div class="row sc-actions"><button type="button" class="btn ghost" data-sc-cancel>Cancel</button></div></div></section>`;
}
// A6 (#33): how the run ended, in feed.js's words (Home's "stopped before it finished"), never every step done or a report promised
const FINISHED_LINE = { done: 'The scan finished.', partial: 'The scan finished. One or more checks did not finish: the report says which.' };
const ENDED_LINE = { stopped: 'The scan was stopped before it finished.', interrupted: 'The scan was interrupted before it finished.', failed: 'The scan could not finish.' };
function ranScreen(st) {
  const a = st.answer;
  // NEXT 172 (2): the engine exited before it saved this run's first state (an answered slot runs no engine; st.run is null with
  // no run folder or no readable run.json). Never "Open the report" over it, and words true in both cases (item 6 b, review
  // SHOULD: a run.json made unreadable later is not a scan that "did not start"). The slot is free, so a new scan is offered,
  // the same call as the start screen's. "Open the report" opens Reports (rehearsal 3: with no route it opened Home)
  if (!st.run) return notStartedScreen();
  if (st.run.state === 'running') return runCard(st, true);
  // A6 (#33): a finished run (done or partial) opens its report and offers the next scan; any other end says how it ended, that what it found is
  // partial (its live view shows it), and offers a new scan (the start screen's call): never "Open the report" over no report
  return RAN_TO_END.includes(st.run.state)
    ? `<section class="panel sc-msg" data-testid="ran-done"><div class="panel-b"><h2>${esc(st.run.site_name)}</h2><p>${esc(FINISHED_LINE[st.run.state])}</p><div class="row sc-actions"><a class="btn primary" href="/ui?site=${esc(encodeURIComponent(a.site ?? ''))}#/reports">Open the report</a>${callBtn('Scan again', { action: 'start' })}</div></div></section>`
    : `<section class="panel sc-msg" data-testid="ran-ended"><div class="panel-b"><h2>${esc(st.run.site_name)}</h2><p>${esc(ENDED_LINE[st.run.state] || 'The scan ended before it finished.')} What it found is partial.</p><div class="row sc-actions">${callBtn('Scan this network', { action: 'start' }, 'primary')}<a class="btn" href="${liveHref(st)}">See what it found</a></div></div></section>`;
}
function notStartedScreen() {
  return `<section class="panel sc-msg sc-bad" data-testid="not-started"><div class="panel-b"><h2>This scan could not be read</h2><p>The scan engine stopped before this scan's state could be read.</p><div class="row sc-actions">${callBtn('Scan this network', { action: 'start' }, 'primary')}</div></div></section>`;
}
function banners(a) {
  return `${list(a.asked_again).length ? `<div class="sc-banner" role="status">${each(a.asked_again, (line) => `<p>${esc(line)}</p>`)}</div>` : ''}${a.widened ? `<div class="sc-banner"><p>was <span class="mono">${esc(list(a.widened.was).join(', '))}</span> → now <span class="mono">${esc(a.widened.now)}</span></p></div>` : ''}`;
}
// D-24a (SAFETY wording, demo walk B9): the agreement's intensity line is engine keys and numbers (authorisation.py: "port_rate
// 1000, … (the scale preset)"). It reads in plain words: each key's words from this fixed table, with the engine's own number,
// in the table's order, then the engine's line itself, verbatim, under it for analysts. A key not in the table, a number that is
// not a whole one above 0, a repeated key, a preset not named here or a line in any other shape gives '' (the row is the engine's
// line alone, as before): nothing is dropped, guessed or reworded beyond the table. Review M2: a "check" is one tool call (one call
// may cover many devices when only one runs at a time: intensity.slots_of, guard.py); tls_parallel counts ip:port targets
const SPEED_KEYS = {
  port_rate: ['Port checks', 'up to ', ' packets a second in all'],
  port_device_rate: ['Port checks', 'up to ', ' a second per device'],
  versions_parallel: ['Version checks', 'up to ', ' running at once'],
  web_rps: ['Web checks', 'up to ', ' requests a second in all'],
  web_device_rps: ['Web checks', 'up to ', ' a second per device'],
  web_devices_parallel: ['Web checks', 'up to ', ' running at once'],
  web_concurrency: ['Web checks', '', ' at a time inside each check'],
  tls_parallel: ['TLS checks', 'up to ', ' running at once, one port each'] };
const SPEED_PRESET = { scale: 'Default speed (the scale preset).', today: 'Turned-down speed (the today preset).' };
function speedWords(v) {
  const tail = ' preset)', cut = v.lastIndexOf(' (the ');
  if (cut < 0 || !v.endsWith(tail) || !Object.hasOwn(SPEED_PRESET, v.slice(cut + 6, v.length - tail.length))) return '';
  const got = {};
  for (const part of v.slice(0, cut).split(', ')) {
    const kv = part.split(' '), n = Number(kv[1]);
    if (kv.length !== 2 || !Object.hasOwn(SPEED_KEYS, kv[0]) || Object.hasOwn(got, kv[0]) || String(n) !== kv[1] || !Number.isInteger(n) || n < 1) return '';
    got[kv[0]] = kv[1];
  }
  const groups = [];
  for (const [k, w] of Object.entries(SPEED_KEYS)) {
    if (!Object.hasOwn(got, k)) continue;
    const g = groups.find((x) => x[0] === w[0]) || groups[groups.push([w[0], []]) - 1];
    g[1].push(w[1] + got[k] + w[2]);
  }
  return groups.length ? [SPEED_PRESET[v.slice(cut + 6, v.length - tail.length)], ...groups.map((g) => g[0] + ': ' + g[1].join(', ') + '.')].join(' ') : '';
}
// one row per screen line, verbatim: a line that is not indented is a heading, whole; an indented line is split at its
// first ":" for layout, and one with no ":" is a full-width row with no key (never a heading)
function lineRow(line) {
  const s = String(line ?? ''), t = s.trim(), ind = s.trimStart() !== s, cut = s.indexOf(':'), kv = ind && cut >= 0;
  const k = kv ? s.slice(0, cut).trim() : '', v = kv ? s.slice(cut + 1).trim() : t;
  return t.startsWith('token:') ? `<div class="sc-row sc-code"><span class="sc-k">check code</span><span class="sc-v"><span class="mono">${esc(t.slice(6).trim())}</span><small>It covers the network, the site, the gateway, the never-touched and fragile lists, the speed, the statement and the form version.</small></span></div>`
    : k === 'intensity' && speedWords(v) ? `<div class="sc-row sc-sub sc-speed"><span class="sc-k">${esc(k)}</span><span class="sc-v">${esc(speedWords(v))}<details><summary>engine values</summary><span class="mono">${esc(v)}</span></details></span></div>`
    : `<div class="sc-row ${ind ? (kv ? 'sc-sub' : 'sc-sub sc-nokey') : 'sc-top'}">${kv ? `<span class="sc-k">${esc(k)}</span>` : ''}<span class="sc-v">${esc(v)}</span></div>${k === 'discover estimate' ? '<p class="sc-note">The full scan time depends on how many devices are found</p>' : ''}`;
}
function agreement(sc) {
  return `<div class="sc-rows">${each(sc.lines, (line) => lineRow(line))}</div>`;
}
function gridPanel(a) {
  const g = gridOf(a);
  return g ? `<section class="panel sc-grid"><div class="panel-h"><h2 data-sc-head tabindex="-1">What will be scanned</h2><span class="mono steel">${esc(g.cidr)}</span></div><div class="panel-b">
    <div class="sc-gridwrap"><div><div class="sc-sqs ${g.blocks ? 'blk' : ''}" role="img" aria-label="${esc(g.cidr)}">${each(g.squares, (q) => `<i data-k="${esc(q.k)}"${q.f ? ' data-f="1"' : ''}${q.g ? ' data-g="1"' : ''} title="${esc(ipText(q.lo))}${q.per > 1 ? '/24' : ''}${q.marks.length ? `: ${esc(q.marks.join(', '))}` : ''}">${q.per > 1 ? `<b>${esc(q.per)}</b>` : ''}</i>`)}</div>
    ${g.more > 0 ? `<p class="sc-sm steel">${esc(g.more)} more blocks of 256 addresses are not drawn</p>` : ''}
    <ul class="sc-legend"><li data-k="me">this machine</li><li data-k="gw">gateway</li>${g.squares.some((q) => q.f) ? '<li data-k="fragile">fragile, not probed</li>' : ''}</ul></div>${gridFacts(a, g)}</div></div></section>` : '';
}
// beside the grid: the matched network's own address count and interface, the discover estimate only when the proposal holds
// this one network (its estimate is for every proposed network), the ports bound under the same rule (NEXT 272: the engine's
// per-device figure and its bound if every address answers, never a guessed share of live devices), and what a square is
function gridFacts(a, g) {
  const b = a?.screen?.binds, nets = list(a?.proposal?.networks), nw = nets.find((n) => n && n.cidr === b?.cidr) || {}, p = a?.proposal || {};
  const ports = nets.length === 1 && Number.isFinite(Number(p.ports_estimate_max_s)) && p.ports_estimate_max_s != null && typeof p.ports_estimate_max === 'string' && Number.isFinite(p.ports_s_per_device) && Number.isInteger(p.ports_estimate_targets) && p.ports_estimate_targets > 0 && typeof p.ports_estimate_floor === 'string';
  // NEXT 277: the site's time budget sentence under the ports fact, same one-network rule; it changes nothing on Start
  const budget = nets.length === 1 && Number.isInteger(p.time_budget_s) && p.time_budget_s > 0 && typeof p.time_budget_words === 'string' && p.time_budget_words !== '';
  const est = nets.length === 1 && Number.isFinite(Number(a.proposal.discover_estimate_s)) && a.proposal.discover_estimate_s != null && typeof a.proposal.discover_estimate === 'string' ? a.proposal.discover_estimate : '';
  return `<div class="sc-facts">${Number.isInteger(nw.address_count) ? `<div><b class="mono">${esc(nw.address_count)}</b><p>addresses, found by this machine${typeof nw.iface === 'string' && nw.iface ? ` on ${esc(nw.iface)}` : ''}. No range was typed.</p></div>` : ''}${est ? `<div><b class="mono">about ${esc(est)}</b><p>to find the devices (estimate). The full scan time depends on how many devices are found.</p></div>` : ''}${ports ? `<div><p>Ports step</p><b class="mono">at most about ${esc(p.ports_estimate_max)}</b><p>to list the open ports if all ${esc(p.ports_estimate_targets)} addresses answer: about ${esc(p.ports_s_per_device)} s for each device found (at least ${esc(p.ports_estimate_floor)} if only one answers; estimate).</p></div>` : ''}${budget ? `<div data-sc-budget><p>Time budget</p><p>${esc(p.time_budget_words)}</p></div>` : ''}<p>${g.blocks ? 'Each square is a block of 256 addresses.' : 'Each square is one address.'} Nothing outside this network is touched; a never-touched address is skipped by every scan.</p></div>`;
}
const statementOf = (sc) => { const l = list(sc.lines).map(String).find((x) => x.trim().startsWith('statement:')); return l ? l.slice(l.indexOf(':') + 1).trim() : ''; };
function askScreen(a) {
  const sc = a.screen || {};
  return `${banners(a)}<div class="sc-confirm">${gridPanel(a)}<section class="panel sc-list"><div class="panel-h"><h2 data-sc-head tabindex="-1">What you are agreeing to</h2></div><div class="panel-b">${agreement(sc)}${confirmBar(sc)}</div></section></div>`;
}
// after the last bound value, in DOM order, never sticky (spec §6 change 2); the confirm needs a token and at least one
// screen line, so a click never acknowledges a screen the operator did not see
function confirmBar(sc) {
  const words = statementOf(sc);
  return `<section class="sc-agree">${words ? `<p class="sc-statement">${esc(words)}</p>` : ''}<div class="row sc-actions">
    ${typeof sc.token === 'string' && sc.token && list(sc.lines).length > 0 ? callBtn('I am authorised: scan this network', { action: 'confirm', ack: sc.token }, 'primary') : ''}<button type="button" class="btn ghost" data-sc-cancel>Cancel</button></div></section>`;
}
// the cover ask (QSPN-LIST-25N): the lines as always, then one card per covering site; no confirm of the page's own
function coverScreen(a) {
  const sc = a.screen || {};
  return `${banners(a)}<section class="panel sc-list"><div class="panel-h"><h2 data-sc-head tabindex="-1">What you are agreeing to</h2></div><div class="panel-b">${agreement(sc)}</div></section>
    <div class="sc-covers">${each(a.cover, (item) => coverCard(item || {}))}</div>
    <div class="row sc-actions">${a.cover_new != null ? callBtn('Make a new site for this network', { action: 'new_site' }) : ''}<button type="button" class="btn ghost" data-sc-cancel>Cancel</button></div>`;
}
// every field from the cover item itself (QSPN-FIELDS-25N)
function coverCard(item) {
  const sc = item.scope || {};
  return `<div class="panel sc-cover"><div class="panel-b"><h3>${esc(item.display_name)}</h3><div class="mono steel sc-sm">${esc(item.site)}</div>
    <p>${esc(KIND[item.created_kind] || item.created_kind)} ${esc(dayTime(item.created))}</p>
    <p>last scan ${esc(item.last_scan ? dayTime(item.last_scan) : 'never')}</p>
    <p class="steel sc-sm"><span class="mono">${esc(list(sc.allow).join(', '))}</span>${countLine(sc.deny_lines, 'never-touched')}${countLine(sc.fragile_lines, 'fragile')}</p>
    ${item.use ? callBtn('I am authorised: scan with this site', { action: 'use_site', site: item.site, ack: item.use.token }, 'primary') : `<p class="sc-why">${esc(item.why)}</p>`}</div></div>`;
}
// " · 1 never-touched line", " · 2 fragile lines"; nothing unless the engine sent a non-negative integer
function countLine(n, word) {
  return Number.isInteger(n) && n >= 0 ? ` · ${esc(n)} ${esc(word)} ${n === 1 ? 'line' : 'lines'}` : '';
}
function pageHTML() {
  return `<div class="page sc-page" data-testid="scan-page"><div class="page-head sc-head"><h1>Scan this network</h1>
    <div class="sc-steps-host"></div><p class="sc-adv"><a href="#/scan/advanced">Advanced: choose range, profile and stages</a></p></div>
    <p class="sc-said" data-sc-said role="status" hidden></p><div class="sc-body" aria-live="polite"></div></div>`;
}

// ---------- #/scan/advanced (T03) ----------
// T03 N8: the Advanced form's module is loaded only here, so a broken one can never take the Scan page or the top-bar Scan
// button down (frame.js imports this file). A failed load says so and links back to the Scan page; it never sends anything.
function advancedPage(host) {
  style();                                                              // the Advanced skin is in scan/style.css (review NIT-3)
  let gone = false, handle = null;
  // NEXT 152 NIT-1: a plain line while the import is pending (the host was blank); mountAdvanced or the failure line replaces it
  const wait = document.createElement('div'), waitLine = document.createElement('p');
  waitLine.className = 'steel'; waitLine.textContent = 'Loading the Advanced form…';
  wait.className = 'page'; wait.append(waitLine);
  host.replaceChildren(wait);
  import('/static/ui/analyst/scan/advanced.js')
    .then((m) => { if (!gone) handle = m.mountAdvanced(host); })
    .catch((err) => {
      console.warn('advanced form not ready', err);
      if (gone) return;
      const wrap = document.createElement('div'), p = document.createElement('p'), a = document.createElement('a');
      p.textContent = 'The Advanced form could not be loaded. Reload to try again, or ';
      a.href = '#/scan'; a.textContent = 'go back to Scan this network';
      p.append(a, '.');
      wrap.className = 'page'; wrap.append(p);
      host.replaceChildren(wrap);
    });
  return { destroy() { gone = true; handle?.destroy(); } };
}

// ---------- the page: #/scan ----------
export function mount(host, ctx) {
  if (location.hash === '#/scan/advanced') return advancedPage(host);     // T03: the Advanced form, its own page under #/scan
  C = ctx;
  atEntry = atEntry === 'top' ? 'top' : true;    // SCAN-REPEAT-30N: opened by the top button, or by a link / reload
  style();
  host.innerHTML = pageHTML();
  const steps = host.querySelector('.sc-steps-host'), body = host.querySelector('.sc-body'), said = host.querySelector('[data-sc-said]');
  stopSaid = null; offerAsk = false;              // NEXT 468 r1: a new visit opens no confirm and repeats no answer
  let timer = null, seq = 0, gone = false, headFor, liveTimer = 0;   // headFor: the answer whose authorise screen last took the focus (K4); liveTimer: N3's quiet window
  // UI polish item 2, A Horizon (Swayam's pick 28 Nov): only the start screen and "Checking this machine's network" (.sc-hz)
  // centre over the empty night landscape; every other screen (Confirm, authorise, running, stopping, errors) is drawn as
  // before, with no backdrop. horizon.js is loaded on its own like the Advanced form, so a broken one can never take this page
  // or its button down: it only decorates, reads no scan state and draws no device, number or address.
  // (relative import: the same file as /static/ui/analyst/scan/horizon.js, under test_static_ui's IMPORT_OK rule)
  const sc = host.querySelector('.sc-page');
  let horizon = null, hzLoad = null;
  function backdrop(el) {
    sc.classList.toggle('hz-on', Boolean(el));
    if (!el) { horizon?.destroy(); horizon = null; return; }
    if (horizon) { horizon.set(el.classList.contains('sc-starting')); return; }
    hzLoad ||= import('./horizon.js').then((m) => m.mountHorizon).catch((err) => { console.warn('scan backdrop not ready', err); return null; });
    hzLoad.then((make) => {
      const now = body.querySelector('.sc-hz');
      if (gone || horizon || !make || !now) return;
      horizon = make(sc); horizon.set(now.classList.contains('sc-starting'));
    });
  }
  // B9 item 4 (Swayam 29 Nov, shot 17): the running screen's right card shows a glimpse of the network map. minimap.js is loaded on
  // its own like horizon.js and is display only (inert, no control; UI-EFFORT-1, pen 29 Nov); the card is on that screen only
  let mini = null, miniLoad = null;
  function glimpse(card, st) {
    if (!card || !st?.site || !st?.run_id) { mini?.destroy(); mini = null; return; }
    if (mini) { mini.show(card, st); return; }
    miniLoad ||= import('./minimap.js').then((m) => m.mountMini).catch((err) => { console.warn('scan mini map not ready', err); return null; });
    miniLoad.then((make) => {
      const now = body.querySelector('.sc-mapcard');
      if (gone || mini || !make || !now) return;
      try { mini = make(C); mini.show(now, st); } catch (err) { console.warn('scan mini map not drawn', err); mini?.destroy(); mini = null; }   // review NIT-1
    });
  }
  function draw(st) {
    if (st && (st.phase === 'running' || st.run_id || st.answer?.status === 'ran')) ranHere = true;
    if (LIVE_PH.includes(st?.phase)) atEntry = false;
    const refused = clickRefused && st?.phase !== 'running' && st?.phase !== 'starting';
    const line = refused ? refusedLine : '';
    clickRefused = false;
    refusedLine = '';
    shownNamed = refused ? refusedRun : null;    // NEXT 468 r1 (MF3): the run the refusal names, and its Stop while stop_ready names it
    refusedRun = null;
    if (refused) { offer = shownNamed && offers(st, shownNamed) ? { ...shownNamed, line } : null; offerAsk = false; }
    else if (offer && !offers(st, offer)) { offer = null; offerAsk = false; }
    const next = [];
    building = next;
    let html, stepsHtml;
    try {
      html = screenHTML(st, refused, line);
      stepsHtml = stepsHTML(st, refused);
    } catch (err) {
      // a builder threw: one plain line and no call button (the old ones go with the old markup), no resend, no timer
      console.warn('scan screen', err);
      clearTimeout(liveTimer); liveTimer = 0; body.setAttribute('aria-live', 'polite');   // review 650f24e7 NIT-1: this line is read
      body.innerHTML = '<p class="steel">This screen could not be shown: reload the page.</p>';
      backdrop(null); glimpse(null, null);
      return;
    }
    // NEXT 250: the heading's focus ring only when the focus it replaces was keyboard focus (the browser's rule for a script's move),
    // or the click that led here came from a key (a call disables its button, so that focus is gone by now); a mouse click, a poll's
    // redraw or a load moves the focus there for screen readers with no ring (r2 NIT-3: read before the calls change)
    const kbd = keyLed || document.activeElement?.matches?.(':focus-visible') === true;
    calls = next;                       // the markup is built: its calls, its answer id and the markup change together
    shownId = st?.phase === 'answered' ? st.answer_id ?? null : null;
    const wasIn = body.contains(document.activeElement);
    // NEXT 179 N3: the heading below is read when it takes the keyboard, so the polite region does not read the same screen again
    // review 771c6c08 MUST-1: a screen with a scope banner (asked again, widened) stays polite: the region is the banners' only voice
    const quiet = !html.includes('class="sc-banner"') && html.includes('data-sc-head') && (shownId !== headFor || wasIn);
    // review 771c6c08 SHOULD-1: every draw sets the region itself, so a screen landing inside an earlier quiet window is read
    clearTimeout(liveTimer); liveTimer = 0;
    body.setAttribute('aria-live', quiet ? 'off' : 'polite');
    body.innerHTML = html;
    steps.innerHTML = stepsHtml;
    backdrop(body.querySelector('.sc-hz'));
    glimpse(body.querySelector('.sc-mapcard'), st);
    if (pending) disableCalls();
    // NEXT 468 r1: what the earlier scan's Stop answered, as text (never markup), until the next click
    if (said) { said.textContent = stopSaid ? stopSaid.text : ''; said.hidden = !stopSaid; said.classList.toggle('bad', Boolean(stopSaid?.bad)); }
    // K4: an authorise screen takes the focus on its heading (tabindex -1), once per answer or when a redraw took it from inside
    // the page, never on "I am authorised": that button is reached by a deliberate Tab and fires only on its own Enter or click
    const head = body.querySelector('[data-sc-head]');
    if (head && (shownId !== headFor || wasIn)) { headFor = shownId; head.focus({ focusVisible: kbd }); }
    if (quiet) liveTimer = setTimeout(() => { liveTimer = 0; if (!gone) body.setAttribute('aria-live', 'polite'); }, 300);
  }
  // polls: every 1 s while starting, every 10 s while running, none when answered or idle (a failed read tries again in 10 s)
  async function refresh() {
    clearTimeout(timer); timer = null;
    const my = ++seq, gen = callGen;
    let st;
    try { st = await getJSON('/api/scan/state'); if (!goodRead(st)) throw new Error('no phase'); } catch { if (!gone && my === seq) timer = setTimeout(refresh, stopHeld() || lastFailed ? 2000 : 10000); return; }
    if (gone || my !== seq) return;
    readFrom(gen);
    publish(st);
    if (jumpOnce(st)) return;           // its live dashboard is loading: nothing more to draw here
    draw(st);
    const ms = st?.phase === 'starting' ? 1000 : lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000 : st?.phase === 'running' ? 10000 : 0;
    if (ms) timer = setTimeout(refresh, ms);
    else if (offer) timer = setTimeout(refresh, 2000);   // NEXT 468 r1: an offered Stop reads on, so it goes when the server drops it
  }
  const me = { refresh };
  page = me;
  host.addEventListener('click', onClick);
  // K4: Escape on an authorise screen is its Cancel (the link to #/dashboard); a key handled elsewhere first, or one an open
  // device drawer takes (the frame closes it), is left alone; NEXT 179 N2: so is one an open header menu takes (one Escape, one layer)
  const onKey = (e) => { if (e.key !== 'Escape' || e.defaultPrevented || document.querySelector('#drawer:not([hidden])') || document.querySelector('#nv-menu:not([hidden])')) return; const c = body.querySelector('[data-sc-cancel]'); if (c) { e.preventDefault(); c.click(); } };
  host.addEventListener('keydown', onKey);
  observeStop();
  refresh();
  return { destroy() { gone = true; horizon?.destroy(); horizon = null; mini?.destroy(); mini = null; host.removeEventListener('keydown', onKey); clearTimeout(timer); clearTimeout(liveTimer); if (page === me) { page = null; paint(); readButton(); } } };   // NEXT 287 r3: repaint off the page at once (a held ask waits again), not at the next good read
}
