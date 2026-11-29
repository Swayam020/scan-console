// pages/unconfirmed.js (SAFETY T08b stop_failed, 27 Nov; r2 after review 52d1990f; r3 after 5b8e8681: the stopping hold; r4: read while mounted; r5: the newest run whatever its state; r6: one shared read, held until the first read; r7: the why / step / how words too): the words a page says while a Stop is out.
// A failed stop's run reads "stopped" in the feed and in /api/sites while its tools may still be running; while the Stop's POST is
// out the feed already reads stopped about 2 s before the answer (manager.py _mark_stopped_quiet, _tools_gone). While either holds,
// no page says a run stopped, ended or finished, nor offers to scan again: it says the Stop's own words and "not checked".
// Fail closed (r2 MUST-1): the console cannot yet tell which run the Stop is about (NEXT 156), so EVERY site's latest stopped or
// interrupted run reads these words, not only the one shown. One signal (pen, 27 Nov): the frame's tests (PAGE_CTX.stopFailed /
// stopping), the frame's own DOM test here (the one copy, SHOULD-4), or the manager's slot (readSlot below). A page re-renders on
// stopChanged() and on readSlot's then(). History and Reports (ui-3) import these same names: keep them stable.
// NEXT 217 (final3 critical-words SHOULD-1; pen 30 Nov: one status word, "Stop not confirmed"): the one source of the words for a stop
// that did not confirm. The UI pages import these; the analyst bundle (scan/uistop.js, scan/page.js) and the server's copies
// (templates/run.html, web_runs.py, web_scan_ui.py, feedview.py) say them word for word, pinned by tests/test_next217_one_stop_word.py
export const UNCONF = 'The scan did not confirm it stopped';                  // the sentence (frame.js STOP_FAILED, uistop's failed line)
export const END_UNCONF = 'Stop not confirmed';                              // the status word: beside a date, a label, a pill, a row's end
export const STEP_UNCONF = 'stop not confirmed';                             // the same word inside a line: a step's word, a count's word
export const WHY_UNCONF = 'the scan did not confirm it stopped, so known vulnerabilities are not checked';
export const NOTE_UNCONF = 'Its tools may still be running: stop it by hand, as the note at the top says. What it found so far is shown; what it did not reach is not checked, never none.';
// SAFETY NEXT 162 (pen 22:03): the client's LAN view has no note at the top and no way to stop a scan: no by-hand half there
export const NOTE_UNCONF_LAN = 'Its tools may still be running. What it found so far is shown; anything it did not reach reads not checked.';
export const STOPPING = 'The scan is stopping';                              // uistop's "Stopping…" while the POST is out
export const END_STOPPING = 'Stopping…';
export const WHY_STOPPING = 'the scan is stopping, so known vulnerabilities are not checked';
export const NOTE_STOPPING = 'The Stop is waiting for its answer. What it found so far is shown; what it did not reach is not checked, never none.';

// the word sets: head (a sentence, starts "The scan "), end (beside a date), why (after "Not checked:"), note, step (a step's
// word), first ("Not checked: <first>."), how (", <how>" after "from this scan"), change (Changes' not-compared line)
const U = { head: UNCONF, end: END_UNCONF, why: WHY_UNCONF, note: NOTE_UNCONF, step: STEP_UNCONF, first: 'the scan did not confirm it stopped',
  how: 'whose stop was not confirmed', change: 'The scan did not confirm it stopped, so it was not compared with an earlier one.' };
const S = { head: STOPPING, end: END_STOPPING, why: WHY_STOPPING, note: NOTE_STOPPING, step: 'stopping', first: 'the scan is stopping',
  how: 'which is stopping', change: 'The scan is stopping, so it was not compared with an earlier one.' };

const FAILED = '.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]';             // frame.js stopFailed, word for word
const HALTING = '.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]';  // frame.js stopping, its first half
const shown = (sel) => typeof document !== 'undefined' && [...document.querySelectorAll(sel)].some((l) => !l.hidden);

// MUST-1 (r2): a view of another network or of an older run has no Stop of its own (uistop is mounted for the run shown), and while
// the slot still holds a failed run the state route carries no note, so the frame's tests read false there. The manager's own slot
// (its state route, read by the loopback bundle's analyst/scan/stopslot.js, as frame.js reads slotstate.js at boot; LAN never
// imports it) says whether a stop is out anywhere. Read at mount and every 2 s for as long as the page is mounted (r4, review
// f8c867ab SHOULD-1: a settled tab in another window must see a stop whose engine exits fast; one local GET, uistop polls the same
// route at that rate); stopChanged reads at once. An unread answer (a failed import, a read error, an answer without a phase) never turns a failed or stopping reading
// back to false: the last value stands and it reads again in 2 s.
// r3 (review 5b8e8681 MUST-1): a stopping slot that reads clear, not failed, may be the gap before stop_failed lands (the engine
// gone, the stop's tool check still out: TOOLS_GONE_WAIT 2 s + proc.wait 10 s). Its stopping words stand and it reads every 2 s
// for HOLD_MS from the first clear read; failed or stopping again ends the hold at once. Module-level, as the slot: a page mounted
// during the hold keeps it. (The server says stopping in that gap too, manager.py quickstart_phase; this is the second guard.)
// r6 (bundle read 81846442 NITs; pen 21:34): ONE read for every reader in this tab (the frame and the page): one timer and at most
// one GET in flight, every SLOT_MS while any reader is mounted; a mount or again() reads now. Every mounted reader's then() fires on
// a change (B2: never a reader that is gone, nor any once all are gone). NEXT 164 (first paint): slotRead() is false until a read
// has answered; until then a page keeps its actions off and its end words held (heldEnd, actionsOff), and every reader's then()
// fires on that first answer. A route that never answers keeps them so (fail closed). LAN: no Stop, no read, slotRead() true.
let slot = { failed: false, stopping: false };
let clearAt = 0;      // when a stopping slot first read clear (0: no hold)
let answered = false; // a read has answered (this page load)
const SLOT_MS = 2000, HOLD_MS = 15000;
// SAFETY NEXT 193 B5 (pen 28 Nov): the hold guards the gap before a stop_failed lands. A stop whose POST answered 202 `stopped` has no
// such gap: the manager answers it only once the engine and every tool group are gone and run.json no longer reads running, and it
// clears its stop record in the same locked step (manager.py stop_own, _run_stop_sequence, _stop_sequence). So the hold ends at the next
// read once BOTH hold in this tab: uistop's "Scan stopped" line shows (it shows on that 202 alone, uistop.js answerKey) AND the frame's
// feed reads the shown run ended (feedEndedBy). Any other path keeps the full HOLD_MS: no answer, a failed or other answer, another
// tab, a feed still live or unread, a test that throws, no test given.
const STOPPED_LINE = '.ui-stop [data-stop-line="stopped"]';   // uistop's line on the stop POST's 202 `stopped`, and on nothing else
let feedEnded = () => false;
/** the frame's test that its feed reads the shown run ended (not live, a finished state); anything but a function is no test */
export function feedEndedBy(fn) { feedEnded = typeof fn === 'function' ? fn : () => false; }
// SAFETY demo walk item 4 (A3): the one test of a confirmed stop, exported so the frame's band, the Scan button (page.js, through the
// frame's ctx.stopConfirmed), Live's card and the Stop box follow the same source as this hold's early end
// SAFETY review 98d74d46 MUST-1 (ui-2's gap case): uistop holds its line for the page's life, so a confirmation counts only for the stop
// it answered: the run this tab shows (uistop is mounted for it; the frame gives it, shownRunBy). It is spent for good by any slot read,
// after a read that already saw the line (so a read sent after the 202), that says a stop failed, or a stop out or a run live about
// anything but that run of this console's own slot. After a 202 `stopped` the manager's stop record went in the same locked step, so an
// idle or answered slot saying stopping is a later stop; the stopped run's own slot may still read running + stopping until its watcher
// frees it (manager.py _running_locked: an exited child not read yet), which is the one reading that spends nothing. A read that left
// before the 202 and lands after it saw no line at the read before, so it spends nothing. Spent, every hold takes its full path again.
let lineWas = false, spent = false;
let shownRun = () => '';
/** the frame's 'site/run id' of the run it shows (uistop's); anything but a function is no run, so every later reading spends */
export function shownRunBy(fn) { shownRun = typeof fn === 'function' ? fn : () => ''; }
const ownRun = (next) => { try { const r = shownRun(); return typeof r === 'string' && r !== '' && next.run === r; } catch { return false; } };
export const stoppedHere = () => { try { return !spent && shown(STOPPED_LINE) && feedEnded() === true; } catch { return false; } };
const readers = new Set();
let timer = 0, busy = false, pending = false;   // pending: an again() came while a read was out (r7 NIT-2)
/** watch the slot for one page mount: every SLOT_MS while mounted (one shared read); then() re-renders on a change. Returns stop()
 *  (call on destroy); stop.again() reads now (call on stopChanged). LAN: never reads. */
export function readSlot(ctx, then) {
  const me = { then, gone: false };
  const stop = () => { me.gone = true; readers.delete(me); if (!readers.size) { clearTimeout(timer); timer = 0; } };
  stop.again = () => {};
  if (!ctx || ctx.lan) return stop;
  readers.add(me);
  stop.again = () => { if (me.gone) return; clearTimeout(timer); timer = 0; read(); };   // a read in flight calls later() itself
  stop.again();
  return stop;
}
const later = () => { if (readers.size && !timer) timer = setTimeout(read, SLOT_MS); };   // r4: always, while a reader is mounted
// r7 NIT-2 (as uistop's T07d d): an again() that came while a read was out is read once, now, when that read lands; else in 2 s
const after = () => { if (pending) { pending = false; read(); } else later(); };
// B2: only readers still mounted. r7 SHOULD-1: one reader's then() that throws is logged and the others are still told
const tell = () => { for (const r of [...readers]) if (!r.gone && r.then) { try { r.then(); } catch (e) { console.warn('readSlot then()', e); } } };
function read() {
  timer = 0; if (!readers.size) return;
  if (busy) { pending = true; return; }   // r7 NIT-2: kept, never dropped
  busy = true;
  import('/static/ui/analyst/scan/stopslot.js').then((m) => m.stopSlot()).then((next) => {
    busy = false; if (!readers.size) { pending = false; return; }   // B2: every reader gone: no then(), no next read
    if (!next) { after(); return; }   // unread: the last value stands
    const lineNow = shown(STOPPED_LINE);
    if (lineWas && (next.failed || ((next.stopping || next.live) && !ownRun(next)))) spent = true;   // MUST-1: a later stop or run
    lineWas = lineNow;
    const first = !answered; answered = true;
    if (slot.stopping && !next.failed && !next.stopping) {
      clearAt = clearAt || Date.now();
      if (Date.now() - clearAt < HOLD_MS && !stoppedHere()) { after(); return; }   // hold: the stopping words stand, read again in 2 s
    }
    clearAt = 0;
    const moved = next.failed !== slot.failed || next.stopping !== slot.stopping || (next.failedRun ?? null) !== (slot.failedRun ?? null);   // NEXT 201 edge
    if (moved) slot = next;
    after();                          // r7 SHOULD-1: the next read is set before any then() runs
    if (moved || first) tell();
  }, () => { busy = false; after(); });
}

/** NEXT 201 edge: 'site/run id' of the run whose stop did not confirm, as the slot last read it (loopback), else null */
export const failedRun = (ctx) => (ctx && !ctx.lan && slot.failed ? slot.failedRun ?? null : null);
/** NEXT 164: true once a slot read has answered (loopback); always on LAN (no Stop there, no read). Fails closed: false before that. */
export const slotRead = (ctx) => Boolean(ctx && (ctx.lan || answered));
export const CHECKING = 'Checking…';   // the end word before the first slot read answers
// r7 MUST-1 (review 077bab24; the pen's words): before the first slot read no why, step or how word says ended or stopped either
export const CHECKING_WHY = "the console is still checking this scan's state";
const C = { end: CHECKING, why: CHECKING_WHY, step: CHECKING, first: CHECKING_WHY, how: '' };
/** true while a Stop did not confirm: the frame's test, its DOM, or the slot (never on LAN: no Stop, no slot read). Fails closed. */
export const unconfirmed = (ctx) => Boolean((typeof ctx?.stopFailed === 'function' && ctx.stopFailed()) || shown(FAILED) || (ctx && !ctx.lan && slot.failed));
/** true while a Stop's answer is still coming (and not already failed) */
export const stopping = (ctx) => !unconfirmed(ctx) && Boolean((typeof ctx?.stopping === 'function' && ctx.stopping()) || shown(HALTING) || (ctx && !ctx.lan && slot.stopping));
/** the word set while a Stop is out anywhere (failed first), else null */
const UL = { ...U, note: NOTE_UNCONF_LAN };                                   // NEXT 162: LAN's set, only its note differs
export const said = (ctx) => (unconfirmed(ctx) ? (ctx?.lan ? UL : U) : stopping(ctx) ? S : null);
export const heldSaid = said;   // the name History / Reports (ui-3) first read; the same function
/** a run a Stop out may be about: every site's NEWEST run, whatever its state (fail closed). r5 (ui-3 B1 r3 read MUST-1): a stop
 *  fails when its tools are not gone, and manager.py _stop_sequence says so before it reads the run's state, so the failed run may
 *  already read done or partial. The caller passes whether the run is its site's newest (/api/sites lists runs newest first). */
export const heldRun = (ctx, newest) => Boolean(said(ctx)) && newest === true;
/** NEXT 164: a page's actions (a scan offer, a run-again) are off while a Stop is out or before the first slot read answers */
export const actionsOff = (ctx) => Boolean(said(ctx)) || !slotRead(ctx);
/** NEXT 164: the end word that replaces a run's own: the Stop's while one is out, Checking… before the first slot read; else null */
export const heldEnd = (ctx) => said(ctx)?.end ?? (slotRead(ctx) ? null : CHECKING);
/** heldRun before the first slot read too: the newest run's end word is held (heldEnd) until the slot has answered */
export const heldNewest = (ctx, newest) => newest === true && actionsOff(ctx);
/** r7 MUST-1: the words for a run's why / step / how: the Stop's while one is out, the checking set before the first slot read
 *  (LAN: never, slotRead is true there), else null (the run's own words) */
export const words = (ctx) => said(ctx) ?? (slotRead(ctx) ? null : C);
/** SAFETY NEXT 162 b MUST-1 (pen 00:4x): the hold a run is under: 'failed', 'stopping', 'checking', or null (its own state).
 *  `newest`: the run is its site's newest (/api/sites lists runs newest first); `shown`: it is the run on screen; `mark`: on LAN,
 *  the stop flag of the feed the page read for this run (feed.meta.stop_unconfirmed: the marker in that run's own folder), true or
 *  false once read, undefined while not read yet (or unreadable). LAN: per run (no Stop, no slot read there). A run whose own feed
 *  carries the flag, or the shown run while the frame's feed does (unconfirmed(ctx)), is 'failed'; a site's newest run whose feed
 *  is not read yet is 'checking' (fail closed: no end word before its flag is known); any other run keeps its state, so an
 *  unrelated site is never held. Loopback: a run whose own feed carries the flag is 'failed' (SAFETY NEXT 187: after a restart
 *  the marker is all that is left of that stop), else heldNewest's newest run, plus the shown run under the frame's own Stop.
 *  NEXT 162 c (57747faf review SHOULD-1): `read`: on LAN the page reads this finished run's feed (History's chart runs, Reports'
 *  listed runs); while that flag is unknown (not read yet, or its read failed) the run is 'checking' too, never its end word: an
 *  older run marked before a console restart, with a newer finished run above it. Loopback ignores `read`. */
export const holdOf = (ctx, { newest = false, shown = false, mark, read = false } = {}) => {
  if (ctx?.lan) return mark === true || (shown && unconfirmed(ctx)) ? 'failed' : (newest === true || read === true) && mark === undefined ? 'checking' : null;
  if (mark === true) return 'failed';   // SAFETY NEXT 187: this run's own feed carries its marker (a restart forgot the stop; loopback reads it too);
  // a run read per run (perRun: a stop not confirmed) whose flag is not known yet is 'checking' below, as on LAN
  const own = shown && Boolean((typeof ctx?.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx?.stopping === 'function' && ctx.stopping()));
  if (!heldNewest(ctx, newest) && !own) return read === true && mark === undefined && unconfirmed(ctx) ? 'checking' : null;
  return unconfirmed(ctx) ? 'failed' : stopping(ctx) ? 'stopping' : 'checking';
};
/** SAFETY NEXT 187: the pages hold runs one by one, each from its own feed's stop flag (the marker in its folder), and read them
 *  (History's chart runs and held finished runs, Reports' list; a finished run not read yet is 'checking', one never read says
 *  "Not read", NEXT 178): always on LAN, and on loopback while a stop is not confirmed (unconfirmed: the frame's stopFailed, the
 *  slot's stop_failed), which after a restart is the state route reading that run's marker: the marker is then all that is left. */
export const perRun = (ctx) => Boolean(ctx?.lan) || unconfirmed(ctx);
/** the word set of a hold (holdOf): the failed stop's (LAN: UL, its note has no by-hand half), the stopping set, the checking set */
export const holdWords = (ctx, kind) => (kind === 'failed' ? (ctx?.lan ? UL : U) : kind === 'stopping' ? S : kind === 'checking' ? C : null);
/** model.uncheckedWhy, unless a Stop is out or the slot is not read yet */
export const whyNot = (ctx, model, state) => words(ctx)?.why ?? model.uncheckedWhy(state);
