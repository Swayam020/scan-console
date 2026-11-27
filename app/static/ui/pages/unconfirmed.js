// pages/unconfirmed.js (SAFETY T08b stop_failed, 27 Nov; r2 after review 52d1990f; r3 after 5b8e8681: the stopping hold; r4: read while mounted; r5: the newest run whatever its state): the words a page says while a Stop is out.
// A failed stop's run reads "stopped" in the feed and in /api/sites while its tools may still be running; while the Stop's POST is
// out the feed already reads stopped about 2 s before the answer (manager.py _mark_stopped_quiet, _tools_gone). While either holds,
// no page says a run stopped, ended or finished, nor offers to scan again: it says the Stop's own words and "not checked".
// Fail closed (r2 MUST-1): the console cannot yet tell which run the Stop is about (NEXT 156), so EVERY site's latest stopped or
// interrupted run reads these words, not only the one shown. One signal (pen, 27 Nov): the frame's tests (PAGE_CTX.stopFailed /
// stopping), the frame's own DOM test here (the one copy, SHOULD-4), or the manager's slot (readSlot below). A page re-renders on
// stopChanged() and on readSlot's then(). History and Reports (ui-3) import these same names: keep them stable.
export const UNCONF = 'The scan did not confirm it stopped';                  // frame.js STOP_FAILED, word for word
export const END_UNCONF = 'Did not confirm it stopped';                      // the run's status word beside a date
export const WHY_UNCONF = 'the scan did not confirm it stopped, so known vulnerabilities are not checked';
export const NOTE_UNCONF = 'Its tools may still be running: stop it by hand, as the note at the top says. What it found so far is shown; what it did not reach is not checked, never none.';
export const STOPPING = 'The scan is stopping';                              // uistop's "Stopping…" while the POST is out
export const END_STOPPING = 'Stopping…';
export const WHY_STOPPING = 'the scan is stopping, so known vulnerabilities are not checked';
export const NOTE_STOPPING = 'The Stop is waiting for its answer. What it found so far is shown; what it did not reach is not checked, never none.';

// the word sets: head (a sentence, starts "The scan "), end (beside a date), why (after "Not checked:"), note, step (a step's
// word), first ("Not checked: <first>."), how (", <how>" after "from this scan"), change (Changes' not-compared line)
const U = { head: UNCONF, end: END_UNCONF, why: WHY_UNCONF, note: NOTE_UNCONF, step: 'not confirmed', first: 'the scan did not confirm it stopped',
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
let slot = { failed: false, stopping: false };
let clearAt = 0;   // when a stopping slot first read clear (0: no hold)
const SLOT_MS = 2000, HOLD_MS = 15000;
/** watch the slot for one page mount: every SLOT_MS while mounted; then() re-renders on a change. Returns stop() (call on destroy);
 *  stop.again() reads now (call on stopChanged). LAN: never reads. */
export function readSlot(ctx, then) {
  let timer = 0, busy = false, gone = false;
  const stop = () => { gone = true; clearTimeout(timer); timer = 0; };
  stop.again = () => {};
  if (!ctx || ctx.lan) return stop;
  const later = () => { if (!gone && !timer) timer = setTimeout(read, SLOT_MS); };   // r4: always, while mounted
  function read() {
    timer = 0; if (gone || busy) return;
    busy = true;
    import('/static/ui/analyst/scan/stopslot.js').then((m) => m.stopSlot()).then((next) => {
      busy = false; if (gone) return;
      if (next && slot.stopping && !next.failed && !next.stopping) {
        clearAt = clearAt || Date.now();
        if (Date.now() - clearAt < HOLD_MS) { later(); return; }   // hold: the stopping words stand, read again in 2 s
      }
      if (next) clearAt = 0;
      if (next && (next.failed !== slot.failed || next.stopping !== slot.stopping)) { slot = next; if (then) then(); }
      later();
    }, () => { busy = false; later(); });
  }
  stop.again = () => { clearTimeout(timer); timer = 0; read(); };   // a read in flight calls later() itself
  stop.again();
  return stop;
}

/** true while a Stop did not confirm: the frame's test, its DOM, or the slot (never on LAN: no Stop, no slot read). Fails closed. */
export const unconfirmed = (ctx) => Boolean((typeof ctx?.stopFailed === 'function' && ctx.stopFailed()) || shown(FAILED) || (ctx && !ctx.lan && slot.failed));
/** true while a Stop's answer is still coming (and not already failed) */
export const stopping = (ctx) => !unconfirmed(ctx) && Boolean((typeof ctx?.stopping === 'function' && ctx.stopping()) || shown(HALTING) || (ctx && !ctx.lan && slot.stopping));
/** the word set while a Stop is out anywhere (failed first), else null */
export const said = (ctx) => (unconfirmed(ctx) ? U : stopping(ctx) ? S : null);
export const heldSaid = said;   // the name History / Reports (ui-3) first read; the same function
/** a run a Stop out may be about: every site's NEWEST run, whatever its state (fail closed). r5 (ui-3 B1 r3 read MUST-1): a stop
 *  fails when its tools are not gone, and manager.py _stop_sequence says so before it reads the run's state, so the failed run may
 *  already read done or partial. The caller passes whether the run is its site's newest (/api/sites lists runs newest first). */
export const heldRun = (ctx, newest) => Boolean(said(ctx)) && newest === true;
/** model.uncheckedWhy, unless a Stop is out */
export const whyNot = (ctx, model, state) => said(ctx)?.why ?? model.uncheckedWhy(state);
