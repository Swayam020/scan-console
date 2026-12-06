// scan/uistop.js: the Stop inside the new console (P2b item 5): P2's run-page Stop (spec §7.3; the run page is gone, NEXT 458a) moved to the
// top bar of /ui, with every pin kept. Loopback only: it lives in the analyst bundle (/static/ui/analyst/scan/), which the LAN
// console never mounts, so the stop route's name stays out of everything under app/static/ (P3 pinned 9).
//
// It asks GET /api/scan/state every 2 s while the shown run is live (and every 10 s while a failed stop's note stands), and
// reads this console's own slot's stop fields when the slot's run is the shown run (`own`; null for any other run). Every
// line is built once, hidden; this file only chooses which one shows and writes no markup from the server: the two
// server-given texts (the failed stop's note, the run's folder) go in through textContent. The confirm is its own
// element, which a poll never touches. "Yes, stop it" sends one POST, never resent; its answer holds the block.
// The failed stop's note comes from the state route (`stop_note`), so it is there again after a reload.
import { getJSON, postAnswer } from '/static/ui/net.js';

const STOP_WAIT_MS = 150000;   // the stop's own wait: SIGINT, its grace, the post-scan report (≤ 120 s), the last checks
const LIVE_POLL_MS = 2000, NOTE_POLL_MS = 10000;
// the answers that keep their line; 'stopping' and 'not-yet' hand the block back to the poll
const HOLD = ['stopped', 'done', 'stale', 'cleaned', 'nothing', 'failed'];

const LINES = `
  <button class="btn small ui-stop-btn" type="button" data-stop-line="button" data-stop-open hidden>Stop scan</button>
  <span class="ui-stop-line" data-stop-line="not-yet" hidden>Stop appears once the scan has started</span>
  <span class="ui-stop-line busy" data-stop-line="stopping" hidden>Stopping…</span>
  <span class="ui-stop-line busy" data-stop-line="finishing" hidden>Stopping… finishing the report of what was found</span>
  <span class="ui-stop-line" data-stop-line="stopped" hidden>Scan stopped</span>
  <span class="ui-stop-line" data-stop-line="done" hidden>Scan finished before the stop took effect</span>
  <span class="ui-stop-line" data-stop-line="stale" hidden>This scan is no longer running</span>
  <span class="ui-stop-line" data-stop-line="cleaned" hidden>This scan is no longer running. The tool processes it left behind were stopped.</span>
  <span class="ui-stop-line" data-stop-line="nothing" hidden>This scan is no longer running. Nothing it left behind was still running.</span>
  <span class="ui-stop-line bad" data-stop-line="failed" hidden>The scan did not confirm it stopped</span>
  <button class="ui-stop-line ui-stop-other" type="button" data-stop-other aria-expanded="false" hidden>Started by another console</button>
  <div class="ui-stop-pop loud" data-stop-confirm role="dialog" aria-label="Stop this scan" hidden>
    <p>Stop this scan? The steps not finished will read 'not checked'.</p>
    <div class="row"><button class="btn danger stop-yes" type="button" data-stop-yes>Yes, stop it</button><button class="btn small" type="button" data-stop-keep>Keep scanning</button></div>
  </div>
  <div class="ui-stop-pop bad" data-stop-note role="status" hidden>
    <p><b>The scan did not confirm it stopped.</b> <span data-stop-lead>Stop it by hand: </span><span data-stop-note-text></span></p>
  </div>
  <div class="ui-stop-pop bad" data-stop-byhand role="status" hidden>
    <p><b>The scan did not confirm it stopped.</b> Stop it by hand: only if <code>ps -o args= -p</code> on the pid in <code data-stop-pidfile></code> shows <code>scanengine</code>, <code>kill -INT</code> that pid.</p>
  </div>
  <div class="ui-stop-pop" data-stop-manual role="status" hidden>
    <p>This scan was started by another console. To stop it: use the console that started it, or check the run's folder under <code>runs/</code> and restart this console.</p>
  </div>`;

/** Mount the Stop into the top bar, before `before`; `live()` says whether the shown run is live. */
export function mount(before, { site, runId, token, live }) {
  const box = document.createElement('div');
  box.className = 'ui-stop'; box.dataset.stop = '';
  box.innerHTML = LINES;                    // a constant: no value from the server or the URL is in it
  before.before(box);
  const lines = [...box.querySelectorAll('[data-stop-line]')];
  const confirm = box.querySelector('[data-stop-confirm]');
  const open = box.querySelector('[data-stop-open]');
  const yes = box.querySelector('[data-stop-yes]');
  const keep = box.querySelector('[data-stop-keep]');
  const note = box.querySelector('[data-stop-note]');
  const manual = box.querySelector('[data-stop-manual]');
  const byhand = box.querySelector('[data-stop-byhand]');
  const other = box.querySelector('[data-stop-other]');
  let manualOpen = false;     // the other console's how-to opens on a click, so it never sits over the page (render, 26 Nov)
  const pidfile = `runs/${site}/${runId}/engine.pid`;
  box.querySelectorAll('[data-stop-pidfile]').forEach((el) => { el.textContent = pidfile; });
  let pending = false;        // the POST is on its way: one click, one POST
  let answered = false;       // an answer that holds its line
  let confirming = false;     // the confirm is open: no poll rewrites it
  let last = null, timer = 0, gone = false, inflight = 0;   // inflight: reads on their way (T07d c NIT-1)
  let again = false;          // T07d d: an update() that came while a read was out: read once more when it lands

  // the fail-closed line brings the by-hand way with it (the old run page's failed line had it), unless the state route's
  // note already says how (a failed stop whose tool lives on or cannot be checked)
  const show = (key) => { lines.forEach((el) => { el.hidden = el.dataset.stopLine !== key; }); byhand.hidden = !(key === 'failed' && note.hidden); };

  // One /api/scan/state answer. While the POST is out, only the two stopping lines may follow the poll; once an answer
  // holds, or while the confirm is open, nothing here changes but the note and the manual line.
  const fromOwn = (st) => {
    last = st;
    const own = st && st.here === true && st.site === site && st.run_id === runId ? st : null;
    // NEXT 468: a dead engine's run whose recorded tool groups refused a start (the state route's stop_ready). Its
    // Stop clears them (the same POST, no new path), so the button is offered for that run too.
    const ready = Boolean(st && st.stop_ready && st.stop_ready.site === site && st.stop_ready.run_id === runId);
    const text = st && typeof st.stop_note === 'string' && st.stop_note ? st.stop_note : '';
    // item 31 b (R3: "stop it by hand" twice): every note the server sends says the by-hand step itself ("…: stop it by hand",
    // "check by hand…", manager.py). Such a note drops the lead and opens the sentence, first letter up (display only); a note
    // that does not say "by hand" keeps the lead. The note shows exactly when it did.
    const self = text.includes('by hand');
    note.querySelector('[data-stop-lead]').hidden = self;
    note.querySelector('[data-stop-note-text]').textContent = self ? text.charAt(0).toUpperCase() + text.slice(1) : text;
    note.hidden = !text;
    if (!note.hidden) byhand.hidden = true;   // n244 r2 F1: the server's note says how; never the pid-file line beside it (held answers return below)
    // SAFETY T07d (pen 20:4x): a stop still out that is not this run's own answer: the idle reply after the engine exits says
    // stopping while the stop still answers (T08b r3), or stop_failed (with its note, shown above); here is false and site and
    // run_id are null there. Fails closed: its line shows (failed over stopping; the note stands in for the failed line) and the
    // poll goes on (poll's `out`).
    const slotFailed = !own && Boolean(st) && st.stop_failed === true && !text;
    const slotStopping = !own && Boolean(st) && st.stopping === true;
    // the manual line is for a live run this console is not running; never under this page's own stop, nor beside a stop still out
    const outside = own === null && !pending && !answered && live() && !text && !slotStopping && !slotFailed;
    other.hidden = !outside;
    manual.hidden = !(outside && manualOpen);
    other.setAttribute('aria-expanded', String(outside && manualOpen));
    // NEXT 305b (pen on review c5438d27 N4; DECIDE-NIGHT-30N item 6): an open confirm closes by itself only once the run itself is
    // over (no longer live, or the state route's slot is no longer this run) and this page has no POST out, so "NOT STOPPED YET"
    // never sits beside a finished run. Never on a blip (one stoppable false while the run is live): the box is not yanked away
    // while the user moves to Yes. A read that failed (st null) proves nothing. Nothing is sent. Focus moves only if it was in the
    // confirm: to the page, as K3 does when "Stop scan" is gone.
    // NEXT 468: a ready dead run is over by definition, and its Stop is the point: the confirm stays open for it.
    const runOver = !ready && (!live() || Boolean(st && (st.here !== true || st.site !== site || st.run_id !== runId)));
    if (confirming && !pending && runOver) {
      const inside = confirm.contains(document.activeElement);
      confirming = false; confirm.hidden = true;
      if (inside) document.getElementById('main')?.focus({ preventScroll: true });
    }
    if (answered || confirming) return;
    if (pending) { show(own && own.stop_phase === 'finishing_report' ? 'finishing' : 'stopping'); return; }
    if (!own && ready) { show('button'); return; }
    if (!own) { show(slotFailed ? 'failed' : slotStopping ? 'stopping' : null); return; }
    if (own.stop_failed === true) { show('failed'); return; }
    if (own.stopping === true) { show(own.stop_phase === 'finishing_report' ? 'finishing' : 'stopping'); return; }
    if (own.stoppable === true && own.stopping !== true) { show('button'); return; }
    show(live() ? 'not-yet' : null);
  };

  // The stop's answer as one line (P6, M-10): 202 says stopped or finished first; 409 says which refusal; every other
  // answer, a 'slow' one and no answer at all is the fail-closed line, never "Scan stopped".
  const answerKey = (r) => {
    const j = r && typeof r === 'object' ? r.json : null;
    if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';
    if (r && r.status === 202 && j && j.status === 'done') return 'done';
    if (r && r.status === 202 && j && j.status === 'cleaned') return 'cleaned';
    if (r && r.status === 202 && j && j.status === 'nothing') return 'nothing';
    if (r && r.status === 409 && j && j.error === 'stopping') return 'stopping';
    if (r && r.status === 409 && j && j.error === 'not_started') return 'not-yet';
    if (r && r.status === 409 && j && j.error === 'stale') return 'stale';
    return 'failed';
  };

  async function stopNow() {
    if (pending) return;
    pending = true;
    yes.disabled = true; keep.disabled = true;
    confirm.hidden = true; confirming = false;
    show('stopping');
    let r = false;
    try {
      // r1 n6: this bar's site goes too; the dead run's cleanup acts only when its offer names exactly that (site, run)
      r = await postAnswer('/ui/scan', new URLSearchParams({ action: 'stop', run: runId, site, token: token || '' }), STOP_WAIT_MS);
    } finally {
      pending = false;
      const key = answerKey(r);
      answered = HOLD.includes(key);
      show(key);
      poll();                   // the note (a failed stop) and the slot's fields, now
    }
  }

  // SAFETY T07d (NEXT 158): the timer is 0 while no poll is scheduled, so update() can start the poll again once it has ended.
  // While the state route says a stop is out (its `stopping`, of this run or, in the idle gap after the engine exits, of the slot's
  // stop still answering: T08b r3), it is asked every 2 s, so its stop_failed and note are read when they land. One timer only.
  async function poll() {
    clearTimeout(timer); timer = 0;
    if (gone) return;
    inflight += 1;
    try { fromOwn(await getJSON('/api/scan/state')); } catch { /* keep what shows; the next ask tries again */ } finally { inflight -= 1; }
    if (gone) return;
    // T07d d (review dc2c8226 SHOULD-1): the answer may predate the change update() was told of (a stale stoppable answer would end the
    // poll on a finished run with "Stop scan" showing): read once more, now
    if (again && !inflight) { again = false; poll(); return; }
    const out = Boolean(last && (last.stopping === true || last.stop_failed === true));
    const ready = Boolean(last && last.stop_ready && last.stop_ready.site === site && last.stop_ready.run_id === runId);
    const ms = live() || pending || out || ready ? LIVE_POLL_MS : !note.hidden ? NOTE_POLL_MS : 0;   // NEXT 468: while the Stop is offered
    if (ms) { clearTimeout(timer); timer = setTimeout(poll, ms); }
  }

  open.addEventListener('click', () => { confirming = true; show(null); confirm.hidden = false; yes.disabled = false; keep.disabled = false; keep.focus(); });   // K1: never on Yes: a stop takes a deliberate move
  keep.addEventListener('click', () => { confirming = false; confirm.hidden = true; fromOwn(last); });
  keep.addEventListener('click', () => { if (!open.hidden) open.focus(); else if (box.contains(document.activeElement) || document.activeElement === document.body) document.getElementById('main')?.focus({ preventScroll: true }); });   // K3: closing the confirm gives focus back to "Stop scan"; NEXT 179 N1: if the run ended meanwhile ("Stop scan" gone), to the page, never lost to BODY and never to a button
  // K2: Escape in the confirm is Keep scanning (its own handler: the frame's Escape closes the drawer and the menu only)
  confirm.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !confirm.hidden) { e.preventDefault(); e.stopPropagation(); keep.click(); } });
  yes.addEventListener('click', () => { stopNow(); });
  other.addEventListener('click', () => { manualOpen = !manualOpen; fromOwn(last); });
  poll();
  return {
    // the frame's feed changed: start asking again if the poll had ended; one read in flight (T07d c NIT-1), and an ask while one is
    // out is kept for when it lands (T07d d), never dropped
    update() { if (gone) return; if (inflight) { again = true; return; } if (!timer) poll(); },
    destroy() { gone = true; clearTimeout(timer); box.remove(); },
  };
}
