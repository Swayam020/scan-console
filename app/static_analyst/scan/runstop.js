// scan/runstop.js: the run page's Stop (P2 spec §7.3, P2-AFTER-START-26N). Loopback only: it is served from the analyst
// bundle (/static/ui/analyst/scan/), which the LAN console never mounts, and run.html loads it only on loopback, so the
// stop route's name stays out of everything under app/static/ (P3 pinned 9).
//
// The page's own poll (app/static/app.js, every 2 s) hands each /status answer to this file as a `run-status` event
// on #run. Every line is already on the page (run.html, all [data-stop-line] elements, hidden): this file only chooses
// which one shows, from `status.own` (the five stop fields of this console's own run, null for any other run), and
// writes no markup. The confirm is its own element, which a poll never touches (I-6). "Yes, stop it" sends one POST,
// never resent; its answer holds the block until the page reloads into its end view.
import { postAnswer } from '/static/ui/net.js';

const STOP_WAIT_MS = 150000;   // the stop's own wait: SIGINT, its grace, the post-scan report (≤ 120 s), the last checks
const LIVE = ['running', 'starting'];
// the answers that keep their line until the reload; 'stopping' and 'not-yet' hand the block back to the poll
const HOLD = ['stopped', 'done', 'stale', 'failed'];

const run = document.getElementById('run');
const box = document.querySelector('[data-stop]');
if (run && box) {
  const runId = run.dataset.runId;
  const token = box.querySelector('input[name="token"]');
  const lines = [...box.querySelectorAll('[data-stop-line]')];
  const confirm = box.querySelector('[data-stop-confirm]');
  const open = box.querySelector('[data-stop-open]');
  const yes = box.querySelector('[data-stop-yes]');
  const keep = box.querySelector('[data-stop-keep]');
  const manual = document.querySelector('[data-stop-manual]');
  let pending = false;        // the POST is on its way: one click, one POST
  let answered = false;       // an answer that holds its line until the reload
  let confirming = false;     // the confirm is open: no poll rewrites it while this page's run id is the same

  const show = (key) => { lines.forEach((el) => { el.hidden = el.dataset.stopLine !== key; }); };
  // P2 final I-1: while the POST is out, and while the fail-closed line holds, app.js does not reload the page: a
  // forced stop marks run.json stopped before the stop has answered, and a reload would abort the POST and lose the line
  const hold = (on) => { if (on) run.dataset.stopHold = '1'; else delete run.dataset.stopHold; };

  // One /status answer. While the POST is out, only the two stopping lines may follow the poll; once an answer
  // holds, or while the confirm is open, nothing here changes.
  const fromOwn = (status) => {
    const own = status && status.own ? status.own : null;
    // the manual line is for a run this console is not running; never under this page's own stop, whose slot is
    // freed when its engine exits, a moment before run.json says so
    if (manual) manual.hidden = !(own === null && !pending && !answered && status && LIVE.includes(status.state));
    if (answered || confirming) return;
    if (pending) { show(own && own.stop_phase === 'finishing_report' ? 'finishing' : 'stopping'); return; }
    if (!own) { show(null); return; }
    if (own.stop_failed === true) { show('failed'); return; }
    if (own.stopping === true) { show(own.stop_phase === 'finishing_report' ? 'finishing' : 'stopping'); return; }
    if (own.stoppable === true && own.stopping !== true) { show('button'); return; }
    show('not-yet');
  };

  // The stop's answer as one line (P6, M-10): 202 says stopped or finished first; 409 says which refusal; every
  // other answer, a 'slow' one and no answer at all is the fail-closed line, never "Scan stopped".
  const answerKey = (r) => {
    const j = r && typeof r === 'object' ? r.json : null;
    if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';
    if (r && r.status === 202 && j && j.status === 'done') return 'done';
    if (r && r.status === 409 && j && j.error === 'stopping') return 'stopping';
    if (r && r.status === 409 && j && j.error === 'not_started') return 'not-yet';
    if (r && r.status === 409 && j && j.error === 'stale') return 'stale';
    return 'failed';
  };

  async function stopNow() {
    if (pending) return;
    pending = true;
    hold(true);
    yes.disabled = true; keep.disabled = true;
    confirm.hidden = true; confirming = false;
    show('stopping');
    let r = false;
    try {
      r = await postAnswer('/ui/scan', new URLSearchParams({ action: 'stop', run: runId, token: token ? token.value : '' }), STOP_WAIT_MS);
    } finally {
      pending = false;
      const key = answerKey(r);
      answered = HOLD.includes(key);
      hold(key === 'failed');
      show(key);
    }
  }

  open.addEventListener('click', () => { confirming = true; show(null); confirm.hidden = false; yes.disabled = false; keep.disabled = false; });
  keep.addEventListener('click', () => { confirming = false; confirm.hidden = true; fromOwn(run.runStatus); });
  yes.addEventListener('click', () => { stopNow(); });
  run.addEventListener('run-status', (e) => fromOwn(e.detail));
  if (run.runStatus) fromOwn(run.runStatus);   // a poll that answered before this module loaded
}
