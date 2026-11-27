// pages/unconfirmed.js (SAFETY T08b stop_failed, 27 Nov): the words a page says about this run while the Stop did not confirm.
// A failed stop's run reads "stopped" in the feed and in /api/sites while its tools may still be running (frame.js stopFailed:
// uistop's failed line or its note, fails closed). While ctx.stopFailed() is true no page says this run stopped, ended or
// finished, and none offers to run it again: it says the bar's own words and "not checked" for what the scan did not reach.
// The test is the frame's (PAGE_CTX.stopFailed); a page re-renders on the frame's stopChanged() call.
export const UNCONF = 'The scan did not confirm it stopped';                  // frame.js STOP_FAILED, word for word
export const END_UNCONF = 'Did not confirm it stopped';                      // the run's status word beside a date
export const WHY_UNCONF = 'the scan did not confirm it stopped, so known vulnerabilities are not checked';
export const NOTE_UNCONF = 'Its tools may still be running: stop it by hand, as the note at the top says. What it found so far is shown; what it did not reach is not checked, never none.';

/** true while the frame's Stop says the stop was not confirmed (never on LAN: the LAN view has no Stop). */
export const unconfirmed = (ctx) => Boolean(ctx && typeof ctx.stopFailed === 'function' && ctx.stopFailed());
/** this run's run id is the one the Stop is about (the frame's boot run) */
export const isThisRun = (ctx, site, runId) => site === ctx.site && runId === ctx.runId;
/** model.uncheckedWhy, unless the stop was not confirmed */
export const whyNot = (ctx, model, state) => (unconfirmed(ctx) ? WHY_UNCONF : model.uncheckedWhy(state));
