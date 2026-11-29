// The scan slot's Stop, for the pages (SAFETY T08b r2 MUST-1, 27 Nov; loopback bundle only: LAN never mounts /static/ui/analyst and
// pages/unconfirmed.js never imports this on LAN). A view of another network or an older run has no Stop of its own, so the pages
// ask the manager's state route whether a stop is out anywhere: stop_failed (it did not confirm) or stopping (its answer still coming).
// One read of the existing route, as slotstate.js. An answer that is not an object with a phase is null (unread): the caller keeps
// its last value and reads again (pages/unconfirmed.js readSlot), so an odd answer never clears a failed or stopping reading.
import { getJSON } from '/static/ui/net.js';

export async function stopSlot() {
  const st = await getJSON('/api/scan/state');
  if (!st || typeof st !== 'object' || typeof st.phase !== 'string' || !st.phase) return null;
  // live + run (review 98d74d46 MUST-1): a run running or starting, and 'site/run id' when it is this console's own (here); read by
  // pages/unconfirmed.js only to spend an earlier confirmed stop on any reading that is not the stopped run's own slot
  const live = st.phase === 'running' || st.phase === 'starting';
  const run = live && st.here === true && typeof st.site === 'string' && st.site && typeof st.run_id === 'string' && st.run_id ? `${st.site}/${st.run_id}` : null;
  // NEXT 201 edge (pen 29 Nov): which run's stop did not confirm, so a second failed stop moves the pages' signal
  const failedRun = st.stop_failed === true && typeof st.stop_failed_run === 'string' && st.stop_failed_run ? st.stop_failed_run : null;
  return { failed: st.stop_failed === true, stopping: st.stopping === true, live, run, failedRun };
}
