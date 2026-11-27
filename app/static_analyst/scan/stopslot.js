// The scan slot's Stop, for the pages (SAFETY T08b r2 MUST-1, 27 Nov; loopback bundle only: LAN never mounts /static/ui/analyst and
// pages/unconfirmed.js never imports this on LAN). A view of another network or an older run has no Stop of its own, so the pages
// ask the manager's state route whether a stop is out anywhere: stop_failed (it did not confirm) or stopping (its answer still coming).
// One read of the existing route, as slotstate.js. An answer that is not an object with a phase is null (unread): the caller keeps
// its last value and reads again (pages/unconfirmed.js readSlot), so an odd answer never clears a failed or stopping reading.
import { getJSON } from '/static/ui/net.js';

export async function stopSlot() {
  const st = await getJSON('/api/scan/state');
  if (!st || typeof st !== 'object' || typeof st.phase !== 'string' || !st.phase) return null;
  return { failed: st.stop_failed === true, stopping: st.stopping === true };
}
