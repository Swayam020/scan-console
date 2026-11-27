// The scan slot at boot (T06b-2; the loopback bundle only: LAN never mounts /static/ui/analyst). It says which site and run this
// console's manager reports running, or whose stop did not confirm (stop_failed), so the new console opens on that run and its Stop.
// One read of the existing state route; anything else (another phase, a missing or odd name) is null and the frame keeps its own choice.
import { getJSON } from '/static/ui/net.js';

const named = (v) => typeof v === 'string' && v !== '';

export async function slotScan() {
  const st = await getJSON('/api/scan/state');
  if (!st || typeof st !== 'object' || !(st.phase === 'running' || st.stop_failed === true)) return null;
  return named(st.site) && named(st.run_id) ? { site: st.site, runId: st.run_id } : null;
}
