// pages/targets.js: the run's target-name panel (NEXT 467, REFUSED-NAMES-PORT-3D): the old run page's Targets
// block (web_runs _target_rows/_refused_rows, run.html #targets/#targets-refused at 6b5c5fa0, deleted by 458a),
// drawn on the Live view (the /ui run view). Loopback only: feed.js fills meta.targets / meta.targets_refused in
// the analyst shape and leaves them empty on LAN, so a client page draws nothing.
//
// Each name the run was pointed at: the addresses it resolved to in the run's scan order, when they were resolved,
// the scope.hosts entry that admitted it, and the addresses the resolver refused, each with its reason; then the
// names that got no scan at all, as the warning "N target name(s) got no scan: name (reason)". Every name, address
// and reason is client-reported text: it goes through esc(), never into markup.
import { esc } from '../model.js';

export function targetsHTML(meta) {
  const targets = meta && Array.isArray(meta.targets) ? meta.targets : [];
  // feed.js sends null only when run.json recorded name targets but its refused list could not be read (safety r0 n1);
  // [] is the run that recorded none, which is the quiet line below only when there are names to say it about
  const unreadable = Boolean(meta) && meta.targets_refused === null;
  const refused = meta && Array.isArray(meta.targets_refused) ? meta.targets_refused : [];
  if (!targets.length && !refused.length && !unreadable) return '';   // a range-only (or older) run: the page as it was
  const label = (r) => (r.reason ? `${r.name} (${r.reason})` : r.name);
  const notice = refused.length
    ? `<p class="note" id="targets-refused" data-testid="targets-refused">${esc(`${refused.length} target ${refused.length === 1 ? 'name' : 'names'} got no scan: ${refused.map(label).join(', ')}.`)}</p>`
    : '';
  const rows = targets.map((t) => `<tr data-target="${esc(t.name)}"><td><code>${esc(t.name)}</code></td>
      <td class="mono">${esc(t.addresses.join(', ') || 'none')}</td>
      <td>${t.resolved ? `<span title="${esc(t.resolved_exact || t.resolved)}">${esc(t.resolved)}</span>` : '–'}</td>
      <td>${t.matched ? `matched <code>${esc(t.matched)}</code>` : '–'}</td>
      <td>${t.refused.length ? t.refused.map((r) => `<span class="mono">${esc(r.address)}</span> ${esc(r.reason || 'no reason recorded')}`).join(' · ') : '–'}</td></tr>`).join('');
  const table = targets.length
    ? `<div class="table-wrap"><table class="t" data-testid="targets-table"><thead><tr><th>Target</th><th>Addresses resolved</th><th>Resolved</th><th>Accepted by</th><th>Addresses not probed</th></tr></thead><tbody>${rows}</tbody></table></div>`
    : '';
  const refusedTable = refused.length
    ? `<div class="table-wrap"><table class="t" data-testid="targets-refused-table"><thead><tr><th>Target</th><th>Why it got no scan</th></tr></thead><tbody>${refused.map((r) => `<tr data-target-refused="${esc(r.name)}"><td><code>${esc(r.name)}</code></td><td>${esc(r.reason || 'no reason recorded')}</td></tr>`).join('')}</tbody></table></div>`
    : unreadable
      ? '<p class="muted" data-testid="targets-refused-unreadable">The list of refused target names could not be read.</p>'
      : '<p class="muted">Every name target this run asked for resolved to an address it was allowed to probe.</p>';
  return `<section class="panel" id="targets" data-testid="targets"><div class="panel-h"><h2>Targets</h2><span class="muted" style="font-size:var(--fs-xs)">the names this run was pointed at, and what they resolved to</span></div><div class="panel-b">${notice}${table}${refusedTable}</div></section>`;
}
