// frame.js: the console's frame (P1): the sidebar, the top bar, the pages and the dashboard mount.
// Data: the finished run's feed only (GET /api/runs/{site}/{run_id}/feed, through feed.js). The
// dashboard (Live) lives in dash/<VERSION>/main.js (dash/atlas: the night landscape, design 3) and exports
//   mount(el, feed, ctx) -> { destroy(), highlight(id|null), screenPosition(id) -> [x, y] | null }
// ctx = { openDevice(id), tip (a positioned tooltip element), model (model.js) }.
// The shape is the instance's (<meta name="scan-shape">): on the LAN console there is no Analyst
// entry, this file never imports analyst/, and there is no Scan button and no token.
import { createFeed } from './feed.js';
import { getJSON, headOk } from './net.js';
import { AREA_WORDS, LIKELY_WORDS, CONFIRMED_WORDS } from './catalog.js';
import * as model from './model.js';
import { ICON, svgIcon } from './icons.js';
import { mountLedger } from './ledger.js';
import { emptyHTML } from './empty.js';
import { mirrorScan } from './scanmirror.js';   // SAFETY item 4: the empty view's Scan button copies #scan-btn
import { targetsHTML } from './pages/targets.js';   // NEXT 467: the run's target-name panel (loopback: meta is empty on LAN)
import { PLANNED, tagHTML as plannedTag } from './pages/planned.js';
import { readSlot, feedEndedBy, shownRunBy, stoppedHere, said, words as heldWords, unconfirmed as slotFailed, stopping as slotStopping, slotRead, END_STOPPING, CHECKING } from './pages/unconfirmed.js';   // SAFETY T07d: the manager's slot (LAN never reads it)
import { UNCONF } from './pages/unconfirmed.js';   // NEXT 217: the one stop word (the line above is pinned)
const PRODUCT = 'SecureWatch Scan';   // Swayam 29 Nov: the visible name, UI only for now (no package/CLI rename)
const { esc, LEVELS, LEVEL_LABEL, LEVEL_RANK, levelOf, honesty, deviceLevel, deviceMark, deviceStatus, hasKev, totals, nameOf, cveInfo, CLASSES, levelCounts, clientPhase, clientText, classOf, roleLabel, fixTarget, figure, levelClass, portText, rowWord, cvssNum, cvssBeside, ZERO_WORD } = model;

const $ = (s, el = document) => el.querySelector(s);
const fmt = (n) => (n == null ? '—' : Number(n).toLocaleString('en-IN'));
const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } } };
const Q = new URLSearchParams(location.search);
const meta = (n) => document.querySelector(`meta[name="${n}"]`)?.content || '';
const LAN = meta('scan-shape') === 'lan';          // the instance's shape, never the URL's
const TOKEN = LAN ? '' : meta('scan-token');       // the form token: loopback only
const VERSION = 'atlas';
// T06 (27 Nov): the page's surface by route only (card.md; Q5, no LAN branch): client pages paper, analyst pages carbon, Live
// and the map night. css/app.css maps the tokens per surface. Painted from the hash at once, then after each render call
// (render() may send an unknown route to the dashboard), so render() itself is untouched.
const SURFACE = { home: 'paper', fix: 'paper', reports: 'paper', history: 'paper', changes: 'paper', dashboard: 'night', map: 'night', internet: 'night',
  devices: 'carbon', vulns: 'carbon', services: 'carbon', settings: 'carbon', scope: 'carbon', analyst: 'carbon', planned: 'carbon', scan: 'carbon' };   // T06 SAFETY: each from its frame (round 5 card.md, b3 card.md)
const paintSurface = (r) => { document.body.dataset.surface = LAN && r === 'planned' ? 'paper' : SURFACE[r] || 'carbon'; };   // 33-client-planned: the client's planned pages on paper
paintSurface((location.hash.replace(/^#\/?/, '') || 'home').split('/')[0]);
const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];   // the states a finished run can be shown in
const LIVE = ['running', 'starting'];               // P2b: a live run is shown too, and followed by the 2 s poll (loopback only today)
// Swayam 29 Nov 17:2x (build 1): Home kept the 16:10 run after the 17:09 run had finished, until a reload: /api/sites was read once,
// at load, and an ended run is not polled. watchNewer (foot of this file) reads it again; this picks the newest listed run (live or
// ended) newer than the shown one, on the URL's site, or on any site when the URL names none (run ids are start times). -> {site, id}
const newerRun = (sites, siteId, curId) => {
  let best = null;
  for (const s of Array.isArray(sites) ? sites : []) {
    if (!s || (siteId && s.site !== siteId)) continue;
    for (const r of Array.isArray(s.runs) ? s.runs : []) {
      if (r && typeof r.id === 'string' && (FINISHED.includes(r.state) || LIVE.includes(r.state)) && r.id > curId && (!best || r.id > best.id)) best = { site: s.site, id: r.id };
    }
  }
  return best;
};
// the scan page and the Scan button (P3): loopback only, from the analyst bundle; the LAN console never imports it
let scanMod = null;
if (!LAN) { try { scanMod = await import('/static/ui/analyst/scan/page.js'); } catch (err) { console.warn('scan page not ready', err); } }

// ---------- which run: the scan slot (loopback), /api/sites, then the feed ----------
// T06b-2 (pen ruling on b36176c5): on loopback, the manager's own slot names the run that is running, or whose stop did not confirm
// (a failed stop's run lists as stopped in /api/sites while its tools live on). The read is the analyst bundle's (LAN never mounts it
// and never calls this), at most BOOT_SLOT_MS; a failed, odd or slow read is null: the old choice stands (fail open to it, never to no Stop).
const BOOT_SLOT_MS = 3000;
const slotScan = () => Promise.race([import('/static/ui/analyst/scan/slotstate.js').then((m) => m.slotScan()),
  new Promise((done) => setTimeout(done, BOOT_SLOT_MS, null))]).catch(() => null);
const boot = { sites: [], site: null, run: null, snapshot: null, problem: '', newest: '' };
try {
  const body = await getJSON('/api/sites');
  boot.sites = Array.isArray(body) ? body : (body.sites || []);
  // P2b: the shown run is ?run=, else the site's live run (LAN too since LAN-LIVE-26N passed its review), else its newest finished one
  const showable = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state) || LIVE.includes(r.state));
  // NEXT 193 B7: with no ?site=, no slot run and no live run, the site whose newest shown run is the newest (run ids are start
  // times, newest first in each site; a tie keeps the first by name), so a load after a scan opens the network just scanned
  const newestShown = (sites) => sites.reduce((best, s) => (showable(s).length && (!best || showable(s)[0].id > showable(best)[0].id) ? s : best), null);
  const want = Q.get('site');
  // T06b-2: the slot's run wins over the /api/sites choice unless ?run= names a run, or ?site= names another site (the picker's choice)
  const slot = LAN || Q.get('run') ? null : await slotScan();
  const slotSite = slot && (!want || want === slot.site) ? boot.sites.find((s) => s.site === slot.site) || null : null;
  const slotRun = (slotSite && (slotSite.runs || []).find((r) => r.id === slot.runId)) || null;   // only a listed run: else the old choice
  // T06b (ui-3 Q1): no ?site= picks the site with a LIVE run first, so a fresh load while a scan runs shows that run and its Stop
  boot.site = (slotRun && slotSite) || boot.sites.find((s) => s.site === want) || boot.sites.find((s) => (s.runs || []).some((r) => LIVE.includes(r.state)))
    || newestShown(boot.sites) || boot.sites[0] || null;
  if (boot.site) {
    const runs = showable(boot.site);                                     // newest first: a live run, or the newest finished one, not latest_run
    boot.newest = runs[0]?.id || '';                                      // watchNewer: a ?run= naming this run still follows the newest
    boot.run = slotRun || (boot.site.runs || []).find((r) => r.id === Q.get('run')) || runs[0] || null;   // ?run= may name any listed run, an unreadable one too
    if (boot.run) {
      try { boot.snapshot = await getJSON(`/api/runs/${encodeURIComponent(boot.site.site)}/${encodeURIComponent(boot.run.id)}/feed`); }
      catch { boot.problem = 'This scan could not be loaded.'; }
    }
  }
} catch { boot.problem = 'The list of scans could not be loaded.'; }
const NO_SCAN = { shape: LAN ? 'lan' : 'analyst', label: '', site: { id: boot.site?.site || '', display_name: boot.site?.display_name || boot.site?.site || '' }, run: { state: 'idle' }, events: [], duration: 0, totals: null, coverage: {} };
const feed = createFeed({ snapshot: boot.snapshot || NO_SCAN });
// SAFETY NEXT 193 B5: the slot's stopping hold may end early only while this feed reads the shown run ended (pages/unconfirmed.js)
feedEndedBy(() => Boolean(boot.run) && feed.state.phase.live === false && FINISHED.includes(feed.state.run.state));
// review 98d74d46 MUST-1: the run a 202 `stopped` here was for (uistop mounts for boot.site/boot.run), so a later stop or run spends it
shownRunBy(() => (boot.site?.site && boot.run?.id ? `${boot.site.site}/${boot.run.id}` : ''));
const SEVC = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)' };

// ---------- small renderers ----------
const sevMark = (s, text) => { const k = levelClass(s); return `<span class="sev ${k}">${esc(text ?? LEVEL_LABEL[k])}</span>`; };   // a level key only, never the raw value (XSS audit F1)
// NEXT 248 S1: the qualifier is model.kevWord's ('no score', 'CVSS 0.0' or ''); `true` is the older form of 'no score'. Fixed words only.
const kevTag = (q = '') => { const Q = { 'no score': '; it has no CVSS score', 'CVSS 0.0': '; NVD scored it CVSS 0.0 (no impact rated)' }, w = q === true ? 'no score' : Object.hasOwn(Q, q) ? q : ''; return `<span class="kevtag" title="On the public CISA list of vulnerabilities known to be exploited${w ? Q[w] : ''}">Known exploited${w ? `, ${w}` : ''}</span>`; };
const conf = (row) => { const h = honesty(row); return `<span class="conf ${h.confirmed ? 'yes' : ''}">${esc(h.text)}</span>`; };
const clsOf = (id) => CLASSES.find((c) => c.id === id) || CLASSES[CLASSES.length - 1];
const minibar = (v) => {
  if (!v.vulns.length) return `<span class="muted">${!model.matchingRan(feed.state) ? 'Not checked' : v.possible.length ? 'No confirmed or likely vulnerability' : 'None found'}</span>`;
  const c = levelCounts(v.vulns);
  return `<div class="devcell"><div class="minibar">${LEVELS.map((s) => c[s] ? `<i style="flex:${c[s]};background:${SEVC[s]}"></i>` : '').join('')}</div><span class="mono">${v.vulns.length}</span></div>`;
};
const portOf = (v, port) => v.ports.find((p) => p.port === port);
// hunt 29 Nov: catalog productText, so a product that already names its version is not followed by it again ("OpenSSH 8.7 protocol 2.0 8.7")
const productOf = (v, row) => model.rowProduct(row, portOf(v, row.port), 'text');   // NEXT 461 MUST-1: one helper, header rows included
// note 2 item 2 on the drawer and map too (hunt 29 Nov): a short plain title per CVE; the full NVD text stays in the CVE panel
const cveLine = (v, r) => `<p>${esc(model.cvePlainTitle(r.cve, [model.productName(portOf(v, r.port))], r.cvss))}</p>`;

function totalsHTML(s) {
  // One count: totals.matches is the headline; totals.cves is a labelled sub-line only. A value the run did not check is null: "—".
  const t = totals(s), sum = (t.byLevel ? LEVELS.reduce((n, x) => n + t.byLevel[x], 0) : 0) || 1;
  // P2b: while the run is live a value not there yet is "not checked yet" (the check may still come), never "not checked in this scan"
  // F3 (pen 30 Nov, N3 ruling a): a Stop out, not confirmed, or the slot not read yet is no end either: "not checked yet"
  // pen 30 Nov (ui-2's 0-row walk, item 5): an ended run with not one device checked has no match figures: "—" and the reason, never 0
  const hold = s.phase.live || heldNow(), none = !hold && model.noneChecked(s);
  const checked = model.matchingRan(s) && t.matches != null && !model.noneChecked(s);   // review a7f80fd8 MUST-1: a hold too gets '—', never 0 (its words stay 'not checked yet')
  const NOT = hold ? 'not checked yet' : none ? `not checked: ${esc(model.noneCheckedWhy(s))}` : 'not checked in this scan';
  const NC = `<span class="n nc-dash" title="${hold ? 'Not checked yet' : none ? `Not checked: ${esc(model.noneCheckedWhy(s))}` : 'Not checked in this scan'}">—</span>`;
  const num = (n) => (n == null || !checked ? NC : `<span class="n">${fmt(n)}</span>`);
  const kevOff = checked && model.kevNotChecked(feed.meta.knowledge_base, t.kev);   // NEXT 354 M2: the KB has no CISA list: not checked, never 0
  const sub = (txt) => (checked ? `<small>${txt}</small>` : `<small>${NOT}</small>`);
  const devNum = t.devices == null ? NC : `<span class="n">${fmt(t.devices)}</span>`;
  const devSub = t.devices == null ? NOT : t.ports == null ? `— open ports: ${NOT}` : `${fmt(t.ports)} open ${model.pl(t.ports, 'port', 'ports')}`;
  const possible = t.possible ? `<small class="possible">${fmt(t.possible)} possible, listed apart and not counted${t.possibleWhy ? `: ${esc(t.possibleWhy)}` : ''}</small>` : '';
  return `
  <div class="tot">${devNum}<span class="l">${model.pl(t.devices, 'device', 'devices')} found<small>${devSub}</small></span></div>
  <div class="tot">${num(t.matches)}<span class="l">vulnerability ${model.pl(t.matches, 'match', 'matches')}${sub(`${fmt(t.unique)} different ${model.pl(t.unique, 'CVE', 'CVEs')}`)}${checked || model.noneChecked(s) ? possible : ''}</span></div>
  <div class="tot"><span class="l">Known vulnerabilities (CVE) by level</span>
    ${!checked || !t.byLevel ? (s.phase.live ? '<p class="nc-line">Not checked yet: devices are checked for known vulnerabilities later in this scan.</p>' : hold ? '<p class="nc-line">Not checked yet: no device has been checked for known vulnerabilities so far.</p>' : none ? `<p class="nc-line">Not checked: no device was fully checked (${esc(model.noneCheckedWhy(s))}).</p>` : '<p class="nc-line">Not checked in this scan: devices were not checked for known vulnerabilities.</p>') : `<div class="sevbar" role="img" aria-label="${LEVELS.map((x) => `${t.byLevel[x]} ${x}`).join(', ')}">${LEVELS.map((x) => `<i style="flex-grow:${t.byLevel[x] / sum};background:${SEVC[x]}"></i>`).join('')}</div>
    <div class="sevlegend">${LEVELS.map((x) => `<span class="sev ${x}"><b>${fmt(t.byLevel[x])}</b>${LEVEL_LABEL[x].toLowerCase()}</span>`).join('')}${t.byLevel.unknown ? `<span class="sev unknown"><b>${fmt(t.byLevel.unknown)}</b>no score</span>` : ''}</div>`}</div>
  <div class="tot kev">${kevOff ? NC : num(t.kev)}<span class="l">known-exploited ${model.pl(t.kev, 'match', 'matches')}${kevOff ? `<small>${model.KEV_MISSING_LOWER}</small>` : sub('on the CISA KEV list')}</span></div>`;   // NEXT 252: no 'not confirmed' tile (always 0)
}

// ---------- frame ----------
// T06 SAFETY (27 Nov): the suite nav (b3 nav-1..4, card.md "Suite nav", the pen's 11:27 tab list, Swayam's pick 11:33/11:41).
// The band holds Overview (the home link, no menu) and 7 group menus; every tab is in its menu with its status: Live (works
// today), Planned or Planned · Phase n (opens the ONE shared planned page, #/planned/<key>, pages/planned.js), Team (the
// Analyst portal: loopback only). Inside a menu the Live tabs come first, then a hairline, then the planned ones. Nothing sits
// behind "More". The LAN view (nav-4) leaves out Scan this network and the whole Platform group (Settings, Scope & fragile
// devices, the Analyst portal and its planned tabs); it never has Stop (mountStop is loopback only). Counts only through
// model.totals and only once that area was checked: a figure not checked is no count, never 0.
const tab = (id, label, o = {}) => ({ id, label, href: `#/${id}`, ...o });
const planned = (key) => ({ id: `planned/${key}`, label: PLANNED[key].name, href: `#/planned/${key}`, phase: PLANNED[key].phase, planned: true });
// the Platform group, built on both views: the LAN view leaves it out of the nav and closes every one of its routes (T06b, review SHOULD-1)
const PLATFORM = { group: 'platform', label: 'Platform', tabs: [tab('settings', 'Settings'), tab('scope', 'Scope & fragile devices'), tab('analyst', 'Analyst portal', { team: true }),
  planned('engagements'), planned('integrations'), planned('sensors'), planned('users')] };
const NAV = [
  { group: 'scan', label: 'Scan', tabs: [...(LAN ? [] : [tab('scan', 'Scan this network')]), tab('dashboard', 'Live'), tab('map', 'Network map'),   // ONE-MAP (Swayam 29 Nov 17:23): Internet-facing is the map's Internet layer
    planned('logged-in'), planned('active-directory'), planned('cloud'), planned('web-apps')] },
  { group: 'results', label: 'Results', tabs: [tab('vulns', 'Findings', { count: 'matches' }), tab('devices', 'Devices', { count: 'devices' }), tab('services', 'Services'), tab('changes', 'Changes'), tab('history', 'History'), planned('ai-mcp')] },
  { group: 'fix', label: 'Fix', tabs: [tab('fix', 'Fix first'), planned('patching'), planned('hardening')] },
  { group: 'prove', label: 'Prove', tabs: [planned('proof'), planned('attack-validation'), planned('detection-gap')] },
  { group: 'monitor', label: 'Monitor', tabs: [planned('monitoring'), planned('siem'), planned('alerts')] },
  { group: 'report', label: 'Report', tabs: [tab('reports', 'Reports'), planned('compliance')] },
  ...(LAN ? [] : [PLATFORM]),
];
let route = 'dashboard', viz = null, selected = null, ledger = null;

// Seam (T04, 27 Nov): the frame's markup lives in small view functions: navTabHTML / renderNav (the band and one menu), statusDot, totalsHTML,
// PAGES.* (inline pages), the dashboard rail (feedPush, fixRail, seedFeed), noScansHTML, runList and the two drawers. Data and
// logic stay in feed.js, model.js, the net helpers and uistop.js. These hold LAN branches and change only in a SAFETY commit
// (UI-EFFORT-1): NAV, render(), openDevice (the device drawer) and PAGES.vulns (its LAN-gated "Exports every match" button).
const hereId = () => (route === 'planned' ? `planned/${location.hash.replace(/^#\/?/, '').split('/')[1] || ''}` : route);
const allTabs = () => NAV.flatMap((g) => g.tabs);
const tabLabel = (r) => (r === 'home' ? 'Overview' : (allTabs().find((t) => t.id === (r === route ? hereId() : r)) || {}).label || 'Overview');
// NEXT 296 (NOLIVE-30N, Swayam 30 Nov): no "Live" tag on a working tab; Team (loopback only) and a planned tab's tag stay
const tagOf = (t) => (t.planned ? plannedTag(t.phase) : (t.team ? '<span class="nv-s team">Team</span>' : ''));
const countOf = (t) => {
  if (!t.count || !boot.snapshot || feed.state.phase.live) return null;          // T06b (NIT-1): a live run's devices are still being found: no count yet
  const tt = totals(feed.state);
  return t.count === 'devices' ? tt.devices : model.matchingRan(feed.state) && tt.matches != null && !model.noneChecked(feed.state) ? tt.matches : null;   // NEXT 257: no count when no device was checked
};
// the planned page lists the other tabs of its menu, with their tags, from this nav
const navGroup = (k) => { const g = NAV.find((x) => x.group === k); return g ? { label: g.label, tabs: g.tabs.map((t) => ({ label: t.label, href: t.href, tag: tagOf(t) })) } : null; };
const CARET = '<svg class="nv-caret" viewBox="0 0 10 10" aria-hidden="true"><path d="M1.5 3.2 5 6.8l3.5-3.6"/></svg>';
const navTabHTML = (t, cur) => { const n = countOf(t);
  return `<a class="nv-mi${t.planned ? ' p' : ''}" href="${t.href}"${t.id === cur ? ' aria-current="page"' : ''}><span class="nv-l">${esc(t.label)}</span>${n != null ? `<em>${fmt(n)}</em>` : ''}<span class="r">${tagOf(t)}</span></a>`; };
const menuHTML = (g, cur) => { const live = g.tabs.filter((t) => !t.planned), plan = g.tabs.filter((t) => t.planned);
  return `<h5>${g.label}</h5>${live.map((t) => navTabHTML(t, cur)).join('')}${live.length && plan.length ? '<hr>' : ''}${plan.map((t) => navTabHTML(t, cur)).join('')}`; };
// UI-POLISH-28N item 1 (Swayam 28 Nov: "The tabs close up very fast which makes it difficult to navigate"): a forgiving menu.
// Hover opens a menu only after NAV_OPEN_MS at rest on its label (a pointer crossing the band opens nothing); with a menu open,
// another label takes over only after NAV_SWITCH_MS (the path into the wide menu may graze the next label); leaving the label
// and its menu closes a hover-opened menu after NAV_CLOSE_MS, and coming back in time keeps it. A click or the keyboard pins
// the menu: it stays open when the pointer leaves, and a click on its label closes it. Escape, a pick, a click outside, a
// resize and every route change close any menu.
const NAV_OPEN_MS = 120, NAV_SWITCH_MS = 220, NAV_CLOSE_MS = 600;
let openGroup = null, pinned = false, closeTimer = 0, openTimer = 0;
function renderNav() {
  const cur = hereId();
  $('#nav').innerHTML = `<a class="nv-ov" href="#/home"${cur === 'home' ? ' aria-current="page"' : ''}>Overview</a>${NAV.map((g) => { const on = g.tabs.find((t) => t.id === cur);
    return `<button type="button" class="nv-g${on ? ' on' : ''}" data-group="${g.group}" aria-expanded="${openGroup === g.group}" aria-controls="nv-menu">${g.label}${on ? `<span class="cur">${esc(on.label)}</span>` : ''}${CARET}</button>`; }).join('')}`;
  if (openGroup) openMenu(openGroup, false, true);
}
// one menu at a time, hung 6 px under its label (fixed, so the band's overflow never clips it); it closes on a pick, Escape,
// a click outside, leaving it with the pointer (unless pinned), a resize and every route change. A redraw of the open menu
// (renderNav on every live poll) keeps the keyboard on the link it was on (by its href) and leaves the timers and the pin as
// they are (review MUST-2: a poll must not cancel a pending close). A new group opens unpinned (MUST-1: a hover from a clicked
// menu to the next one does not carry the pin over; the click and ArrowDown handlers pin after this call).
function openMenu(k, focusFirst = false, redraw = false) {
  const g = NAV.find((x) => x.group === k), btn = $(`.nv-g[data-group="${k}"]`), menu = $('#nv-menu'); if (!g || !btn || !menu) return;
  if (!redraw) { clearTimeout(closeTimer); clearTimeout(openTimer); if (k !== openGroup) pinned = false; }
  const keep = k === openGroup && menu.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null; openGroup = k;
  menu.innerHTML = menuHTML(g, hereId()); menu.hidden = false;
  const r = btn.getBoundingClientRect();
  menu.style.top = `${Math.round(r.bottom + 6)}px`;
  menu.style.left = `${Math.round(Math.max(8, Math.min(r.left - 8, innerWidth - menu.offsetWidth - 8)))}px`;
  document.querySelectorAll('.nv-g').forEach((b) => b.setAttribute('aria-expanded', String(b === btn)));
  if (focusFirst) menu.querySelector('a')?.focus(); else if (keep) [...menu.querySelectorAll('a')].find((a) => a.getAttribute('href') === keep)?.focus({ preventScroll: true });
}
function closeMenu(refocus = false) {
  clearTimeout(closeTimer); clearTimeout(openTimer); if (!openGroup) return;
  const btn = $(`.nv-g[data-group="${openGroup}"]`); openGroup = null; pinned = false;
  const menu = $('#nv-menu'); if (menu) { menu.hidden = true; menu.innerHTML = ''; }
  document.querySelectorAll('.nv-g').forEach((b) => b.setAttribute('aria-expanded', 'false'));
  if (refocus) btn?.focus();
}
function wireNav() {
  const nav = $('#nav'), menu = $('#nv-menu');
  // a click pins: on a hover-opened menu it keeps it open (it used to toggle it shut); only a pinned menu's label closes it
  nav.addEventListener('click', (e) => { const b = e.target.closest('.nv-g'); if (!b) return; if (openGroup === b.dataset.group && pinned) closeMenu(); else { openMenu(b.dataset.group); pinned = true; } });
  nav.addEventListener('keydown', (e) => { const b = e.target.closest('.nv-g'); if (b && e.key === 'ArrowDown') { e.preventDefault(); openMenu(b.dataset.group, true); pinned = true; } });
  // NEXT 180: Tab from an open menu's label goes into the menu (it sits after the header in the page, so Tab used to skip it)
  nav.addEventListener('keydown', (e) => { const b = e.target.closest('.nv-g');
    if (b && e.key === 'Tab' && !e.shiftKey && openGroup === b.dataset.group && !menu.hidden && menu.querySelector('a')) { e.preventDefault(); pinned = true; menu.querySelector('a').focus(); } });
  // NEXT 180: from the menu, Shift+Tab on the first item goes back to its label (still open); Tab on the last closes it and goes on
  // to whatever follows the label in the header, as if the menu sat right after it
  const afterLabel = (btn) => { const all = [...document.querySelectorAll('header.top a[href], header.top button:not([disabled]), header.top select')].filter((x) => x.offsetParent !== null);
    return all[all.indexOf(btn) + 1] || $('#main'); };
  const stopPop = () => Boolean(document.querySelector('.ui-stop-pop:not([hidden])'));   // T06b (NIT-2): a menu never opens over the Stop confirm or note
  // hover intent: asked on the way in, checked again when the wait ends (the Stop confirm may have opened meanwhile)
  const hoverOpen = (k) => { if (openGroup !== k && !stopPop()) openMenu(k); };
  nav.addEventListener('pointerover', (e) => { const b = e.target.closest('.nv-g'); if (!b || e.pointerType !== 'mouse') return; const k = b.dataset.group;
    clearTimeout(openTimer); clearTimeout(closeTimer); if (openGroup === k) return;   // NIT-2: on any label a pending close waits (no shut-then-open flash)
    if (!stopPop()) openTimer = setTimeout(() => hoverOpen(k), openGroup ? NAV_SWITCH_MS : NAV_OPEN_MS); });
  document.addEventListener('click', (e) => { if (e.target.closest('[data-stop-open]')) closeMenu(); }, true);
  const later = (e) => { if (e.pointerType !== 'mouse') return; const to = e.relatedTarget;
    if (to && to.closest?.('.nv-g')) return; clearTimeout(openTimer);   // off every label: a pending open is dropped
    if (!openGroup || pinned || (to && menu.contains(to))) return; clearTimeout(closeTimer); closeTimer = setTimeout(() => closeMenu(), NAV_CLOSE_MS); };
  nav.addEventListener('pointerout', later); menu.addEventListener('pointerout', later);
  menu.addEventListener('pointerover', () => clearTimeout(closeTimer));
  menu.addEventListener('click', (e) => { if (e.target.closest('a')) closeMenu(); });
  menu.addEventListener('keydown', (e) => {
    const items = [...menu.querySelectorAll('a')], i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); items[(i + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length]?.focus(); }
    else if (e.key === 'Tab' && openGroup && i >= 0) {
      const btn = $(`.nv-g[data-group="${openGroup}"]`);
      if (e.shiftKey && i === 0 && btn) { e.preventDefault(); btn.focus(); }
      else if (!e.shiftKey && i === items.length - 1 && btn) { e.preventDefault(); const next = afterLabel(btn); closeMenu(); next?.focus(); }
    }
  });
  // NEXT 180: "Skip to content" moves the focus to the page (no hash change: the hash is the route)
  document.addEventListener('click', (e) => { if (e.target.closest('[data-skip]')) { e.preventDefault(); $('#main')?.focus(); } });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && openGroup) closeMenu(true); });
  document.addEventListener('click', (e) => { if (openGroup && !menu.contains(e.target) && !e.target.closest('.nv-g')) closeMenu(); });
  menu.addEventListener('focusout', (e) => { if (openGroup && e.relatedTarget && !menu.contains(e.relatedTarget) && !e.relatedTarget.closest('.nv-g')) closeMenu(); });
  window.addEventListener('resize', () => closeMenu());
  window.addEventListener('hashchange', () => closeMenu());
}
// the top-bar dot: the pulsing live dot only while a run is live; otherwise a still dot coloured by the outcome
const DOT = { done: 'ok', partial: 'warn', stopped: 'warn', interrupted: 'warn', failed: 'bad', unreadable: 'bad', imported: 'signal' };
const statusDot = (state) => `<span class="stat-dot ${DOT[state] || 'idle'}"></span>`;
const STOP_FAILED = UNCONF;                    // uistop.js's failed line, word for word (NEXT 217: pages/unconfirmed.js's one sentence)
// T06b-3 (review MUST-1): a real failed stop settles into the state route as idle (no site, no run_id, stop_failed, a stop_note) once the
// engine exits and a tool lives on; uistop then hides its failed line but still shows its note. Either one showing is a failed stop (fails closed).
// SAFETY T07d (T07c review SHOULD-1): a stop from another tab, or a reload in the ~2 s idle gap before stop_failed lands, leaves this
// tab's Stop with no line and no poll. So the manager's slot counts too (ui-2's pages/unconfirmed.js readSlot, the one signal the pages
// use; loopback only). SAFETY T07d c (bundle review SHOULD-1): whatever the shown run's state: a stop can fail after run.json reads
// done or partial (B1 r3 MUST-1), so no state test; a stop out anywhere holds the shown run, as heldRun after r5 (fails closed).
const slotHeld = () => !LAN;
// SAFETY NEXT 162 (pen 22:01): the client's LAN view has no Stop and no slot; its feed says whether the loopback console marked the
// shown run's stop as not confirmed (feedview.stop_unconfirmed). A missing or unread flag is false: today's output. No by-hand note.
const lanUnconfirmed = () => LAN && feed.meta.stop_unconfirmed === true;
const stopFailed = () => [...document.querySelectorAll('.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]')].some((l) => !l.hidden)
  || (slotHeld() && slotFailed({ lan: LAN })) || lanUnconfirmed();
// SAFETY T07 (rehearsal Q6): the Stop says it is stopping (its own two stopping lines); Live's card says so too, never "Live"
// T07b: the Stop's "Scan stopped" line counts too while the feed still reads live (it can lead the feed by a tick): never "Live" after it
const stopping = () => [...document.querySelectorAll(`.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]${feed.state.phase.live ? ', .ui-stop [data-stop-line="stopped"]' : ''}`)].some((l) => !l.hidden)
  || (slotHeld() && slotStopping({ lan: LAN }));
// SAFETY demo walk item 4 (A3, ui-3's #35): ONE source decides "stopped": the stop POST's 202 `stopped` (uistop's "Scan stopped" line,
// shown on that answer alone) AND this frame's feed reading the shown run ended (NEXT 193 B5's feedEndedBy), and no failed stop. The
// band (B5's hold end), the Scan button (page.js reads ctx.stopConfirmed), Live's card (ctx.stopping) and the Stop box follow it: until
// it is true every one of them says "Stopping…", and once it is, the band alone says "Scan stopped" (the Stop box draws no such line,
// app.css), once in the top bar.
// review 98d74d46 NIT-1: it means "this tab's Stop was confirmed", never "run.json reads stopped": a run that had ended partial or
// failed just before the signal is answered `stopped` too (manager.py _stop_sequence), and the band keeps the run's own word
const stopConfirmed = () => !stopFailed() && stoppedHere() === true;
// F3 (pen 30 Nov): a hold on the shown run's words: a Stop stopping or not confirmed, or the first slot read not answered yet
const heldNow = () => stopping() || stopFailed() || !slotRead({ lan: LAN });
// NEXT 305 band {
// STOP-LOUD-30N (Swayam 30 Nov): while the Stop's confirm is open, the top bar says "Not stopped yet" beside the status (its own
// element: the status text's writers are unchanged); the box's MutationObserver (mountStop) repaints on every open / close.
// DECIDE-NIGHT-30N (pen, review d508a441 #4/#5): it follows the confirm, not the feed's live flag (the confirm opens only from a
// shown Stop, which needs the slot's stoppable, so never on a dead run; an open confirm never lacks its band), and it is hidden
// while a stop is already out (stopping(): "Stopping…" is the status then)
const stopAsking = () => { const c = document.querySelector('.ui-stop [data-stop-confirm]'); return Boolean(c && !c.hidden); };
const paintUnsent = () => { const u = $('#status-unsent'); if (u) u.hidden = !(stopAsking() && !stopping()); };
// } NEXT 305 band
function updateStatus() {
  const s = feed.state, done = !s.phase.live && s.run.state !== 'idle';
  paintUnsent();                                            // NEXT 305: before every return below
  $('#status-pct').title = ''; $('#status-pct').removeAttribute('aria-label');   // review 3ed5f4d6 10-S1: no live step tooltip under an early return
  $('#status').classList.toggle('done', done);
  $('#status').classList.toggle('live', s.phase.live);     // P2b: room for "step k of n · this step about N % (estimate)" on one line
  if (!boot.snapshot) { $('#status-text').innerHTML = `${statusDot(boot.problem ? 'unreadable' : 'idle')}${boot.problem ? 'Could not load' : noRun() ? 'No scan yet' : 'No finished scan to show'}`; $('#status-pct').textContent = ''; $('#status-bar').style.width = '0%'; return; }
  // the top bar says "Scan complete, partly" for a partial run (the long sentence would wrap and squeeze the report word); the full sentence is the tooltip
  // T06b (ui-3 Q2, 3B 08-stop-*-failed): while the Stop says the scan did not confirm it stopped, the bar says so too, in red:
  // never "Scan stopped" (the feed can read stopped while the slot's tool group still runs: stop_failed); uistop.js's line is the one source
  if (stopFailed()) {
    $('#status').classList.add('failed');
    $('#status-text').innerHTML = `${statusDot('failed')}${STOP_FAILED}`; $('#status-text').title = STOP_FAILED; $('#status-text').setAttribute('aria-label', STOP_FAILED);
    $('#status-pct').textContent = ''; $('#status-bar').style.width = `${model.barShare(s) * 100}%`; return;
  }
  $('#status').classList.remove('failed');
  // SAFETY T07d b (pen 21:1x): while a stop is out and has not answered, the bar says "Stopping…" (uistop's stopping line and the
  // pages' END_STOPPING, word for word), never the feed's "Scan stopped" nor a live step: a stop that has not answered is not confirmed
  // SAFETY NEXT 162 (pen 22:35, ui-2's r7 check): before the first slot read answers (loopback; slotRead is true on LAN) the slot's
  // false is unread, not "no failed stop": the bar says "Checking…" (r6's CHECKING), never stopped, ended or complete; a read that
  // never answers or always errs keeps it so (fails closed). The Scan button holds itself until its own first good read (page.js).
  const held = stopping() ? END_STOPPING : slotRead({ lan: LAN }) ? '' : CHECKING;
  if (held) {
    $('#status-text').innerHTML = `${statusDot(held === CHECKING ? 'idle' : 'stopped')}${held}`; $('#status-text').title = held; $('#status-text').setAttribute('aria-label', held);
    $('#status-pct').textContent = ''; $('#status-bar').style.width = `${model.barShare(s) * 100}%`; return;
  }
  // demo walk item 3 follow-up (pen 28 Nov): while this console's newest attempt made no run (refused, or the call crashed), the band
  // still shows an older run: it says whose state it is, "Last scan complete" / "Last scan stopped", never "Scan complete" alone
  // review 98d74d46 SHOULD-1: only when the run shown is its site's newest (NEXT 162 b's shownNewest: /api/sites lists runs newest
  // first; a shown run missing from that boot list is newer than it); an older run opened from History keeps the plain word
  const own = (w) => (noRunMade() && !s.phase.live && shownNewest() ? w.replace(/^Scan /, 'Last scan ') : w);
  const word = own(!s.phase.live && s.run.state === 'partial' ? 'Scan complete, partly' : clientPhase(s));
  $('#status-text').innerHTML = `${s.phase.live ? '<span class="live-dot"></span>' : statusDot(s.run.state)}${esc(word)}`;
  $('#status-text').title = own(clientPhase(s)); $('#status-text').setAttribute('aria-label', own(clientPhase(s)));
  const rs = s.run.state, ph = s.phase;
  // live (P2b): "step 3 of 9 · this step about 40 % (estimate)": the running step's own estimate, never a whole-run figure (N4)
  $('#status-pct').textContent = !done ? (ph.total ? [`step ${ph.step} of ${ph.total}`, s.step || ''].filter(Boolean).join(' · ') : s.phase.live ? (s.step || '') : `${Math.round(s.progress * 100)}%`)
    : report.html === null ? '' : !report.html ? 'No report yet' : ['done', 'imported'].includes(rs) ? 'Report ready' : 'Partial report';   // the word follows the report file (HEAD probe), never the run state
  // demo walk 30 Nov item 10 (pen): the live band's line ("step 3 of 12 · this step about 40% (estimate)", ~44 characters) never fit
  // its ~35-character box and was cut mid-word; "step k of n" shows whole, the step's estimate is in the line's tooltip (and Live's card)
  const pe = $('#status-pct'); pe.title = !done && ph.total ? pe.textContent : '';
  if (pe.title) pe.setAttribute('aria-label', pe.title);   // 10-N1: the hidden estimate stays read out
  if (!done && ph.total) pe.innerHTML = `<span class="st-n">step ${esc(String(ph.step))} of ${esc(String(ph.total))}</span>${s.step ? `<span class="st-x"> · ${esc(s.step)}</span>` : ''}`;
  $('#status-bar').style.width = `${model.barShare(s) * 100}%`;   // a stopped run fills only to the share checked
  const tot = $('#totals'); if (tot) tot.innerHTML = totalsHTML(s);
}
// Whether the shown run has a report and a PDF: asked of the real routes with HEAD (null = not asked yet). One probe for the top bar and Reports.
const report = { html: null, pdf: null, annex: null };   // annex: the technical annex page (NEXT 168), loopback only
const runBase = () => `/runs/${encodeURIComponent(boot.site?.site || '')}/${encodeURIComponent(boot.run?.id || '')}`;
// The feed says whether the run has a report (meta.run.report, from the run folder): a route is asked only when it says so, so a run
// with no report makes no request that answers 404. After "Make report", markReport() asks the feed again which files the run
// folder holds now (a failed print leaves report.html without report.pdf, NEXT 87 m2) and probes only those.
const reportFlag = () => feed.meta.run?.report || {};
async function probeReport() {
  if (!boot.snapshot) return;
  const flag = reportFlag();
  report.html = flag.html === true ? await headOk(`${runBase()}/report`) : false;
  report.pdf = flag.pdf === true ? await headOk(`${runBase()}/report.pdf`) : false;
  // NEXT 168: the annex page, loopback only. No feed flag (S7 waits for the safety-reviewer): asked only when the report exists;
  // a run made before the annex existed answers 404 once, and gets no link
  report.annex = !LAN && report.html === true ? await headOk(`${runBase()}/annex`) : false;
  updateStatus(); window.dispatchEvent(new CustomEvent('report-probed'));
}
async function markReport(made) {             // made: the Make report POST answered 2xx, so report.html exists (NEXT 94 m-a)
  if (!boot.snapshot) return;
  try {
    const fresh = await getJSON(`/api/runs/${encodeURIComponent(boot.site.site)}/${encodeURIComponent(boot.run.id)}/feed`);
    feed.meta.run = { ...feed.meta.run, report: fresh?.run?.report || {} };
  } catch { if (made) feed.meta.run = { ...feed.meta.run, report: { ...reportFlag(), html: true, pdf: true } }; }
  return probeReport();
}
let toastTimer;
function toast(html) { const t = $('#toast'); t.innerHTML = html; t.classList.add('on'); clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('on'), 3400); }
const soon = (what) => toast(`<b>Coming soon.</b> ${esc(what)}`);
document.addEventListener('click', (e) => {
  const s = e.target.closest('[data-soon]'); if (s) { e.preventDefault(); soon(s.dataset.soon); return; }
  const d = e.target.closest('[data-dev]'); if (d) { e.preventDefault(); openDevice(d.dataset.dev); return; }
  const c = e.target.closest('[data-cve]'); if (c) { e.preventDefault(); openCve(c.dataset.cve); }
});

// ---------- device and CVE detail (beside the scene, not modal) ----------
let lastFocus = null;
function openDrawer(html) {
  const d = $('#drawer');
  // refreshDevice: the open drawer redrawn in place (the focus to return to is kept, no slide); unchanged: untouched; its body keeps
  // its scroll and the focus stays in the drawer (on Close when the focused node was replaced)
  if (drawerKeep) {
    if (d.dataset.h === html) return;
    const b = $('.drawer-b', d), top = b ? b.scrollTop : 0, had = d.contains(document.activeElement);
    d.innerHTML = html; d.dataset.h = html; const nb = $('.drawer-b', d); if (nb) nb.scrollTop = top;
    if (had && !d.contains(document.activeElement)) $('.close', d)?.focus({ preventScroll: true });
    return;
  }
  lastFocus = document.activeElement;
  d.innerHTML = html; d.dataset.h = html; d.hidden = false; void d.offsetWidth; d.classList.add('on');
  $('.close', d).focus({ preventScroll: true });
}
// NEXT 251 follow-up (review 76627d30, pen 30 Nov): a Stop's change redraws the open device drawer at once (its held words: T07d's
// held, the not-checked word), not on the next open; only while it is open on a device (selected), never a CVE drawer
let drawerKeep = false, heldDrawn = null;   // heldDrawn: the held words the drawer and the fallback table were last redrawn for (stopSignal)
function refreshDevice() {
  if (!selected || !$('#drawer')?.classList.contains('on')) return;
  drawerKeep = true; try { openDevice(selected); } finally { drawerKeep = false; }
}
function closeDrawer() {
  const d = $('#drawer'); if (!d.classList.contains('on')) return;
  d.classList.remove('on'); setTimeout(() => { if (!d.classList.contains('on')) d.hidden = true; }, 240);
  selected = null; viz?.highlight?.(null); lastFocus?.focus?.({ preventScroll: true });
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
// NEXT 169 K8: the CVE drawer's device rows take the keyboard too (Enter or Space opens the device, as a click does)
$('#drawer').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });
// NEXT 169 K5: while the drawer is open, Tab and Shift+Tab cycle inside it (role=dialog, aria-modal); Escape closes it, as before
document.addEventListener('keydown', (e) => {
  const d = $('#drawer'); if (e.key !== 'Tab' || !d.classList.contains('on')) return;
  if (document.activeElement?.closest?.('.ui-stop')) return;   // review b39734bf SHOULD-1: never take Tab from the Stop (its confirm sits in the header)
  const f = [...d.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])')].filter((x) => x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1], here = document.activeElement;
  if (!d.contains(here)) { e.preventDefault(); (e.shiftKey ? last : first).focus(); }
  else if (e.shiftKey && here === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && here === last) { e.preventDefault(); first.focus(); }
});
// the empty views' "Scan this network" (empty.js) is the top bar's Scan button: one way to start a scan (loopback only)
document.addEventListener('click', (e) => { if (e.target.closest('[data-scan-now]')) $('#scan-btn')?.click(); });
$('#drawer').addEventListener('click', (e) => { if (e.target.closest('.close')) closeDrawer(); });
// review d1700b13 SHOULD-2: "show all" is wired here once (delegated), so a redraw of the drawer never adds a listener
$('#drawer').addEventListener('click', (e) => { const b = e.target.closest('#show-all'); if (!b) return; $('#drawer').querySelectorAll('.extra').forEach((li) => { li.hidden = false; }); b.remove(); });

// UI polish #19 (28 Nov): a device whose matching is not done (fragile, being checked, not checked) can still have findings
// listed below; its worst one shows, said as partial ("so far" while checked, "from its findings" otherwise), never as the
// device's full answer. With none: fragile reads "Not probed, on purpose" (it never will be), being checked "Not known
// yet", not checked "Not checked" (the reason is the line above).
const NOT_DONE_WORDS = { fragile: 'from its findings; never probed', checking: 'so far; still being checked', 'not-checked': 'from its findings; its software was not checked' };
const NOT_DONE_NONE = { fragile: 'Not probed, on purpose', checking: 'Not known yet', 'not-checked': 'Not checked' };
// The level is the findings' own (review 7e71b023 SHOULD): a fragile device can carry CVE rows (deviceStatus puts fragile
// first) that this drawer does not list, so a CVE never sets a level said to come "from its findings".
const worstNotDone = (st, v) => { const mk = deviceMark({ ...v, vulns: [] });
  return mk.level !== 'none' ? `${sevMark(mk.level)} <span class="muted">${NOT_DONE_WORDS[st] || 'so far'}</span>`
    : `<span class="muted">${st === 'not-checked' ? esc(model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why)) : NOT_DONE_NONE[st] || 'Not known yet'}</span>`; };   // 3b
// UI polish follow-up (pen 28 Nov; review f6a9506a FOLLOW-UP): a fragile device can carry CVE rows, which the map draws but
// this drawer never listed. They are listed, each with its own confidence word and the mark "On a fragile device"; the words on
// where they come from are the analyst's (the LAN view: the mark only). Review f83247c0 MUST 1: never "not from a probe" (an
// imported harness scan may have probed the fragile address itself; a rebuild reads today's fragile list); SHOULD 1: devices
// merge by network card or by NetBIOS name and certificate (inventory.py), so no "same network card"; SHOULD 2: conf(r) kept;
// NIT: a fragile device's port has no product (feedview), so a row with none reads "· port 22", not "· on port 22".
// Review 3f2002ba MUST 1: a device the scanner judged fragile is not said to be on the site's list (feedview/scope.js rule);
// SHOULD 1: a merged device's other address is probed, so the clause is about a fragile address, not the device.
const FRAGILE_CVE_WHY = 'This device is marked fragile (on the site\'s fragile list or judged fragile by the scanner), and this console sends a fragile address no version probe. These match a software version read another way: on another address merged into this device, in an imported scan, or before the address was marked fragile.';
const fragileCves = (v, rows) => (rows.length ? `<h3>Known vulnerabilities on a fragile device (${rows.length})</h3>${LAN ? '' : `<p class="steel">${FRAGILE_CVE_WHY}</p>`}<ul class="cve-list">${rows.map((r) => { const what = productOf(v, r); return `<li><div class="row">${sevMark(levelOf(r.cvss), rowWord(r.cvss))}<button class="mono linkish" data-cve="${esc(r.cve)}">${esc(r.cve)}</button>${cvssBeside(r.cvss) ? `<span class="muted mono" title="Severity score from the published CVE record, 0 to 10; higher is worse">CVSS ${cvssBeside(r.cvss)} of 10</span>` : ''}${r.kev ? kevTag() : ''}</div>${cveLine(v, r)}<div class="row">${conf(r)}<span class="conf">On a fragile device</span><span class="muted" style="font-size:var(--fs-xs)">· ${what ? `${esc(what)} on port` : 'port'} <span class="mono">${portText(r.port)}</span></span></div></li>`; }).join('')}</ul>` : '');
// sweep 2 #26 (28 Nov): the class word "Printer or camera" sat above "Type: Camera or recorder"; an identified printer or camera's
// chip names its own type (the Type row's word), so the two agree. Every other class's word is a generic of its type already.
// Swayam 29 Nov ("present the information so the person can understand it"): what a list is, why it matters, what to do
const VULN_LEDE = `<p class="steel dw-lede">Published flaws (CVEs) in the software versions this device shows. Each line says how sure the match is: confirmed, when ${CONFIRMED_WORDS}; or likely, when ${LIKELY_WORDS}; not confirmed. To fix one, update the software it names where a fix is released; the Fix first page lists the problems, worst first.</p>`;
const POSSIBLE_LEDE = '<p class="steel dw-lede">These are not counted as problems, and each says why. The version number a service announces matches the flaw, but a vendor or a Linux distribution often fixes a flaw without changing that number, so the number alone cannot show it is there; some flaws are only in the SSH client programs, not this server; and some the vendor disputes. A logged-in scan (not set up yet), which reads what is actually installed, would settle most of them.</p>';
const CVSS_TITLE = 'Severity score from the published CVE record, 0 to 10; higher is worse';
// a fragile device says why it was left alone, from the scanner's own reason (model.js fragileReasons; nothing on a feed without them)
// review c82b5eaf SHOULD 1/2: a fallback (the check could not run) judged no kind of device, so its words replace that clause; an
// unknown signature shows the engine's own reason (raw), never "judged fragile by the scanner" twice
const fragilePara = (v) => { const r = model.fragileReasons(feed.meta.scope)(v);
  if (r && !r.site && r.fallback) return `<p class="steel">Found, but not probed on purpose. ${esc(r.why)}. It is listed so that nothing is hidden.</p>`;
  const tail = !r ? '' : r.site ? ' It is on the site\'s own fragile list.' : ` The scanner's reason: ${esc(r.type ? r.why : r.raw)}.`;
  return `<p class="steel">Found, but not probed on purpose: this kind of device can fail when it is scanned. It is listed so that nothing is hidden.${tail}</p>`; };
const chipWord = (v) => (classOf(v) === 'iot' && v.role && v.role !== 'unknown' ? roleLabel(v) : clsOf(classOf(v)).one);
function openDevice(id) {
  const v = feed.device(id); if (!v) return;
  selected = id; viz?.highlight?.(id);
  const st = deviceStatus(v, feed.state), mk = deviceMark(v);
  const held = heldWords(PAGE_CTX);                    // SAFETY T07d: while a Stop is out, its words, no "ended" words and no scan hint;
                                                       // NEXT 162 (bundle read): before the first slot read too (r7's words(): CHECKING's why)
  const rows = [...v.vulns].sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1));   // NEXT 248: 0.0 before no score, never mixed
  const fnd = v.findings;
  // UI polish #20 (28 Nov): the engine merges a device's addresses (same MAC); the others show here, and the address line
  // does not repeat a title that is the address itself
  const also = [...new Set((v.record?.ips || []).filter((ip) => typeof ip === 'string' && ip && ip !== v.ip))];
  const addr = [nameOf(v) !== v.ip ? v.ip : '', also.length ? `also ${also.join(', ')}` : ''].filter(Boolean).join(' · ');
  openDrawer(`
    <div class="drawer-h"><div>
      <div class="chip">${svgIcon(classOf(v))}${esc(chipWord(v))}${v.role_provisional ? ' · type may still change' : ''}</div>
      <h2 id="drawer-title" style="margin-top:8px">${esc(nameOf(v))}</h2>
      ${addr ? `<div class="mono steel" style="font-size:var(--fs-sm)">${esc(addr)}</div>` : ''}</div>
      <button class="close" aria-label="Close the device detail">×</button></div>
    <div class="drawer-b">
      ${st === 'fragile' ? fragilePara(v) : ''}
      ${st === 'checking' ? '<p class="steel"><span class="live-dot"></span>Still being checked. Its known vulnerabilities appear here as soon as they are matched.</p>' : ''}
      ${st === 'not-checked' ? `<p class="steel">Not checked: ${esc(held ? held.why : model.deviceWhy(v, feed.state, model.uncheckedWhy(feed.state)))}.${LAN || held || model.noVersionRead(v, feed.state) ? '' : ' The next full scan will check it.'}</p>` : ''}
      <dl class="kv">
        <dt>Type</dt><dd>${esc(model.roleWithWhy(v))}${v.role_likely?.why ? `<br><span class="muted">${esc(model.guessWords(v.role_likely))}: ${esc(v.role_likely.why)}</span>` : ''}</dd>
        ${v.os ? `<dt>System</dt><dd>${esc(v.os)}</dd>` : ''}${v.vendor ? `<dt>Maker</dt><dd>${esc(v.vendor)}${v.brand ? ` (${esc(v.brand)} brand)` : ''}</dd>` : ''}
        <dt>Worst problem</dt><dd>${st === 'done' ? (mk.level === 'none' ? `<span class="muted">${v.possible.length ? 'No confirmed or likely vulnerability' : 'Nothing found (we cannot see inside the device)'}</span>` : `${sevMark(mk.level)}${model.wordSure(v, mk) ? '' : ` <span class="conf" title="${esc(`Likely: ${LIKELY_WORDS}; not confirmed`)}">not confirmed</span>`}`) : worstNotDone(st, v)}</dd>
        <dt>Monitoring agent</dt><dd class="muted">${esc(v.agent === 'not-checked' ? 'Not checked (SIEM is optional)' : v.agent_label)}</dd>
      </dl>
      <div style="display:flex;gap:8px;margin-top:16px;flex-wrap:wrap">
        <button class="btn small soon" data-soon="Patching this device needs our device agent or an admin login with write access.">${svgIcon('patch')}Patch this device</button>
        <button class="btn small ghost" data-soon="Opens this device's page in the report.">Show in the report</button></div>
      ${v.ports.length ? `<h3>Open ports and services (${v.ports.length})</h3><table class="t dw-ports"><tbody>${v.ports.map((p) => `<tr><td class="mono">${portText(p.port)}</td><td>${esc(p.service)}</td><td class="steel">${esc(model.productText(p) || '—')}${((note) => (note ? `<br><span class="muted">${esc(note)}</span>` : ''))(model.portVersionNote(p, feed.state, v))}</td></tr>`).join('')}</tbody></table>` : ''}
      ${fnd.length ? `<h3>Findings (${fnd.length})</h3><ul class="cve-list">${fnd.map((f) => `<li><div class="row">${sevMark(f.severity)}<b style="font-size:var(--fs-sm)">${esc(clientText(f.title))}</b></div><p>${esc(clientText(f.action))}</p></li>`).join('')}</ul>` : ''}
      ${st === 'done' ? `<h3>Known vulnerabilities (${rows.length})</h3>${rows.length ? `${VULN_LEDE}<ul class="cve-list" data-more="${rows.length > 6 ? 1 : 0}">${rows.map((r, i) => `<li ${i >= 6 ? 'class="extra" hidden' : ''}><div class="row">${sevMark(levelOf(r.cvss), rowWord(r.cvss))}<button class="mono linkish" data-cve="${esc(r.cve)}">${esc(r.cve)}</button>${cvssBeside(r.cvss) ? `<span class="muted mono" title="${CVSS_TITLE}">CVSS ${cvssBeside(r.cvss)} of 10</span>` : ''}${r.kev ? kevTag() : ''}</div>${cveLine(v, r)}<div class="row">${conf(r)}<span class="muted" style="font-size:var(--fs-xs)">· ${productOf(v, r) ? `${esc(productOf(v, r))} on port` : 'port'} <span class="mono">${portText(r.port)}</span></span></div></li>`).join('')}</ul>${rows.length > 6 ? `<button class="btn small ghost" id="show-all">Show all ${rows.length} known vulnerabilities</button>` : ''}` : `<p class="steel">${v.possible.length ? 'No confirmed or likely vulnerability' : 'No known vulnerability'} matched the versions we saw. That does not mean the device is safe: we cannot see inside it.</p>`}` : ''}
      ${st === 'fragile' ? fragileCves(v, rows) : ''}
      ${v.possible.length ? `<h3>Possible, listed apart and not counted (${v.possible.length})</h3>${POSSIBLE_LEDE}<ul class="cve-list">${model.possibleSort(v.possible).map((r) => `<li><div class="row"><span class="conf">Possible${st === 'fragile' ? ' · on a fragile device' : ''}</span><button class="mono linkish" data-cve="${esc(r.cve)}">${esc(r.cve)}</button>${r.kev ? kevTag() : ''}</div><div class="row"><span class="muted" style="font-size:var(--fs-xs)">${esc(model.POSSIBLE_WHY[model.possibleWhy(r)])} · ${productOf(v, r) ? `${esc(productOf(v, r))} on port` : 'port'} <span class="mono">${portText(r.port)}</span></span></div></li>`).join('')}</ul>` : ''}
    </div>`);
  $('#drawer').setAttribute('data-testid', 'device-detail');
}
// note 2 item 3 (pen's conditions): what to do names the product, the version seen, the first fixed version when the KB has
// one (NVD, every vulnerable range agreeing; feedview kb_facts) and the devices. A confirmed row matched the package build the service
// reports: the distribution's update is the fix (backports keep old version numbers, NEXT 210), so no upstream version is named there.
function cveFixLines(id, firm) {
  const { fixed } = cveInfo(id), portIn = (r) => { const v = feed.device(r.device); return v ? portOf(v, r.port) : null; };
  const uniq = (xs) => [...new Set(xs.filter(Boolean))];
  const devs = (rs) => { const ns = uniq(rs.map((r) => { const v = feed.device(r.device); return v ? nameOf(v) : r.device; })); return `${ns.slice(0, 3).join(', ')}${ns.length > 3 ? ` and ${ns.length - 3} more` : ''}`; };
  const name = (rs) => uniq(rs.map((r) => model.rowProduct(r, portIn(r), 'nameOnly'))).join(' and ') || 'the affected software';
  const seen = (rs) => uniq(rs.map((r) => String(portIn(r)?.version || '').trim().split(/\s+/)[0]));
  // review 0456ef20 MUST 1: a confirmed row whose status says no fix is released yet is never told to install an update
  const NOFIX = 'vulnerable, no fix released', conf1 = firm.filter((r) => model.tierOf(r) === 'confirmed');
  const likely = firm.filter((r) => model.tierOf(r) !== 'confirmed'), sure = conf1.filter((r) => r.status !== NOFIX), nofix = conf1.filter((r) => r.status === NOFIX), out = [];
  if (likely.length) out.push(`Upgrade ${name(likely)} on ${devs(likely)}${seen(likely).length ? ` (version seen: ${seen(likely).join(', ')})` : ''} to ${fixed ? `${fixed} or later, the first fixed version in NVD` : "a version that fixes this CVE; the maker's security notice names it"}.`);
  if (sure.length) out.push(`Install the distribution's security update for ${name(sure)} on ${devs(sure)}, then re-scan.`);
  if (nofix.length) out.push(`No fix is released yet for ${name(nofix)} on ${devs(nofix)}: ${model.NOFIX_WATCH}`);   // NEXT 325: the plan's words (model.js NOFIX_WATCH)
  return out;
}
function openCve(id) {
  const rows = feed.state.vulns.filter((r) => r.cve === id && model.tierOf(r) !== 'ruled_out'); if (!rows.length) return;
  const r0 = rows[0], ci = cveInfo(id), firm = rows.filter((r) => model.tierOf(r) !== 'possible'), possible = rows.filter((r) => model.tierOf(r) === 'possible');
  const nDev = (rs) => new Set(rs.map((r) => r.device)).size;
  // note 2 item 1: name and address on one line, then the software as the device shows it (the long banner lives here) and how sure
  const devTable = (rs) => `<table class="t cv-devs"><tbody>${rs.map((r) => { const v = feed.device(r.device); if (!v) return ''; const pp = portOf(v, r.port), prod = model.rowProduct(r, pp, 'text');
    return `<tr class="click" data-dev="${esc(v.id)}" tabindex="0" role="button"><td class="cv-who"><b title="${esc(nameOf(v))}">${esc(nameOf(v))}</b>${nameOf(v) !== v.ip ? ` <span class="mono steel">${esc(v.ip)}</span>` : ''}</td><td>${prod ? `<div class="cv-prod">${esc(prod)} <span class="muted">on port <span class="mono">${portText(r.port)}</span></span></div>` : ''}${conf(r)}</td></tr>`; }).join('')}</tbody></table>`;
  const prods = [...new Set(rows.map((r) => { const v = feed.device(r.device), p = v && portOf(v, r.port); return model.rowProduct(r, p, 'nameOnly'); }).filter(Boolean))];   // possible rows are no vulnerability at a severity, and get no Patch button
  selected = null; viz?.highlight?.(null);
  openDrawer(`
    <div class="drawer-h"><div>${firm.length ? sevMark(levelOf(r0.cvss), rowWord(r0.cvss)) : '<span class="conf">Possible</span>'} ${r0.kev ? kevTag() : ''}
      <h2 id="drawer-title" class="mono" style="margin-top:8px;font-size:1.2rem">${esc(id)}</h2>
      ${cvssBeside(r0.cvss) ? `<div class="steel" style="font-size:var(--fs-sm)">CVSS ${cvssBeside(r0.cvss)}</div>` : ''}</div>
      <button class="close" aria-label="Close">×</button></div>
    <div class="drawer-b">
      <p class="cv-plain">${esc(model.cvePlainTitle(id, prods, r0.cvss))}</p>${firm.length ? '' : `<p class="steel">Possible: ${esc(model.possibleReasons(possible))}.</p>`}<h3>What to do</h3>${firm.length ? cveFixLines(id, firm).map((t) => `<p class="steel" style="margin:0 0 var(--s2)">${esc(t)}</p>`).join('') : `<p class="steel" style="margin:0">Check the installed version against the vendor's or the distribution's security notice. Update it only if the notice says it is not yet fixed.</p>`}
      ${r0.kev ? '<p class="steel">On the CISA list of vulnerabilities known to be exploited. That is a fact about the flaw, not proof that this network was attacked.</p>' : ''}
      ${firm.length ? `<h3>Devices with this vulnerability (${nDev(firm)})</h3>${devTable(firm)}` : ''}
      ${possible.length ? `<h3>${firm.length ? `Possible on ${nDev(possible)} ${model.pl(nDev(possible), 'device', 'devices')}: ${esc(model.possibleReasons(possible))}` : `Devices where this may apply (${nDev(possible)})`}</h3>${devTable(possible)}` : ''}
      ${firm.length ? `<div style="display:flex;gap:8px;margin-top:16px"><button class="btn small soon" data-soon="Patch every device with this CVE in one approved change.">${svgIcon('patch')}Patch all ${nDev(firm)}</button></div>` : ''}
      ${ci.title !== id ? `<h3>Technical description</h3><p class="steel cv-nvd">${esc(clientText(ci.title))}</p><p class="muted small">From the public CVE record (NVD).</p>` : ''}
    </div>`);
  $('#drawer').removeAttribute('data-testid');
}

// ---------- pages ----------
const head = (title, sub, right = '') => `<div class="page-head"><div><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ''}</div>${right}</div>`;
const totalsBlock = () => `<div class="totals" id="totals">${totalsHTML(feed.state)}</div>`;
const soonBanner = (icon, title, text) => `<div class="soon-banner"><span class="soon-ic">${svgIcon(icon)}</span><div><b>${title}</b><p>${text}</p></div></div>`;
// B9 item 7 (pen 29 Nov): the count each probing stage records for what it reached (scanengine/report.py NONE_REACHED); a done
// stage whose count is 0 reached no host (every candidate fragile, or none there) and is never listed under "Checked"
// keyed by coverage area; the stage is the area's own name, except services and vulns (the versions stage). No quoted tool name here (L tool-names)
const NONE_REACHED = { smb: 'hosts', tls: 'checked', ssh: 'targets', web: 'urls', services: 'probed', vulns: 'probed' };   // review 462af543 S2, S4
let covDrawn = '';                                    // T07d (T07c NIT-2): the caveat list last built, so a redraw only follows a change
function coverageHTML() {
  // SAFETY T07c (ui-2's T08b read SHOULD-1): while the Stop says it did not confirm, the run's "stopped" note takes the bar's words;
  // while it says stopping, the note is left out (the feed's run word can lead the tools' own end)
  // branch review uip-map NIT-2 (pen 29 Nov): nor before the first slot read (Checking…): the read may yet say the stop did not confirm
  const unconfirmed = stopFailed(), halting = !unconfirmed && (stopping() || !slotRead({ lan: LAN }));
  // review ac3aa3a1 SHOULD-1 (pen 29 Nov): the 'failed' note ("could not finish") is an end word too: held while halting; while the stop
  // is not confirmed both run notes draw the not-confirmed line (review 44fe3ad1 SHOULD-1: every unconfirmed run carries it), never their words
  const s = feed.state, notes = s.notes.filter((n) => !(halting && (n.kind === 'stopped' || n.kind === 'failed')));
  // T07c (pen 18:5x, item b): nor an area's raw stage reason ("killed by console"): only the area and its word, beside the bar's words
  const bare = (n) => { const why = (unconfirmed || halting) && n.area ? (typeof n.why === 'string' ? n.why : s.coverage?.[n.area]?.reason) : null;   // ui-3's n.why: the reason notes() appended
    return typeof why === 'string' && why && n.text.endsWith(` ${why}`) ? n.text.slice(0, -(why.length + 1)) : n.text; };
  const fragile = feed.devices().filter((v) => v.fragile).length;
  const noHost = (a) => { const k = NONE_REACHED[a], st = a === 'services' || a === 'vulns' ? 'versions' : a; const c = k && s.stages.find((x) => x.name === st)?.counts; return Boolean(c) && c[k] === 0; };
  const checked = Object.entries(s.coverage || {}).filter(([a, c]) => c?.word === 'checked' && !noHost(a)).map(([a]) => AREA_WORDS[a] || a);
  const none = Object.entries(s.coverage || {}).filter(([a, c]) => c?.word === 'checked' && noHost(a)).map(([a]) => AREA_WORDS[a] || a);
  return covDrawn = `<div class="coverage" data-testid="coverage">${checked.length ? `<span><b>Checked:</b> ${esc(checked.join(', '))}.</span>` : ''}${none.length ? `<span><b>No host to check:</b> ${esc(none.join(', '))}.</span>` : ''}
    <span><b>Not checked:</b> inside the devices (patches, antivirus)${fragile ? `, ${fragile} fragile device${fragile > 1 ? 's' : ''} left alone on purpose` : ''}, cloud services.</span>
    ${notes.map((n) => (n.kind === 'stopped' || n.kind === 'failed') && unconfirmed ? `<span class="unconfirmed"><b>${STOP_FAILED}:</b> what it did not reach is not checked.</span>` : n.kind === 'import' ? `<span class="imp"><b>Recorded by an import:</b> ${esc(clientText(n.text))}</span>` : `<span><b>${n.kind === 'partial' ? 'Partial' : 'Not checked'}:</b> ${esc(clientText(bare(n)))}</span>`).join('')}<a href="#/services">What each service covers</a></div>`;
}
// build-out (24 Nov): each page can live in js/pages/<id>.js (mount(host, feed, ctx) -> { destroy }); stubs keep the inline page
// SAFETY (ui-1 sweep B1, pen 03:0x): a page with its own module paints LOADING until the module resolves, never the inline page
// first (the inline Reports row said the feed's "Scan stopped" while a stop was not confirmed, for the whole load). Only when the
// module fails does the inline page show, and its words are held: heldWords (words(): the Stop's words, failed first, which read
// the frame's stopFailed, or Checking… before the first slot read) comes before clientPhase.
// (review N3, left as is) an import that never settles keeps this up: no timeout; a failed one falls back to the held inline page
const LOADING = '<div class="page"><p class="steel">Loading…</p></div>';
const inlineResult = () => { const held = heldWords(PAGE_CTX);
  return held ? `<b class="warn">${esc(held.end)}</b>` : feed.state.phase.live ? '<span class="steel"><span class="live-dot"></span>Running</span>' : esc(clientPhase(feed.state)); };
const inlineActs = () => (heldWords(PAGE_CTX) ? '' : '<button class="btn small" data-soon="Opens the report as a web page.">Report</button> <button class="btn small ghost" data-soon="Downloads the report as a PDF.">PDF</button>');
// the inline Vulnerabilities CSV offer: none on LAN, none while held (frame held b, review S1: redrawn with the cells below)
const inlineCsv = () => (LAN || heldWords(PAGE_CTX) ? '' : '<button class="btn small" data-soon="Exports every match as a CSV file (the console has this today).">Download CSV</button>');
// a slot answer or a Stop change redraws the inline pages' held cells (drawn once, at render): the Reports row and the CSV offer
// F3 follow-up (pen 30 Nov): the inline Devices page's head (the fallback when its module fails) follows a stop change (redrawInline)
const devHead = () => (totals(feed.state).devices == null && !feed.state.phase.live ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : `${fmt(totals(feed.state).devices)} ${model.pl(totals(feed.state).devices, 'device', 'devices')} found. Select one to see every known vulnerability on it.`);
const redrawInline = () => { for (const td of document.querySelectorAll('[data-inline-result]')) td.innerHTML = inlineResult();
  for (const td of document.querySelectorAll('[data-inline-acts]')) td.innerHTML = inlineActs();
  for (const el of document.querySelectorAll('[data-inline-csv]')) el.innerHTML = inlineCsv();
  for (const el of document.querySelectorAll('[data-inline-devhead]')) el.innerHTML = devHead(); };
const PAGE_MODS = ['home', 'history', 'map', 'devices', 'vulns', 'fix', 'patching', 'monitoring', 'changes', 'reports', 'services', 'settings', 'scope'];
const PAGES = {
  home: () => '<div class="page"></div>',                    // drawn by pages/home.js
  history: () => '<div class="page"></div>',                 // drawn by pages/history.js
  map: () => '<div class="page"></div>',                     // drawn by pages/map.js (T10, the Network map; Scan > Network map)
  planned: () => '<div class="page"></div>',                 // drawn by pages/planned.js (T06: the ONE shared planned page, #/planned/<key>)
  scope: () => '<div class="page"></div>',                   // drawn by ui-2's pages/scope.js; until it is on this branch, Settings (its scope and never-probe lists) shows
  // Live (T07, design 3): the scene fills the page under the bar, "Happening now" sits on it as a card; the figures, the device
  // list, Fix first and the coverage note follow below it
  dashboard: () => `<div class="page page-live"><div id="scan-card"></div>
    <div class="dash">
      <section class="panel stage-panel" aria-label="Map of your network"><div class="viz" id="viz"></div></section>
      <div class="rail">
        <section class="panel"><div class="panel-h"><h2 id="feed-h">Happening now</h2><span class="muted" style="font-size:var(--fs-xs)">newest first</span></div><div class="panel-b"><ul class="feed" id="feedlist" aria-live="polite"></ul></div></section>
      </div></div>
    <div class="live-more">${totalsBlock()}<section class="panel ledger" id="ledger" data-testid="device-ledger" aria-label="Devices and their known vulnerabilities"></section>
      <section class="panel" data-testid="fix-first"><div class="panel-h"><h2>Fix first</h2><a href="#/fix" style="font-size:var(--fs-sm)">The whole plan</a></div><div class="panel-b"><ol class="fix" id="fixlist"></ol></div></section>${coverageHTML()}${targetsHTML(feed.meta)}</div></div>`,
  devices: () => { const ds = feed.devices(); const counts = Object.fromEntries(CLASSES.map((c) => [c.id, ds.filter((v) => classOf(v) === c.id).length]));
    return `<div class="page">${totalsBlock()}${head('Devices', `<span data-inline-devhead>${devHead()}</span>`, '<span class="refresh" id="refresh"><span class="live-dot"></span>New results <button class="btn small" id="refresh-btn">Show them</button></span>')}
      <div class="toolbar"><input class="search" id="q" placeholder="Search a name, an address or a CVE id" aria-label="Search devices">
        <button class="filter" data-f="all" aria-pressed="true">All<span class="c">${ds.length}</span></button>
        ${CLASSES.filter((c) => counts[c.id]).map((c) => `<button class="filter" data-f="${c.id}" aria-pressed="false">${c.label}<span class="c">${counts[c.id]}</span></button>`).join('')}
        <button class="filter" data-f="kev" aria-pressed="false">Known exploited</button></div>
      <section class="panel" data-testid="list-view"><div class="table-wrap"><table class="t"><thead><tr><th>Device</th><th>Address</th><th class="hide-sm">Type</th><th class="num hide-sm">Open ports</th><th>Known vulnerabilities</th><th>Worst</th></tr></thead><tbody id="rows"></tbody></table></div></section></div>`; },
  vulns: () => `<div class="page">${totalsBlock()}${head('Vulnerabilities', 'Every known vulnerability (CVE) we matched, on every device, with how sure we are.', `<span data-inline-csv>${inlineCsv()}</span>`)}
      <div class="toolbar"><input class="search" id="q" placeholder="Search a CVE id or a product" aria-label="Search vulnerabilities">
        <button class="filter" data-f="all" aria-pressed="true">All levels</button>${LEVELS.map((x) => `<button class="filter" data-f="${x}" aria-pressed="false">${LEVEL_LABEL[x]}</button>`).join('')}
        <button class="filter" data-f="kev" aria-pressed="false">Known exploited</button></div>
      <section class="panel"><div class="table-wrap"><table class="t"><thead><tr><th>Level</th><th>CVE</th><th>Where</th><th class="num hide-sm">CVSS</th><th class="num">Devices</th><th class="hide-sm">How sure</th><th class="hide-sm"></th></tr></thead><tbody id="rows"></tbody></table></div></section></div>`,
  fix: () => { const f = [...feed.state.findings].sort((a, b) => LEVEL_RANK[b.severity] - LEVEL_RANK[a.severity]);
    return `<div class="page">${totalsBlock()}${head('Fix first', 'The problems that matter most, worst first, with what to do.')}
      <section class="panel"><div class="panel-b" style="padding-top:16px"><ol class="fix big">${f.map((x) => `<li><div><div class="row">${sevMark(x.severity)}<span class="muted" style="font-size:var(--fs-xs)">${(x.devices || []).length} device${(x.devices || []).length === 1 ? '' : 's'}</span></div>
        <h3>${esc(clientText(x.title))}</h3><p><b class="steel">What to do:</b> ${esc(clientText(x.action))}</p>
        <div class="chips">${(x.devices || []).slice(0, 8).map((d) => `<button class="chip btnchip" data-dev="${esc(d.id)}">${esc(d.name || d.id)}</button>`).join('')}${(x.devices || []).length > 8 ? `<span class="chip">+${x.devices.length - 8} more</span>` : ''}</div>
        <div class="row" style="margin-top:10px"><button class="btn small soon" data-soon="Sends this fix to Patching for approval.">${svgIcon('patch')}Patch this</button><button class="btn small ghost" data-soon="Accepting a risk records who decided and why.">Accept the risk</button></div></div></li>`).join('') || '<li><div><p>Nothing yet. Findings appear when the scan has checked the devices.</p></div></li>'}</ol></div></section></div>`; },
  patching: () => { const groups = new Map();
    for (const r of feed.state.headline) { const v = feed.device(r.device); const prod = v ? productOf(v, r) : ''; const key = fixTarget(r, prod);
      const g = groups.get(key) || { fix: key, devs: new Set(), cves: new Set(), worst: 'unknown', kev: false, rows: [] }; g.devs.add(r.device); g.cves.add(r.cve); const l = levelOf(r.cvss); if (LEVEL_RANK[l] > LEVEL_RANK[g.worst]) g.worst = l; g.kev ||= r.kev; g.rows.push(r); groups.set(key, g); }
    const rows = [...groups.values()].filter((g) => g.rows.some((r) => !model.isNoFix(r))).sort((a, b) => LEVEL_RANK[b.worst] - LEVEL_RANK[a.worst] || b.kev - a.kev || b.devs.size - a.devs.size);   // NEXT 325b: no fix released, no fix to pick
    return `<div class="page">${head('Patching', 'Apply fixes to devices, with your approval for every change and a way back.')}
      ${soonBanner('patch', 'Coming soon: on the roadmap', 'Patching needs our device agent or an admin login with write access, your approval for each change, and a rollback plan. Until then, each fix says what to do by hand.')}
      <div class="steps">${[['Pick fixes', 'From this scan, grouped by the upgrade that fixes them.'], ['Review the change', 'What changes, whether a restart is needed, how to roll back.'], ['Get approval', 'Your security lead approves each change.'], ['Schedule', 'Inside a maintenance window you set. Every result is logged.']].map(([h, p], i) => `<div class="step"><span class="k">Step ${i + 1}</span><h3>${h}</h3><p>${p}</p></div>`).join('')}</div>
      <section class="panel"><div class="panel-h"><h2>Fixes from this scan (${rows.length})</h2><div class="row"><button class="btn small soon" data-soon="Shows what will change on each device before anything runs.">Review changes</button><button class="btn small primary" data-soon="Sends the selected fixes to your security lead for approval.">Send for approval</button></div></div>
        <div class="table-wrap"><table class="t"><thead><tr><th></th><th>Fix</th><th>Worst</th><th class="num">Devices</th><th class="num">CVEs fixed</th></tr></thead><tbody>
        ${rows.map((g, i) => `<tr><td><input type="checkbox" aria-label="Select: ${esc(g.fix)}" ${i < 3 ? 'checked' : ''}></td><td class="name">${esc(g.fix)} ${g.kev ? kevTag(model.kevWord(g.rows, g.worst)) : ''}</td><td>${sevMark(g.worst)}</td><td class="num">${g.devs.size}</td><td class="num">${new Set(g.rows.filter((r) => !model.isNoFix(r)).map((r) => r.cve)).size}</td></tr>`).join('') || '<tr><td colspan="5" class="steel">Nothing to patch yet: fixes appear when known vulnerabilities are matched.</td></tr>'}
        </tbody></table></div></section>
      <section class="panel" style="margin-top:16px"><div class="panel-h"><h2>Patch history</h2></div><div class="panel-b"><p class="steel" style="margin:0">No patches applied yet. Applied, failed and rolled-back changes will be listed here, per device.</p></div></section></div>`; },
  monitoring: () => { const rules = ['A new device joins the network', 'A new open port', 'A new critical or high vulnerability', 'A vulnerability is added to the known-exploited list', 'A certificate expires within 30 days', 'A device stops answering'];
    return `<div class="page">${head('Monitoring', 'Scans that repeat on their own, and an alert when something changes.')}
      ${soonBanner('monitor', 'Coming soon: planned (the Continuous tier)', 'Scheduled scans run only inside the approved window, skip fragile devices and log each window. The first scheduled scan at a site needs your OK.')}
      <div class="grid2"><section class="panel"><div class="panel-h"><h2>Schedule</h2><button class="btn small soon" data-soon="Pauses every scheduled scan for this site.">Pause all</button></div><div class="panel-b">
        <div class="form-row"><label>This site</label><div class="muted">Not scheduled yet</div></div>
        <div class="form-row"><label>Approved window</label><div class="steel">${esc(fmtWindow())}</div></div>
        <div style="margin-top:12px"><button class="btn small soon" data-soon="Adds a daily, weekly or monthly schedule inside the approved window.">Add a schedule</button></div></div></section>
      <section class="panel"><div class="panel-h"><h2>Alert me when</h2></div><div class="panel-b">${rules.map((r, i) => `<div class="form-row two"><label class="plain">${r}</label><button class="switch" role="switch" aria-checked="${i < 4}" aria-label="${r}" data-soon="Alerts are sent by email once monitoring is connected."></button></div>`).join('')}
        <div class="form-row"><label>Send alerts to</label><div class="muted">Email (needs a mail account) · one alert per change</div></div></div></section></div></div>`; },
  changes: () => { const d = feed.state.diff;
    return `<div class="page">${totalsBlock()}${head('Changes', 'What changed since the previous scan.')}<section class="panel"><div class="panel-b" style="padding-top:20px">
      ${!d ? `<p class="steel" style="margin:0">${feed.state.phase.live ? 'The comparison appears when this scan finishes.' : 'This is the first scan of this network, so there is nothing to compare yet. The next scan will show new devices, new vulnerabilities and what was fixed.'}</p>` : `<ol class="timeline">
        ${(d.new || []).map((id) => { const v = feed.device(id); return `<li class="bad"><h3>New device: <button class="linkish" data-dev="${esc(id)}">${esc(v ? nameOf(v) : id)}</button></h3><p>${esc(v ? roleLabel(v) : '')}${v?.unknown_why ? ` <span class="quiet">(${esc(v.unknown_why)})</span>` : ''} at <span class="mono">${esc(id)}</span>${v?.vulns.length ? ` · ${v.vulns.length} known vulnerabilities` : ''}</p></li>`; }).join('')}
        ${(d.changes || []).map((c) => `<li><h3>Ports changed on <button class="linkish" data-dev="${esc(c.id)}">${esc(nameOf(feed.device(c.id) || { ip: c.id }))}</button></h3><p>${(c.opened || []).map((p) => `opened <span class="mono">${portText(p.port)}</span> ${esc(p.product || '')}`).join(', ')}${(c.closed || []).map((p) => ` closed <span class="mono">${portText(p.port)}</span>`).join(',')}</p></li>`).join('')}
        ${(d.gone || []).map((id) => `<li><h3>No longer found: <span class="mono">${esc(id)}</span></h3><p>It may be switched off or removed.</p></li>`).join('')}</ol>`}</div></section></div>`; },
  reports: () => { const m = feed.meta;   // SAFETY (sweep B1): shown only when pages/reports.js failed to load; its Result is held (inlineResult)
    return `<div class="page">${head('Reports', 'Every scan, its report, and a comparison between two scans.', '<button class="btn small soon" data-soon="Compares two scans side by side (the console has this today).">Compare two scans</button>')}
      <section class="panel"><div class="table-wrap"><table class="t"><thead><tr><th>Scan</th><th>Profile</th><th class="num">Devices</th><th>Result</th><th></th></tr></thead><tbody>
      <tr><td class="name">${esc(fmtTime(m.run.started))}</td><td>${esc(m.run.profile || '')}</td><td class="num">${fmt(totals(feed.state).devices)}</td><td data-inline-result>${inlineResult()}</td><td style="text-align:right;white-space:nowrap" data-inline-acts>${inlineActs()}</td></tr>
      </tbody></table></div><div class="panel-b"><p class="muted" style="margin:12px 0 0;font-size:var(--fs-sm)">Earlier scans of this site are listed here as they happen.</p></div></section></div>`; },
  services: () => { const lab = { live: 'Live', preview: 'Preview', planned: 'Coming soon' };
    const cat = [...feed.meta.services, { group: 'Act on findings', name: 'Patching', status: 'planned', says: 'Applies fixes with your approval. Needs our device agent.' }, { group: 'Act on findings', name: 'Continuous monitoring', status: 'planned', says: 'Repeating scans and an alert when something changes.' }];
    const groups = [...new Set(cat.map((s) => s.group))];
    return `<div class="page" data-testid="services">${head('Services', 'Everything the product does, and what is coming. Coming-soon services say what they need first.')}
      ${groups.map((g) => `<div class="svc-group"><h2>${esc(g)}</h2><div class="grid3">${cat.filter((s) => s.group === g).map((s) => `<div class="svc ${s.status}"><span class="ic">${svgIcon(s.status === 'planned' ? 'clock' : 'check')}</span><div><h3>${esc(s.name)} <span class="pill ${s.status}">${lab[s.status] || s.status}</span></h3><p>${esc(s.says)}</p>${s.status === 'planned' ? `<button class="btn small soon" data-soon="${esc(s.name)} is on the roadmap.">Notify me</button>` : ''}</div></div>`).join('')}</div></div>`).join('')}</div>`; },
  settings: () => { const m = feed.meta;
    return `<div class="page">${head('Settings', 'How this site is scanned. You never type a range: the scanner finds its networks itself.')}
      <div class="grid2"><section class="panel"><div class="panel-h"><h2>Networks found</h2></div><div class="panel-b">
        ${(m.scope.allow || []).map((c) => `<div class="form-row two"><div><b class="mono">${esc(c)}</b><div class="muted" style="font-size:var(--fs-xs)">found automatically</div></div><button class="switch" role="switch" aria-checked="true" aria-label="Scan ${esc(c)}" data-soon="Leaving a network out narrows the scan; it needs no new approval."></button></div>`).join('')}</div></section>
      <section class="panel"><div class="panel-h"><h2>Authorisation</h2></div><div class="panel-b">
        <div class="form-row"><label>Approved by</label><div>${esc([m.engagement.approver?.name, m.engagement.approver?.role].filter(Boolean).join(', '))}</div></div>
        <div class="form-row"><label>Window</label><div>${esc(fmtWindow())}</div></div></div></section>
      <section class="panel"><div class="panel-h"><h2>Devices we never probe</h2></div><div class="panel-b">
        <p class="steel" style="margin-top:0;font-size:var(--fs-sm)">Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.</p>
        ${feed.devices().filter((v) => v.fragile).slice(0, 7).map((v) => `<div class="form-row two"><div><b>${esc(nameOf(v))}</b> <span class="mono steel">${esc(v.ip)}</span></div><span class="chip">${esc(roleLabel(v))}${v.unknown_why ? ` · ${esc(v.unknown_why)}` : ''}</span></div>`).join('') || '<p class="muted">None found.</p>'}
        <button class="btn small soon" style="margin-top:8px" data-soon="Adds a device to the never-probe list.">Add a device</button></div></section>
      <section class="panel"><div class="panel-h"><h2>Advanced</h2></div><div class="panel-b">
        <div class="form-row"><label>Scan speed</label><div>Automatic <span class="muted">· adapts to your network</span></div></div>
        <div class="form-row"><label>SIEM connection</label><div>${m.siem === 'none' ? 'None' : 'Connected, read-only'} <span class="muted">· optional add-on; everything works without it</span></div></div>
        <div class="form-row"><label>Users and access</label><div><button class="btn small soon" data-soon="Invite people and choose who can scan and who can only view.">Manage users</button></div></div></div></section></div></div>`; },
  analyst: () => `<div class="page page-analyst">${head('Analyst portal', 'The deep view of a run, for the team that runs the scans. Clients never see this.')}
      <div id="ahost" class="ahost" data-testid="analyst-host"></div></div>`,
};
const fmtTime = (iso) => { if (!iso || Number.isNaN(new Date(iso).getTime())) return '—'; try { return new Date(iso).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Kolkata' }); } catch { return iso || ''; } };
const fmtWindow = () => { const e = feed.meta.engagement; return e.from ? `${fmtTime(e.from)} to ${fmtTime(e.to)} IST` : 'Not set'; };

// ---------- tables ----------
let tableDraw = null;
function wireTable(kind) {
  const rows = $('#rows'); if (!rows) return null;
  let f = 'all', q = '';
  const draw = () => {
    const s = feed.state;
    if (kind === 'devices') {
      const list = feed.devices().filter((v) => (f === 'all' || classOf(v) === f || (f === 'kev' && hasKev(v))) && (!q || `${nameOf(v)} ${v.ip} ${v.vulns.map((r) => r.cve).join(' ')}`.toLowerCase().includes(q)))
        .sort((a, b) => LEVEL_RANK[deviceLevel(b)] - LEVEL_RANK[deviceLevel(a)] || b.vulns.length - a.vulns.length || a.ip.localeCompare(b.ip, 'en', { numeric: true }));
      rows.innerHTML = list.map((v) => { const st = deviceStatus(v, s), mk = deviceMark(v);
        return `<tr class="click" data-dev="${esc(v.id)}" tabindex="0" role="button"><td><div class="devcell"><span class="devico">${svgIcon(classOf(v))}</span><span class="name">${esc(nameOf(v))}</span></div></td><td class="mono steel">${esc(v.ip)}</td><td class="hide-sm">${esc(roleLabel(v))}${v.unknown_why ? `<br><span class="muted">${esc(v.unknown_why)}</span>` : ''}</td><td class="num hide-sm">${model.portsChecked(feed.state) ? v.open_ports : '—'}</td><td>${st === 'fragile' ? '<span class="muted">Not probed, on purpose</span>' : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked</span>' : st === 'not-checked' ? `<span class="muted">${esc(model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why))}</span>` : minibar(v)}</td><td>${st === 'done' && mk.level !== 'none' ? `${sevMark(mk.level)}${mk.sure ? '' : '<div class="conf">not confirmed</div>'}` : ''}</td></tr>`; }).join('') || '<tr><td colspan="6" class="steel">No device matches. Clear the search or pick another type.</td></tr>';
    } else {
      const m = new Map();
      for (const r of s.headline) { const x = m.get(r.cve) || { id: r.cve, cvss: r.cvss, kev: r.kev, n: 0, sure: 0, where: new Set() }; x.n++; if (honesty(r).confirmed) x.sure++; const v = feed.device(r.device); if (v) x.where.add(productOf(v, r)); m.set(r.cve, x); }
      const list = [...m.values()].filter((x) => (f === 'all' || levelOf(x.cvss) === f || (f === 'kev' && x.kev)) && (!q || `${x.id} ${[...x.where].join(' ')}`.toLowerCase().includes(q))).sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || b.n - a.n);
      rows.innerHTML = list.map((x) => { const ci = cveInfo(x.id); return `<tr class="click" data-cve="${esc(x.id)}" tabindex="0" role="button"><td>${sevMark(levelOf(x.cvss), rowWord(x.cvss))}</td><td class="mono nowrap">${esc(x.id)}</td><td>${ci.title !== x.id ? `${esc(ci.title)}<div class="muted small">${esc([...x.where].join(', '))}</div>` : esc([...x.where].filter(Boolean).join(', ') || '—')} ${x.kev ? kevTag() : ''}</td><td class="num hide-sm mono">${cvssNum(x.cvss) ?? '—'}</td><td class="num">${x.n}</td><td class="hide-sm">${x.sure ? `<span class="conf yes">${x.sure} confirmed</span>` : '<span class="conf">Not confirmed</span>'}</td><td class="hide-sm"><button class="btn small soon" data-soon="Patch every device with this CVE.">Patch</button></td></tr>`; }).join('') || '<tr><td colspan="7" class="steel">No known vulnerabilities yet. They appear when the scan matches versions against the knowledge base.</td></tr>';
    }
    $('#refresh')?.classList.remove('on');
  };
  document.querySelectorAll('.filter').forEach((b) => b.addEventListener('click', () => { f = b.dataset.f; document.querySelectorAll('.filter').forEach((x) => x.setAttribute('aria-pressed', String(x === b))); draw(); }));
  $('#q').addEventListener('input', (e) => { q = e.target.value.trim().toLowerCase(); draw(); });
  rows.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });   // item 11: no Enter activation on the drawer's Close; NEXT 169 K8: Space too
  $('#refresh-btn')?.addEventListener('click', draw);
  draw();
  return draw;
}

// ---------- the dashboard rail: happening now + fix first ----------
let buf = { devices: [], vulns: new Map() };
function feedPush(html, cls = '', t = null) {        // t: time into the scan; null: the feed's clock; false: no stamp (NEXT 256)
  const ul = $('#feedlist'); if (!ul) return;
  const li = document.createElement('li'); const c = t ?? feed.state.clock, m = Math.floor(c / 60), s = Math.floor(c % 60);
  // UI polish #17 (28 Nov): the stamp is time into the scan, not a clock time ("11:06" read as 11:06 for a scan ending 06:13)
  li.innerHTML = `<span class="ico ${cls}">${cls === 'crit' ? '<i class="oct" aria-hidden="true"></i>' : cls === 'found' ? '+' : '•'}</span><span>${html}</span>${t === false ? '' : `<time title="${m} min ${s} s into the scan" aria-label="${m} min ${s} s into the scan">+${m}:${String(s).padStart(2, '0')}</time>`}`;
  ul.prepend(li); while (ul.children.length > 7) ul.lastChild.remove();
}
function fixRail() {                                  // the same ranked plan as the Fix first page (js/pages/plan.js; Swayam 24 Nov: "Confirmed first")
  const ol = $('#fixlist'); if (!ol) return;
  if (!planMod) { import('./pages/plan.js').then((m) => { planMod = m; fixRail(); }).catch((e) => console.warn('plan.js', e)); return; }
  const f = planMod.buildPlan(feed, model).slice(0, 5);
  const html = f.map((x) => `<li><div>${sevMark(x.level, x.zero ? ZERO_WORD : LEVEL_LABEL[x.level] || 'No score')}${x.sure ? '' : ' <span class="conf">not confirmed</span>'}${x.kev ? ` ${kevTag(x.kevWord)}` : ''}<h3>${esc(x.title || x.text)}</h3><p>${esc(x.title ? x.text : '')}${x.devs?.size ? ` <span class="muted">· ${x.devs.size} device${x.devs.size > 1 ? 's' : ''}</span>` : ''}</p></div></li>`).join('') || '<li><div><p>The most important fixes appear here when the scan has checked the devices.</p></div></li>';
  if (ol.dataset.h !== html) { ol.innerHTML = html; ol.dataset.h = html; }
}
let planMod = null;
function flush() {
  if (buf.devices.length) {
    const by = {}; buf.devices.forEach((v) => { const c = classOf(v); by[c] = (by[c] || 0) + 1; });
    feedPush(`Found ${buf.devices.length} device${buf.devices.length > 1 ? 's' : ''}: ${Object.entries(by).map(([c, n]) => `${n} ${n > 1 ? clsOf(c).label.toLowerCase() : clsOf(c).one.toLowerCase()}`).join(', ')}`, 'found');
    buf.devices = [];
  }
  // NEXT 235 (pen 30 Nov): the worst over the whole device, not this batch; mid-run the count says so (model.feedProblem)
  // review cd90b7eb 1: a stage waits as 'queued'; not while a Stop is out or unconfirmed (seedFeed's hold)
  const later = ['queued', 'running'].includes(feed.state.stages?.find((x) => x.name === 'analyse')?.state) && !stopping() && !stopFailed();
  for (const [id] of buf.vulns) { const v = feed.device(id); if (!v) continue; const p = model.feedProblem(v.vulns, v.findings, feed.state.phase.live, later);
    if (p.show) feedPush(`<button class="linkish" data-dev="${esc(id)}">${esc(nameOf(v))}</button>: ${p.words}, ${p.worst === 'unknown' ? `worst: ${sevMark('unknown', 'no score')}` : `worst ${sevMark(p.worst, LEVEL_LABEL[p.worst].toLowerCase())}`}${p.kev ? ` · known exploited${p.kevWord ? `, ${p.kevWord}` : ''}` : ''}`, p.worst === 'critical' ? 'crit' : ''); }
  buf.vulns.clear();
}
// Swayam 29 Nov 19:05 (build 5): one line per event the run's files prove (feed.js liveEventsOf; app/livestep.py events), stamped
// with its own time into the scan; only a device this feed draws is named, every word from the files escaped
// review 43a9ea57 N1: the list keeps 7; events take what is left after the summary lines (at least 2, at most 5), so the oldest
// lines that go are the devices count, the open ports and services counts and the mildest vulnerability lines, never the worst (pushed last, so nearer the top)
const LIVE_EVENTS_SHOWN = 5, LIVE_EVENTS_MIN = 2, FEED_KEEP = 7;
let evHeldSeen = null;                                // the Stop hold the list was last seeded under (stopSignal re-seeds on a flip)
function eventWords(e, v) {
  const who = `<button class="linkish" data-dev="${esc(e.device)}">${esc(nameOf(v))}</button>`, pl = (n, w) => (n === 1 ? w : `${w}s`);
  const more = (n) => (n ? ` and ${n} more` : '');
  if (e.kind === 'ports') return e.ports.length ? `${who}: open ${pl(e.ports.length + e.more, 'port')} ${e.ports.map(portText).join(', ')}${more(e.more)}` : '';
  if (e.kind === 'services') return e.services.length ? `${who}: identified ${e.services.map((x) => `${x.guess ? 'likely ' : ''}${esc(model.productText(x) || x.name)} on ${portText(x.port)}`).join(', ')}${more(e.more)}` : `${who}: services checked, none named`;
  if (e.kind === 'web') return `${who}: web page on port ${portText(e.port)}${e.status != null ? ` (answer ${e.status})` : ''}${e.server ? ` · ${esc(e.server)}` : ''}`;
  if (e.kind === 'tls') return `${who}: encryption (TLS) checked on port ${portText(e.port)}`;
  if (e.kind === 'ssh') return `${who}: remote sign-in (SSH) checked on port ${portText(e.port)}`;
  if (e.kind === 'checking') return e.what === 'tls' ? `${who}: checking encryption (TLS)${e.port != null ? ` on port ${portText(e.port)}` : ''}` : `${who}: identifying its services`;
  return '';
}
function seedFeed() {
  const ul = $('#feedlist'); if (!ul) return; ul.innerHTML = '';
  const s = feed.state, h = $('#feed-h');
  // SAFETY review 43a9ea57 M2 (as T07b): while a Stop is out or not confirmed nothing reads as happening now (a tool's unfinished
  // file would say "checking" under the Stop's held words): no events, and the card is the scan's summary
  const evHold = stopping() || stopFailed(); evHeldSeen = evHold;
  if (h) h.textContent = s.phase.live && !evHold ? 'Happening now' : 'What this scan did';   // a finished scan's list is its summary, not live
  if (!s.devices.size) { feedPush(s.phase.live && !stopping() && !stopFailed() ? 'Looking for devices. Each one shows here as it answers.' : s.phase.live ? 'None found yet in this scan.' : totals(s).devices == null ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : stopping() || stopFailed() || !slotRead({ lan: LAN }) ? 'None found yet in this scan.' : 'No devices were found in this scan.'); return; }   // SAFETY T07b (T07 SHOULD-1): no "looking" while the Stop says stopping or not confirmed
  // pen 30 Nov (review 25ddc8cc NIT 3): the devices line carries Find devices' own end time when known, so the times run in order
  const stD = s.stages?.find((x) => x.name === 'discover' && x.state === 'done');
  feedPush(`${fmt(totals(s).devices)} ${model.pl(totals(s).devices, 'device', 'devices')} found`, 'found', stD && Number.isFinite(stD.finished_t) ? stD.finished_t : null);
  // b10 mid-scan walk item 4 (pen 30 Nov): one plain line per finished step, counted off the records this feed holds (never a guess):
  // open ports once Open ports is done (totals: null when the area was not checked), services once Services is done (a port with a
  // product read); a step not done says nothing here.
  // NEXT 256 (pen 30 Nov): the LAN view lists no steps, so there a step is done when its area's coverage word is exactly 'checked'
  // (feedview _word: the stage done; never 'partly checked' or 'recorded by an import', which model.portsChecked passes too), and
  // its line is stamped with the area's first update time (feed.js area_t: the stage's end), else no stamp, never the clock.
  // Nothing new is sent to LAN: these are words, port lists and update times its allow-lists already carry.
  // review 9f429cdd: one map (N3); the earliest time by a loop: a spread into Math.min throws past ~120k values (M1)
  const AREA = { ports: 'ports', versions: 'services' };
  const lanAt = (n) => { let m = Infinity; for (const v of feed.devices()) { const x = v.area_t?.[AREA[n]]; if (Number.isFinite(x) && x < m) m = x; } return m === Infinity ? false : m; };
  const step = (n) => (LAN ? (s.coverage?.[AREA[n]]?.word === 'checked' ? { finished_t: lanAt(n) } : undefined)
    : s.stages?.find((x) => x.name === n && x.state === 'done'));
  const at = (st) => (Number.isFinite(st.finished_t) ? st.finished_t : LAN ? false : null);
  const stP = step('ports'), stV = step('versions'), nPorts = totals(s).ports;   // stamped with the step's own end time when known
  if (stP && nPorts != null) feedPush(`${fmt(nPorts)} open ${model.pl(nPorts, 'port', 'ports')} found`, 'found', at(stP));
  if (stV) { const nSv = feed.devices().reduce((a, v) => a + (v.ports || []).filter((x) => x?.product).length, 0);
    if (nSv) feedPush(`${fmt(nSv)} ${model.pl(nSv, 'service', 'services')} identified`, 'found', at(stV)); }   // NIT 2: never "0 services identified"
  const top = model.feedPool(feed.devices());   // NEXT 240: findings rank too (model.feedProblem's worst), CVE devices no longer only
  for (const v of top) { buf.vulns.set(v.id, v.vulns); }
  flush();
  for (const f of s.findings.filter((x) => x.severity === 'critical' || x.severity === 'high').slice(-2)) feedPush(`New finding: ${sevMark(f.severity)} ${esc(clientText(f.title))}`, f.severity === 'critical' ? 'crit' : '');
  const evs = (evHold ? [] : s.liveEvents || []).flatMap((e) => { const v = feed.device(e.device), w = v ? eventWords(e, v) : ''; return w ? [[e, w]] : []; });
  const room = Math.min(LIVE_EVENTS_SHOWN, Math.max(LIVE_EVENTS_MIN, FEED_KEEP - ul.children.length));
  for (const [e, w] of evs.slice(0, room).reverse()) feedPush(w, e.kind === 'checking' ? '' : 'found', e.t);   // newest on top
}
feed.on('reset', () => { updateStatus(); if (route === 'dashboard') { seedFeed(); fixRail(); } else if (tableDraw) tableDraw(); });

// The runs of the shown site, each a link that loads it (?run=): the run picker of the Reports page and of the no-scan page.
const RUN_WORD = { done: 'Finished', partial: 'Partly finished', stopped: 'Stopped', failed: 'Failed', interrupted: 'Interrupted', imported: 'Imported', unreadable: 'Could not be read' };
// SAFETY (ui-1 sweep B3, pen 03:0x): a run's end word only when nothing holds it. While a Stop is out or the slot is unread (heldWords;
// loopback: fail closed for every row, as pages/unconfirmed.js r2), and always on LAN (the run list carries no stop_unconfirmed and this
// page reads no row's feed: NEXT 162 c, an unread finished row is never its end word), a finished row reads "Not read" (failed too: review N2).
const ENDED_ROW = ['done', 'partial', 'stopped', 'interrupted', 'failed'];
const runWord = (r, held) => (held && ENDED_ROW.includes(r.state) ? 'Not read' : RUN_WORD[r.state] || 'Not finished');
// the run list's own slot reader (loopback; mountSlot reads only with a boot run): its first answer and every change redraw the list.
// It polls with the tab's one slot read while the no-snapshot page shows; render() releases it (review N1) and that page arms it again.
let runPickWatch = null;
const watchRunPick = () => { if (LAN || runPickWatch) return;
  runPickWatch = readSlot({ lan: false }, () => { const rp = document.querySelector('.run-pick'); if (rp) rp.outerHTML = runList(); }); };
const runList = () => { const runs = boot.site?.runs || [], held = LAN || Boolean(heldWords(PAGE_CTX));
  return runs.length ? `<ul class="run-pick" aria-label="Scans of this site">${runs.map((r) => `<li><a href="?site=${encodeURIComponent(boot.site.site)}&run=${encodeURIComponent(r.id)}#/reports"${r.id === boot.run?.id ? ' aria-current="true"' : ''}>${esc(fmtTime(r.started))}</a> <span class="muted">${esc(runWord(r, held))}</span> <span class="muted mono run-id">${esc(r.id)}</span></li>`).join('')}</ul>` : ''; };
const noRun = () => !(boot.site?.runs || []).length;       // no run folder at all, as against runs that cannot be shown
const noScansHTML = () => {
  const unread = (boot.site?.runs || []).some((r) => r.state === 'unreadable');
  const title = boot.problem ? 'This scan could not be shown' : noRun() ? 'No finished scans yet' : 'No finished scan to show';
  const text = boot.problem ? esc(boot.problem) : noRun() ? 'When a scan has finished, its results appear here.' : unread ? 'The run of this site could not be read. Pick a run below to open it anyway.' : 'The runs of this site have not finished. Pick one below to open it.';
  return `<div class="page"><div id="scan-card"></div><div class="page-head"><div><h1>${title}</h1><p>${text}</p></div></div>${runList()}</div>`;
};
// The Scanning card on the dashboard while a run started anywhere is running (the scan page reads the state; loopback only).
let scanState = null;
// not for the run this page already shows (P2b): the card is for a run the page is not showing (render, 26 Nov: after a
// failed stop run.json reads stopped while the slot still holds the run, and the card linked the page to itself)
const drawScanCard = () => { const slot = $('#scan-card'); if (slot) slot.innerHTML = scanMod && scanState?.phase === 'running' && scanState.run_id !== boot.run?.id ? scanMod.runCard(scanState) : ''; };
// SAFETY demo walk item 3 (28 Nov; review d4bb3bf9 MUST-1, SHOULD-2, NIT-2; pen ruling 28 Nov): a run over before any read saw it
// running (it finished, failed or was stopped at once) was never opened: page.js's jumpOnce opens only a running run, so the page that
// started it kept the old run on every tab. The frame follows it, but a page moves by itself ONLY in the tab whose own Scan click
// started the call (pen): a tab opened on an older run (from History, by URL, a second tab) never moves, whatever this console or
// another one runs (the band and the Scan page's card already say a scan is running). The per-tab mark (sessionStorage is per tab;
// st.here is per console) is set by a click on a Scan page call button ([data-call]; SCAN-REPEAT-30N: not the top Scan button, which
// sends nothing now and only opens the start screen, whose own button saves the mark), with
// the held answer's id at that moment, and dropped once a read shows that call over. It follows this console's run that ran, when:
// the mark stands (it ends on any answer new since the click, a proposal too, or idle once seen), the answer is a new one (not the one held at the click), the read before it was this console's own call in
// progress (starting, running, or its proposal: ask / choose), and the run's folder was read. Never on the first read; once per run
// (jumpOnce's sessionStorage mark); to the same top-level tab. This console's own running run is jumpOnce's (the Scan page, where
// every start lands: the start screen's button is on #/scan).
const TAB_CALL = 'scan-call-from-this-tab';
// a click the server refused at once (another scan running, a 409) starts no call: a mark that has seen no call in progress this long
// after its click lapses, so a later call from another tab can never move this one
const CALL_SEEN_MS = 20000;
const saveTabCall = (m) => { try { sessionStorage.setItem(TAB_CALL, JSON.stringify(m)); } catch { /* no mark: no follow */ } };
const tabCall = () => { try { const m = JSON.parse(sessionStorage.getItem(TAB_CALL) || 'null'); return m && typeof m === 'object' && !Array.isArray(m) && typeof m.at === 'number' ? m : null; } catch { return null; } };
const endTabCall = () => { try { sessionStorage.removeItem(TAB_CALL); } catch { /* nothing kept: nothing to drop */ } };
function markTabCall(e) {
  const b = e.target instanceof Element ? e.target.closest('[data-call]') : null;
  if (!b || b.disabled) return;
  saveTabCall({ was: typeof prevRead?.answer_id === 'string' ? prevRead.answer_id : null, at: Date.now(), seen: false });
}
const ownCall = (st) => Boolean(st && st.here === true && (st.phase === 'starting' || st.phase === 'running'
  || (st.phase === 'answered' && ['ask', 'choose'].includes(st.answer?.status))));
function followTarget(st, prev, call) {
  if (!call || !prev || !st || typeof st.run_id !== 'string' || !st.run_id || !st.site || !st.run) return null;
  return st.phase === 'answered' && st.here === true && st.answer?.status === 'ran' && st.answer_id !== call.was && ownCall(prev) ? st.run_id : null;
}
let prevRead = null;                                                  // the last good read of the state route (null: none yet)
function followRun(st) {
  let call = tabCall();
  if (call && !call.seen && !(Date.now() - call.at < CALL_SEEN_MS)) { endTabCall(); call = null; }   // a click that started no call
  if (call && !call.seen && ownCall(st)) { call = { ...call, seen: true }; saveTabCall(call); }
  const id = followTarget(st, prevRead, call);
  prevRead = st;
  // the call is over: any answer new since the click, a proposal too (review 94dac4de MUST-1: its next step is always its own click,
  // confirm / choose / use_site / new_site, which marks again with the proposal's id), or an idle read once the call was seen (a call
  // whose Stop came first holds none): the mark goes
  if (call && st?.phase === 'answered' && st.answer_id !== call.was) endTabCall();
  else if (call && call.seen && st?.phase === 'idle') endTabCall();
  if (!id || (boot.site?.site === st.site && boot.run?.id === id)) return;
  try { const mark = `scan-run-opened:${id}`; if (sessionStorage.getItem(mark)) return; sessionStorage.setItem(mark, '1'); } catch { return; }
  const tab = (/^#\/[a-z]+/.exec(location.hash) || [''])[0];         // a top-level tab only: never a route tied to the old run
  location.assign(`/ui?site=${encodeURIComponent(st.site)}&run=${encodeURIComponent(id)}${tab}`);
}
// this console's newest attempt answered without a run: refused, or no answer at all (a crash, a garbled object); a proposal (ask /
// choose) is an attempt still open, and 'ran' made a run. Loopback only (scanState is the state route's, never read on LAN).
const noRunMade = () => Boolean(scanState && scanState.here === true && scanState.phase === 'answered' && !scanState.run
  && !['ask', 'choose', 'ran'].includes(scanState.answer?.status));
let noRunWas = false;
const showScanState = (st) => {
  scanState = st; followRun(st); drawScanCard();
  if (noRunMade() !== noRunWas) { noRunWas = noRunMade(); updateStatus(); }   // the band's "Last scan …" follows the attempt
};
// ---------- what a page module gets (BUILDOUT-BRIEF.md) ----------
const PAGE_CTX = { model, openDevice, openCve, stopFailed, stopping, slotRead: () => slotRead({ lan: LAN }), lan: LAN, token: TOKEN, site: boot.site?.site || '', runId: boot.run?.id || '', sites: boot.sites, toast, report, probeReport, markReport, runs: boot.site?.runs || [], navGroup, stopConfirmed,   // A3: page.js's Scan button hold ends on it (its reader is on ui-2's feat/uip-scan)
  ui: { runList, head, totalsBlock, soonBanner, sevMark, kevTag, conf, esc, svgIcon, ICON, fmt, nameOf, roleLabel, classOf, fmtTime, fmtWindow } };

// ---------- routing and the version mount ----------
let renderSeq = 0;
async function render() {
  viz?.destroy?.(); viz = null; tableDraw = null; ledger?.destroy(); ledger = null;
  runPickWatch?.(); runPickWatch = null;                 // review N1: the run list's slot reader goes with its page
  route = (location.hash.replace(/^#\/?/, '') || 'home').split('/')[0];          // P2b: the console opens on Home
  if (route === 'internet') route = 'map';                 // ONE-MAP: the old Internet-facing link opens the map, its Internet layer on (pages/map.js)
  // the LAN console has no scan page and no Platform group (nav-4): every Platform tab's route, its planned pages too, lands on the
  // dashboard (fails closed: the list is the group itself, T06b review SHOULD-1); a route with no page of its own does too (Object.hasOwn: NIT-3)
  if ((!Object.hasOwn(PAGES, route) && route !== 'scan') || (LAN && route === 'analyst') || (LAN && route === 'scan')
      || (LAN && PLATFORM.tabs.some((t) => t.id === hereId()))) route = 'dashboard';
  renderNav();
  if (route === 'scan') {                     // before the no-scan page: a fresh machine has no finished scan yet
    const host = document.createElement('div'); host.className = 'page-mod'; $('#main').replaceChildren(host); $('#main').scrollTop = 0;
    if (scanMod) viz = scanMod.mount(host, PAGE_CTX);
    else host.innerHTML = '<div class="page"><div class="page-head"><div><h1>Scan this network</h1><p>This page could not be loaded. Reload to try again.</p></div></div></div>';
    updateStatus(); document.title = `Scan this network · ${PRODUCT}`; return;
  }
  if (route === 'planned') {                  // T06: the shared planned page shows no scan data, so it opens before the no-scan page too
    const host = document.createElement('div'); host.className = 'page-mod'; $('#main').replaceChildren(host); $('#main').scrollTop = 0;
    try { const mod = await import('./pages/planned.js'); if (route === 'planned' && host.isConnected) viz = mod.mount(host, feed, PAGE_CTX); }
    catch (err) { console.warn('planned page failed', err); host.innerHTML = '<div class="page"><div class="page-head"><div><h1>Planned</h1><p>This page could not be loaded. Reload to try again.</p></div></div></div>'; }
    updateStatus(); document.title = `${tabLabel(route)} · ${PRODUCT}`; return;
  }
  // P2b item 6 (option C): before this site's first scan every page shows its designed empty view; runs that cannot be
  // shown (unreadable, or none finished) keep the run list
  if (!boot.snapshot && noRun() && !boot.problem) { $('#main').innerHTML = emptyHTML(route, { lan: LAN }); viz = mirrorScan($('#main')); updateStatus(); document.title = `${tabLabel(route)} · ${PRODUCT}`; return; }
  if (!boot.snapshot) { $('#main').innerHTML = noScansHTML(); watchRunPick(); drawScanCard(); updateStatus(); document.title = PRODUCT; return; }   // no finished scan to show: a plain page, never an error
  $('#main').innerHTML = PAGE_MODS.includes(route) ? LOADING : PAGES[route]();   // SAFETY (sweep B1): no inline page before its module
  $('#main').scrollTop = 0;
  if (route === 'dashboard') {
    drawScanCard(); seedFeed(); fixRail();
    ledger = mountLedger($('#ledger'), feed, PAGE_CTX);
    const host = $('#viz');
    try {
      const mod = await import(`./dash/${VERSION}/main.js`);
      if (route !== 'dashboard' || !host.isConnected) return;
      viz = mod.mount(host, feed, { openDevice, tip: $('#tip'), model, stopFailed, stopping, slotRead: () => slotRead({ lan: LAN }) });   // SAFETY T07: Live's step card reads the Stop's own lines too
      if (selected) viz?.highlight?.(selected);
    } catch (err) {
      console.warn('dashboard not ready', err);
      host.innerHTML = '<div class="viz-empty"><h2>Map of your network</h2><p>The picture could not be drawn. The numbers and the list below still show this scan.</p></div>';
    }
  }
  if (route === 'analyst' && !LAN) {
    const host = $('#ahost');
    try {
      const mod = await import('/static/ui/analyst/pipeline/main.js');       // loopback only: the LAN console never mounts analyst/
      if (route !== 'analyst' || !host.isConnected) return;
      viz = mod.mount(host, feed, { openDevice, model });
    } catch (err) {
      console.warn('analyst view not ready', err);
      host.innerHTML = '<div class="viz-empty"><h2>Stage pipeline</h2><p>This view could not be loaded.</p></div>';
    }
  }
  if (PAGE_MODS.includes(route)) {
    const myRoute = route, myRender = ++renderSeq;
    try {
      const mod = await import(`./pages/${route}.js`).catch((err) => (route === 'scope' ? import('./pages/settings.js') : Promise.reject(err)));   // T06b: Settings until scope.js lands
      if (myRender !== renderSeq || route !== myRoute) return;            // the user moved on while it loaded (review 24 Nov)
      if (mod.mount && $('#main').isConnected) {
        const host = document.createElement('div'); host.className = 'page-mod'; $('#main').replaceChildren(host);
        viz = mod.mount(host, feed, PAGE_CTX);
        updateStatus(); document.title = `${tabLabel(route)} · ${PRODUCT}`; return;
      }
    } catch (err) { console.warn('page module failed, inline page shown', route, err); }
    if (myRender !== renderSeq || route !== myRoute) return;            // moved on: the newer render paints
    $('#main').innerHTML = PAGES[route]();                              // SAFETY (sweep B1): the module failed: the inline page, held words
  }
  if (route === 'devices' || route === 'vulns') tableDraw = wireTable(route);
  updateStatus();
  document.title = `${tabLabel(route)} · ${PRODUCT}`;
}

function wireTop() {
  // UI polish #12 (28 Nov): the label said the site's name and the picker said it again, both cut ("Network 203.0… / Network 20…").
  // The label now names the kind (Network for a quickstart network's site, else Site); the picker shows the name, a
  // network's without its "Network " prefix, and its title the full name.
  const full = (x) => x?.display_name || x?.site || '', short = (x) => full(x).replace(/^Network (?=[\d.:a-fA-F]+\/\d+$)/, '');
  $('#site-name').textContent = boot.site && short(boot.site) !== full(boot.site) ? 'Network' : 'Site';
  const sel = $('#site');
  sel.innerHTML = boot.sites.map((x) => `<option value="${esc(x.site)}" title="${esc(full(x))}" ${x.site === boot.site?.site ? 'selected' : ''}>${esc(short(x))}</option>`).join('') || '<option value="">No site</option>';
  if (boot.site) sel.title = full(boot.site);
  sel.addEventListener('change', () => { const u = new URL(location.href); u.searchParams.set('site', sel.value); u.searchParams.delete('run'); location.href = u.toString(); });
  const scan = $('#scan-btn');                           // loopback only (the LAN shell has none): one click checks the network, then the confirm screen
  if (scan && scanMod) { document.addEventListener('click', markTabCall, true); scanMod.wireButton(scan, { ...PAGE_CTX, onState: showScanState, callRefused: () => { endTabCall(); stopBox?.update(); }, stopAsked: () => { stopBox?.update(); } }); }   // the tab's own Scan click (pen ruling); NEXT 468 r1: a refused start, or the refusal's Stop, has the top bar's Stop read again
  // demo walk item 1 (28 Nov): the template ships "Checking…" (nothing reads ready before the first read); freed only to say why, so it
  // says so in its own words too, never "Checking…" on a button that can be clicked
  else if (scan) { const w = [...scan.childNodes].reverse().find((n) => n.nodeType === 3 && n.nodeValue.trim()); if (w) w.nodeValue = 'Scan page not loaded';
    scan.disabled = false; scan.addEventListener('click', () => toast('<b>The scan page could not be loaded.</b> Reload to try again.')); }   // NEXT 162: the template ships it off; this one only says why
}

// test hooks (BRIEF §11)
window.__draft = {
  ready: false, kind: 'client',
  selectDevice(id) { if (route !== 'dashboard') { location.hash = '#/dashboard'; } openDevice(id); },
  clearSelection() { closeDrawer(); },
  screenPosition(id) { return viz?.screenPosition?.(id) || null; },
  show(view) { const to = { overview: 'dashboard', findings: 'fix', services: 'services', list: 'devices' }[view]; if (to) location.hash = `#/${to}`; },
};
window.addEventListener('hashchange', () => { closeDrawer(); render(); paintSurface(route); });
wireTop(); wireNav();
// ---------- P2b: the live poll ----------
// While the shown run is live (loopback), its feed is asked for every 2 s with the last cursor: `unchanged` leaves the page as
// it is, a full snapshot replaces the state (feed.load) and the pages redraw what changed. A 400 drops the cursor (the next ask
// gets a whole snapshot); a 400 or no answer keeps the last good snapshot on screen and tries again: never a blank page. The
// poll ends once a snapshot says the run has ended; that last one is the full, final snapshot.
const POLL_MS = 2000, MIN_REPAINT_MS = 250;           // at most 4 repaints a second
let cursor = typeof boot.snapshot?.cursor === 'string' ? boot.snapshot.cursor : '';
let lastLoad = 0;
const sinceQuery = () => (cursor ? `?since=${encodeURIComponent(cursor)}` : '');
// SAFETY NEXT 162: on LAN the stop's flag lands up to ~12 s after the run reads ended (the stop sequence's tail: proc.wait 10 s +
// TOOLS_GONE_WAIT), so the LAN frame follows the feed for LAN_SETTLE_MS after it first sees the run ended (one small cached request
// every 2 s; a since= answer is "unchanged")
const LAN_SETTLE_MS = 30000;
// SAFETY NEXT 162 b SHOULD-1: the flag can land much later. The engine may write stopped and then hang in its post-scan stages,
// which the stop waits on until post_grace after the SIGINT (manager.py, 120 s), and only a failed force after that writes the
// flag (about post_grace + the stop's tail: proc.wait 10 s + TOOLS_GONE_WAIT). So after the settle the LAN frame keeps a slow
// follow (one small cached request every LAN_SLOW_MS) until LAN_SLOW_FOR_MS after it saw the run end, while the shown run is its
// site's newest and reads stopped or interrupted (pinned against post_grace in test_ui_nav_static)
const LAN_SLOW_MS = 10000, LAN_SLOW_FOR_MS = 180000;
let lanSettleUntil = 0, lanSlowUntil = 0, lanWasLive = false, lanFlag = false;
const lanEnded = () => { lanSettleUntil = Date.now() + LAN_SETTLE_MS; lanSlowUntil = Date.now() + LAN_SLOW_FOR_MS; };
// NEXT 162 c NIT-3: shownNewest reads the boot-time runs list (never refreshed); the LAN_SLOW_FOR_MS bound covers a newer run later
const shownNewest = () => { const runs = boot.site?.runs || []; return !runs.some((r) => r.id === boot.run?.id) || runs[0].id === boot.run.id; };   // a shown run missing from the boot list is newer than it
// NEXT 162 c SHOULD-2: any ended state (a failed stop's run may read done or partial; _post_scan_state waits post_grace for each)
const lanSlow = () => LAN && Date.now() < lanSlowUntil && shownNewest() && FINISHED.includes(feed.state.run?.state);
const lanFast = () => feed.state.phase.live || (LAN && Date.now() < lanSettleUntil);
const following = () => Boolean(boot.site && boot.run) && (boot.snapshot ? lanFast() || lanSlow() : LIVE.includes(boot.run.state));
function afterLoad(first) {
  if (LAN) {                                           // SAFETY NEXT 162: settle after the end; a flag change redraws every page once
    const live = feed.state.phase.live; if (lanWasLive && !live) lanEnded(); lanWasLive = live;
    // NIT-1: render() redraws every page but does not probe the report, so it is probed here (a later poll may be unchanged)
    if (lanUnconfirmed() !== lanFlag) { lanFlag = lanUnconfirmed(); render(); if (!feed.state.phase.live) probeReport(); return; }
  }
  stopBox?.update();
  if (!feed.state.phase.live) slotWatch?.again();     // SAFETY T07d: the run reads ended: read the slot now, its stop's answer may be in
  if (!feed.state.phase.live) scanMod?.readNow?.(`${boot.site?.site || ''}/${boot.run?.id || ''}`);   // item 6: and the Scan button's state now, not up to 10 s later (it only reads sooner); once per run
  if (first) { render(); return; }                     // the first good snapshot of a run whose first ask failed: draw the pages
  renderNav(); updateStatus(); drawScanCard();
  if (route === 'dashboard') { seedFeed(); fixRail(); } else if (tableDraw) tableDraw();
  if (!feed.state.phase.live) probeReport();          // the run has ended: its report may exist now
}
async function poll() {
  if (!following()) return;
  try {
    const body = await getJSON(`/api/runs/${encodeURIComponent(boot.site.site)}/${encodeURIComponent(boot.run.id)}/feed${sinceQuery()}`);
    if (body && typeof body.cursor === 'string') cursor = body.cursor;
    if (body && body.unchanged !== true) {
      const wait = MIN_REPAINT_MS - (performance.now() - lastLoad);
      if (wait > 0) await new Promise((r) => { setTimeout(r, wait); });
      const first = !boot.snapshot;
      if (feed.load(body)) { lastLoad = performance.now(); boot.snapshot = body; boot.problem = ''; afterLoad(first); }
    }
  } catch (err) {
    if (err && err.message === '400') cursor = '';     // a cursor the server no longer takes: ask for the whole snapshot next
  }
  if (following()) setTimeout(poll, boot.snapshot && !lanFast() ? LAN_SLOW_MS : POLL_MS);   // NEXT 162 b: the slow follow's pace
}

// P2b item 5: the shown run's Stop on the top bar (loopback only; the analyst bundle, which LAN never mounts): P2's run-page
// Stop with every pin, its failed-stop note from the state route, so a reload keeps it
let stopBox = null;
// NEXT 249 b: the room the failed stop's by-hand strip takes under the header (app.css); 0 while no such note shows (hidden: no box)
function noteRoom(box) {
  const h = Math.max(0, ...[...box.querySelectorAll('.ui-stop-pop.bad')].map((p) => p.offsetHeight));
  document.documentElement.style.setProperty('--stopnote-h', `${h}px`);
}
async function mountStop() {
  if (LAN || !boot.site || !boot.run || !$('#scan-btn')) return;
  try {
    const mod = await import('/static/ui/analyst/scan/uistop.js');
    stopBox = mod.mount($('#scan-btn'), { site: boot.site.site, runId: boot.run.id, token: TOKEN, live: () => feed.state.phase.live });
    // T06b (Q2): the bar follows the Stop's own lines (uistop.js unchanged; this only watches which line shows)
    const box = document.querySelector('.ui-stop'); if (box) new MutationObserver(() => { stopSignal(); if (stopMoved()) ledger?.stopChanged?.(); }).observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });
    if (box) { noteRoom(box); const ro = new ResizeObserver(() => noteRoom(box)); box.querySelectorAll('.ui-stop-pop.bad').forEach((p) => ro.observe(p)); }
    updateStatus();
  } catch (err) { console.warn('the Stop could not be loaded', err); }
}
// What follows the Stop's signal (this tab's Stop lines or the slot): the bar, Live's card, the empty feed line, the caveat list.
// T07d (T07c NIT-2): the caveat list is rebuilt only when its words change (a rebuild every poll took keyboard focus off its link).
// review 57678386 M2-b: a Stop that starts, fails or ends re-seeds Happening now at once (evHeldSeen: the hold it was seeded under)
function stopSignal() {
  updateStatus(); viz?.stopChanged?.(); if (route === 'dashboard' && (!feed.state.devices.size || evHeldSeen !== (stopping() || stopFailed()))) seedFeed();
  redrawInline();                                       // SAFETY (sweep B1): the inline Reports row's held cells follow the slot too
  // NEXT 251 follow-up: the open drawer and the fallback table's held words too, only when those words change (review d1700b13 MUST-1:
  // stopSignal also runs on every Stop poll, about each 2 s, so an ungated redraw would take a focused control's focus each tick)
  const hk = JSON.stringify(heldWords(PAGE_CTX) || null);
  if (hk !== heldDrawn) { heldDrawn = hk; refreshDevice(); tableDraw?.(); }
  const cov = document.querySelector('[data-testid="coverage"]'); if (cov) { const was = covDrawn; if (coverageHTML() !== was) cov.outerHTML = covDrawn; }
}
// SAFETY T07d: the slot, read by readSlot (pages/unconfirmed.js; never on LAN). Its reading is shared by every page's readSlot; since
// r6 every mounted reader's then() is told on a change and on the first answer. The frame also looks at the signal itself every
// SLOT_TICK_MS (no request), so the bar and the Stop do not depend on a page's reader being mounted (NEXT 162: comment brought up to r6).
// The reader reads every 2 s for as long as it is mounted (r4), so it needs no settle window of its own (T07d c, NIT-4).
// A change asks this tab's Stop to read the state route now, so a failed stop's note (how to stop it by hand) shows here too; and
// while the slot says a stop is out the tick asks it each time (T07d c SHOULD-1: a run that reads done or partial is not followed by
// the feed, so afterLoad never asks; uistop.update() is a no-op while its poll is scheduled or its read is in flight).
const SLOT_TICK_MS = 2000;
let slotWatch = null, stopKey = '';
function stopMoved() {
  const was = stopKey; stopKey = `${stopFailed()}|${stopping()}|${slotRead({ lan: LAN })}`;   // NEXT 162: the first answer redraws the bar
  return stopKey !== was;
}
function slotMoved() { if (stopMoved()) { stopSignal(); ledger?.stopChanged?.(); stopBox?.update(); } }
function mountSlot() {
  if (LAN || !boot.site || !boot.run) return;
  slotWatch = readSlot({ lan: LAN }, slotMoved); stopMoved();     // the reading at mount is the baseline
  const tick = () => { slotMoved(); if (slotFailed({ lan: LAN }) || slotStopping({ lan: LAN })) stopBox?.update(); setTimeout(tick, SLOT_TICK_MS); };
  setTimeout(tick, SLOT_TICK_MS);
}

feed.start();
const firstRender = render(); paintSurface(route);
await firstRender;
probeReport();
mountStop(); mountSlot();
if (LAN && boot.snapshot) {                            // SAFETY NEXT 162: a load of an ended run (a reload in the gap) settles too
  lanWasLive = feed.state.phase.live; lanFlag = lanUnconfirmed(); if (!lanWasLive) lanEnded();
}
if (following()) setTimeout(poll, POLL_MS);

// Swayam 29 Nov 17:2x: a run that starts or ends after this page loaded moves the page to it (newerRun above), without a reload by
// hand. It reads /api/sites every NEWER_MS only while the shown run has ended and nothing holds the page: a ?run= that named an
// older run than the site's newest at load (a pick from History or Reports), a live or followed run, any Stop line or held stop
// (this tab's or the slot's), or a scan call of this tab (followRun opens that run). The move drops ?run=, so the boot picks the
// site's live or newest run (and the slot's run first, as at any load); each newer run moves the page once (a sessionStorage mark).
const NEWER_MS = 5000;
const followsNewest = () => !Q.get('run') || Q.get('run') === boot.newest;
// review de47a4bb: F3 a slot not read yet holds (unread is held, as actionsOff/heldEnd); F2 the Scan page has its own follow and a
// form in hand; F5 an open Stop confirm or note; F7 a hidden tab asks nothing (it looks again once shown)
const newerHeld = () => !followsNewest() || feed.state.phase.live || following() || stopping() || stopFailed() || Boolean(tabCall())
  || [...document.querySelectorAll('.ui-stop [data-stop-line]')].some((l) => !l.hidden)
  || !slotRead({ lan: LAN }) || route === 'scan' || Boolean(document.querySelector('.ui-stop-pop:not([hidden])')) || document.hidden;
async function watchNewer() {
  try {
    if (!newerHeld()) {
      const body = await getJSON('/api/sites');
      const t = newerRun(Array.isArray(body) ? body : body?.sites, Q.get('site'), boot.run?.id || '');
      if (t && !newerHeld()) {
        const mark = `newer-run-opened:${t.site}/${t.id}`; if (sessionStorage.getItem(mark)) throw new Error('seen'); sessionStorage.setItem(mark, '1');
        const tab = (/^#\/[a-z]+/.exec(location.hash) || [''])[0];     // a top-level tab only: never a route tied to the old run
        // review de47a4bb F1: a URL with no ?site= moves to a bare /ui, so the boot chooses exactly as a reload would (a live run on any
        // site first, its Stop with it); if that is not t, the next tick finds t's mark and stays. assign, as followRun; Back finds the mark.
        // The same URL as now (a bare /ui#/home, or ?site= with no ?run=) is a hash jump for assign, not a load: reload it then (kit check)
        const url = Q.get('site') ? `/ui?site=${encodeURIComponent(t.site)}${tab}` : `/ui${tab}`;
        // re-read 23c43481 N1: compared without the hash, so a sub-route (#/planned/<key>) reloads too, never a jump to #/planned
        if (new URL(url, location.href).href.split('#')[0] === location.href.split('#')[0]) location.reload(); else location.assign(url);
        return;
      }
    }
  } catch { /* a failed read, no storage, or a run this tab already opened once: stay, and look again later */ }
  setTimeout(watchNewer, NEWER_MS);
}
setTimeout(watchNewer, NEWER_MS);
window.__draft.ready = true;
