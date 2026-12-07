// model.js: shared, read-only helpers for the frame and the dashboard.
// Everything derives from the feed's state (feed.js); nothing here invents a figure, and no total is
// counted from vulnerability rows: the figures come from state.totals (the snapshot's one count).
import { ASSET_CLASSES, cveTitles, cveFacts, FILE_WHY } from './feed.js';
import { tierOf, productText, possibleWhy, possibleSort, possibleSplit, possibleReasons, POSSIBLE_WHY } from './catalog.js';
import { LIKELY_WORDS, CONFIRMED_SHORT } from './catalog.js';   // NEXT 298, NEXT 317

export const LEVELS = ['critical', 'high', 'medium', 'low'];
export const LEVEL_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', unknown: 'No score', info: 'Info', none: 'Nothing found', 'not-checked': 'Not checked' };
export const LEVEL_RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0, info: 0, none: -1 };
/** A level for a class attribute: a LEVEL_LABEL key, else the neutral 'unknown' ("No score"). Never the raw value (XSS audit F1). */
export const levelClass = (l) => (typeof l === 'string' && Object.hasOwn(LEVEL_LABEL, l) ? l : 'unknown');
// token values (tokens.css), for canvases and WebGL that cannot read CSS variables
export const COLORS = { critical: '#FF7A9A', high: '#FF9A66', medium: '#F5C451', low: '#5CB8FF', info: '#A3AFBE', unknown: '#A3AFBE', none: '#7D90A8', checking: '#33B1FF', clean: '#34D399' };
// one shape per asset class, the same in every scene, legend and list
export const CLASS_SHAPE = { endpoint: 'slab', server: 'block', windows: 'slab', network: 'hex', iot: 'cylinder', internet: 'diamond', unknown: 'cube-outline' };
export const CLASSES = ASSET_CLASSES;

/** The report's CVSS bands (report_vulns.py band()); no score = 'unknown'. */
export const levelOf = (cvss) => (typeof cvss !== 'number' || !(cvss > 0)) ? 'unknown' : cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
// NEXT 248 (pen 30 Nov): NVD's 0.0 is a real score (CVSS severity "None": no impact rated), not a missing one. It stays in the grey
// 'unknown' bucket above (no level or colour of its own), but a row at 0.0 says so; a null score stays "No score" and has no number
// (Number(null).toFixed(1) would print "0.0"). The same words as the report's (report_vulns.ZERO_LABEL).
export const ZERO_WORD = 'CVSS 0.0: no impact rated';
export const scored = (cvss) => typeof cvss === 'number' && Number.isFinite(cvss) && cvss >= 0;
export const rowWord = (cvss) => (cvss === 0 ? ZERO_WORD : LEVEL_LABEL[levelOf(cvss)]);
export const cvssNum = (cvss) => (scored(cvss) ? cvss.toFixed(1) : null);
// …beside a row's own word: no second "CVSS 0.0" (the word says it), and none for no score (review 350fcbf8 NIT-1)
export const cvssBeside = (cvss) => (scored(cvss) && cvss > 0 ? cvss.toFixed(1) : null);
export const allZero = (rows) => (rows || []).length > 0 && rows.every((r) => r.cvss === 0);
/** A CVE's title: the row's own `title`, else the CVE id alone. */
export const cveInfo = (id) => ({ title: cveTitles.get(id) || id, vector: cveFacts.get(id)?.vector || null, fixed: cveFacts.get(id)?.fixed || null });
// ui-plain (Swayam 29 Nov, note 2): a CVE's short plain title, built ONLY from what the run and the KB hold: the product the
// device shows and the CVSS 3.x vector (how it is reached, what it needs, what it allows); never the NVD prose, never invented
const V3 = /^CVSS:3\.[01]\//;
export function vectorWords(vec) {
  if (typeof vec !== 'string' || !V3.test(vec)) return null;
  const m = Object.fromEntries(vec.split('/').slice(1).map((x) => x.split(':')));
  const pick = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);   // review 0456ef20 NIT 3: no prototype member
  const reach = pick({ N: 'reachable over the network', A: 'reachable from the same network segment', L: 'needs local access to the device', P: 'needs physical access' }, m.AV);
  const login = pick({ N: 'no login needed', L: 'needs a user login', H: 'needs an admin login' }, m.PR);
  if (!reach || !login) return null;
  const hit = [pick({ H: 'read data', L: 'read some data' }, m.C), pick({ H: 'change data', L: 'change some data' }, m.I), pick({ H: 'stop the service', L: 'slow or partly disrupt the service' }, m.A)].filter(Boolean);
  const can = hit.length ? hit.length === 1 ? hit[0] : `${hit.slice(0, -1).join(', ')} and ${hit[hit.length - 1]}` : null;
  return `${reach}, ${login}${m.UI === 'R' ? ', a user must take an action' : ''}${m.AC === 'H' ? ', hard to pull off' : ''}${can ? `; can ${can}` : ''}`;
}
/** A port's product name alone: the engine's product can be the whole banner with the version inside it
 *  ("OpenSSH 8.7 protocol 2.0", version "8.7"): the name is the text before the version. */
export const productName = (p) => { const prod = String(p?.product || '').trim(), ver = String(p?.version || '').trim();
  const at = ver ? prod.indexOf(ver) : -1, name = at > 0 ? prod.slice(0, at).trim() : prod;
  return name || String(p?.service || '').trim(); };
/** One short product + version for a port: the name and the first word of its version ("OpenSSH 9.6p1"). */
export const shortProduct = (p) => { const name = productName(p), ver = String(p?.version || '').trim().split(/\s+/)[0] || '';
  return !name ? ver : !ver || name.toLowerCase().includes(ver.toLowerCase()) ? name : `${name} ${ver}`; };
/** NEXT 461 (review r1 MUST-1): the product a row stands on, for every place a product name is shown.
 *  A row whose version came from the web server's response names that product ("PHP 8.4.26"); every
 *  other row uses the port record, in the form the caller shows: 'text' (product and version),
 *  'name' (the port's own product string), 'short' (name + first version word) or 'nameOnly'
 *  (productName's rule). One helper, so a header row can never be labelled with the port's product. */
export function rowProduct(row, port, form = 'text') {
  if (row && row.disclosed_in === 'http-header' && typeof row.disclosed_as === 'string' && row.disclosed_as) return row.disclosed_as;
  if (!port) return '';
  if (form === 'name') return port.product || port.service || '';
  if (form === 'short') return shortProduct(port);
  if (form === 'nameOnly') return productName(port);
  return productText(port) || port.service || '';
}
export function cvePlainTitle(id, prods, cvss) {
  const ps = [...new Set((prods || []).filter((x) => typeof x === 'string' && x))];
  const who = ps.length ? `${ps.slice(0, 2).join(' and ')}${ps.length > 2 ? ` and ${ps.length - 2} more` : ''}` : 'Affected software';
  const w = vectorWords(cveInfo(id).vector), lv = levelOf(cvss);
  return w ? `${who}: ${w}` : `${who}: a published flaw${lv !== 'unknown' ? `, rated ${LEVEL_LABEL[lv].toLowerCase()}` : ''}`;
}

export { tierOf, productText, possibleWhy, possibleSort, possibleSplit, possibleReasons, POSSIBLE_WHY };
const TIER_TEXT = {
  confirmed: `Confirmed: ${CONFIRMED_SHORT}`,   // review c82b5eaf MUST 2: the build the service reports, not read from inside
  likely: `Likely: ${LIKELY_WORDS}; not confirmed`,   // NEXT 298: the report's words
  possible: 'Possible: listed apart, not confirmed',
  ruled_out: 'Ruled out: fixed by a distribution update',
};
/** The honest words for one row (DESIGN §4). confirmed = the engine's "confirmed" tier only. */
export function honesty(row) {
  const t = tierOf(row);
  let text = t === 'possible' ? `Possible: ${POSSIBLE_WHY[possibleWhy(row)]}` : TIER_TEXT[t];
  if (row.status === 'vulnerable, no fix released') text += ' · no fix released yet';
  return { text, confirmed: t === 'confirmed', tier: t };
}

/** The words the snapshot gives the vulnerability matching: state.coverage.vulns.word. */
const vulnsWord = (state) => state.coverage?.vulns?.word ?? null;
/** Has the knowledge-base matching step finished for this run (whatever its outcome)? */
export const matchingDone = (state) => { const w = vulnsWord(state); return w !== 'being checked' && w !== 'waiting'; };
/** Did matching actually RUN? (false when it was skipped, failed, stopped or could not be read: "not checked in this scan") */
/** Why the vulnerability check has no result, in one clause (lower case, no full stop): the one wording every page uses.
 *  A run that finished (done or partial: partial is a complete run, some check failed) or was imported simply did not check; a partial run whose
 *  vulnerability check itself failed says it could not finish; any other end (stopped, interrupted, failed) reads as cut short.
 *  First: a vulns step whose results file is missing or unreadable says they could not be read (item C). */
// pen 29 Nov (ui-4's report review, item C): a vulns step whose results file is missing or unreadable reads as the feed's own
// area reason says (feedview PLAIN_REASON missing/unreadable: "could not be read"), one word source, never "did not check"
// review d94ffdd5 MUST 1: the LAN view carries no state, only the reason (feedview _lan_coverage), so the reason counts too
export const uncheckedWhy = (state) => (['missing', 'unreadable'].includes(state.coverage?.vulns?.state) || state.coverage?.vulns?.reason === FILE_WHY ? 'the results of the check for known vulnerabilities could not be read'   // T07b (T07 NIT-4): it ran, its file is missing or unreadable
  : state.run?.state === 'partial' && (state.coverage?.vulns?.state === 'failed' || state.coverage?.vulns?.reason === 'This step could not finish.') ? 'the check for known vulnerabilities could not finish'
  : ['done', 'partial', 'imported'].includes(state.run?.state) ? 'this scan did not check for known vulnerabilities' : 'this scan ended before the check for known vulnerabilities ran');
/** The noun for a count: one, else many (a count that is not known reads the many form). */
export const pl = (n, one, many) => (n === 1 ? one : many);
/** How long a scan took, one way on every page (demo walk B13: Home said "in 52 s", History "1 min" for the same run): under a
 *  minute in seconds, then whole minutes, then hours and minutes; no break inside "52 s" or "1 min". '' when it does not read. */
export const tookWords = (a, b) => {
  if (!a || !b) return '';   // review d14f9ce3 NIT-4: a missing stamp is no duration (new Date(null) is 1970)
  const ms = new Date(b) - new Date(a);
  if (!(ms >= 0)) return '';
  const s = Math.round(ms / 1000), m = Math.round(ms / 60000);
  return s < 60 ? `${s}\u00a0s` : m < 60 ? `${m}\u00a0min` : `${Math.floor(m / 60)}\u00a0h${m % 60 ? ` ${m % 60}\u00a0min` : ''}`;
};
export const capFirst = (t) => t.charAt(0).toUpperCase() + t.slice(1);
// pen 30 Nov (3c): fail closed: only a lookup that checked everything counts as run ("partly checked" never reads as done for a device
// with no rows; the engine's vulns stage ends done, skipped or failed today, so this changes no real run)
export const matchingRan = (state) => vulnsWord(state) === 'checked';
/** pen 30 Nov (3b): a port the lookup could match: a product string or a CPE (scanengine/vulns.py _matchable, the same rule) */
const matchable = (p) => Boolean(p?.product) || (Array.isArray(p?.cpes) && p.cpes.some((c) => typeof c === 'string' && c));
/** FIX 2 (Swayam 30 Nov; pen rulings): a version field that names no one version ("10.3.23 or earlier", "2.0.8 or later", "3.X - 4.X",
 *  "1.18+", "7.5 or 8.0", "<= 1.20.1"): the lookup does not match it to CVEs. The JS copy of scanengine/vulnkb/match_banner.py
 *  _INEXACT, the same alternatives in the same order; both are tested against tests/fixtures/inexact_versions.json. The version
 *  field only, never the product name. */
const INEXACT = new RegExp([
  String.raw`\b(?:or|and)[ \t\n\v\f\r]+(?:earlier|older|before|lower|below|prior|later|newer|above|higher|greater|after)\b`,
  String.raw`^[ \t\n\v\f\r]*(?:<=?|>=?|=<|=>|~|before\b|prior[ \t\n\v\f\r]+to\b|up[ \t\n\v\f\r]+to\b|until\b|through\b|after\b|since\b|from\b|below\b|above\b)[ \t\n\v\f\r]*\d`,
  String.raw`(?:^|[ \t\n\v\f\r])\d+(?:\.\d+)*\+(?=[ \t\n\v\f\r]|$)`,
  String.raw`[\w.][ \t\n\v\f\r]+(?:-|\u2013|to|through|thru|until)[ \t\n\v\f\r]+\d`,
  String.raw`\bbetween[ \t\n\v\f\r]+\d`,
  String.raw`\d\.[x*](?![A-Za-z0-9])`,
  String.raw`(?:^|[ \t\n\v\f\r])\d[\w.]*[ \t\n\v\f\r]+or[ \t\n\v\f\r]+\d`,
].join('|'), 'i');
export const versionNotExact = (version) => typeof version === 'string' && version !== '' && INEXACT.test(version);
/** FIX 2: the drawer's port line under the product once the lookup ran: "version not exact (<version>): not matched" for a port it
 *  could match (a product or a CPE) whose version names no one version; '' otherwise. As vulns.json `version_not_exact`.
 *  NEXT 278 (pen ruling (a)): one rule for both views. CVE rows carry no proto and the feed has no ruled-out rows per device, so
 *  "no row on this port" cannot mean "not matched"; the run says it instead: the server's `not_exact_recorded` (feedview
 *  not_exact_recorded: the vulns step recorded counts.versions_not_exact, so the engine that writes the note's record ran the
 *  lookup, and it never matches a not-exact port). A run without it (looked up before the note existed) gets none, on either
 *  view. FIX 2's LAN-only "a row on that port number hides it" rule is gone: a tcp row no longer hides a udp port's note. */
const notExactRecorded = (state) => state?.not_exact_recorded === true;
/** S1 (the pen's ruling, 30 Nov): a vmsa row (HYPERVISOR-CHECK-30N) is matched from the build the hypervisor read gave,
 *  never from the port's version field, so "not matched" beside it would be false. Rows carry `source`; the analyst view
 *  says the note only when no row on that port is a vmsa one (the engine's record leaves such a port out too). NEXT 291 N4: tcp
 *  only, as the engine's without_vmsa_ports (a port with no proto reads tcp): a udp port of the same number keeps its note. */
const vmsaOnPort = (v, p) => (p?.proto || 'tcp') === 'tcp'
  && [...(v?.vulns || []), ...(v?.possible || [])].some((r) => r && r.port === p?.port && r.source === 'vmsa');
export const portVersionNote = (p, state, v) => (matchingRan(state) && matchable(p) && versionNotExact(p?.version)
  && notExactRecorded(state) && !vmsaOnPort(v, p)
  ? `version not exact (${String(p.version).trim()}): not matched` : '');
/** 3b: the one reason a device is not checked although the lookup ran: none of its ports had a product or a CPE, so there was
 *  nothing to match it against. Lower case, no full stop, as uncheckedWhy. */
export const NO_VERSION_WHY = 'no version was read';
/** 3b: the lookup ran, but this device (not fragile, no row, no possible match) had no port it could be matched against.
 *  Pen 30 Nov R1: a device with no open port at all, on a run whose ports were checked, is left out: it keeps "Nothing found (we
 *  cannot see inside the device)" (b9 honesty item 9); when the ports were not checked an empty list proves nothing (fail closed) */
export const noVersionRead = (v, state) => matchingRan(state) && !v.fragile && !v.vulns.length && !v.possible?.length && !(v.ports || []).some(matchable)
  && !(portsChecked(state) && !(v.ports || []).length);
/** Pen 30 Nov R2: the reason says what happened to the version check (state.coverage.services), so it stays true: checked (or an
 *  import's own record) "no version was read"; stopped, failed, partly done or its file unread: VERSIONS_UNFINISHED_WHY;
 *  not run (a profile without it, skipped) "no version check ran in this scan". The LAN view carries no state, only feedview's
 *  plain reason: its "did not run" sentence (PLAIN_REASON skipped / not checked), word for word, is the not-run case there. */
export const VERSIONS_UNFINISHED_WHY = 'the version check did not finish', NO_VERSION_CHECK_WHY = 'no version check ran in this scan';
const NOT_RUN_SENTENCE = 'This step did not run in this scan.';
export const noVersionWhy = (state) => { const c = state.coverage?.services || {};
  if (c.word === 'checked' || c.word === 'recorded by an import') return NO_VERSION_WHY;
  return c.state === 'skipped' || (c.state == null && (c.reason == null || c.reason === NOT_RUN_SENTENCE)) ? NO_VERSION_CHECK_WHY : VERSIONS_UNFINISHED_WHY; };
/** Why this device was not checked: "no version was read" (3b), else the run's reason the caller gives (uncheckedWhy, or a page's
 *  whyNot under a Stop) */
export const deviceWhy = (v, state, runWhy) => (noVersionRead(v, state) ? noVersionWhy(state) : runWhy);
/** 3b: a page's model for one device: its uncheckedWhy gives the device's own reason first (deviceWhy). A page passes it to
 *  whyNot (pages/unconfirmed.js), so a Stop out or an unread slot still says the Stop's words first (SAFETY T07d, NEXT 162) */
export const forDevice = (m, v) => ({ ...m, uncheckedWhy: (st) => deviceWhy(v, st, m.uncheckedWhy(st)) });
// NEXT 251 (pen 30 Nov): a not-checked reason passed to whyNot (a Stop's words first): the lookup's own reason when it ran, else
// nothing; never the run's reason (map.js keeps off it: NEXT 162 f). Used by the map legend, the internet card and Home's line
export const legendNoVersion = (m) => ({ ...m, uncheckedWhy: (st) => (m.matchingRan(st) ? m.noVersionWhy(st) : '') });
/** 3b: a not-checked device's short words on every page: "Not checked", and why when the lookup ran ("…: no version was read") */
// NEXT 251 follow-up (pen 30 Nov): held = a held Stop's why (unconfirmed.js words(ctx)?.why, the caller's): it comes first, as whyNot
export const notCheckedWord = (v, state, held) => (held ? `Not checked: ${held}` : noVersionRead(v, state) ? `Not checked: ${noVersionWhy(state)}` : 'Not checked');

/** 'fragile' | 'checking' | 'done' | 'not-checked'
 *  not-checked = matching never ran for this run (skipped / failed / stopped) and the device has no rows: the engine said
 *  "not run", never "nothing found" (critical review M1, BRIEF §3.5); or it ran but the device had no port with a product or a
 *  CPE (noVersionRead, pen 30 Nov 3b): its reason is deviceWhy's. */
export function deviceStatus(v, state) {
  if (v.fragile) return 'fragile';
  if (v.vulns.length) return 'done';
  if (matchingRan(state)) return noVersionRead(v, state) ? 'not-checked' : 'done';   // pen 30 Nov (3b): never "done" with nothing to match
  if (matchingDone(state)) return 'not-checked';
  return 'checking';
}

/** NEXT 232: was this device checked for problems? The one rule Live's "checked" (the scene's lit devices) and Home's "Nothing to
 *  fix on the N devices checked" both read: never a fragile device; a device whose matching is done, or one with a finding or a
 *  match already. On a run whose matching never ran or is still running, a device with nothing found was NOT checked. */
export const deviceChecked = (v, state) => { const st = deviceStatus(v, state); return st !== 'fragile' && (deviceMark(v).level !== 'none' || st === 'done'); };
/** pen 30 Nov (ui-2's 0-row walk): the run has ended, devices were found and not one of them was checked (all fragile, no
 *  version read, a profile with no version check, the version check cut short by a Stop, or a mix). Its match figures are then
 *  no result: "—" and the reason (noneCheckedWhy), never a 0, never "every device was left alone" when none was.
 *  Read by Live's stub, totals panel and Findings tab count; Home's lede, The numbers, network card and sparklines; History;
 *  the Vulns line, table, summary and note; Reports (a held Stop: not-yet words) and the Monitoring baseline (NEXT 257/258).
 *  A page adds its own hold (a Stop out, the slot not read yet). Some devices checked: not this case ("0 on the devices
 *  checked" is true). NEXT 261 (4): a device with a confirmed or likely row (v.vulns, or a state.headline row) was checked
 *  for it, a fragile device's included, so such a run is never "none checked": the figures are those rows. Possible rows do
 *  not count: they are in no match figure and are listed apart. */
export const noneChecked = (state) => !state.phase?.live && state.devices instanceof Map && state.devices.size > 0
  && !(state.headline || []).length && ![...state.devices.values()].some((v) => deviceChecked(v, state) || (v.vulns || []).length > 0);
export const LEFT_ALONE_WHY = 'every device was left alone (fragile, not probed)';
/** noneChecked's reason, lower case, no full stop: a not-fragile device's own reason (deviceWhy: "the version check did not
 *  finish", "no version check ran in this scan", "no version was read", else the run's uncheckedWhy); all fragile: LEFT_ALONE_WHY */
export const noneCheckedWhy = (state) => { const v = [...(state.devices?.values?.() || [])].find((d) => !d.fragile);
  return v ? deviceWhy(v, state, uncheckedWhy(state)) : LEFT_ALONE_WHY; };

/** Bar fill for a run that ENDED stopped or partly: the share of probed devices actually checked (model.deviceChecked, the
 *  count Live and Home say). Review 478e0ce4 N2: app/feedview.py gives an ended run "checked", "partly checked" or "not
 *  checked in this scan", never "being checked" / "waiting" (review 067f10ef NIT-4), so a device still "checking" here is a fail-closed guard, not a state seen today. Live or fully done runs use the feed's progress. */
export function barShare(state) {
  if (!['stopped', 'partial', 'interrupted', 'failed', 'imported', 'unreadable'].includes(state.run.state) || state.phase.live) return Math.max(0, Math.min(1, state.progress));
  const probed = [...state.devices.values()].filter((v) => !v.fragile);
  if (!probed.length) return 0;
  // NEXT 232 follow-up: the share Live and Home call checked (deviceChecked); a device still "checking" when the run ended does
  // not fill the bar unless it has a finding or a match with a level (review 478e0ce4 N1, 067f10ef NIT-3)
  return probed.filter((v) => deviceChecked(v, state)).length / probed.length;
}

/** How a device is drawn: { level, sure }.
 *  level = the worse of its worst finding (info excluded) and its worst confirmed or likely CVE (v.vulns); a possible-only match
 *          gives no level and no colour (Swayam 25 Nov), it is listed in the device drawer apart;
 *  sure  = true when that level comes from a finding or a confirmed CVE ('unknown': when a row is confirmed, NEXT 247). A version
 *  draws sure=false as the same hue but visibly "not confirmed" (hollow / hatched / translucent, with the word in the legend), never
 *  as a solid fill (BRIEF §3.5).
 *  'none' = nothing found (never "safe"). */
export function deviceMark(v) {
  let level = 'none', sure = 'none';
  const up = (cur, l) => (LEVEL_RANK[l] > LEVEL_RANK[cur] ? l : cur);
  for (const f of v.findings) if (f.severity !== 'info') { level = up(level, f.severity); sure = up(sure, f.severity); }
  for (const r of v.vulns) { const l = levelOf(r.cvss); if (l === 'unknown') continue; level = up(level, l); if (tierOf(r) === 'confirmed') sure = up(sure, l); }
  // matches with no score: shown, never as "nothing found"; sure when one of them is confirmed (NEXT 247: the rows, not the score)
  if (level === 'none' && v.vulns.length) return { level: 'unknown', sure: v.vulns.some((r) => tierOf(r) === 'confirmed') };
  return { level, sure: level === 'none' || sure === level };
}
export const deviceLevel = (v) => deviceMark(v).level;
// pen 30 Nov (after eaae1c67): the confirmed / not-confirmed WORD from the rows themselves; since NEXT 247 deviceMark.sure is that too
// (an unscored-only device is sure when a row is confirmed), so the word and the mark (solid or hollow) always agree.
export const wordSure = (v, mk = deviceMark(v)) => mk.sure;
// …and a level beside "Known exploited" whose exploited rows all lack a score: the tag says so ("Known exploited, no score"), as
// Live's feed line; never at 'unknown' (the level word already says "No score")
/** NEXT 354 M2 (report_plan.kev_list_missing): the knowledge base was loaded (an object) but holds no CISA KEV list: a known-exploited
 *  figure is "not checked", never 0. No KB object at all stays the "vulnerability lookup not run" case. */
export const kevListMissing = (kb) => kb != null && typeof kb === 'object' && !Array.isArray(kb) && !kb.kev;
export const KEV_MISSING_WORDS = 'Not checked: no CISA known-exploited list loaded';   // report_main.KEV_MISSING_WORDS
export const KEV_MISSING_LOWER = KEV_MISSING_WORDS.charAt(0).toLowerCase() + KEV_MISSING_WORDS.slice(1);   // NEXT 379: the one lower-case form
// NEXT 379: not checked only when the count is not positive (a broken KB with kev rows and no dated list shows its count)
export const kevNotChecked = (kb, n) => kevListMissing(kb) && !(Number(n) > 0);
export const kevNoScore = (rows, level) => { const k = (rows || []).filter((r) => r.kev); return level !== 'unknown' && k.length > 0 && k.every((r) => levelOf(r.cvss) === 'unknown'); };
// NEXT 248 (pen 30 Nov, S1): the tag's qualifier: '' (an exploited row gives the level), 'CVSS 0.0' (every exploited row is at 0.0,
// so the level comes from other rows) or 'no score' (otherwise); as ", no score" the reader is told the level is not the exploited flaw's
export const kevWord = (rows, level) => (!kevNoScore(rows, level) ? '' : allZero((rows || []).filter((r) => r.kev)) ? 'CVSS 0.0' : 'no score');
export const hasKev = (v) => v.vulns.some((r) => r.kev);
export const levelCounts = (rows) => { const c = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }; for (const r of rows) c[levelOf(r.cvss)]++; return c; };

/** The totals strip: the snapshot's one count (state.totals). A value the run did not check is null: the UI shows "—".
 *  devices and ports are the devices' own (not vulnerability counts). */
/** Did the run check the open ports? (coverage.ports.word) */
export const portsChecked = (state) => ['checked', 'partly checked', 'recorded by an import'].includes(state.coverage?.ports?.word);
/** A total as the page may print it: a finite number, else null ("—"). Every totals read goes through here (XSS audit F2). */
const num = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
export function totals(state) {
  const T = isObj(state.totals) ? state.totals : {}, bs = isObj(T.by_severity) ? T.by_severity : null;
  const devices = [...state.devices.values()];
  // NEXT 263: the engine's likely count (tier()); an older snapshot with no 'likely' key had no likely row (tier() then
  // reached none), so it reads 0 while its matches are known, never "—". Review 3b336c8f MUST-1 + NIT-1: confirmed is
  // matches - likely, worked out here once so every page prints the same figure; both read null ("—") when either is
  // unknown or likely is out of range (below 0, above the matches), which the engine never writes
  const matches = num(T.matches), rawLikely = 'likely' in T ? num(T.likely) : matches != null ? 0 : null;
  const likely = matches != null && rawLikely != null && rawLikely >= 0 && rawLikely <= matches ? rawLikely : null;
  return {
    devices: num(T.devices_found),
    ports: portsChecked(state) ? devices.reduce((n, v) => n + v.open_ports, 0) : null,   // an area the run did not check is null, never 0
    matches,
    unique: num(T.cves),
    devicesWithCve: num(T.devices_matched),
    byLevel: bs ? { critical: num(bs.critical) ?? 0, high: num(bs.high) ?? 0, medium: num(bs.medium) ?? 0, low: num(bs.low) ?? 0, unknown: num(bs.unknown) ?? 0 } : null,
    kev: num(T.kev),
    likely,
    confirmed: likely != null ? matches - likely : null,
    possible: num(T.possible),
    possibleKev: num(T.possible_kev),
    // why the possible rows sit apart, counted off the rows (VULN-ACCURACY-29N): "" when there are none
    possibleWhy: possibleSplit(devices.flatMap((v) => v.possible || [])),   // the split's own possible rows (feed.js)
    // B10 item 1 review f00a0df8 SHOULD-1: the known-exploited possible rows the split above already names (report_vulns.py:495)
    possibleKevNamed: devices.flatMap((v) => v.possible || []).filter((r) => possibleWhy(r) === 'kev_banner_only').length,
    ruledOut: num(T.ruled_out),
    findings: num(T.findings),
  };
}
export const NOT_CHECKED = 'not checked in this scan';
/** A figure for display: "—" when the run did not check it. */
export const figure = (n, fmtFn = (x) => Number(x).toLocaleString('en-IN')) => (n == null ? '—' : fmtFn(n));
// NEXT 234 (pen 29 Nov): a device's problems as the map card counts them, the CVEs and the findings (not info) said apart
export const problemWords = (nV, nF) => `${figure(nV)} ${pl(nV, 'known vulnerability', 'known vulnerabilities')}${nF ? ` and ${figure(nF)} ${pl(nF, 'finding', 'findings')}` : ''}`;
// NEXT 235 (pen 30 Nov): Live's feed line for one device, over the whole device (every CVE row it holds, its findings but info),
// never one batch of rows. Live: the count says "so far"; while the findings step is still to come or running, that its findings
// are still being checked (they arrive after the vulnerability step). show: a line is worth writing (high or critical, or known exploited).
export function feedProblem(vulns, findings, live, later) {
  const fs = (findings || []).filter((f) => f.severity !== 'info'), up = (b, l) => ((LEVEL_RANK[l] ?? -1) > LEVEL_RANK[b] ? l : b);
  // review 7c1524ed SHOULD-2 (pen 30 Nov): from nothing, not 'low': a device whose rows carry no score reads 'unknown' ("No score"),
  // never "low"; kevNoScore: every known-exploited row is unscored while the worst comes from other rows (the line says so)
  const worst = fs.reduce((b, f) => up(b, levelClass(f.severity)), (vulns || []).reduce((b, r) => up(b, levelOf(r.cvss)), 'none'));
  const kevs = (vulns || []).filter((r) => r.kev), kev = kevs.length > 0;
  const kevNoScore = kev && worst !== 'unknown' && kevs.every((r) => levelOf(r.cvss) === 'unknown');
  const kevW = !kevNoScore ? '' : allZero(kevs) ? 'CVSS 0.0' : 'no score';   // NEXT 248 S1: as model.kevWord
  // review 7c1524ed MUST-1 (NEXT 240): a device with no CVE rows names its findings only ("0 known vulnerabilities" is false when
  // matching did not run: a failed or missing vulns step, an imported run)
  const nV = (vulns || []).length, base = nV ? problemWords(nV, fs.length) : `${figure(fs.length)} ${pl(fs.length, 'finding', 'findings')}`;
  const words = `${base}${live ? (later ? ' so far; findings are still being checked' : ' so far') : ''}`;
  return { worst, kev, kevNoScore, kevWord: kevW, show: worst === 'critical' || worst === 'high' || kev, words };
}
// NEXT 240 (pen 30 Nov): the seed's candidate devices: every device that gets a line (feedProblem's show, over its CVEs and its
// findings), ranked by feedProblem's worst, then known exploited, then its highest CVE score; at most n, the worst last (the feed
// prepends, so it lands nearest the top). A device whose worst is a finding is no longer left out for milder CVE devices.
export function feedPool(devices, n = 5) {
  const top = (v) => Math.max(0, ...(v.vulns || []).map((r) => (typeof r.cvss === 'number' ? r.cvss : 0)));
  return (devices || []).map((v) => ({ v, p: feedProblem(v.vulns, v.findings, false, false), s: top(v) })).filter((x) => x.p.show)
    .sort((a, b) => (LEVEL_RANK[b.p.worst] - LEVEL_RANK[a.p.worst]) || (b.p.kev - a.p.kev) || (b.s - a.s))
    .slice(0, n).reverse().map((x) => x.v);
}

/** A device's display name: the feed's label (name, or the address). */
/** Real certificates often carry generated names ("MySQL_Server_…_Auto_Generated_Server_Certificate"): those are not device names. */
const GENERATED = /auto_generated|_certificate$|^localhost(\.|$)|^(default|self-signed)\b/i;
export const nameOf = (v) => (v.label && v.label !== v.ip && !GENERATED.test(v.label) && v.label.length <= 40 ? v.label : v.ip);
/** A port as the page may print it: an integer, else "—" (XSS audit F3). */
export const portText = (p) => (Number.isInteger(p) && p >= 0 ? String(p) : '—');
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const reducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

/** Which network (plate/lane) a device belongs to: the scope's allow ranges in order (feed.meta.scope), plus internet-facing. */
export function networksOf(meta, state) {
  const out = (meta.scope?.allow || []).map((cidr) => ({ id: cidr, cidr, label: `Network ${cidr}`, size: 2 ** (32 - Number(cidr.split('/')[1] || 32)), test: cidrTest(cidr), devices: [] }));
  const ext = { id: 'external', cidr: '', label: 'Internet-facing', size: 16, devices: [] };
  const other = { id: 'other', cidr: '', label: 'Other addresses', size: 16, devices: [] };   // a LAN device in none of the allow ranges: never called internet-facing
  for (const v of state.devices.values()) {
    if (v.service === 'external') { ext.devices.push(v); continue; }
    const n = out.find((r) => r.test(v.ip)); if (n) n.devices.push(v); else other.devices.push(v);
  }
  return [...out.filter((o) => o.devices.length), ...(other.devices.length ? [other] : []), ...(ext.devices.length ? [ext] : [])];
}
/** The Network map's districts (T10): each detected network (networksOf) split by device class (classOf, in CLASSES order), so one
 *  /24 still reads as Servers, Endpoints, Network devices …; the other-addresses and internet-facing buckets stay whole. A scope
 *  with many networks keeps them whole once the split would pass MAX_DISTRICTS (the map stays readable). Each district carries
 *  `name` (a class label, or the bucket's label), `cidr` ('' for a bucket) and its devices; nothing is named that was not detected. */
// NEXT 299 C (pen DECIDE-NIGHT-30N item 8, Swayam: "likely on every group … won't look good for a client"): a guessed group's
// plain, short, whole name (plural for the group, singular for a row); the rule table's long label stays in the drawer. A label
// not listed here drops its bracket. GUESS_CAPTION: the one sentence the "Partially identified" ring, its tab and the key say.
const GUESS_NAMES = [[/^Personal device/, 'Personal devices', 'Personal device'], [/^PC, laptop or server/, 'PCs, laptops or servers', 'PC, laptop or server'],
  [/^Network equipment/, 'Network gear', 'Network gear'], [/^Apple device/, 'Apple devices', 'Apple device'], [/^Phone or TV/, 'Phones or TVs', 'Phone or TV']];
// NEXT 302c: linear on any label (the old /\s*\(.*?\)\s*/g was quadratic on many "("): 120 characters first, then only innermost (...)
const bare = (k) => String(k).slice(0, 120).replace(/\([^()]*\)/g, ' ').replace(/\s+/g, ' ').trim();
export const guessShort = (k) => GUESS_NAMES.find(([re]) => re.test(k))?.[1] || bare(k);
export const guessOne = (k) => GUESS_NAMES.find(([re]) => re.test(k))?.[2] || bare(k);
export const GUESS_CAPTION = "Type read from the network card's maker, its open ports or an earlier scan, not confirmed";   // NEXT 302c: + earlier scan
export const MAX_DISTRICTS = 16;   // likely groups (A: own groups) can add up to ~10 on one network
export function districtsOf(meta, state) {
  const nets = networksOf(meta, state), known = new Set(CLASSES.map((c) => c.id));
  const split = (n) => {
    const groups = CLASSES.map((c) => ({ c, devices: n.devices.filter((v) => (known.has(classOf(v)) ? classOf(v) : 'unknown') === c.id) })).filter((g) => g.devices.length);
    // Swayam 30 Nov 13:0x "A: own groups": each likely label (NEXT 270 role_likely) is its own group, the biggest first; "Not identified
    // yet" keeps only the devices with no guess. NEXT 299 C: a guess (guess: true) is named plainly (guessShort); "(a guess)" is in its label
    const out = [];
    for (const { c, devices } of groups) {
      if (c.id === 'unknown') {
        const by = new Map(); for (const v of devices) { const k = v.role_likely?.label || ''; if (!by.has(k)) by.set(k, []); by.get(k).push(v); }
        for (const [k, ds] of [...by].filter(([k]) => k).sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
          const nm = guessShort(k);
          out.push({ id: `${n.id}|likely|${k}`, cidr: n.cidr, name: nm, label: `${nm} (a guess), ${n.label}`, cls: 'unknown', likely: k, guess: true, net: n.id, devices: ds });
        }
        if (by.has('')) out.push({ id: `${n.id}|unknown`, cidr: n.cidr, name: c.label, label: `${c.label}, ${n.label}`, cls: c.id, net: n.id, devices: by.get('') });
      } else out.push({ id: `${n.id}|${c.id}`, cidr: n.cidr, name: c.label, label: `${c.label}, ${n.label}`, cls: c.id, net: n.id, devices });
    }
    return out;
  };
  const whole = (n) => ({ id: n.id, cidr: n.cidr, name: n.cidr ? 'Network' : n.label, label: n.label, cls: null, net: n.id, devices: n.devices });
  const parts = nets.map((n) => (n.cidr ? split(n) : [whole(n)]));
  if (parts.flat().length <= MAX_DISTRICTS) return parts.flat();
  // NEXT 275 §6 (Swayam 30 Nov "go with A"): mid-scan (analyst view, live, analyse neither done nor failed) the biggest likely
  // groups stay and the rest fold into one "Other types (n)" per network (NEXT 299 C; was "Likely other"); otherwise, and when no group can stay, as before
  const mid = state.shape !== 'lan' && state.phase?.live === true
    && !(state.stages || []).some((s) => s?.name === 'analyse' && (s.state === 'done' || s.state === 'failed'));
  return (mid && foldLikely(nets, parts)) || nets.map(whole);
}
/** NEXT 275 §6: every likely group ranked across all networks (the split's comparator: count descending, then the label, then
 *  network order); the top K keep their own districts, K the largest k >= 0 with k + (networks with a group outside the top k)
 *  <= MAX_DISTRICTS - (the other districts). Per network: its kept groups, then "Other types (n)", then "Not identified yet".
 *  null when K < 1 (the caller collapses, as before). */
function foldLikely(nets, parts) {
  const likely = parts.flatMap((ds, ni) => ds.filter((d) => d.likely).map((d) => ({ d, ni })));
  likely.sort((a, b) => b.d.devices.length - a.d.devices.length || a.d.likely.localeCompare(b.d.likely) || a.ni - b.ni);
  const room = MAX_DISTRICTS - (parts.flat().length - likely.length);
  if (room < 2) return null;                  // one kept group needs its own slot and its network's "other" (review NIT-5)
  const others = (k) => new Set(likely.slice(k).map((x) => x.ni)).size;
  let K = -1;
  for (let k = 0; k <= likely.length; k++) if (k + others(k) <= room) K = k;
  if (K < 1) return null;
  const kept = new Set(likely.slice(0, K).map((x) => x.d));
  return parts.flatMap((ds, ni) => {
    const n = nets[ni], fold = ds.filter((d) => d.likely && !kept.has(d));
    if (!fold.length) return ds;
    const devices = fold.flatMap((d) => d.devices), name = `Other types (${devices.length})`;   // NEXT 299 C: inside the dashed ring too
    const other = { id: `${n.id}|likely|*other`, cidr: n.cidr, name, label: `${name} (a guess), ${n.label}`, cls: 'unknown', likely: null, guess: true, net: n.id, devices };
    const last = ds.findLastIndex((d) => d.likely);
    return ds.flatMap((d, i) => [...(d.likely && !kept.has(d) ? [] : [d]), ...(i === last ? [other] : [])]);
  });
}
/** NEXT 275: the drawer's words before a likely role's reason: mid-scan "A guess so far (after the port check)", the record's
 *  "A guess" (NEXT 270). `stage` is the stage whose end gave the hint (feedview role_hint). */
const GUESS_AFTER = { ports: 'the port check', versions: 'the service check', smb: 'the Windows file-sharing check', web: 'the web check',
  tls: 'the encryption check', ssh: 'the SSH check', wazuh: 'the monitoring check' };
export const guessWords = (likely) => (typeof likely?.rule === 'string' && likely.rule.startsWith('earlier:') ? 'From an earlier scan'   // NEXT 302: no maker guess
  : !likely?.stage ? 'A guess'
  : Object.hasOwn(GUESS_AFTER, likely.stage) ? `A guess so far (after ${GUESS_AFTER[likely.stage]})` : 'A guess so far');
function cidrTest(cidr) {
  const [base, bits] = cidr.split('/'); const n = Number(bits || 32);
  const toInt = (ip) => ip.split('.').reduce((a, b) => a * 256 + Number(b), 0);
  const size = 2 ** (32 - n), b = toInt(base) - (toInt(base) % size);
  return (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && toInt(ip) - (toInt(ip) % size) === b;
}
/** host index inside its network (0..size-1), for address maps */
export const hostIndex = (ip, cidr) => { const n = Number((cidr || '/24').split('/')[1] || 32); const v = ip.split('.').reduce((a, b) => a * 256 + Number(b), 0); return v % 2 ** (32 - n); };

/** The device's asset class, with one fix the frame owns: feed.js classOf() files a Windows device by its OS reading, and the
 *  Windows check output ("Windows 10 / Server 2019 Build …") names a client AND a Server on a build shared by both SKUs, so
 *  neither Endpoint nor Server is knowable (NEXT 497): the neutral 'windows'. A client name alone stays a workstation, a Server
 *  name alone a server. Both OS readings count, as in feed.js classOf and likely_roles.class_word (the twins). */
export function classOf(v) {
  if (v.role === 'windows') {
    const os = [v.record?.smb?.os, v.record?.wazuh?.os].filter((x) => typeof x === 'string' && x).join(' ') || v.os || '';
    if (/server/i.test(os)) return /Windows (7|8|8\.1|10|11)\b/i.test(os) ? 'windows' : 'server';
    if (v.asset_class === 'server') return 'endpoint';
  }
  return v.asset_class;
}
const ROLE_FALLBACK = { router: 'Router' };
/** Swayam 29 Nov (real scan, Settings "Devices we never probe": "how did we conclude?"): the fragile signature the scanner
 *  matched (config/rules.yml `fragile:` ids, run.json auto_fragile[ip].signature) as the kind of device it suggests and why,
 *  in plain words, with the engine's own facts (its port list or the network card maker it read from `why`). Every rule is a
 *  guess from ports, a maker or a ping reply, so the type is what it looks like, never a verified identity. The first match
 *  wins, so a longer id goes first. A signature this list does not know returns null: the caller keeps its own words. */
const FRAGILE_SIGS = [
  ['printer-maker', 'Printer', 'printer maker, web ports only'], ['printer', 'Printer', 'printer ports open'],
  ['camera-maker', 'Camera or recorder', 'camera maker'], ['camera', 'Camera or recorder', 'camera video port open'],
  ['ot-maker', 'Industrial control', 'card maker also makes industrial control equipment'], ['ot-ics', 'Industrial control', 'industrial control port open'],
  ['medical-maker', 'Medical device', 'card maker also makes medical equipment'], ['medical', 'Medical device', 'medical imaging or records port open'],
  ['hypervisor-esxi', 'Hypervisor host', 'VMware ESXi ports open'], ['hypervisor-vcenter', 'Hypervisor host', 'VMware vCenter port open'],
  ['hypervisor-proxmox', 'Hypervisor host', 'Proxmox port open'], ['hypervisor', 'Hypervisor host', 'virtual machine host ports open'],
  ['bmc', 'Server management card', 'server maker, management ports only'], ['power', 'UPS or power unit', 'power equipment maker'],
  ['voip', 'Desk phone', 'phone maker, phone ports open'], ['network-bgp', 'Router', 'routing port open, BGP'],
  ['network', 'Firewall, switch, router or Wi-Fi', 'network equipment maker'],
  ['embedded-ttl', 'Small network device', 'answers ping like a router or small device'], ['embedded-telnet', 'Small embedded device', 'Telnet open on a small device'],
  ['embedded', 'Small embedded device', 'only basic service ports, not a known PC or server maker']];
// report.py FALLBACKS: the check itself could not finish, so every host with an open port was left alone: no kind, no type
const FRAGILE_FALLBACKS = { 'classification-failed': 'Left alone to be safe: the check that judges devices could not run',
  'ports-fallback': 'Left alone to be safe: the extra port listing the check needs could not be completed' };
export function fragileWhy(sig, why) {
  if (typeof sig === 'string' && Object.hasOwn(FRAGILE_FALLBACKS, sig)) return { type: null, why: FRAGILE_FALLBACKS[sig], fallback: true };
  const hit = typeof sig === 'string' ? FRAGILE_SIGS.find(([pre]) => sig === pre || sig.startsWith(`${pre}-`)) : null;
  if (!hit) return null;
  const w = typeof why === 'string' ? why : '';
  // the maker only where the rule matched it (vendor_regex: "network card maker 'X'"), never the not-a-PC-maker fact
  const maker = /network card maker '([^']+)'(?! is not)/.exec(w), ports = /^TCP ([0-9][0-9 ,+]*) open/.exec(w);
  const fact = [maker ? maker[1] : ports ? `TCP ${ports[1].trim()}` : '', / \(an unconfirmed port counts\)$/.test(w) ? 'a port not confirmed' : ''].filter(Boolean).join('; ');
  const text = hit[2][0].toUpperCase() + hit[2].slice(1);
  return { type: `Likely ${hit[1][0].toLowerCase()}${hit[1].slice(1)}`, why: fact ? `${text} (${fact})` : text, fallback: false };   // a guess, said as one
}
/** Why each fragile device was left alone, for a feed's scope (the analyst feed's scope.fragile_why / fragile_sig; feedview).
 *  Returns (v) => null when the feed carries no reasons (the LAN view, an older console: say nothing new), { site: true } when
 *  the device is on the site's own fragile list (that list wins, report.py fragile_reason), null when neither list explains it
 *  (report.py: None), else the scanner's reason ({ site: false, why, type, fallback, raw }). scope.fragile is the site's entries plus one /32 per scanner find, so the
 *  site's are what is left once each find's /32 is taken out once (review 3109a2d2 SHOULD 3). Settings and the device drawer. */
export function fragileReasons(scope) {
  const sc = scope && typeof scope === 'object' ? scope : {};
  const whys = sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why) ? sc.fragile_why : null;
  if (!whys) return () => null;
  const sigs = sc.fragile_sig && typeof sc.fragile_sig === 'object' && !Array.isArray(sc.fragile_sig) ? sc.fragile_sig : {};
  const toInt = (ip) => String(ip).split('.').reduce((a, o) => a * 256 + Number(o), 0);
  const left = [...(Array.isArray(sc.fragile) ? sc.fragile : [])];
  for (const ip of Object.keys(whys)) { const i = left.indexOf(`${ip}/32`); if (i >= 0) left.splice(i, 1); }
  const siteNets = left.map((c) => { const [a, b] = String(c).split('/'), n = b === undefined ? 32 : Number(b), lo = toInt(a);
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(a) && n >= 0 && n <= 32 ? [lo - (lo % 2 ** (32 - n)), lo - (lo % 2 ** (32 - n)) + 2 ** (32 - n) - 1] : null; }).filter(Boolean);
  return (v) => {
    const ips = [v.ip, ...(v.record?.ips || [])].filter((i) => typeof i === 'string');
    if (ips.some((i) => siteNets.some(([lo, hi]) => toInt(i) >= lo && toInt(i) <= hi))) return { site: true };
    const got = ips.filter((i) => typeof whys[i] === 'string');
    if (!got.length) return null;                         // review c82b5eaf SHOULD 3: neither list explains it (report.py fragile_reason: None)
    const ip = got.find((i) => !(fragileWhy(sigs[i], whys[i]) || {}).fallback) || got[0];   // a real signature on any address beats a fallback (report.py)
    return { site: false, raw: whys[ip], ...(fragileWhy(sigs[ip], whys[ip]) || { type: null, why: 'Judged fragile by the scanner', fallback: false }) };
  };
}
/** B9 item 6 (Swayam 29 Nov 22:40, "When a scan starts"; pen option c): why the fragile devices shown were left alone, one line for
 *  the map's legend and Live's numbers, so a count never reads as carried over from an earlier scan. The scanner judges its fragile
 *  devices fresh in each run, after that run's port listing (scanengine/pipeline.py _hand_off; from the open ports, the ping reply and the network card's maker); the site's own list (scope.fragile)
 *  is the one list known before the run. Display only: which devices are left alone is the engine's and the guard's, never this.
 *  null: no device left alone, or the feed carries no reasons (the LAN view, an older console): the caller keeps its own words. */
// review 245bb919 MUST-2: the scanner judges from the open ports, the ping reply and the network card's maker (autofragile.py), so
// never "from its open ports"; SHOULD-5: a count takes its own short phrase
const FRAGILE_LINE = { scan: 'judged fragile by this scan', site: "on the site's fragile list", safe: 'to be safe: this scan could not judge them', other: 'fragile, not probed' };
const FRAGILE_COUNT = { scan: 'judged fragile by this scan', site: "on the site's fragile list", safe: 'left alone to be safe (not judged)', other: 'fragile, not probed' };
export function fragileLine(scope, devices) {
  const whys = scope && typeof scope === 'object' ? scope.fragile_why : null;
  if (!devices.length || !whys || typeof whys !== 'object' || Array.isArray(whys)) return null;
  const reasonOf = fragileReasons(scope), n = { scan: 0, site: 0, safe: 0, other: 0 };
  for (const v of devices) { const r = reasonOf(v); n[!r ? 'other' : r.site ? 'site' : r.fallback ? 'safe' : 'scan'] += 1; }
  const kinds = Object.keys(n).filter((k) => n[k]);
  if (kinds.length > 1) return kinds.map((k) => `${n[k]} ${FRAGILE_COUNT[k]}`).join(' · ');
  return kinds[0] === 'safe' && n.safe === 1 ? 'to be safe: this scan could not judge it' : FRAGILE_LINE[kinds[0]];
}
/** NEXT 399 (Swayam 1 Dec): where a hover tooltip goes, in window px. Beside the dot (right and below, then left, then above),
 * the first spot inside the window (8 px margin) that covers none of `avoid` (the open device panel, the nav column, the
 * map's key card: TIP_AVOID); none clear: the first inside the window; none at all: held inside the window. */
export const TIP_AVOID = '.drawer.on, .side, .mp-legend';
export function tipSpot({ cx, cy, w, h, vw, vh, avoid = [], gap = 14, pad = 8 }) {
  const spots = [[cx + gap, cy + gap], [cx - gap - w, cy + gap], [cx + gap, cy - gap - h], [cx - gap - w, cy - gap - h]];
  const inView = ([l, t]) => l >= pad && t >= pad && l + w <= vw - pad && t + h <= vh - pad;
  const covers = ([l, t]) => avoid.some((r) => l < r.right && l + w > r.left && t < r.bottom && t + h > r.top);
  const hold = (v, size, room) => Math.max(pad, Math.min(v, room - size - pad));
  const [l, t] = spots.find((s) => inView(s) && !covers(s)) || spots.find(inView) || spots[0];
  return { left: Math.round(hold(l, w, vw)), top: Math.round(hold(t, h, vh)) };
}

export const roleLabel = (v) => (v.role_label && v.role_label !== v.role ? v.role_label : ROLE_FALLBACK[v.role] || v.role_label || 'Not identified yet');
/** NEXT 495c (spec §9.1): "Seen" is a proof word of its own, defined here as in scanengine/report_main.py (SEEN,
 *  SEEN_MEANS, SEEN_CLASS_WORDS; a node test pins the twins equal). It means only that the device announced this about
 *  itself; the label never sends it a packet. The class words are the closed §8.4 vocabulary. */
export const SEEN = 'Seen';
export const SEEN_MEANS = 'the device announced this about itself; nothing was checked';
export const SEEN_CLASS_WORDS = {
  phone: ['phone or tablet', 'phones or tablets'], tablet: ['phone or tablet', 'phones or tablets'],
  computer: ['computer', 'computers'], printer: ['printer', 'printers'], camera: ['camera', 'cameras'],
  tv: ['TV', 'TVs'], speaker: ['speaker', 'speakers'], network: ['network device', 'network devices'],
  appliance: ['appliance', 'appliances'], other: ['device', 'devices'],
};
const aOrAn = (noun) => (/^[aeiou]/i.test(noun) ? `an ${noun}` : `a ${noun}`);
/** §9.1's cell words, e.g. "announces a printer service (seen, not checked)" (twin of report_main.seen_words). An own
 *  key only: `constructor`, `toString` and other prototype names read as "a device service", never their function. */
export const seenWords = (seen) => {
  const cls = seen && seen.class;
  const w = typeof cls === 'string' && Object.prototype.hasOwnProperty.call(SEEN_CLASS_WORDS, cls)
    ? SEEN_CLASS_WORDS[cls] : SEEN_CLASS_WORDS.other;
  return `announces ${aOrAn(w[0])} service (seen, not checked)`;
};
/** NEXT 496: the role word plus why it is unknown: "Not identified yet — no open ports". A real role is
 *  unchanged; the reason is one of feed.js's fixed UNKNOWN_WHY strings, never free text. NEXT 495c: a "Seen" hint
 *  (an unguessed unknown device the listener heard) takes the place of the reason in the same cell. */
export const roleWithWhy = (v) => (v && v.role === 'unknown' && v.seen && v.seen.class && !v.role_likely
  ? `${roleLabel(v)} — ${seenWords(v.seen)}`
  : v && v.role === 'unknown' && v.unknown_why ? `${roleLabel(v)} — ${v.unknown_why}` : roleLabel(v));

/** Plain words for the client: never a stage or a tool (Swayam 23 Nov: no "part of scan it is on"). */
export function clientPhase(state) {
  if (state.run.state === 'idle') return 'Waiting to start';
  if (!state.phase.live) return state.phase.text;                       // "Scan complete", "… did not finish", "Scan stopped"
  // P2b (pen, 26 Nov: the client must never read the wrong step): ONE word list on both instances, the running step's own plain
  // sentence from feedview's STAGE_CATALOG. Loopback reads it from the snapshot's stage catalogue (meta.stages), LAN gets it as
  // progress.step_name, which the server lets through only from that same list. No step known (between steps): "Scanning".
  const t = state.phase.text;
  return t && t !== 'Working' ? t : 'Scanning';
}
/** Engine text shown to a client, with tool names turned into plain words (BRIEF §3.4). */
/** Engine text shown to a client. On LAN the server's client_text has already run, so this is the identity there. On the
 *  loopback console the analyst bundle's toolwords.js (never served to the LAN) turns tool names into plain words. */
export const ON_LAN = document.querySelector('meta[name="scan-shape"]')?.content === 'lan';
export let clientText = (s) => String(s ?? '');
if (!ON_LAN) { try { clientText = (await import('/static/ui/analyst/toolwords.js')).clientText; } catch { /* keep the identity */ } }
/** What to do about one row: the one fixed line (the product is the group the fix applies to, see fixTarget). */
export const FIX_LINE = 'Update the affected product to a version that fixes this CVE.';
export const FIX_LINE_MANY = 'Update the affected product to a version that fixes these CVEs.';   // item 4 #23: a plan fix that clears more than one
export const fixFor = (_row, _product) => FIX_LINE;
/** NEXT 325: a confirmed row whose status says no fix is released yet is never told to update (report_plan.py NOFIX_*, fix_line). */
export const NOFIX_WATCH = "watch the operating system vendor's security notices, and limit who can reach the service until a fix is out.";
export const NOFIX_LINE = `No fix is released yet for this CVE: ${NOFIX_WATCH}`;
export const NOFIX_LINE_MANY = `No fix is released yet for these CVEs: ${NOFIX_WATCH}`;
export const isNoFix = (r) => tierOf(r) === 'confirmed' && r.status === 'vulnerable, no fix released';
/** What to do about one plan group, from its rows (report_plan.py fix_line, pinned equal): no no-fix row -> FIX_LINE(_MANY);
 *  every row no-fix -> NOFIX_LINE(_MANY); some -> update where a fix is released, naming how many CVEs have a no-fix row. */
export function fixLine(rows) {
  const id = (r) => r.cve ?? null, cves = new Set(rows.map(id)), nofix = new Set(rows.filter(isNoFix).map(id)), n = cves.size, k = nofix.size;
  if (!k) return n > 1 ? FIX_LINE_MANY : FIX_LINE;
  if (rows.every(isNoFix)) return n > 1 ? NOFIX_LINE_MANY : NOFIX_LINE;
  const which = n === 1 ? 'this CVE has' : k === n ? 'each of these CVEs has' : `${k} of these ${n} CVEs ${k === 1 ? 'has' : 'have'}`;
  return `Update the affected product where a fix is released; ${which} no fix released yet on at least one device: ${NOFIX_WATCH}`;
}
/** What a fix applies to: the product, so one fix groups every CVE of that product. */
export const fixTarget = (_row, product) => product || 'the affected software';

/** One label priority for every version (Swayam 23 Nov: "polished … seen as the final product"; consistency pass):
 *  1 the devices of the top Fix-first finding, 2 confirmed or known-exploited critical, 3 most CVEs (worse level first),
 *  4 findings-only by severity. Higher = label first. Use: devices.sort((a, b) => labelRank(b, s) - labelRank(a, s)). */
export function labelRank(v, state) {
  const top = [...state.findings].filter((f) => f.severity !== 'info').sort((a, b) => LEVEL_RANK[b.severity] - LEVEL_RANK[a.severity])[0];
  const m = deviceMark(v), kev = v.vulns.some((r) => r.kev);
  let r = 0;
  if (top && (top.devices || []).some((d) => d.id === v.id)) r += 1e6;
  if (m.level === 'critical' && (m.sure || kev)) r += 1e5;
  r += v.vulns.length * 100 + (LEVEL_RANK[m.level] + 1) * 10;
  if (!v.vulns.length && v.findings.length) r += LEVEL_RANK[deviceLevel(v)] ;
  return r;
}
