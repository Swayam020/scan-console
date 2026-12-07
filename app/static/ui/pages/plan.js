// pages/plan.js: the ONE Fix-first plan (fix page and the dashboard rail). No DOM, no CSS. Feed + model only.
import { POSSIBLE_STATUSES } from '../catalog.js';   // NEXT 366: the banner rule's set-apart statuses
// Order (Swayam 24 Nov: "Confirmed first"):
//   1 confirmed known-exploited   2 confirmed critical/high (findings or confirmed CVEs)
//   3 not-confirmed known-exploited   4 the rest, by level
// Ties: level, then confirmed before not confirmed, then devices reached.
// Item: { key, kind: 'finding'|'vuln', level, kev, sure, title, action, text (what to do), devs: Map(id -> short name), cves: Set, ...(prods, rows) }
// buildPlan(feed, model) returns the ranked array; the array's `.info` holds the info-level findings (not problems on their own).
export const WEB_KEV_RULE = 'web-template-kev';   // report_plan.WEB_KEV_RULE
export const KEV_CONFIRMED_RULE = 'vuln-kev-confirmed';   // report_plan.KEV_CONFIRMED_RULE
// NEXT 325b r1 (report_main.held_words): the known-exploited plan problems with no fix released yet, after the kev sentence
export function heldWords(n, k, h, numWord) {
  if (!h) return '';
  if (k) return ` ${numWord(h)} more, already used by attackers, ${h === 1 ? 'has' : 'have'} no fix released yet.`;
  const lead = h === n ? (n === 1 ? 'It is for a flaw' : `${n === 2 ? 'Both' : 'All'} are for flaws`) : `${numWord(h)} ${h === 1 ? 'is for a flaw' : 'are for flaws'}`;
  return ` ${lead} attackers already use; no fix is released yet.`;
}
export function buildPlan(feed, model) {
  const { levelOf, honesty, tierOf, LEVEL_RANK, fixFor, fixTarget, clientText, nameOf, FIX_LINE, fixLine } = model;
  const rankOf = (l) => LEVEL_RANK[l] ?? 0;
  const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;
    const s = feed.state, byKey = new Map(), info = new Map();
    // NEXT 354 S1: a device with a confirmed/likely kev row for a CVE is already in that CVE's vuln item (report_plan kev_rows)
    const kevRows = new Set(s.headline.filter((r) => r.kev && feed.device(r.device)).map((r) => `${r.device}\u0000${r.cve}`));
    for (const f of s.findings) {                                   // rule findings
      const key = `f:${f.rule || f.title}${typeof f.cve === 'string' ? `:${f.cve}` : ''}`, tgt = f.severity === 'info' ? info : byKey;
      const it = tgt.get(key) || { key, kind: 'finding', level: f.severity, sure: true, kev: /kev/i.test(f.rule || ''),
        cve: typeof f.cve === 'string' ? f.cve : null,                       // NEXT 366: the CVE this finding is about (web-template-kev)
        title: clientText(f.title), text: clientText(f.action), devs: new Map(), cves: new Set() };
      const skip = typeof f.cve === 'string' && f.rule === WEB_KEV_RULE;
      for (const d of f.devices || []) { if (skip && kevRows.has(`${d.id}\u0000${f.cve}`)) continue; const dv = feed.device(d.id); it.devs.set(d.id, dv ? nameOf(dv) : d.name || d.id); }
      // NEXT 366 (report_plan twin): keep the finding's CVE on the item so the per-CVE/device figure reads it
      if (typeof f.cve === 'string') it.cves.add(f.cve);
      if (it.devs.size || !skip) tgt.set(key, it);
    }
    for (const r of s.headline) {                                      // CVE matches grouped by the fix that clears them
      const v = feed.device(r.device); if (!v) continue;
      const p = v.ports.find((x) => x.port === r.port), prod = p ? model.productText(p) || `Service on port ${model.portText(p.port)}` : '';   // NEXT 397: never the scanner's port-guessed service name (report_plan twin)
      // NEXT 506: the key/group and fix text keep the raw product; the title shows product + version once
      // NEXT 397's rule for a plan title: no product reads by the port number, never the scanner's service guess
      const shown = p ? model.shortProduct({ product: p.product, version: p.version }) || `Service on port ${model.portText(p.port)}` : '';
      const text = fixFor(r, prod), key = `v:${fixTarget(r, prod)}`, l = levelOf(r.cvss);   // the fix line is one sentence; a fix groups by the product it applies to
      const it = byKey.get(key) || { key, kind: 'vuln', level: 'unknown', sure: false, kev: false, title: '', text, devs: new Map(), cves: new Set(), prods: new Set(), fulls: new Map(), rows: [] };
      if (rankOf(l) > rankOf(it.level)) it.level = l;
      // NEXT 506 r1 (review 4e50552f minor): prod is the full product text of this raw key; it is the
      // title fallback when another raw key shares the same short form (paired: fulls.get(short))
      it.kev ||= !!r.kev; if (honesty(r).confirmed) it.sureAt = rankOf(l) > rankOf(it.sureAt || 'unknown') ? l : (it.sureAt || l); it.devs.set(v.id, nameOf(v)); it.cves.add(r.cve); if (shown) { it.prods.add(shown); if (!it.fulls.has(shown)) it.fulls.set(shown, prod); } it.rows.push(r);
      byKey.set(key, it);
    }
    for (const it of byKey.values()) if (it.kind === 'vuln') it.sure = !!it.sureAt && rankOf(it.sureAt) >= rankOf(it.level);   // confirmed only when a confirmed row sits at the group's worst level (review 2)
    for (const it of byKey.values()) { it.kevNoScore = model.kevNoScore(it.rows, it.level); it.kevWord = model.kevWord(it.rows, it.level); }   // pen 30 Nov: "Known exploited, no score" (findings: no rows, never)
    for (const it of byKey.values()) it.zero = it.kind === 'vuln' && it.level === 'unknown' && model.allZero(it.rows);   // NEXT 248: every row at 0.0
    // a "banner only" finding is the same problem as the CVE matches already in the plan: drop it when every device it names is covered;
    // NEXT 379: a kept web check hit covers a device only when it names every banner-only KEV CVE there (report_plan banner_cves)
    const vulnDevs = new Set(); for (const it of byKey.values()) if (it.kind === 'vuln') it.devs.forEach((_, id) => vulnDevs.add(id));
    const webPre = `f:${WEB_KEV_RULE}:`, webCves = new Map();
    for (const it of byKey.values()) if (it.key.startsWith(webPre)) it.devs.forEach((_, id) => { if (!webCves.has(id)) webCves.set(id, new Set()); webCves.get(id).add(it.key.slice(webPre.length)); });
    for (const [id, cves] of webCves) {      // a banner row is always possible (catalog tierOf): the device's own v.possible holds it
      const b = new Set(((feed.device(id) || {}).possible || []).filter((r) => r && r.kev && r.confidence === 'banner').map((r) => r.cve));
      if (b.size && [...b].every((c) => cves.has(c))) vulnDevs.add(id);
    }
    for (const [k, it] of [...byKey]) if (it.kind === 'finding' && /banner/i.test(it.key) && it.devs.size && [...it.devs.keys()].every((id) => vulnDevs.has(id))) byKey.delete(k);
    // NEXT 641a r4: banner-only KEV is not confirmed-tier, webkev and vuln-kev-confirmed are
    for (const it of byKey.values()) if (it.kind === 'finding' && /banner/i.test(it.key)) { it.sure = false; it.confirmedKev = false; }
    else if (it.kind === 'finding' && it.kev) it.confirmedKev = true;  // web-template-kev and vuln-kev-confirmed
    const items = [...byKey.values()];
    // NEXT 641a r4: track confirmedKev for vulns (any confirmed-tier KEV row)
    for (const it of items) if (it.kind === 'vuln') it.confirmedKev = it.rows.some((r) => r.kev && honesty(r).confirmed);
    for (const it of items) if (it.kind === 'vuln') {
      const pr = [...it.prods], n = it.cves.size;
      if (it.text === FIX_LINE) it.text = fixLine(it.rows);   // item 4 #23: one CVE or many; NEXT 325: a no-fix row is never told to update
      it.nofix = it.rows.length > 0 && it.rows.every(model.isNoFix);   // NEXT 325b: no fix released for any of its rows (report_plan nofix)
      it.kevfix = it.confirmedKev && it.rows.some((r) => r.kev && honesty(r).confirmed && !model.isNoFix(r));     // NEXT 641a r4: only confirmed-tier KEV counts (report_plan kevfix)
      // NEXT 641a r5: possible = a likely-tier (the only non-confirmed tier a row item holds) KEV row a fix clears, and
      // only when the item has no confirmed-tier KEV row (one bucket per item; report_plan possibleKev)
      it.possibleKev = !!it.kev && !it.confirmedKev
        && it.rows.some((r) => r.kev && tierOf(r) !== 'confirmed' && r.status !== 'vulnerable, no fix released');
      it.title = `${pr.length ? pr.slice(0, 2).join(' and ') + (pr.length > 2 ? ` and ${pr.length - 2} more` : '') : 'Affected software'}: ${plural(n, 'known vulnerability', 'known vulnerabilities')}`;
    }
    // NEXT 506 r1 (review 4e50552f minor): two raw package strings can share one short title
    // ("OpenSSH 9.6p1" for 3ubuntu13.15 and 3ubuntu13.14). Items whose short form is another item's
    // fall back to their full product text, so the two lines never read identically.
    const shortCount = new Map();
    for (const it of items) if (it.kind === 'vuln') for (const s of it.prods) shortCount.set(s, (shortCount.get(s) || 0) + 1);
    for (const it of items) if (it.kind === 'vuln') {
      const pr = [...it.prods], n = it.cves.size;
      const titles = pr.map((s) => (shortCount.get(s) > 1 && it.fulls.get(s) ? it.fulls.get(s) : s));
      const head = titles.length ? titles.slice(0, 2).join(' and ') + (titles.length > 2 ? ` and ${titles.length - 2} more` : '') : 'Affected software';
      it.title = `${head}: ${plural(n, 'known vulnerability', 'known vulnerabilities')}`;
    }
    for (const it of items) if (it.kind !== 'vuln') {                  // NEXT 325b r1 MUST-1: the vuln-kev-confirmed finding's rows
      if (it.key === `f:${KEV_CONFIRMED_RULE}`) { const kr = s.headline.filter((r) => it.devs.has(r.device) && r.kev && honesty(r).confirmed); it.nofix = kr.length > 0 && kr.every(model.isNoFix); it.confirmedKev = kr.length > 0; }
      else if (it.kev && /banner/i.test(it.key)) {                    // NEXT 641a r5: the banner-only KEV finding is possible
        const kr = [...it.devs.keys()].flatMap((id) => ((feed.device(id) || {}).possible || []).filter((r) => r && r.kev && tierOf(r) === 'possible'));
        // ... unless every banner KEV row behind it says no fix is released yet: then it is in no bucket
        it.possibleKev = !kr.length || kr.some((r) => r.status !== 'vulnerable, no fix released');
      }
      // NEXT 641a r4: only confirmed-tier KEV (confirmedKev) counts as "attackers already use"
      it.kevfix = it.confirmedKev && !it.nofix;
    }
    const tier = (x) => (x.kev && x.sure ? 1 : x.sure && rankOf(x.level) >= 3 ? 2 : x.kev ? 3 : 4);
    items.sort((a, b) => tier(a) - tier(b) || rankOf(b.level) - rankOf(a.level) || b.sure - a.sure || b.devs.size - a.devs.size);

    for (const it of items) { it.action = it.text; it.devices = it.devs; }
    items.info = [...info.values()];
    items.kevFixes = items.filter((x) => x.kevfix).length;          // report_plan.kev_fixes
    // NEXT 641a r4: only confirmed-tier KEV (confirmedKev) counts in kevHeld, not possible (banner-only)
    items.kevHeld = items.filter((x) => x.confirmedKev && !x.kevfix).length;  // report_plan.kev_held
    items.kevPossible = items.filter((x) => x.possibleKev).length;          // report_plan.kev_possible (NEXT 641a r5)
    // NEXT 366 (report_plan.kev_pairs): known-exploited CVEs once per device, not the fix lines. Every KEV row the plan
    // holds is one (CVE, device); a KEV finding that names one CVE adds its devices; banner-only KEV rows still count
    // when their banner item was dropped above (the CVE is still on the device: the possible list and Appendix H).
    const pairs = new Set();
    for (const it of items) {
      // one KEV row = one (CVE, device); a row with no CVE id is still that row's flaw on its device
      for (const r of it.rows || []) if (r.kev) pairs.add(`${r.device}\u0000${r.cve || `row:${it.key}`}`);
    }
    // feed.devices() is the console's device list (feed.js); a harness may give only feed.device
    const devList = typeof feed.devices === 'function' ? feed.devices() : [];
    for (const v of devList) {
      if (!v) continue;
      for (const r of v.possible || []) {
        if (!r || !r.kev || r.confidence !== 'banner' || !r.cve) continue;
        // the vuln-kev-banner rule's own gate (rules.py _vuln_row_ok): a set-apart status other than banner-only fires nothing
        if (r.status === 'fixed by distro backport') continue;
        if (POSSIBLE_STATUSES.includes(r.status) && r.status !== 'possible, version banner only') continue;
        pairs.add(`${v.id}\u0000${r.cve}`);
      }
    }
    // a finding that names no CVE (vuln-kev-confirmed / vuln-kev-banner: raised over the very rows above) adds nothing
    // where a row already counts its flaw; any other KEV finding is its own flaw once per device
    const covered = new Set([...pairs].map((p) => p.split('\u0000')[0]));
    const rowRules = new Set([`f:${KEV_CONFIRMED_RULE}`, 'f:vuln-kev-banner']);
    for (const it of items) {
      if (!(it.kev && it.kind === 'finding')) continue;
      for (const id of it.devs.keys()) {
        if (it.cves.size) pairs.add(`${id}\u0000${[...it.cves][0]}`);
        else if (!rowRules.has(it.key) || !covered.has(id)) pairs.add(`${id}\u0000finding:${it.key}`);
      }
    }
    items.kevPairs = pairs.size;                                  // report_plan.kev_pairs
    return items;
}
