// Patching page (build-out, 24 Nov): a "Soon" feature. Fix list and counts come from feed.state.headline (confirmed and likely rows); nothing is applied.
export function mount(host, feed, ctx) {
  const { esc, svgIcon, head, fmt, sevMark, kevTag, soonBanner } = ctx.ui;
  const { levelOf, LEVEL_RANK, LEVEL_LABEL, fixTarget } = ctx.model;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./patching.css', import.meta.url).href; document.head.appendChild(link);
  const picked = new Set(); let touched = false, seeded = false;
  const productOf = (v, row) => { const p = v && v.ports.find((x) => x.port === row.port); return p ? ctx.model.productText(p) || p.service : ''; };
  function groups() {
    const g = new Map();
    for (const r of feed.state.headline) {
      const v = feed.device(r.device), key = fixTarget(r, v ? productOf(v, r) : '');
      const x = g.get(key) || { fix: key, devs: new Set(), cves: new Set(), clears: new Set(), worst: 'unknown', kev: false, sure: false, rows: [] };
      x.devs.add(r.device); x.cves.add(r.cve); if (!ctx.model.isNoFix(r)) x.clears.add(r.cve); /* NEXT 325: a no-fix CVE is not one a fix clears */ const l = levelOf(r.cvss); if (LEVEL_RANK[l] > LEVEL_RANK[x.worst]) x.worst = l; x.kev ||= r.kev; x.rows.push(r); if (ctx.model.honesty(r).confirmed && LEVEL_RANK[l] >= LEVEL_RANK[x.sureWorst || 'unknown']) { x.sure = true; x.sureWorst = l; } g.set(key, x);
    }
    for (const x of g.values()) x.sure = !!x.sureWorst && LEVEL_RANK[x.sureWorst] >= LEVEL_RANK[x.worst];   // confirmed at the worst level only (review 2)
    // NEXT 325b: a group whose CVEs all have no fix released yet is no fix to pick: left out, and counted in `held`
    const all = [...g.values()], out = all.filter((x) => x.clears.size).sort((a, b) => LEVEL_RANK[b.worst] - LEVEL_RANK[a.worst] || b.kev - a.kev || b.devs.size - a.devs.size);
    out.held = all.length - out.length;
    return out;
  }
  function render() {
    const rows = groups();
    if (!seeded && rows.length) { rows.slice(0, 3).forEach((g) => picked.add(g.fix)); seeded = true; }
    const sel = rows.filter((g) => picked.has(g.fix));
    const selDevs = new Set(sel.flatMap((g) => [...g.devs])), selCves = new Set(sel.flatMap((g) => [...g.clears]));
    const allDevs = new Set(rows.flatMap((g) => [...g.devs])), allCves = new Set(rows.flatMap((g) => [...g.clears]));
    const by = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, byNc = { ...by }; rows.forEach((g) => { by[g.worst]++; if (!g.sure) byNc[g.worst]++; });
    const kevFix = rows.filter((g) => g.rows.some((r) => r.kev && !ctx.model.isNoFix(r))).length;   // NEXT 325b r1: a kev row a fix clears
    const steps = [['Pick fixes', 'From this scan, grouped by the upgrade that fixes them.', 'list'], ['Review the change', 'What changes, whether a restart is needed, how to roll back.', 'reports'], ['Get approval', 'Your security lead approves each change.', 'lock'], ['Schedule', 'Inside a maintenance window you set. Every result is logged.', 'clock']];
    const needs = [['Our device agent, or an admin login with write access', 'Not connected', 'Without it nothing can be changed on a device. The scanner only looks from the network.'], ['Your approval for each change', 'Needed every time', 'Nothing is applied without it.'], ['A rollback plan per change', 'Not set', 'Each fix says how to undo it before you approve.'], ['A maintenance window', 'Not set', 'Changes run only inside the window you choose.']];
    host.innerHTML = `<div class="page pg-patching">${head('Patching', 'Apply fixes to devices, with your approval for every change and a way back.')}
      ${soonBanner('patch', 'Not set up yet: planned for a later release', 'Patching needs our device agent or an admin login with write access, your approval for each change, and a rollback plan. Today this page lists the fixes this scan found and applies nothing; each fix says what to do by hand.')}
      <ol class="pt-flow" aria-label="How a patch goes through">${steps.map(([h, p, ic], i) => `<li class="pt-step ${i === 0 ? 'now' : ''}"><span class="k">Step ${i + 1}</span><span class="pt-ic">${svgIcon(ic === 'list' ? 'fix' : ic)}</span><h3>${h}</h3><p>${p}</p></li>`).join('')}</ol>
      <div class="pt-grid">
        <section class="panel pt-main"><div class="panel-h"><h2>Fixes from this scan (${fmt(rows.length)})</h2><div class="row"><button class="btn small soon" data-soon="Shows what will change on each device before anything runs. Needs the device agent.">Review changes</button><button class="btn small primary" data-soon="Sends the selected fixes to your security lead for approval. Needs the device agent and an approver.">Send for approval</button></div></div>
          <div class="pt-sum"><div class="pt-bar" aria-hidden="true">${['critical', 'high', 'medium', 'low', 'unknown'].filter((k) => by[k]).map((k) => `${by[k] - byNc[k] ? `<i class="${k}" style="flex:${by[k] - byNc[k]}"></i>` : ''}${byNc[k] ? `<i class="${k} nc" style="flex:${byNc[k]}"></i>` : ''}`).join('')}</div>
            <div class="pt-legend">${['critical', 'high', 'medium', 'low', 'unknown'].filter((k) => by[k]).map((k) => `<span>${sevMark(k)} <b>${by[k]}</b>${byNc[k] ? ` <span class="muted">(${byNc[k]} not confirmed)</span>` : ''}</span>`).join('')}<span class="muted">fixes by worst level; hatched = not confirmed</span></div>
            <div class="pt-nums"><span><b>${fmt(allDevs.size)}</b> ${ctx.model.pl(allDevs.size, 'device', 'devices')}</span><span><b>${fmt(allCves.size)}</b> ${ctx.model.pl(allCves.size, 'CVE', 'CVEs')} it clears</span>${kevFix ? `<span><b>${fmt(kevFix)}</b> ${ctx.model.pl(kevFix, 'fix', 'fixes')} for known-exploited CVEs</span>` : ''}</div></div>
          <div class="table-wrap pt-tw"><table class="t"><thead><tr><th></th><th>Fix</th><th>Worst</th><th class="num pt-devcol">Devices</th><th class="num pt-cvecol">CVEs it clears</th><th></th></tr></thead><tbody>
          ${rows.map((g, i) => `<tr class="${g.sure ? '' : 'nc'}"><td class="pt-cb"><label class="pt-lab"><input type="checkbox" data-fix="${i}" aria-label="Select: ${esc(g.fix)}" ${picked.has(g.fix) ? 'checked' : ''}></label></td><td class="name">${esc(g.fix)} ${g.kev ? kevTag(ctx.model.kevWord(g.rows, g.worst)) : ''}<div class="muted small">${esc(ctx.model.fixLine(g.rows))}</div></td><td>${g.sure ? sevMark(g.worst) : `<span class="pt-ncm">${sevMark(g.worst, LEVEL_LABEL[g.worst] + ', not confirmed')}</span>`}</td><td class="num pt-devcol">${g.devs.size}</td><td class="num pt-cvecol">${g.clears.size}</td><td><button class="btn small soon" data-soon="Applies this fix after approval. Needs the device agent.">Patch</button></td></tr>`).join('') || `<tr><td colspan="6" class="steel">${rows.held ? 'Nothing to patch: no fix is released yet for any match found.' : 'Nothing to patch yet: fixes appear when known vulnerabilities are matched.'}</td></tr>`}
          </tbody></table></div>${rows.held ? `<p class="muted small pt-held">Not listed: ${rows.held} ${ctx.model.pl(rows.held, 'product', 'products')} with no fix released yet; Fix first says what to do until one is out.</p>` : ''}
          <div class="pt-foot"><span><b>${sel.length}</b> of ${rows.length} selected · ${fmt(selDevs.size)} ${ctx.model.pl(selDevs.size, 'device', 'devices')} · ${fmt(selCves.size)} ${ctx.model.pl(selCves.size, 'CVE', 'CVEs')}</span></div></section>
        <aside class="pt-side">
          <section class="panel"><div class="panel-h"><h2>What patching needs</h2></div><div class="panel-b"><ul class="pt-needs">${needs.map(([h, s, p]) => `<li><span class="pt-x">${svgIcon('clock')}</span><div><b>${h}</b><p>${p}</p></div><span class="chip">${s}</span></li>`).join('')}</ul>
            <button class="btn small soon" data-soon="Installing our device agent is how fixes get applied. It is not available yet.">Install the device agent</button></div></section>
          <section class="panel"><div class="panel-h"><h2>Patch history</h2></div><div class="panel-b"><p class="steel pt-empty">No patches applied yet. Applied, failed and rolled-back changes will be listed here, per device.</p></div></section></aside>
      </div></div>`;
  }
  const onChange = (e) => { const c = e.target.closest('[data-fix]'); if (!c) return; touched = true; const g = groups()[Number(c.dataset.fix)]; if (!g) return; c.checked ? picked.add(g.fix) : picked.delete(g.fix); render(); host.querySelector(`[data-fix="${c.dataset.fix}"]`)?.focus(); };
  host.addEventListener('change', onChange);
  let last = '', timer = 0;
  const sig = () => feed.state.headline.length + '|' + feed.devices().length;
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'vuln', 'device'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  last = sig(); render();
  return { destroy() { offs.forEach((o) => o()); clearTimeout(timer); host.removeEventListener('change', onChange); link.remove(); } };
}
