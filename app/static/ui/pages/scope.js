// pages/scope.js: Scope & fragile devices (b3 card 37: 37-scope.png, -live, -empty; carbon; READ ONLY; T11c 27 Nov). What this
// site may scan (allow), what it never touches (deny wins), and the devices it finds but never probes (fragile). Data: the feed's
// meta.scope ({allow, deny, fragile} as ranges, this run's auto-fragile hosts already merged in as /32s: the page never splits the
// site's list from the scanner's), each device's fragile flag and role, and the ports stage's state (the engine judges a host after
// port listing). There is no add, remove or edit control anywhere; the lists live in the site's scope files. The "Judged to be /
// What the scanner saw / Marked by" columns and the fail-closed state need a feed change (the signature is not in the feed yet), so
// they are left out until the feed carries them. A Platform tab: team only; the LAN view never shows it (frame.js routes it away,
// and this page draws nothing there either).
export function mount(host, feed, ctx) {
  const { esc, fmt, fmtTime, nameOf, roleLabel } = ctx.ui;
  if (ctx.lan) { host.innerHTML = ''; return { destroy() {} }; }
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./scope.css', import.meta.url).href; document.head.appendChild(link);
  let showAll = false, last = '';
  const toInt = (ip) => String(ip).split('.').reduce((a, b) => a * 256 + Number(b), 0);
  const toIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
  const range = (cidr) => { const [base, bits] = String(cidr).split('/'); const n = Number(bits ?? 32), size = 2 ** (32 - n), lo = toInt(base) - (toInt(base) % size); return { lo, hi: lo + size - 1, size, cidr: String(cidr) }; };
  const inAny = (ip, rs) => { const v = toInt(ip); return rs.some((r) => v >= r.lo && v <= r.hi); };
  const PROBES = [['Discovery', true], ['Port listing', true], ['Versions', false], ['SMB', false], ['Web', false], ['TLS', false], ['SSH', false]];   // report.py NOT_PROBED
  const MAX_GRIDS = 4;
  // sweep 2 #25: config/rules.yml's fragile signature ids (a family, or its prefix) in plain words. Each rule is a guess from a maker,
  // a port or a ping reply, so every word is hedged (review 322dc82b SHOULD 2); the first match wins, so a longer id goes first
  const SIG_WORDS = [['printer', 'Looks like a printer'], ['camera', 'Looks like a camera or recorder'], ['ot-ics', 'May be industrial control equipment'],
    ['ot-maker', 'May be industrial control equipment'],
    ['medical', 'May be medical equipment'], ['hypervisor', 'Looks like a virtual machine host'], ['bmc', 'May be a server management card'],
    ['power', 'May be a UPS or power unit'], ['voip', 'Looks like a desk phone'], ['network-bgp', 'Looks like a router'], ['network', 'Looks like network equipment'],
    ['embedded-ttl', 'Answers ping like a router or small device'], ['embedded', 'Looks like a small embedded device']];
  // oui.py's two answers that name no maker (review 322dc82b MUST 1)
  const NO_MAKER = ['Unknown vendor', 'Private MAC (randomized)'];

  function render() {
    const s = feed.state, live = s.phase.live;
    const known = feed.meta.scope_known === true;                 // review T11c MUST 1: an unreadable scope (null from feedview) is not an empty one
    const sc = known ? (feed.meta.scope || {}) : {};
    const ipv4 = (c) => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(String(c));
    const odd = [...(sc.allow || []), ...(sc.deny || []), ...(sc.fragile || [])].filter((c) => !ipv4(c));   // SHOULD 5: never drawn wrong
    const allow = (sc.allow || []).map(range), deny = (sc.deny || []).map(range), fragR = (sc.fragile || []).map(range);
    const devs = feed.devices().filter((v) => v.service !== 'external');
    const byIp = new Map(devs.map((v) => [v.ip, v]));
    const frag = devs.filter((v) => v.fragile);
    const ports = (s.stages || []).find((x) => x.name === 'ports');
    const judged = !live || (ports && ['done', 'partial', 'skipped'].includes(ports.state));      // the engine judges after the ports stage
    const empty = !allow.length;
    const disc = (s.stages || []).find((x) => x.name === 'discover');
    const swept = disc ? disc.state === 'done' : !live && ['done', 'partial', 'imported'].includes(s.run?.state);   // MUST 2: "No device answered" only once discovery is done
    const noneWord = swept ? 'No device answered' : 'Not seen yet';
    const devWord = judged ? 'Device found, probed' : 'Device found';                                            // SHOULD 3
    const NA = 'Scope not available: this console could not read the site\'s scope.';
    const nc = 'not judged yet';
    const runDay = feed.meta.run?.started ? fmtTime(feed.meta.run.started).split(',').slice(0, 1).join('') : '';

    const stat = (big, small, cls = '') => `<div class="scp-stat ${cls}"><b>${big}</b><span>${small}</span></div>`;
    const strip = `<div class="scp-strip">
      ${stat(empty ? '—' : `<span class="mono">${esc((sc.allow || []).join(' · '))}</span>`, known ? 'may be scanned (allow)' : 'may be scanned (allow): not available')}
      ${stat(known ? fmt(deny.length) : '—', 'never touched, even inside allow')}
      ${stat(known && judged ? fmt(frag.length) : '—', !known ? 'fragile: not available' : judged ? 'fragile: found, never probed' : `fragile: ${nc}`, 'frag')}
      ${stat(judged && runDay ? esc(runDay) : '—', judged ? 'run date: the scanner judges after the ports stage' : 'judged after the ports stage ends')}
      <div class="scp-stat scp-ro"><div class="scp-ro-h"><b>Read only</b><span class="scp-chip">no edit control</span></div><span>The lists live in the site's scope files. The scanner adds the devices it judges fragile on each run.</span></div></div>`;

    // the address space: one square per address, one grid per /24 of the allow ranges (at most MAX_GRIDS, then a line)
    const blocks = [];
    for (const r of allow) for (let b = r.lo - (r.lo % 256); b <= r.hi && blocks.length < MAX_GRIDS + 1; b += 256) if (!blocks.includes(b)) blocks.push(b);
    const more = blocks.length > MAX_GRIDS;
    const me = feed.meta.run?.scanner_ip || '';
    const grid = (b) => { let cells = ''; const rowIdx = [];
      for (let r = 0; r < 16; r++) { const ips = Array.from({ length: 16 }, (_, c) => toIp(b + r * 16 + c)); if (!ips.some((ip) => inAny(ip, allow))) continue; rowIdx.push(r);
        for (const ip of ips) { const allowed = inAny(ip, allow), v = byIp.get(ip);
          const k = !allowed ? 'out' : ip === me ? 'me' : inAny(ip, deny) ? 'deny' : v && v.fragile ? 'frag' : (judged && inAny(ip, fragR) && v) ? 'frag' : v ? 'dev' : 'none';
          cells += `<i class="c-${k}${k === 'me' && inAny(ip, deny) ? ' c-me-deny' : ''}" title="${esc(ip)}${k === 'deny' ? ': never touched' : k === 'me' ? `: this scanner${inAny(ip, deny) ? ', never touched' : ''}` : k === 'frag' ? ': fragile, never probed' : k === 'dev' ? `: ${devWord.toLowerCase()}` : k === 'out' ? ': outside the allowed range' : `: ${noneWord.toLowerCase()}`}"></i>`; } }
      const rows = rowIdx.map((r) => `<span>.${r * 16}</span>`).join('');
      return `<div class="scp-gridwrap"><p class="scp-gridh"><span class="mono">${esc(toIp(b))}/24</span></p><div class="scp-grid"><div class="scp-rowl" aria-hidden="true" style="--rows:${rowIdx.length}">${rows}</div><div class="scp-cells" role="img" aria-label="${esc(`${toIp(b)}/24: one square per address`)}">${cells}</div></div></div>`; };
    const denyWins = deny.filter((d) => allow.some((a) => d.lo <= a.hi && d.hi >= a.lo)).map((d) => `<p class="scp-wins"><b>Deny wins:</b> ${esc(d.size === 1 ? toIp(d.lo) : d.cidr)} ${allow.some((a) => d.lo >= a.lo && d.hi <= a.hi) ? 'is inside' : 'overlaps'} the allowed range and is never touched.</p>`).join('');   // SHOULD 4
    const chips = (list, n = 2) => list.length ? `${list.slice(0, n).map((c) => `<span class="scp-code mono">${esc(c)}</span>`).join('')}${list.length > n ? `<span class="quiet">+${fmt(list.length - n)} more</span>` : ''}` : '<span class="quiet">none</span>';
    const left = `<section class="scp-card scp-space"><div class="scp-card-h"><h2>The address space</h2>${empty ? '' : `<span class="scp-chip">${esc((sc.allow || []).join(' · '))}</span>`}</div>
      ${!known ? `<div class="scp-none">${NA}</div>` : odd.length ? `<div class="scp-none">The address space is not drawn: ${esc(odd.join(', '))} ${odd.length === 1 ? 'is' : 'are'} not an IPv4 address or range.</div>` : empty ? '<div class="scp-none">No range yet: the address space is drawn once this site has a range to scan.</div>' : blocks.slice(0, MAX_GRIDS).map(grid).join('') + (more ? '<p class="quiet small">The scope is larger than four /24 blocks: the first four are drawn.</p>' : '')}
      ${known && !odd.length && !empty ? `<div class="scp-key"><span><i class="c-dev"></i>${devWord}</span><span><i class="c-frag"></i>Fragile: found, never probed</span><span><i class="c-deny"></i>Never touched</span><span><i class="c-none"></i>${noneWord}</span>${me ? '<span><i class="c-me"></i>This scanner</span>' : ''}</div>` : ''}
      ${known ? `<h3>The scope this run used</h3>
      <dl class="scp-dl"><dt>Allow</dt><dd>${chips(sc.allow || [])}</dd><dt>Deny</dt><dd>${chips(sc.deny || [])}</dd><dt>Fragile</dt><dd>${judged ? chips(sc.fragile || []) : `<span class="quiet">the site's list only, until the ports stage ends</span> ${chips(sc.fragile || [])}`}</dd></dl>
      ${denyWins}` : ''}</section>`;

    const list = showAll ? frag : frag.slice(0, 7);
    // UI polish #8 (28 Nov): why the scanner judged it fragile, in the engine's own words (run.json auto_fragile[ip].why, via the
    // feed's scope.fragile_why). Only the analyst feed carries the map: without it (the LAN view, an older console) the column is
    // not drawn, so a device the scanner judged is never said to be on the site's list. With it, a fragile device with no reason
    // there was not judged by this run: it is fragile by the site's list
    const whys = sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why) ? sc.fragile_why : null;
    const whyOf = (v) => { const ip = [v.ip, ...(v.record?.ips || [])].find((i) => typeof whys[i] === 'string'); return ip ? whys[ip] : null; };
    // sweep 2 #25 (28 Nov): the engine's reason ran nine lines at 390 wide; the cell says it in plain words from the signature it
    // matched (config/rules.yml fragile ids; a site's own: "Judged fragile by the scanner"), the full reason one tap away
    const sigs = sc.fragile_sig && typeof sc.fragile_sig === 'object' ? sc.fragile_sig : {};
    const plainOf = (v) => { const ip = [v.ip, ...(v.record?.ips || [])].find((i) => typeof whys[i] === 'string'); const g = ip ? sigs[ip] : null;
      return (typeof g === 'string' && SIG_WORDS.find(([pre]) => g === pre || g.startsWith(`${pre}-`))?.[1]) || 'Judged fragile by the scanner'; };
    const whyCell = (v) => (whys ? `<td>${whyOf(v) ? `<details class="scp-why"><summary>${esc(plainOf(v))}</summary><span class="small steel">${esc(whyOf(v))}</span></details>` : '<span class="steel">On the site\'s fragile list</span>'}</td>` : '');
    // sweep 2 #25: a device no rule could name but whose network card maker is known says the maker, not "Not identified yet"
    const kindOf = (v) => ((!v.role || v.role === 'unknown') && !v.role_likely && v.vendor && !NO_MAKER.includes(v.vendor) ? `Network card by ${v.vendor}` : (!v.role_likely && v.unknown_why) ? `${roleLabel(v)} — ${v.unknown_why}` : roleLabel(v));   // NEXT 270: a likely role says itself
    const table = !known ? `<div class="scp-none">${NA}</div>` : !judged
      ? `<div class="scp-none">Not judged yet: the scanner judges a host after the ports stage. Until then every device gets discovery and port listing only.</div>`
      : !frag.length ? `<div class="scp-none">No fragile devices${live ? ' so far' : ' in this scan'}.</div>`
        : `<table class="t scp-t"><thead><tr><th>Device</th><th>Kind</th>${whys ? '<th>Why fragile</th>' : ''}<th>Probes</th></tr></thead><tbody>${list.map((v) => `<tr class="click" data-dev="${esc(v.id)}" tabindex="0"><td><b>${esc(nameOf(v))}</b>${nameOf(v) !== v.ip ? ` <span class="mono steel">${esc(v.ip)}</span>` : ''}</td><td>${esc(kindOf(v))}</td>${whyCell(v)}<td><span class="scp-ports">Ports only</span></td></tr>`).join('')}</tbody></table>`;
    const right = `<section class="scp-card scp-frag"><div class="scp-card-h"><h2>Fragile devices</h2><span class="scp-chip frag">${!known ? 'not available' : judged ? `${fmt(frag.length)} found` : nc}</span></div>${table}
      <div class="scp-foot">${known && judged && frag.length > 7 ? `<button class="btn small" id="scp-all">${showAll ? 'Show fewer' : `Show all ${fmt(frag.length)}`}</button>` : ''}${known && judged && frag.length ? '<span class="steel">Select a device to open it.</span>' : ''}<span class="quiet scp-later">Adding a device to this list will come in Settings (planned)</span></div></section>
      <div class="scp-pair"><section class="scp-card"><div class="scp-card-h"><h2>What a fragile device gets</h2></div><div class="scp-probes">${PROBES.map(([p, ok]) => `<span class="scp-probe ${ok ? 'ok' : 'no'}">${ok ? '✓' : '✗'} ${p}</span>`).join('')}</div>
          <p>Deny wins over allow, and a fragile device gets no version, web or TLS probe.</p><p class="quiet">On its device page: "Found, but not probed on purpose: this kind of device can fail when it is scanned."</p></section>
        <section class="scp-card"><div class="scp-card-h"><h2>How the scanner judges</h2><span class="scp-chip">after the ports stage</span></div>
          <p>The scanner judges a host after port listing, from its open ports, its ping reply and, on the local network, its network card's maker. So discovery and port listing reached every live host first.</p>
          <p><b>This doesn't protect a device that can't take a port scan: put it on the site's fragile list first.</b></p>
          <p class="quiet small">Not detected yet: devices seen only over UDP (BACnet, IPMI), Nutanix hosts (Prism, 9440), and switches and firewalls with Dell, HPE or Intel network cards that do not answer ping.</p>
          <p class="quiet small">A device with Hyper-V's connection port (2179) open is identified as Windows: as a Windows computer when 135 is open too, else labelled a likely Windows Hyper-V host. That is only a type read from the ports, not protection: the host is probed like Windows unless its address is on the site's fragile list.</p></section></div>`;

    const html = `<div class="page pg-scope"><div class="scp-head"><h1>Scope &amp; fragile devices</h1><p>What this site may scan, what it never touches, and the devices it finds but never probes.</p></div>
      ${strip}<div class="scp-cols"><div><p class="scp-label">What this site may scan</p>${left}</div><div><p class="scp-label">Devices we never probe</p>${right}</div></div></div>`;
    if (html === last) return; last = html;
    // review 322dc82b SHOULD 3: a re-render keeps a reason the reader opened open
    const open = [...host.querySelectorAll('.scp-why[open]')].map((d) => d.closest('tr[data-dev]')?.dataset.dev).filter(Boolean);
    host.innerHTML = html;
    for (const tr of host.querySelectorAll('tr[data-dev]')) if (open.includes(tr.dataset.dev)) tr.querySelector('.scp-why')?.setAttribute('open', '');
  }
  // #25: a tap on the reason opens it, not the drawer: the frame's document handler opens a [data-dev] row's drawer (and its
  // preventDefault would keep the <details> shut), so the click stops here
  const onClick = (e) => { if (e.target.closest('#scp-all')) { showAll = !showAll; render(); return; } if (e.target.closest('.scp-why')) { e.stopPropagation(); return; } const tr = e.target.closest('tr[data-dev]'); if (tr) ctx.openDevice(tr.dataset.dev); };
  const onKey = (e) => { if (e.target.closest('.scp-why')) return; const tr = e.target.closest('tr[data-dev]'); if (tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); ctx.openDevice(tr.dataset.dev); } };
  host.addEventListener('click', onClick); host.addEventListener('keydown', onKey);
  let dirty = false;
  const offs = ['device', 'update', 'reset', 'done'].map((ev) => feed.on(ev, () => { dirty = true; }));
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 400);
  render();
  return { destroy() { clearInterval(timer); offs.forEach((o) => o && o()); host.removeEventListener('click', onClick); host.removeEventListener('keydown', onKey); link.remove(); } };
}
