import { heldEnd, words, readSlot } from './unconfirmed.js';
// Services page: what runs on the network (design round 5, 06-services, -running, -empty, -states; carbon; pen 27 Nov: option A;
// T11b 27 Nov). Rows of product + version grouped here from the feed's device ports (no feed change); each row's open problems are
// the confirmed and likely matches the feed ties to that device and port (pen Q4/Q10: grouped by device + port; a match whose port
// is not open on its device, and every finding (findings carry no port), counts on its device as "on the device, no port", never
// dropped). Out of support, encryption (TLS) and file sharing (SMB) come from findings only, in the findings' words; a check that
// did not run reads "not checked", never 0. Fragile devices are one line, never rows. Known exploited only where the feed marks a
// match. The product catalogue is gone (the nav's status tags replace it). Every figure goes through the feed or model.totals().
export function mount(host, feed, ctx) {
  const { esc, fmt, sevMark, kevTag } = ctx.ui;
  const { model } = ctx;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./services.css', import.meta.url).href; document.head.appendChild(link);
  let q = '';
  // the port scan's service names, in plain words; anything else is shown as the scan named it
  const WHAT = { ssh: 'Remote sign-in (SSH)', http: 'Web server', https: 'Web server', 'http-proxy': 'Web proxy', 'ssl/http': 'Web server', 'microsoft-ds': 'File sharing (SMB)',
    'netbios-ssn': 'File sharing (NetBIOS)', 'ms-wbt-server': 'Remote desktop', telnet: 'Telnet', snmp: 'Device management', vnc: 'Remote screen', smtp: 'Mail', imap: 'Mail', pop3: 'Mail',
    domain: 'Name service (DNS)', ftp: 'File transfer', postgresql: 'Database', mysql: 'Database', 'ms-sql-s': 'Database', oracle: 'Database', ldap: 'Directory', kerberos: 'Sign-in (Kerberos)', 'kerberos-sec': 'Sign-in (Kerberos)', ajp13: 'Web server connector (AJP)',
    msrpc: 'Windows RPC', rtsp: 'Video stream', ipp: 'Printing', printer: 'Printing', 'jetdirect': 'Printing', modbus: 'Industrial control (Modbus)' };
  const RANK = model.LEVEL_RANK;
  const worstOf = (levels) => levels.reduce((w, l) => (RANK[l] > RANK[w] ? l : w), 'none');
  const SUPPORT = /no more security updates|end of life|end-of-life|out of support|no longer supported|unsupported/i;

  // P2b (UI-TABS-26N, AE0's network half): AI and MCP services the scan saw. Only what the engine recorded: an open port from the
  // AI1 list (scanengine/stages/web.py WEB_PORTS: a port number is a hint, not proof, so it is said so) and the web check's
  // findings that name such a service. Ports not checked: "not checked", never "none".
  const AI_PORTS = { 11434: 'Ollama', 7860: 'Gradio or Langflow', 8188: 'ComfyUI', 6274: 'MCP Inspector', 6333: 'Qdrant' };
  const AI_WORDS = /\b(mcp|ollama|gradio|langflow|comfyui|qdrant|litellm|vllm|llama\.cpp|tgi|tei|huggingface|openai|anythingllm|fooocus)\b/i;
  function aiHTML() {
    const ran = ctx.model.portsChecked(feed.state), { nameOf } = ctx.ui;
    const webRan = ['checked', 'partly checked'].includes(feed.state.coverage?.web?.word);   // the web check's own tests ran in this scan
    const hits = [];
    for (const v of feed.devices()) for (const pt of v.ports) if (AI_PORTS[pt.port]) hits.push({ v, pt });
    const finds = feed.state.findings.filter((f) => AI_WORDS.test(String(f.title || '')));
    const rows = hits.map(({ v, pt }) => `<li><button class="linkish" data-dev="${esc(v.id)}"><b>${esc(nameOf(v))}</b></button> <span class="muted">port ${fmt(pt.port)}, the port ${esc(AI_PORTS[pt.port])} uses${pt.product ? ` · answers as ${esc(pt.product)}` : ''}</span></li>`)
      .concat(finds.map((f) => `<li><b>${esc(f.title)}</b> <span class="muted">a finding of the web check · ${fmt((f.devices || []).length)} ${ctx.model.pl((f.devices || []).length, 'device', 'devices')}</span></li>`));
    const body = !ran ? '<p class="steel">Not checked in this scan: the open ports were not checked.</p>'
      : rows.length ? `<ul class="sv-ai">${rows.join('')}</ul>`
        : webRan ? '<p class="steel">None found: no device answered on the ports these services use, and no finding named one.</p>'
          : '<p class="steel">None found on the ports these services use. The web check did not run in this scan, so its tests for them were not made.</p>';
    return `<section class="sv-card sv-ai-panel"><div class="sv-card-h"><h2>AI and MCP services</h2><span class="chip">${!ran ? 'Not checked' : rows.length ? `${fmt(rows.length)} seen` : 'None found'}</span></div>${body}
      <p class="muted">What is checked: the ports Ollama, Gradio, Langflow, ComfyUI, MCP Inspector and Qdrant use${webRan ? ', and the web check\'s tests for MCP servers and AI services that answer without sign-in' : ''}.</p></section>`;
  }

  // the rows: product + version, grouped from every non-fragile device's open ports; ports with no product are one row
  function rowsOf() {
    const s = feed.state, byKey = new Map(), devs = feed.devices().filter((v) => !v.fragile);
    const add = (key, init, v, pt) => { const r = byKey.get(key) || { ...init, ports: new Set(), devices: new Set(), what: new Set(), ext: false, hits: [] }; byKey.set(key, r);
      r.ports.add(pt.port); r.devices.add(v.id); if (pt.service) r.what.add(WHAT[pt.service] || pt.service); if (v.service === 'external') r.ext = true;
      for (const m of v.vulns) if (m.port === pt.port) r.hits.push(m); };       // a match counts on the row of its own device + port
    const loose = { key: 'nodev', loose: true, ports: new Set(), devices: new Set(), what: new Set(), ext: false, hits: [], finds: 0, levels: [] };
    for (const v of devs) {
      const open = new Set(v.ports.map((p) => p.port));
      for (const pt of v.ports) pt.product ? add(`p:${pt.product}|${pt.version || ''}`, { product: pt.product, version: pt.version || '' }, v, pt) : add('none', { none: true }, v, pt);
      const off = v.vulns.filter((m) => !open.has(m.port)), fs = v.findings.filter((f) => f.severity !== 'info');
      if (off.length || fs.length) { loose.devices.add(v.id); loose.hits.push(...off); loose.finds += fs.length; loose.levels.push(...fs.map((f) => f.severity)); }
    }
    const list = [...byKey.values()].map((r) => ({ ...r, worst: worstOf(r.hits.map((m) => model.levelOf(m.cvss))), kev: r.hits.some((m) => m.kev) }));
    if (loose.devices.size) list.push({ ...loose, worst: worstOf(loose.hits.map((m) => model.levelOf(m.cvss)).concat(loose.levels)), kev: loose.hits.some((m) => m.kev) });
    // worst first, then the most devices; the not-identified row and the device row go last
    return list.sort((a, b) => (!!a.none - !!b.none) || (!!a.loose - !!b.loose) || (RANK[b.worst] - RANK[a.worst]) || (b.devices.size - a.devices.size));
  }

  function render() {
    const s = feed.state, live = s.phase.live, t = model.totals(s), rs = s.run?.state;
    const portsRan = model.portsChecked(s), matched = model.matchingRan(s);
    const svcWord = s.coverage?.services?.word;
    const stoppedFirst = !live && ['stopped', 'interrupted', 'failed'].includes(rs) && !['checked', 'partly checked'].includes(svcWord);
    const sw = words(ctx), first = sw ? sw.first : 'the scan stopped first';   // SAFETY T08b: never "stopped" while a Stop is out (r7: nor before the first slot read)
    const frag = feed.devices().filter((v) => v.fragile).length;
    const all = portsRan ? rowsOf() : [];
    const named = all.filter((r) => r.product);
    const withPorts = feed.devices().filter((v) => !v.fragile && v.open_ports).length;
    const needle = q.trim().toLowerCase();
    const shown = all.filter((r) => !needle || `${r.product || ''} ${r.version || ''} ${[...r.what].join(' ')} ${[...r.ports].join(' ')} port:${[...r.ports].join(' port:')}`.toLowerCase().includes(needle));
    const fig = (n, word, cls = '') => `<span class="sv-fig ${cls}"><b>${n == null ? '—' : fmt(n)}</b> ${word}</span>`;
    const head = `<div class="sv-head"><h1>Services</h1>${fig(t.ports, 'open ports')}${fig(portsRan ? named.length : null, `${model.pl(named.length, 'product', 'products')} (${fmt(named.filter((r) => r.version).length)} with a version)${live ? ' so far' : ''}`)}${fig(portsRan ? withPorts : null, `${model.pl(withPorts, 'device', 'devices')} with open ports${live ? ' so far' : ''}`)}${frag ? fig(frag, 'left alone, not probed', 'frag') : ''}</div>`;
    const runLine = live ? `<p class="sv-run"><span class="live-dot"></span><b>Running now: ${esc(s.phase.text || '')}.</b> Rows fill in as each device answers; known vulnerabilities are matched in their own step.</p>` : '';
    const problems = (r) => {
      const n = r.hits.length + (r.finds || 0);
      if (stoppedFirst) return '<span class="muted">Not checked</span>';
      if (r.none) return `<span class="muted">${live ? 'Not checked yet' : 'Not checked: no version'}</span>`;
      if (n) return `${sevMark(r.worst === 'none' ? 'unknown' : r.worst)} <span class="sv-n">· ${fmt(n)}${matched ? '' : ' so far'}</span>`;
      if (r.loose) return '<span class="muted">—</span>';
      if (!r.version) return `<span class="muted">${live ? 'Not checked yet' : 'Not checked: no version'}</span>`;   // no version: nothing to match against
      return matched ? '<span class="sv-clean">Nothing found</span>' : `<span class="muted">${live ? 'Not checked yet' : 'Not checked'}</span>`;
    };
    const flags = (r) => `${r.kev ? kevTag() : ''}${r.ext ? '<span class="sv-flag">Internet</span>' : ''}`;
    const nameCell = (r) => r.loose ? '<b>On the device, no port</b>' : r.none ? `<i>${stoppedFirst ? `Not identified: ${first}` : live ? 'Being identified' : 'Not identified yet'}</i>`
      // hunt 29 Nov: a product that already names its version ("OpenSSH 8.7 protocol 2.0") is not followed by it again
      : `<b>${esc(r.product)}</b>${!r.version ? ' <span class="muted">no version</span>' : r.product.toLowerCase().includes(r.version.toLowerCase()) ? '' : ` <span class="mono sv-ver">${esc(r.version)}</span>`}`;
    const whatCell = (r) => r.loose ? 'matches and findings with no port' : r.none ? 'gave no name' : esc([...r.what].join(', ') || '—');
    const portCell = (r) => r.loose ? '—' : r.none ? `${fmt(r.ports.size)} ${model.pl(r.ports.size, 'port', 'ports')}` : esc([...r.ports].sort((a, b) => a - b).join(', '));
    const table = !portsRan
      ? `<div class="sv-none">${live ? 'The services list fills in once the open ports are known.' : 'No services: the open ports were not checked in this scan.'}</div>`
      : `<table class="t sv-t"><thead><tr><th>Service and version</th><th class="hide-sm">What it is</th><th>Port</th><th class="num">Devices</th><th>${live ? 'Open problems so far' : 'Open problems'}</th><th class="hide-sm">Flags</th></tr></thead><tbody>
        ${shown.map((r) => `<tr class="${r.none || r.loose ? 'sv-quiet' : ''}"><td>${nameCell(r)}</td><td class="hide-sm steel">${whatCell(r)}</td><td class="mono">${portCell(r)}</td><td class="num">${fmt(r.devices.size)}</td><td>${problems(r)}</td><td class="hide-sm"><div class="sv-flags">${flags(r)}</div></td></tr>`).join('')
          || `<tr><td colspan="6" class="steel">${all.length ? 'No service matches the search.' : live ? 'No device has answered on an open port yet.' : 'No open ports were found on the devices checked.'}</td></tr>`}</tbody></table>`;
    const fragLine = frag ? `<div class="sv-frag"><b>${fmt(frag)} ${model.pl(frag, 'device', 'devices')} left alone, on purpose</b><span>Their services are not checked: a fragile device gets no version, web or TLS probe.</span><a href="#/devices">Show them in Devices</a></div>` : '';
    const stopNote = stoppedFirst ? `<p class="sv-stop"><b class="sv-end">${esc(heldEnd(ctx) ?? model.capFirst(rs))}</b> · The services were not identified: ${first}. Its open ports are known; what answers on them is not, and nothing reads "none".</p>` : '';

    // the side column: three cards from the checks' findings
    const word = (area) => { const w = s.coverage?.[area]?.word; return stoppedFirst ? 'stopped' : ['checked', 'partly checked'].includes(w) ? w : live ? 'later' : 'no'; };
    const chip = (w) => w === 'checked' ? '<span class="sv-chip ok">Checked</span>' : w === 'partly checked' ? '<span class="sv-chip">Partly checked</span>' : `<span class="sv-chip dash">${w === 'later' ? 'Not checked yet' : 'Not checked'}</span>`;
    const item = (f) => `<li><div class="sv-li-h">${sevMark(f.severity)}<span class="steel">${fmt((f.devices || []).length)} ${model.pl((f.devices || []).length, 'device', 'devices')}</span></div><b>${esc(f.title)}</b></li>`;
    const card = (title, w, finds, emptyWords, foot) => `<section class="sv-card"><div class="sv-card-h"><h2>${title}</h2>${w === 'findings' ? '<span class="sv-chip">from findings</span>' : chip(w)}</div>
      ${finds.length ? `<ul class="sv-list">${finds.map(item).join('')}</ul>` : `<p class="steel">${emptyWords}</p>`}<p class="muted small">${foot}</p></section>`;
    const fs = s.findings || [];
    const notYet = (w) => w === 'stopped' ? `Not checked: ${first}.` : w === 'later' ? 'Not checked yet: filled in when this check runs.' : 'Not checked in this scan.';
    const tlsW = word('tls'), smbW = word('smb');
    const support = fs.filter((f) => SUPPORT.test(String(f.title || '')));
    const side = `<aside class="sv-side" aria-label="From the checks' findings"><p class="sv-label">From the checks' findings</p>
      ${card('Out of support', 'findings', support, stoppedFirst ? `Not checked: ${first}.` : live && !matched ? 'Filled from the findings once known vulnerabilities are matched.' : 'No finding says a product here is out of support.', 'Marked only where a finding says so, in its words. The scan does not guess a product\'s support dates.')}
      ${card('Encryption (SSL / TLS)', tlsW, ['checked', 'partly checked'].includes(tlsW) || live ? fs.filter((f) => /^tls-/.test(f.rule || '')) : [], ['checked', 'partly checked'].includes(tlsW) ? 'The encryption check found nothing to list.' : notYet(tlsW), 'From the encryption check\'s findings. A service the check did not reach reads "not checked", never 0.')}
      ${card('Windows file sharing (SMB)', smbW, ['checked', 'partly checked'].includes(smbW) || live ? fs.filter((f) => /smb/.test(f.rule || '')) : [], ['checked', 'partly checked'].includes(smbW) ? 'The file-sharing check found nothing to list.' : notYet(smbW), 'From the file-sharing check\'s findings.')}
      ${aiHTML()}</aside>`;

    const searchVal = host.querySelector('#sv-q')?.value ?? q;
    host.innerHTML = `<div class="page pg-services" data-testid="services"><div class="sv-grid"><div class="sv-main">${head}${runLine}${stopNote}
      <div class="sv-tools"><input class="search" id="sv-q" placeholder="A product, a version or port:22" aria-label="Search services" value="${esc(searchVal)}"><span class="steel small">${portsRan ? `Showing ${fmt(shown.filter((r) => r.product).length)} of ${fmt(named.length)}${live ? ' so far' : ''} · worst first` : ''}</span></div>
      <div class="sv-box">${table}${fragLine}</div></div>${side}</div></div>`;
    const box = host.querySelector('#sv-q');
    if (box && document.activeElement !== box && focusSearch) { box.focus(); box.setSelectionRange(box.value.length, box.value.length); }
  }
  let focusSearch = false;
  const onInput = (e) => { if (e.target.id !== 'sv-q') return; q = e.target.value; focusSearch = true; render(); focusSearch = false; };
  host.addEventListener('input', onInput);
  let last = '', timer = 0;
  const sig = () => { const t = ctx.model.totals(feed.state); return [t.devices, t.ports, t.matches, feed.state.findings.length, ctx.model.portsChecked(feed.state), feed.state.phase.text, feed.state.run?.state, JSON.stringify(feed.state.coverage || {})].join('|'); };
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'device', 'vuln', 'update'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  last = sig(); render();
  const unslot = readSlot(ctx, render);   // T08b r2 MUST-1: a stop out on a run this view does not show
  return { destroy() { unslot(); offs.forEach((o) => o()); clearTimeout(timer); host.removeEventListener('input', onInput); link.remove(); }, stopChanged() { render(); unslot.again(); } };   // SAFETY T08b
}
