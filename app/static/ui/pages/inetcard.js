// pages/inetcard.js: the Network map's Internet layer card (ONE-MAP, Swayam 29 Nov 17:23: one map; the old Internet-facing route opens
// it with the layer on). What the inside scan saw on the public addresses you approved, moved here whole from the Internet-facing
// page's "Seen from the inside scan" card (pen ruling: every fact kept): the run line (the Stop's own words first, SAFETY T08b),
// the devices the scan's own records list as service 'external', each with its type, open ports, problems, level and known exploited
// tag; "Not checked" is never 0 and never "nothing found". No outside scan exists on this console yet: the card says so.
//   mountInetCard(node, feed, ctx) -> { draw(), again(), destroy() }; the map calls draw() after each repaint while the layer is on,
//   again() when the Stop's line changes; the slot reader (T08b r2 MUST-1: a stop out on a run this view does not show) redraws it
import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';
import { scopeAllow } from './where.js';

// "The internet" on the plane (scene.js opt.inetWord). B9 item 5 (Swayam 29 Nov 22:3x, build 8): "reaches 0" read as no internet
// at all ("how am I talking to the VM"). What the internet can reach needs an outside scan, which this console has not run, so no
// state prints a 0 or "reaches" (supersedes review b08ef45c MUST-1's done-only 0; Not checked is never 0, T31 M1). A count is what
// the inside scan saw on the approved public addresses, said as that. If an outside scan ever feeds this console, these words are
// no longer true and must change with it (critical-reviewer 1585ce64 NIT a).
// B9 item 8 (pen 29 Nov): does the approved range hold any public address? false = every range is private (RFC 1918, 100.64/10,
// loopback, link-local; fc00::/7, fe80::/10), true = at least one is not, null = no range or one it cannot read (never a claim)
export function publicInScope(allow) {
  if (!Array.isArray(allow) || !allow.length) return null;
  const v4 = (a, b) => (a * 256 + b) * 65536, PRIV4 = [[v4(10, 0), 8], [v4(172, 16), 12], [v4(192, 168), 16], [v4(100, 64), 10], [v4(127, 0), 8], [v4(169, 254), 16]];
  let pub = false;
  for (const raw of allow) {
    const text = String(raw).trim(), [addr, bits] = text.split('/');
    if (addr.includes(':')) {
      const head = parseInt(addr.split(':')[0] || '0', 16), n = bits == null ? 128 : Number(bits);
      if (!/^[0-9a-f:]+$/i.test(addr) || (bits != null && !/^\d{1,3}$/.test(bits)) || n > 128) return null;
      const priv = (n >= 7 && (head & 0xfe00) === 0xfc00) || (n >= 10 && (head & 0xffc0) === 0xfe80) || (addr === '::1' && n === 128);
      if (!priv) pub = true;
      continue;
    }
    const parts = addr.split('.'), o = parts.map(Number), n = bits == null ? 32 : Number(bits);   // review N1: strict decimal octets and prefix
    if (parts.length !== 4 || parts.some((x) => !/^\d{1,3}$/.test(x)) || o.some((x) => x > 255) || (bits != null && !/^\d{1,2}$/.test(bits)) || n > 32) return null;
    const ip = ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3];
    const priv = PRIV4.some(([base, len]) => n >= len && Math.floor(ip / 2 ** (32 - len)) === Math.floor(base / 2 ** (32 - len)));
    if (!priv) pub = true;
  }
  return pub;
}

export function inetWord(feed, ctx, n) {
  const INBOUND = 'open to the internet: not checked yet (no outside scan)';
  if (n) return `${Number(n).toLocaleString('en-IN')} on approved public addresses; from outside: not checked yet (no outside scan)`;   // NIT b: short (nowrap label)
  return INBOUND;
}

const END = { done: 'Finished', stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' };

export function mountInetCard(node, feed, ctx) {
  const M = ctx.model, { esc, fmt, sevMark, kevTag, fmtTime } = ctx.ui;
  const set = (n, html) => { if (n.dataset.h !== html) { n.innerHTML = html; n.dataset.h = html; } };
  function problemsOf(v) {                                   // its problems, as the map's device card counts them; a Likely row: not confirmed (NEXT 298)
    const rows = [...v.findings.filter((f) => f.severity !== 'info').map(() => true), ...v.vulns.map((r) => M.honesty(r).confirmed)];
    return { n: rows.length, unsure: rows.filter((x) => !x).length };
  }
  function row(v, s) {
    const st = M.deviceStatus(v, s), mk = M.deviceMark(v), live = s.phase.live, p = problemsOf(v);
    const ports = M.portsChecked(s) ? `${fmt(v.open_ports || 0)} open ${M.pl(v.open_ports || 0, 'port', 'ports')}` : '<span class="in-mute">open ports not checked</span>';
    let probs, level = '';
    if (st === 'fragile') probs = '<span class="in-mute">left alone on purpose: not probed</span>';
    else if (st === 'checking' && !p.n) probs = '<span class="in-mute">problems not checked yet</span>';
    else if (st === 'not-checked') {   // NEXT 251 follow-up (pen 30 Nov): the reason follows a hold as the map legend's model does (whyNot over legendNoVersion)
      const why = M.noVersionRead(v, s) || words(ctx) ? whyNot(ctx, M.legendNoVersion(M), s) : '';
      probs = `<span class="in-mute">problems not checked${why ? `: ${esc(why)}` : ''}</span>`;
    }
    else {
      probs = p.n ? `${fmt(p.n)} ${M.pl(p.n, 'problem', 'problems')}${live && !M.matchingDone(s) ? ' so far' : ''}${p.unsure ? ` · ${fmt(p.unsure)} not confirmed` : ''}` : 'nothing found';
      if (p.n) level = `${sevMark(mk.level)}${M.LEVELS.includes(mk.level) && !mk.sure ? ' <span class="conf">not confirmed</span>' : ''}`;
    }
    // NEXT 259 (pen 30 Nov): a fragile device's known-exploited tag shows here too, as on Devices, the map card and its page
    const kev = M.hasKev(v) ? kevTag(M.kevWord(v.vulns, mk.level)) : '';   // review fb77eb8d SHOULD-1
    return `<li><button class="in-row" data-dev="${esc(v.id)}" type="button">
        <span class="in-who"><b>${esc(M.nameOf(v))}</b><span class="mono">${esc(v.ip)}</span></span><span class="in-lvl">${level}</span>
        <span class="in-what">${esc(M.roleLabel(v))}${v.unknown_why ? ` · ${esc(v.unknown_why)}` : ''} · ${st === 'fragile' ? '' : `${ports} · `}${probs}</span><span class="in-kev">${kev}</span></button></li>`;
  }
  function runLine(s) {
    const he = heldEnd(ctx);   // r6 (NEXT 164): the Stop's word, or Checking… before the first slot read
    if (he) return `<span class="in-when">${feed.meta?.run?.started ? `${esc(fmtTime(feed.meta.run.started))} · ` : ''}<b class="in-end warn">${esc(he)}</b></span>`;   // SAFETY T08b: before live, fail closed
    if (s.phase.live) return `<span class="at-pill on"><i></i>${esc(s.phase.total ? `Running, step ${s.phase.step} of ${s.phase.total}` : 'Running')}</span>`;
    if (s.run.state === 'idle') return '<span class="at-pill"><i></i>Waiting to start</span>';
    const word = END[s.run.state] || 'Ended', when = feed.meta?.run?.started ? `${esc(fmtTime(feed.meta.run.started))} · ` : '';
    return `<span class="in-when">${when}<b class="in-end ${s.run.state === 'done' ? 'ok' : 'warn'}">${esc(word)}</b></span>`;
  }
  function seen() {
    const s = feed.state, live = s.phase.live;
    const ext = feed.devices().filter((v) => v.service === 'external');
    node.classList.toggle('few', !ext.length);              // nothing to list: the card is as tall as its words
    if (!ext.length) {
      // T31 review M1: "no device" only when the scan ran to its end (done or partial); any other end says it was not checked
      // B9 item 8 (pen 29 Nov): nothing marks a device 'external' yet, so an ended scan never says it "found no device" there
      const allow = scopeAllow(feed), pub = allow ? publicInScope(allow) : null;
      const NO_PUBLIC = '<h2 class="in-ttl">No public addresses in this scope</h2><p>The approved range holds only private (inside) addresses, so no device here can answer on a public one.</p>';
      const NOT_SHOWN = '<h2 class="in-ttl">Public addresses: not shown yet</h2><p class="in-mute">This console does not yet mark which devices answer on the public addresses you approved, so it cannot say whether any does.</p>';
      const ranAll = ['done', 'partial'].includes(s.run.state), cut = ['stopped', 'interrupted', 'failed'].includes(s.run.state);
      set(node, `<div class="in-run">${runLine(s)}</div>${live
        ? (pub === false ? NO_PUBLIC : NOT_SHOWN)   // review 462af543 N3: nothing marks a device external yet, so no "show here as found" promise
        : ranAll ? (pub === false ? NO_PUBLIC : NOT_SHOWN)
        : `<h2 class="in-ttl">Not checked in this scan</h2><p class="in-mute">Not checked: ${words(ctx) ? `${esc(words(ctx).first)}, so it cannot say whether any device answers on the public addresses you approved` : cut ? 'this scan was cut short, so it cannot say whether any device answers on the public addresses you approved' : 'this scan cannot say whether any device answers on the public addresses you approved'}.</p>`}`);
      more();
      return;
    }
    const n = ext.length, ended = !live && s.run.state !== 'idle';
    const lead = live && !M.matchingDone(s) ? 'Found on the public addresses you approved; known vulnerabilities are not checked yet:'
      : `This scan found ${fmt(n)} ${M.pl(n, 'device', 'devices')} on the public addresses you approved:`;
    const why = ended && !M.matchingRan(s) ? `<p class="in-mute in-why">Problems: not checked, because ${esc(whyNot(ctx, M, s))}.</p>` : '';
    set(node, `<div class="in-run">${runLine(s)}</div>
      <h2 class="in-ttl"><span class="in-n">${fmt(n)} ${M.pl(n, 'device', 'devices')}</span> ${M.pl(n, 'answers', 'answer')} on the public addresses you approved</h2>
      <p>${lead}</p><ul class="in-rows">${ext.map((v) => row(v, s)).join('')}</ul><p class="in-more" hidden></p>${why}`);
    more();
  }
  // T31 review S2: rows that do not fit in the card say so ("+N more"), and the list scrolls to them
  function more() {
    const list = node.querySelector('.in-rows'), cue = node.querySelector('.in-more'); if (!list || !cue) return;
    const edge = list.scrollTop + list.clientHeight + 1, n = [...list.children].filter((li) => li.offsetTop - list.offsetTop + li.offsetHeight > edge).length;
    const txt = n ? `+${fmt(n)} more: scroll the list` : '';
    if (cue.textContent !== txt) cue.textContent = txt;
    cue.hidden = !n;
  }

  // ---------- the scene: the same landscape as Live, kept clear of the cards and above the key ----------
  node.addEventListener('scroll', more, true);
  window.addEventListener('resize', more);
  const unslot = readSlot(ctx, () => { if (!node.closest('[hidden]')) seen(); });
  return {
    draw: seen,
    again() { unslot.again(); },
    destroy() { unslot(); node.removeEventListener('scroll', more, true); window.removeEventListener('resize', more); },
  };
}
