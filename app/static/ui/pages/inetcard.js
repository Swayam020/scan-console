// pages/inetcard.js: the Network map's Internet layer card (ONE-MAP, Swayam 29 Nov 17:23: one map; the old Internet-facing route opens
// it with the layer on). What the inside scan saw on the public addresses you approved, moved here whole from the Internet-facing
// page's "Seen from the inside scan" card (pen ruling: every fact kept): the run line (the Stop's own words first, SAFETY T08b),
// the devices the scan's own records list as service 'external', each with its type, open ports, problems, level and known exploited
// tag; "Not checked" is never 0 and never "nothing found". No outside scan exists on this console yet: the card says so.
//   mountInetCard(node, feed, ctx) -> { draw(), again(), destroy() }; the map calls draw() after each repaint while the layer is on,
//   again() when the Stop's line changes; the slot reader (T08b r2 MUST-1: a stop out on a run this view does not show) redraws it
import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';

// "The internet" on the plane (scene.js opt.inetWord). B9 item 5 (Swayam 29 Nov 22:3x, build 8): "reaches 0" read as no internet
// at all ("how am I talking to the VM"). What the internet can reach needs an outside scan, which this console has not run, so no
// state prints a 0 or "reaches" (supersedes review b08ef45c MUST-1's done-only 0; Not checked is never 0, T31 M1). A count is what
// the inside scan saw on the approved public addresses, said as that. If an outside scan ever feeds this console, these words are
// no longer true and must change with it (critical-reviewer 1585ce64 NIT a).
export function inetWord(feed, ctx, n) {
  const INBOUND = 'open to the internet: not checked yet (no outside scan)';
  if (n) return `${Number(n).toLocaleString('en-IN')} on approved public addresses; from outside: not checked yet (no outside scan)`;   // NIT b: short (nowrap label)
  return INBOUND;
}

const END = { done: 'Finished', stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' };

export function mountInetCard(node, feed, ctx) {
  const M = ctx.model, { esc, fmt, sevMark, kevTag, fmtTime } = ctx.ui;
  const set = (n, html) => { if (n.dataset.h !== html) { n.innerHTML = html; n.dataset.h = html; } };
  function problemsOf(v) {                                   // its problems, as the map's device card counts them; a version match only: not confirmed
    const rows = [...v.findings.filter((f) => f.severity !== 'info').map(() => true), ...v.vulns.map((r) => M.honesty(r).confirmed)];
    return { n: rows.length, unsure: rows.filter((x) => !x).length };
  }
  function row(v, s) {
    const st = M.deviceStatus(v, s), mk = M.deviceMark(v), live = s.phase.live, p = problemsOf(v);
    const ports = M.portsChecked(s) ? `${fmt(v.open_ports || 0)} open ${M.pl(v.open_ports || 0, 'port', 'ports')}` : '<span class="in-mute">open ports not checked</span>';
    let probs, level = '';
    if (st === 'fragile') probs = '<span class="in-mute">left alone on purpose: not probed</span>';
    else if (st === 'checking' && !p.n) probs = '<span class="in-mute">problems not checked yet</span>';
    else if (st === 'not-checked') probs = '<span class="in-mute">problems not checked</span>';
    else {
      probs = p.n ? `${fmt(p.n)} ${M.pl(p.n, 'problem', 'problems')}${live && !M.matchingDone(s) ? ' so far' : ''}${p.unsure ? ` · ${fmt(p.unsure)} not confirmed` : ''}` : 'nothing found';
      if (p.n) level = `${sevMark(mk.level)}${M.LEVELS.includes(mk.level) && !mk.sure ? ' <span class="conf">not confirmed</span>' : ''}`;
    }
    const kev = st !== 'fragile' && M.hasKev(v) ? kevTag() : '';
    return `<li><button class="in-row" data-dev="${esc(v.id)}" type="button">
        <span class="in-who"><b>${esc(M.nameOf(v))}</b><span class="mono">${esc(v.ip)}</span></span><span class="in-lvl">${level}</span>
        <span class="in-what">${esc(M.roleLabel(v))} · ${st === 'fragile' ? '' : `${ports} · `}${probs}</span><span class="in-kev">${kev}</span></button></li>`;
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
      const ranAll = ['done', 'partial'].includes(s.run.state), cut = ['stopped', 'interrupted', 'failed'].includes(s.run.state);
      set(node, `<div class="in-run">${runLine(s)}</div>${live
        ? '<h2 class="in-ttl">None found yet in this scan.</h2><p>Devices on the public addresses you approved show here as the scan finds them; a gold line is drawn as each one is found.</p>'
        : ranAll ? '<h2 class="in-ttl">No device on approved public addresses</h2><p>This scan found no device on approved public addresses.</p>'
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
