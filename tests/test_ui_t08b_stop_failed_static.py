"""SAFETY T08b stop_failed (pen, 27 Nov; r2 after review 52d1990f REJECT): while a Stop is out (the frame's Stop did not confirm,
ctx.stopFailed(), or its answer is still coming, ctx.stopping()), no page of ui-2's says a run stopped, ended or finished (nor
"cut short" / "part way"), and none offers to scan again. Fail closed (MUST-1): every site's latest stopped or interrupted run reads
the Stop's words, not only the run shown. Home, Fix first, Findings, Devices, Changes, Services, Scope, Internet and Analyst; each
re-renders when the Stop's lines change (the frame calls viz.stopChanged()). Evidence: the T13 failed-stop renders
(/data/agentic/p2b-renders-20261127/t13/failed-stop*/*.txt). Static pins, one test per page."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
AN = Path(__file__).resolve().parent.parent / "app" / "static_analyst" / "pipeline" / "main.js"
P = UI / "pages"
BANNED = re.compile(r"\b(stopped|ended|finished|again|cut short|part way)\b", re.I)


def page(name):
    return (P / f"{name}.js").read_text()


def test_t08b_words_are_the_stops_own_and_say_no_end():
    u = page("unconfirmed")
    frame = (UI / "frame.js").read_text()
    assert "export const UNCONF = 'The scan did not confirm it stopped';" in u
    assert "const STOP_FAILED = UNCONF;" in frame
    words = re.findall(r"'([^']*)'", re.sub(r"//[^\n]*", "", u[u.index("export const UNCONF"):u.index("const FAILED")]))
    assert len(words) == 17      # 9 constants (NEXT 162: + NOTE_UNCONF_LAN, checked below like the rest) + 4 literal words in each set
    for w in words:   # "did not confirm it stopped" is the bar's own phrase; nothing else may say an end word
        assert not BANNED.search(w.replace("confirm it stopped", "")), w
    for w in ("head", "end", "why", "note", "step", "first", "how", "change"):     # both word sets carry every word
        assert len(re.findall(rf"\b{w}: ", u[u.index("const U = {"):u.index("const FAILED")])) == 2, w
    assert u.count("head: ") == 2 and "head: STOPPING" in u and "STOPPING = 'The scan is stopping'" in u   # both start "The scan "


def test_t08b_the_tests_fail_closed_and_hold_the_frames_dom_test():
    u = page("unconfirmed")
    frame = (UI / "frame.js").read_text()
    # SHOULD-4: the frame's DOM test, word for word, inside unconfirmed() (one copy; a view mounted without ctx.stopFailed uses it)
    failed = "'.ui-stop [data-stop-line=\"failed\"], .ui-stop [data-stop-note]'"
    assert f"const FAILED = {failed};" in u and failed in frame
    assert "const HALTING = '.ui-stop [data-stop-line=\"stopping\"], .ui-stop [data-stop-line=\"finishing\"]';" in u
    assert '.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]' in frame
    # SHOULD-2: the stopping window counts too (the feed reads stopped ~2 s before the Stop's answer); condition 4 (pen): one signal: the frame's test, its DOM, or the manager's slot (never on LAN)
    assert ("export const unconfirmed = (ctx) => Boolean((typeof ctx?.stopFailed === 'function' && ctx.stopFailed()) || shown(FAILED)"
            " || (ctx && !ctx.lan && slot.failed));") in u
    assert ("export const stopping = (ctx) => !unconfirmed(ctx) && Boolean((typeof ctx?.stopping === 'function' && ctx.stopping())"
            " || shown(HALTING) || (ctx && !ctx.lan && slot.stopping));") in u
    assert "export const said = (ctx) => (unconfirmed(ctx) ? (ctx?.lan ? UL : U) : stopping(ctx) ? S : null);" in u
    assert "export const heldSaid = said;" in u
    # MUST-1: no "this run" narrowing. r5 (ui-3 B1 r3 read MUST-1): a stop fails when its tools are not gone, before the manager reads
    # the run's state, so the failed run may read done or partial: every site's NEWEST run is held, whatever its state
    assert "export const heldRun = (ctx, newest) => Boolean(said(ctx)) && newest === true;" in u
    # NEXT 162 c NIT-1 (57747faf review): the slice runs to holdOf again (actionsOff, heldEnd, heldNewest, words), doc comments out
    hr = re.sub(r"/\*\*.*?\*/", "", u[u.index("export const heldRun"):u.index("export const holdOf")], flags=re.S)
    assert not re.search(r"'(done|partial|stopped|interrupted|failed)'", hr) and "state" not in hr.split("=>", 1)[1]   # no state test
    # NEXT 162 b: nor does holdOf test a run's state (its 'failed' is the hold's kind; on LAN a run's own flag, never its state)
    ho = u[u.index("export const holdOf"):u.index("export const holdWords")]
    assert not re.search(r"'(done|partial|stopped|interrupted)'", ho) and ".state" not in ho and "state)" not in ho
    assert "isThisRun" not in u and "runId" not in u
    assert "export const whyNot = (ctx, model, state) => words(ctx)?.why ?? model.uncheckedWhy(state);" in u   # r7 MUST-1
    # the slot read (conditions 1-3): loopback only, after the LAN return; r4 (review f8c867ab SHOULD-1): a 2 s read for as long as
    # the page is mounted, whatever the slot says (no settle window, no condition on the timer); an unread answer keeps the last
    # value and reads again; stop() for destroy, stop.again() reads at once for stopChanged
    rs = u[u.index("export function readSlot(ctx, then) {"):u.index("export const unconfirmed")]
    assert "const SLOT_MS = 2000, HOLD_MS = 15000;" in u and "SETTLE_MS" not in u and "until" not in rs
    assert rs.index("if (!ctx || ctx.lan) return stop;") < rs.index("import('/static/ui/analyst/scan/stopslot.js')")
    # r6 (bundle read 81846442 NIT, pen 21:34): ONE read for every reader in the tab (the frame and the page): module-level readers,
    # one timer, one GET in flight; the loop runs while any reader is mounted and stops when the last one goes
    assert "const readers = new Set();\nlet timer = 0, busy = false, pending = false;" in u
    assert u.index("let timer = 0, busy = false, pending = false;") < u.index("export function readSlot(ctx, then) {")
    assert "const later = () => { if (readers.size && !timer) timer = setTimeout(read, SLOT_MS); };" in rs
    code = re.sub(r"//[^\n]*", "", rs)
    # r7 NIT-2: every path after a read goes through after(): a kept again() reads at once, else later() in 2 s
    assert "const after = () => { if (pending) { pending = false; read(); } else later(); };" in rs
    assert code.count("later()") == 1 and code.count("later(") == 1             # only after() schedules: no argument
    assert code.count("after()") == 4 and code.count("after(") == 4             # unread, the hold, a read, a read error
    assert ("  timer = 0; if (!readers.size) return;\n  if (busy) { pending = true; return; }   // r7 NIT-2: kept, never dropped\n  busy = true;\n") in rs   # one read in flight, none with no reader; an again() while busy is kept
    assert code.count("import(") == 1 and code.count("setTimeout(") == 1           # one fetch site, one timer
    # the mount: one reader each, added after the LAN return; again() reads now (the shared timer restarts); stop() removes it
    assert "  const me = { then, gone: false };\n" in rs
    assert ("  const stop = () => { me.gone = true; readers.delete(me); if (!readers.size) { clearTimeout(timer); timer = 0; } };\n"
            "  stop.again = () => {};\n  if (!ctx || ctx.lan) return stop;\n  readers.add(me);\n") in rs
    assert "  stop.again = () => { if (me.gone) return; clearTimeout(timer); timer = 0; read(); };" in rs
    assert rs.index("  readers.add(me);\n") < rs.index("  stop.again();\n  return stop;\n}\n")   # the first read at mount, after the LAN return
    # B2 (bundle NIT): a read that resolves after its readers are gone calls no then() and reads no more; tell() skips a reader gone
    assert "    busy = false; if (!readers.size) { pending = false; return; }" in rs
    # r7 SHOULD-1: a reader's then() that throws is logged; the readers after it are still told, and the loop goes on
    assert ("const tell = () => { for (const r of [...readers]) if (!r.gone && r.then) { try { r.then(); } catch (e) { "
            "console.warn('readSlot then()', e); } } };") in rs
    assert code.count("r.then()") == 1
    # an unread answer keeps the last value and reads again; NEXT 164: the first answer counts (answered) and tells every reader
    assert "    if (!next) { after(); return; }" in rs
    assert "    const first = !answered; answered = true;\n" in rs
    assert "let answered = false;" in u and code.count("answered = true") == 1
    assert ("    const moved = next.failed !== slot.failed || next.stopping !== slot.stopping || (next.failedRun ?? null) !== (slot.failedRun ?? null);   // NEXT 201 edge\n    if (moved) slot = next;\n"
            "    after();                          // r7 SHOULD-1: the next read is set before any then() runs\n"
            "    if (moved || first) tell();\n  }, () => { busy = false; after(); });") in rs
    # r3 MUST-1 (review 5b8e8681): a stopping slot that reads clear without failed holds its stopping words and keeps reading every
    # 2 s for at least 15 s from the first clear read (the gap before stop_failed lands); failed or stopping again ends the hold;
    # the hold comes before the slot is replaced, and its clock is module-level (a page mounted during the hold keeps it)
    assert "let clearAt = 0;" in u and "const SLOT_MS = 2000, HOLD_MS = 15000;" in u
    assert u.index("let clearAt = 0;") < u.index("export function readSlot(ctx, then) {")
    hold = ("    if (slot.stopping && !next.failed && !next.stopping) {\n      clearAt = clearAt || Date.now();\n"
            "      if (Date.now() - clearAt < HOLD_MS && !stoppedHere()) { after(); return; }")   # NEXT 193 B5: ends early on a 202 stopped
    assert hold in rs
    assert rs.index("    if (!next) { after(); return; }") < rs.index(hold) < rs.index("    clearAt = 0;\n") < rs.index("    const moved = ")
    assert "/api/scan" not in u                                       # the LAN-reachable file names no scan route (P3 pinned 9)
    ss = (UI.parent.parent / "static_analyst" / "scan" / "stopslot.js").read_text()
    assert "const st = await getJSON('/api/scan/state');" in ss
    assert "if (!st || typeof st !== 'object' || typeof st.phase !== 'string' || !st.phase) return null;" in ss   # unread: no change
    assert "return { failed: st.stop_failed === true, stopping: st.stopping === true, live, run, failedRun };" in ss
    # the frame hands every page its tests and calls stopChanged when the Stop's lines change
    assert "const PAGE_CTX = { model, openDevice, openCve, stopFailed, stopping," in frame
    assert "viz?.stopChanged?.();" in frame


def test_t08b_home():
    h = page("home")
    assert "import { said, words, holdOf, holdWords, heldEnd, actionsOff, readSlot, whyNot } from './unconfirmed.js';" in h   # NEXT 162 b
    assert "isThisRun" not in h and "unc()" not in h
    assert "const W = () => said(ctx);" in h
    # r5: held = the site's newest run (/api/sites lists runs newest first, web_ui.py folders.sort(reverse=True)), never a state
    assert "const newest = (s, r) => Boolean(s && r) && (s.runs || [])[0]?.id === r.id;" in h
    # r6 (NEXT 164): held also before the first slot read answers; the held end word is the Stop's, else Checking…
    # NEXT 162 b (L99 re-anchor): held / endOf through holdOf (loopback: heldNewest's newest run, shown false), the end word holdWords'
    assert ("const kindOf = (s, r) => holdOf(ctx, { newest: newest(s, r), shown: Boolean(ctx.lan && s && r) && s.site === ctx.site && r.id === ctx.runId,"
            " mark: markOf(s, r) });") in h
    assert "const held = (s, r) => Boolean(kindOf(s, r));" in h
    assert "const endOf = (s, r, st) => { const k = kindOf(s, r); return k ? holdWords(ctx, k).end : endWord(st); };" in h
    assert "const H = () => Boolean(heldEnd(ctx));" in h
    assert "  if (!heldNewest(ctx, newest) && !own) return read === true && mark === undefined && unconfirmed(ctx) ? 'checking' : null;" in page("unconfirmed") and h.count("holdOf(") == 1 and "heldRun" not in h and "folders.sort(reverse=True)" in (UI.parent.parent / "web_ui.py").read_text()
    # kicker (before the live line: fail closed), headline and lede: the Stop's words, before any stopped / ended line
    k = h.index("function kicker()")
    assert "if (H() && run.started) return `<p class=\"hm-kicker\">${where} Started ${esc(fmtTime(run.started))}. <b class=\"hm-end\">${esc(heldEnd(ctx))}</b></p>`;" in h
    assert h.index("if (H() && run.started) return `<p class=\"hm-kicker\">", k) < h.index("if (feed.state.phase.live)", k) < h.index("Scanned ${esc(", k)
    hd = h.index("function headline()")
    assert h.index("if (W()) return `<h1 class=\"hm-h\">${esc(W().head.slice(0, 9))}", hd) < h.index("const sn = checking() ? null : stopNote();", hd)
    ld = h.index("function lede()")
    assert h.index("if (W()) return `<p class=\"hm-lede\">", ld) < h.index("const sn = checking() ? null : stopNote();", ld)
    assert "ctx.model.uncheckedWhy" not in h and "whyNot(ctx, ctx.model, feed.state)" in h
    # This scan: the status word, the steps and the note under them
    assert "<b class=\"hm-end\">${esc(heldEnd(ctx) ?? endWord(run.state))}</b>" in h
    assert "<span>${(w === 'stopped' || w === 'interrupted') && words(ctx) ? words(ctx).step : STEP_WORD[w]}" in h      # r7 MUST-1: Checking… before the first slot read (NEXT 205: a dead engine's leftover step too)
    assert ": byName.size && !words(ctx) ? `<p class=\"quiet small\">A step marked stopped${cutInt ? ' or interrupted' : ''} was cut short" in h and h.count("A step marked stopped") == 1   # NEXT 205
    assert "${byName.size && W() ? `<p class=\"quiet small\">" in h
    # MUST-1: every network card and the Scans list, by whether the run is its site's newest (r5: done / partial too; fail closed)
    assert "${held(s, latest) || run.state !== 'done' ? 'Latest scan' : 'Latest finished scan'}" in h   # ui-3 29 Nov: "finished" only for done
    assert "endOf(s, latest, run.state)" in h and "endOf(s, lastRun, sr.state)" in h
    assert "const mine = held(s, lastRun);" in h
    for r, st in (("latest", "run.state"), ("lastRun", "sr.state")):                  # the whole end word, condition and text
        assert f"${{endOf(s, {r}, {st}) ? ` · <b class=\"hm-end\">${{esc(endOf(s, {r}, {st}))}}</b>` : ''}}" in h, r
    assert not re.search(r"held\([^)]*state", h) and not re.search(r"endOf\([^)]*state[^)]*,", h)   # nothing holds by a state
    assert "<dt>${mine || notDone ? 'Last scan' : 'Last finished'}</dt>" in h   # ui-3 29 Nov: "Last finished" only for a done run
    assert "${t && !mine ? ` · took ${esc(t)}` : ''}" in h                              # NIT-1: no "took" for a held run
    # NEXT 162 b (re-anchor, stronger): also no "finished" in the heads while any card's run is held (anyHeld: per run on LAN)
    # ui-1 walk 29 Nov: the heads' word follows the latest scans' real end (tests/test_uip_home_words_node.py); under a hold none
    assert "<p>Every network this console scans, ${fromHead()}</p>" in h and '<p class="quiet hm-from">${fromEach()}</p>' in h
    assert "if (H() || anyHeld()) return 'from its latest scan.';" in h
    assert "!H() && !anyHeld() && e.length === 1 && e[0] === 'done' ? 'each from its latest finished scan'" in h
    assert "const anyHeld = () => sites.some((s) => held(s, finished(s)[0]));" in h   # demo walk A5: the list Home reads again
    # MUST-4: no "Scan this network" while a Stop is out; r6: nor before the first slot read answers (actionsOff)
    assert "${ctx.lan || actionsOff(ctx) ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this network</button>'}" in h
    # one button only; item 10 (50b05f76): the other mention is the mirror's selector, which copies #scan-btn's off state onto it
    assert h.count("data-scan-now") == 2 and h.count("data-scan-now>") == 1 and h.count("host.querySelectorAll('[data-scan-now]')") == 1
    assert "const unslot = readSlot(ctx, () => { last = ''; render(); reread(); });" in h and "destroy() { unslot(); " in h
    assert "stopChanged() { last = ''; render(); unslot.again(); reread(); }" in h   # demo walk A5: and the list, read again


def test_t08b_fix_first():
    f = page("fix")
    assert "import { said, heldEnd, actionsOff, readSlot, whyNot } from './unconfirmed.js';" in f
    assert "const sw = said(ctx);" in f and "const k = { model, ui, where: where(), sw, he: heldEnd(ctx) };" in f
    assert "model.uncheckedWhy" not in f and f.count("whyNot(ctx, model, s)") == 2
    assert "${model.ON_LAN || actionsOff(ctx) ? '' : ' Run the scan again to get a plan.'}" in f    # no run-again while a Stop is out or before the first slot read
    assert "const end = k.he ?? endWord(d.s.run && d.s.run.state);" in f and "k.sw" not in f
    assert "data-scan-now" not in f
    assert "const unslot = readSlot(ctx, () => { last = ''; render(); });" in f and "destroy() { unslot(); " in f
    assert "stopChanged() { last = ''; render(); unslot.again(); }" in f


def _wraps_model(src):
    assert "whyNot" in src and "from './unconfirmed.js';" in src
    assert "const model = { ...ctx.model, uncheckedWhy: (st) => whyNot(ctx, ctx.model, st) };" in src
    m = src.index("export function mount(")
    assert "const { model, ui } = ctx;" not in src[m:m + 300]
    assert "const unslot = readSlot(ctx, drawAll);" in src and "destroy() { unslot(); " in src and "stopChanged() { drawAll(); unslot.again(); }" in src


def test_t08b_findings():
    v = page("vulns")
    _wraps_model(v)
    assert "import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';" in v
    assert "coverage({ feed, model, ui, he }) {" in v and "const end = he?.() ?? { stopped: 'Stopped'," in v
    assert "const k = { feed, model, ui, f, he: () => heldEnd(ctx), wd: () => words(ctx) };" in v and "sub(list, d, { feed, model, ui, wd }) {" in v
    assert "const how = wd?.() ? (wd().how ? `, ${wd().how}` : '') : { stopped: ', which was stopped part way'," in v   # r7: no clause before the first read
    assert "view.coverage({ feed, model, ui, he })" in v and "summary(sd, { feed, model, ui, f, he }) {" in v   # SAFETY: coverage reads he
    assert "sw" not in v[v.index("  summary(sd, {"):v.index("  coverage({")].replace('class="sw', '')   # no sw left to pass by mistake


def test_t08b_devices():
    d = page("devices")
    _wraps_model(d)
    assert "const ST = stRows(pm, feed);" in d      # the not-checked hint reads the wrapped model (pen 30 Nov 3b: pm, whyNot first)
    assert "const pm = { ...model, uncheckedWhy: (st) => whyNot(ctx, { ...ctx.model, uncheckedWhy: (x) => (ctx.model.matchingRan(x) ? ctx.model.noVersionWhy(x) : ctx.model.uncheckedWhy(x)) }, st) };" in d


def test_t08b_changes():
    c = page("changes")
    assert "import { said, heldEnd, readSlot, perRun, slotRead } from './unconfirmed.js';" in c   # SAFETY NEXT 183: + the skip line's two
    # r6: before the first slot read, the neutral line (its own words), never "stopped before it could be compared"
    assert ("${said(ctx) ? said(ctx).change : heldEnd(ctx) ? 'No comparison with an earlier scan is available for this scan.' : "
            "['stopped', 'interrupted'].includes(s.run.state) ? 'This scan stopped before it could be compared") in c
    assert "${heldEnd(ctx) ? `<p class=\"quiet\">${nowDay} · <b class=\"ch-end\">${esc(heldEnd(ctx).charAt(0).toLowerCase() + heldEnd(ctx).slice(1))}</b></p>` : END[s.run.state]" in c
    assert "const unslot = readSlot(ctx, () => { last = ''; render(); });" in c and "destroy() { unslot(); " in c   # r2 mutation run: mount + destroy
    assert "stopChanged() { last = ''; render(); unslot.again(); }" in c


def test_t08b_services():
    s = page("services")
    assert "import { heldEnd, words, readSlot } from './unconfirmed.js';" in s
    assert "const sw = words(ctx), first = sw ? sw.first : 'the scan stopped first';" in s   # r7 MUST-1
    assert s.count("the scan stopped first") == 1      # only in `first`: every line says it through `first`
    assert s.count("${first}") == 4                     # the name cell, the stop line, notYet, Out of support
    assert "<b class=\"sv-end\">${esc(heldEnd(ctx) ?? model.capFirst(rs))}</b>" in s
    assert "const unslot = readSlot(ctx, render);" in s and "destroy() { unslot(); " in s and "stopChanged() { render(); unslot.again(); }" in s


def test_t08b_scope_says_no_end_word():
    assert not BANNED.search(page("scope"))


def test_t08b_internet():
    # ONE-MAP (Swayam 29 Nov 17:23): the Internet-facing page's inside-scan card moved whole to the map's Internet layer (pages/inetcard.js)
    assert not (UI / "pages" / "internet.js").exists()
    i = page("inetcard")
    assert "import { words, heldEnd, readSlot, whyNot } from './unconfirmed.js';" in i
    rl = i[i.index("function runLine(s) {"):i.index("function seen()")]
    assert "const he = heldEnd(ctx);" in rl
    assert rl.index("if (he) return") < rl.index("if (s.phase.live)")                     # fail closed: before the live line
    assert "<b class=\"in-end warn\">${esc(he)}</b>" in rl
    # MUST-2: the no-device branch says the Stop's words, never "cut short"
    assert i.index("Not checked: ${words(ctx) ? `${esc(words(ctx).first)}, so it cannot say") < i.index("'this scan was cut short,")
    assert "M.uncheckedWhy" not in i and "because ${esc(whyNot(ctx, M, s))}." in i
    assert "const unslot = readSlot(ctx, () => { if (!node.closest('[hidden]')) seen(); });" in i and "destroy() { unslot(); " in i and "again() { unslot.again(); }," in i
    m = page("map")
    assert "const inetCard = mountInetCard(el.layer.querySelector('.mp-layer-b'), feed, ctx);" in m
    assert "stopChanged() { words2(); sc.redrawTwin(); sc.schedule(); inetCard.again(); }," in m and "inetCard.destroy();" in m


def test_t08b_analyst():
    a = AN.read_text()
    assert "import { said, words, heldEnd, readSlot } from '/static/ui/pages/unconfirmed.js';" in a
    assert "const WD = () => words(ctx);" in a                                    # r7 MUST-1: the stage words
    assert "const HE = () => heldEnd(ctx), held = () => Boolean(HE());" in a           # r6: the end words held before the first slot read too
    assert "querySelectorAll('.ui-stop" not in a                                 # SHOULD-4: one copy of the DOM test, in unconfirmed()
    assert "const W = () => said(ctx), unc = () => Boolean(W());" in a
    assert "const runWord = (st) => (held() && st !== 'running' && st !== 'idle' ? HE() : RUN_WORD[st] || st);" in a
    assert "const stWord = (st) => (WD() && st === 'stopped' ? WD().step.charAt(0).toUpperCase() + WD().step.slice(1) : WORD[st] || st);" in a
    # every run or stage word goes through them
    assert len(re.findall(r"RUN_WORD\[", a)) == 1 and len(re.findall(r"(?<!RUN_)WORD\[", a)) == 1
    assert a.count("held() ? HE() : 'Run ended'") == 2 and "W().end" not in a
    assert "${WD() ? 'last seen at' : 'ended at'} ${clockD(s.finished_t)}" in a
    assert "stopped: WD() ? 'What the engine wrote' : 'Why it stopped' }" in a
    assert "(unc() ? `${W().head}.` : held() ? HE() : 'The run has ended.')" in a
    assert "unc() ? `${W().head}. ${W().note}` : held() ? HE() : 'The run has ended: nothing left to control.'" in a
    assert "${V.run.finished && !held() ? ` · ${fmtClockTime(V.run.finished)}` : ''}" in a
    assert "${fin && !held() ? `at ${esc(fin)} · ` : ''}" in a and "V.run.finished && !held() ? ` · finished ${esc(fmtTime(V.run.finished))}`" in a
    assert "finished && !unc()" not in a and "fin && !unc()" not in a
    # MUST-3: the Run detail says no finished time
    assert "V.run.finished && !held() ? ` · finished ${esc(fmtTime(V.run.finished))}` : ''" in a
    # SHOULD-3: no UI "stopped" fallback; the engine's text labelled
    assert "const eng = (r) => (WD() && r ? `What the engine wrote: ${r}` : r);" in a
    assert "${esc(WD() ? eng(by.reason) || WD().step : by.reason || 'stopped')}" in a
    assert "(s.state === 'stopped' ? eng(s.reason) : s.reason)" in a and "${problem ? `, ${problem}` : ''}" in a
    assert "WD() ? 'No stage failed or was skipped so far' : 'No stage failed, stopped or skipped so far'" in a
    assert "const restop = () => { dirty.flow = dirty.head = dirty.detail = dirty.log = dirty.full = dirty.note = true; kick(true); };" in a
    assert "const unslot = readSlot(ctx, restop);" in a and "destroy() {\n      unslot();" in a and "stopChanged() { restop(); unslot.again(); }," in a


def test_t08b_r6_actions_and_end_words_wait_for_the_first_slot_read():
    """r6 (NEXT 164, pen 21:34; T08b r2 review NIT-1 first paint): before the first slot read answers a page cannot know whether a Stop
    is out on a run it does not show, so its actions stay off and its run's end word is held (the Stop's, else Checking…) until the
    first answer, which re-renders every reader. A route that never answers keeps them so (fail closed). LAN: no Stop, no read."""
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert "export const slotRead = (ctx) => Boolean(ctx && (ctx.lan || answered));" in u
    assert "export const CHECKING = 'Checking…';" in u
    assert "export const actionsOff = (ctx) => Boolean(said(ctx)) || !slotRead(ctx);" in u
    assert "export const heldEnd = (ctx) => said(ctx)?.end ?? (slotRead(ctx) ? null : CHECKING);" in u
    assert "export const heldNewest = (ctx, newest) => newest === true && actionsOff(ctx);" in u
    # the old names stay (ui-1's frame, ui-3's History / Reports import them), unchanged
    for name in ("export function readSlot(ctx, then) {", "export const unconfirmed = (ctx)", "export const stopping = (ctx)",
                 "export const said = (ctx)", "export const heldSaid = said;", "export const heldRun = (ctx, newest)",
                 "export const whyNot = (ctx, model, state)"):
        assert name in u, name
    # answered turns true only on an answer with a phase (stopslot's null is unread), never on an error or at mount
    rd = u[u.index("function read() {"):u.index("export const slotRead")]
    assert rd.index("    if (!next) { after(); return; }") < rd.index("answered = true") < rd.index("    if (moved || first) tell();")
    assert u.count("answered = true") == 1 and "answered = false;" in u
    # every page that offers an action or shows its run's end word reads them (Devices has neither: whyNot only)
    for name, needs in (("home", ("actionsOff(ctx)", "heldEnd(ctx)", "holdOf(")), ("fix", ("actionsOff(ctx)", "heldEnd(ctx)")),
                        ("changes", ("heldEnd(ctx)",)), ("services", ("heldEnd(ctx)",)), ("inetcard", ("heldEnd(ctx)",)),
                        ("vulns", ("heldEnd(ctx)",))):
        src = page(name)
        for n in needs:
            assert n in src, (name, n)
    assert "heldEnd(ctx)" in AN.read_text()
    assert "data-scan-now" not in page("devices") and "END[" not in page("devices")


def test_t08b_r7_no_why_step_or_how_word_says_ended_before_the_first_slot_read():
    """r7 MUST-1 (review 077bab24; the pen's words): before the first slot read answers, a page's why, step and how words come from
    the checking set, never the run's own "ended" / "stopped" words; only while slotRead is false (LAN: never). One helper, words()."""
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert "export const CHECKING_WHY = \"the console is still checking this scan's state\";" in u
    assert "const C = { end: CHECKING, why: CHECKING_WHY, step: CHECKING, first: CHECKING_WHY, how: '' };" in u
    assert "export const words = (ctx) => said(ctx) ?? (slotRead(ctx) ? null : C);" in u
    assert u.index("export const words") < u.index("export const whyNot")
    assert not BANNED.search(u[u.index("export const CHECKING_WHY"):u.index("export const CHECKING_WHY") + 200])
    # every site the review named reads words() (directly, or whyNot, or a model wrapped with whyNot)
    assert "whyNot(ctx, ctx.model, feed.state)" in page("home") and "words(ctx).step" in page("home")
    # Home's headline and lede read the feed's "The scan was stopped before it finished." note, and its short line says
    # "Stopped early": neither before the first slot read (the Stop's own words come first, from W(), as before)
    h = page("home")
    assert "const checking = () => !W() && Boolean(words(ctx));" in h
    assert h.count("const sn = checking() ? null : stopNote();") == 2 and h.count("stopNote()") == 4   # headline, lede, the score slot, its definition
    assert "const short = !live && !checking() && SHORT.includes(feed.state.run.state) ?" in h
    hd, ld = h.index("function headline()"), h.index("function lede()")
    assert h.index("if (W()) return", hd) < h.index("const sn = checking() ? null : stopNote();", hd)
    assert h.index("if (W()) return", ld) < h.index("const sn = checking() ? null : stopNote();", ld)
    assert page("fix").count("whyNot(ctx, model, s)") == 2 and "model.uncheckedWhy" not in page("fix")
    for name in ("devices", "vulns"):
        assert "const model = { ...ctx.model, uncheckedWhy: (st) => whyNot(ctx, ctx.model, st) };" in page(name), name
    assert "because ${esc(whyNot(ctx, M, s))}." in page("inetcard") and "M.uncheckedWhy" not in page("inetcard")
    assert "first = sw ? sw.first" in page("services") and "const sw = words(ctx)" in page("services")
    a = AN.read_text()
    assert a.count("WD()") >= 8 and "unc() && st === 'stopped'" not in a
