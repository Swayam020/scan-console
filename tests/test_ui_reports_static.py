"""B1 Reports (design 3, frames design-round5-pages/03-reports, -stopped, -empty, -running; paper), read as text: Report, PDF
and CSV are real links (CSV loopback only, and only for a run that checked known vulnerabilities); Make report is unchanged;
running, stopped and not-checked words from the frames; the preview writes only what the page's data has (grey bars for the
rest); "Not set up yet" panels, never "Soon"; every figure through model.totals."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
RP = UI / "pages" / "reports.js"
UNCONF = UI / "pages" / "unconfirmed.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _fn(text, head, end):
    return text[text.index(head):text.index(end, text.index(head))]


def test_report_pdf_and_csv_are_real_links_and_csv_is_loopback_only():
    rp = _code(RP.read_text())
    act = _fn(rp, "const actions = (live, ran, state) => {", "\n  };")
    assert "have.html ? `<a class=\"btn rp-btn solid\" href=\"${base}/report\" target=\"_blank\" rel=\"noopener\">Report</a>${pdf}${annex}`" in act   # NEXT 168: the annex link after the PDF (loopback only)
    assert "have.pdf ? `<a class=\"btn rp-btn\" href=\"${base}/report.pdf\" target=\"_blank\" rel=\"noopener\">PDF</a>`" in act
    assert "const csv = !ctx.lan && ran ? `<a class=\"btn rp-btn\" href=\"${base}/cves.csv\" download>CSV</a>` : '';" in act
    assert "<a class=\"btn rp-btn\" href=\"#/history\">Compare in History</a>" in act
    # the route the CSV link names exists, and the LAN view does not serve it (so the link is never offered there)
    assert '@router.get("/runs/{site}/{run_id}/cves.csv")' in (REPO / "app" / "web_runs.py").read_text()
    sec = (REPO / "app" / "security.py").read_text()
    lan = sec[sec.index("LAN_ROUTE_PATTERNS: tuple"):sec.index("LAN_ROUTES =")]
    assert "report\\.pdf" in lan and "cves" not in lan


def test_a_running_scan_has_no_report_button_to_press():
    act = _fn(_code(RP.read_text()), "const actions = (live, ran, state) => {", "\n  };")
    lines = [x.strip() for x in act.split("\n")[1:3]]
    assert lines[0].startswith("if (state === HELD) return")               # B1 failed stop first: a held run makes no report either
    first = lines[1]
    assert first.startswith("if (live) return '<span class=\"btn rp-btn\" aria-disabled=\"true\">Report</span>")
    assert "The report is written as the scan runs and is ready when it finishes." in first and "<a " not in first


def test_make_report_is_kept_loopback_only():
    rp = _code(RP.read_text())
    assert "const mk = ctx.lan || have.html === null ? '' : `<button class=\"btn rp-btn solid\" data-make-report${making ? ' disabled' : ''}>Make report</button>`;" in rp
    assert rp.count("postForm(") == 1 and "new URLSearchParams({ token: ctx.token })" in rp


def test_the_other_scans_are_read_from_their_own_feeds():
    rp = _code(RP.read_text())
    assert rp.count("getJSON(") == 1
    assert "snaps.set(run.id, { t: model.totals(f.state), ran: matchingRan(f.state) && !model.noneChecked(f.state), report: snap?.run?.report || {}, mark: f.meta.stop_unconfirmed === true });" in rp   # NEXT 162 b: + its LAN flag
    lst = _fn(rp, "function list() {", "\n  }\n")
    assert "s.report.html ? `<a href=\"${rb}/report\"" in lst and "'<span class=\"rp-quiet\">No report yet</span>'" in lst
    assert "s && s.ran ? num(s.t.matches) : '—'" in lst                                # not checked is a dash, never 0
    assert "'<span class=\"rp-why\"> · not all checked</span>'" in lst


def test_states_words_from_the_frames():
    rp = _code(RP.read_text())
    for words in ("The report is <span class=\"hl\">written as the scan runs</span>.",
                  "It is ready when the scan finishes. The figures below say “so far” until then.",
                  "<span class=\"hl\">known vulnerabilities were not checked</span>.",
                  "The steps not finished read “not checked”, never zero.",
                  "report is <span class=\"hl\">ready to open</span> and download.",
                  "Not checked yet: devices are checked for known vulnerabilities later in this scan.",
                  "Nothing to confirm: the known-vulnerability check did not run.", "Nothing to confirm yet.",
                  "The report of what was found before the stop.", "Checked so far", "Not checked yet",
                  "What this report checked, and what it did not", "Scans of this site"):
        assert words in rp, words
    assert "kv(sf ? (checking() ? 'State' : 'Stop') : CUT.includes(state) ? 'Ended' : 'Finished'," in rp   # B1: a held run says "Stop" ("State" before the first read, r5), never Ended/Finished
    assert "live && lan.kev == null ? '<span class=\"muted\">Not checked yet</span>'" in rp
    assert "grade" not in rp.lower() and "score" not in rp.lower().replace("no score", "")


def test_the_preview_writes_only_what_the_page_has():
    rp = _code(RP.read_text())
    pv = _fn(rp, "function preview(live, lan, state) {", "\n  }\n")
    # SAFETY item 4 #27: Authorisation = the feed's free-run sentence (Settings' rule), "Not read" otherwise, a bar only while live
    assert "mv('Authorisation', auth, 'rp-sh-wrap')" in pv and "mv('Run window', win, 'rp-sh-wrap')" in pv and "mv('Report generated', gb(110))" in pv
    assert "const eng = feed.meta.engagement || {}, engRead = !!(eng.id && eng.from);" in pv          # final review N1
    assert "const free = !eng.id && feed.meta.authorisation ? feed.meta.authorisation : null;" in pv
    assert "const auth = live || engRead ? gb(120) : free ? esc(free.sentence) : '<span class=\"muted\">Not read</span>';" in pv
    assert "${gb(96)} · site ${esc(ctx.site)}" in pv                                     # the report's own organisation name is not in the feed
    assert "[gb(34), 'High and critical findings'], [gb(34), 'Findings, all severities']" in pv
    assert '"title": "Internal Network Scan"' in (REPO / "scanengine" / "report.py").read_text()   # the engine's fixed title


def test_features_not_set_up_say_so_never_soon():
    rp = _code(RP.read_text())
    assert "Soon" not in rp and "data-soon" not in rp and "Download all" not in rp
    assert rp.count("<span class=\"rp-chip\">Not set up yet</span>") == 2
    assert "No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here." in rp
    assert "Next: needs repeating scans (Monitoring) and a mail account." in rp and "Next: a pack for the framework you follow." in rp
    sched = _fn(rp, "const sched = `", "</section>`;")
    assert "<button" not in sched and "<input" not in sched and "${" not in sched     # no form, no control, no number


def test_a_run_that_ended_part_way_says_so_in_its_head():
    # review B1-hr SHOULD 2: stopped / interrupted / failed / partial runs that did check vulnerabilities name it in the h1
    rp = _code(RP.read_text())
    hd = _fn(rp, "function headline(state, live, ran, run) {", "\n  }\n")
    assert "const cut = CUT.includes(state) ? `This scan ${CUT_HEAD[state]}; ` : state === 'partial' ? 'This scan partly finished; ' : '';" in hd
    assert hd.index("const cut =") < hd.index("if (have.html === false) return [`The ${day}")
    assert "if (cut && have.html) return [`${cut}its report is <span class=\"hl\">ready to open</span> and download.`, sub];" in hd
    assert "if (cut) return [`${cut}this is its report.`, sub];" in hd


def test_a_report_not_looked_at_yet_is_not_called_missing():
    lst = _fn(_code(RP.read_text()), "function list() {", "\n  }\n")
    assert "const rep = !s || s.report.html === null ? '' :" in lst                      # null: not probed yet (NIT 1)


IMPORT = "import { unconfirmed, stopping as isStopping, readSlot, failedRun, holdOf, holdWords, heldSaid, words, perRun } from './unconfirmed.js';"
HOLD_CALL = "const k = holdOf(ctx, { newest: newest.has(r.id) && (!ctx.lan || !LIVE.includes(r.state)), shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });"   # NEXT 162 c L99: + read; NEXT 162 b MUST-1: each run's hold, through the one helper (its loopback branch: heldNewest + own)
HOLD_LOOP = "  if (!heldNewest(ctx, newest) && !own) return read === true && mark === undefined && unconfirmed(ctx) ? 'checking' : null;"


def test_b1_reports_reads_the_one_copy_of_the_stop_test():
    # pen 18:57 + 19:0x: Reports reads ui-2's pages/unconfirmed.js (the frame's test, its DOM test, the manager's slot), never a
    # copy of its own; the slot is read for this mount, read again when the Stop's lines change, and let go on destroy
    p = _code(RP.read_text())
    u = (UI / "pages" / "unconfirmed.js").read_text()
    for name in ("export const unconfirmed = (ctx)", "export const stopping = (ctx)", "export function readSlot(ctx, then)"):
        assert name in u
    assert IMPORT in p and "const stopFailed = () => unconfirmed(ctx);" in p and "const stopping = () => isStopping(ctx);" in p
    assert "data-stop-line" not in p and "data-stop-note" not in p and "/api/scan/state" not in p
    assert "const slot = readSlot(ctx, () => { if (!gone) { obsSig = stopSig(); reread(); last = ''; dirty = true; } });" in p
    assert "const stopSig = () => `${stopFailed()}|${stopping()}|${failedRun(ctx)}`;" in p   # pen 29 Nov: the NEXT 201 class on Reports
    assert "if (sig !== obsSig) { obsSig = sig; slot.again(); reread(); last = ''; dirty = true; }" in p
    # review SHOULD-2 (3419bba8): the re-read body and the gen check, exact and in order (as History pins its own)
    assert ("  const reread = () => { if (gone || stopSig() === lastStop) return; lastStop = stopSig(); gen += 1;\n"
            "    for (const [id, v] of [...snaps]) if (v && (v === 'failed' || v.mark !== true)) snaps.delete(id);\n"
            "    for (const r of toRead()) load(r); };") in p
    assert "    snaps.set(run.id, null);\n    const g = gen;\n" in p
    gen_line = "    if (g !== gen) { snaps.delete(run.id); if (!gone) load(run); return; }"
    assert p.count(gen_line) == 1
    assert p.index("} catch { snaps.set(run.id, 'failed'); }") < p.index(gen_line) < p.index("if (!gone) { last = ''; dirty = true; }", p.index(gen_line) - 1)
    assert "destroy() { gone = true; slot();" in p


def test_b1_a_failed_stop_is_never_read_as_stopped_ended_or_finished():
    # pen 17:58 sweep (kit RC) + B1 r3 (review r2 MUST-2, SHOULD-2): under a failed stop, or one under way, Reports said "stopped
    # part way", "Ended", a "Stopped" row and the feed's "stopped before it finished" note. The held run is the site's latest
    # running/stopped/interrupted run (fail closed: nothing says which run the Stop is about), whichever run is on screen
    p = _code(RP.read_text())
    assert "const stopFailed = () => unconfirmed(ctx);" in p and "const stopping = () => isStopping(ctx);" in p
    held = _fn(p, "function heldNow() {", "const plural")
    # r4 MUST-1 (round 3): the NEWEST run whatever its state (a failed stop's run can read done or partial), never by state
    assert "HELD_FROM" not in p
    assert "const ownStop = () => Boolean((typeof ctx.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx.stopping === 'function' && ctx.stopping()));" in p
    # NEXT 162 b (L99 re-anchor): every run (the listed ones, then the shown one) through holdOf, whose loopback branch is
    # heldNewest's newest (r5: a Stop out, or the slot not read yet) or the shown run under its own Stop (ownStop's test): as before
    assert HOLD_CALL in held and HOLD_LOOP in UNCONF.read_text()
    # SAFETY (pen, after history.js N2): loopback holds the list's newest whatever the list holds, and an unlisted shown run too
    assert "const listed = runs.some((r) => r.id === ctx.runId);" in held
    assert "const newest = new Set(ctx.lan ? [listed ? runs[0].id : ctx.runId] : [runs[0]?.id, listed ? null : ctx.runId].filter(Boolean));" in held
    assert "for (const r of [...runs.filter((x) => x.id !== ctx.runId), { id: ctx.runId, state: feed.state.run.state }]) {" in held
    assert "return ids.size ? { ids, failed: stopFailed() || ids.get(ctx.runId) === 'failed' } : null;" in held
    assert "const hn = heldNow();\n    heldIds = hn ? hn.ids : new Map(); heldFailed = Boolean(hn && hn.failed);" in p
    assert "sf = heldIds.has(ctx.runId), state = sf ? HELD : s.run.state, ended = !live && !sf && state !== 'idle';" in p
    head = _fn(p, "function headline(", "const actions")
    assert head.index("if (state === HELD && !heldFailed)") < head.index("if (state === HELD)") < head.index("if (live)")
    assert "`<span class=\"hl\">${UNCONF}</span>: it may still be running.`" in head   # NEXT 217: the one sentence
    assert "This scan is <span class=\"hl\">stopping</span>." in head
    assert "const heldWord = (id = ctx.runId) => { const k = heldIds.get(id); return k === 'failed' ? END_UNCONF : holdWords(ctx, k)?.end ?? 'Stopping…'; };" in p   # r5: Checking… before the first read (NEXT 162 b: per run)
    assert "const result = sf ? `<span class=\"rp-state warn\">${esc(heldWord())}</span>` : live ?" in p
    assert "kv(sf ? (checking() ? 'State' : 'Stop') : CUT.includes(state) ? 'Ended' : 'Finished', sf ? `<span class=\"muted\">${heldFailed ? 'Not confirmed: it may still be running' : checking() ? 'Checking…' : 'Under way: not confirmed yet'}</span>`" in p
    assert "!(sf && (n.kind === 'stopped' || n.kind === 'failed'))" in p            # r7 follow-up: nor "could not finish"
    assert "live || state === HELD || !s.run.finished ? gb(130)" in p
    assert "state = heldIds.has(r.id) ? HELD : cur ? feed.state.run.state : r.state" in p
    assert "state === HELD ? `<b class=\"rp-end\">${esc(heldWord(r.id))}</b>`" in p   # NEXT 162 b: the row's own hold


def _held_ids(runs, run_id, failed, stopping, own=False, read=True):
    """heldNow(), line for line (read: the first slot read has answered; heldNewest(ctx, true) = a Stop out or not read yet)"""
    if not failed and not stopping and read:
        return set()
    newest = runs[0]["id"] if any(r["id"] == run_id for r in runs) else run_id
    return {x for x in (newest, run_id if own else None) if x}


def test_b1_the_held_report_is_the_latest_whichever_run_is_shown():
    # review r2 MUST-2: ?run=<older> held the older run and left the failed one "Stopped · not all checked" with Make report
    runs = [{"id": "c", "state": "stopped"}, {"id": "b", "state": "done"}, {"id": "a", "state": "stopped"}]
    assert _held_ids(runs, "a", True, False) == {"c"}                               # a keeps its report
    assert _held_ids(runs, "a", True, False, own=True) == {"c", "a"}                # r2's rule: the frame's own Stop holds a too
    assert _held_ids(runs, "c", True, False) == {"c"} and _held_ids(runs, "c", False, True) == {"c"}
    assert _held_ids([{"id": "b", "state": "done"}], "c", True, False) == {"c"}     # a run newer than the boot list
    assert _held_ids(runs, "a", False, False) == set()


def test_b1_a_failed_stop_whose_run_reads_done_or_partial_holds_its_report():
    # round 3 MUST-1: a failed stop's run can read done or partial; it is held (no Finished, no Make report, no CSV), never an
    # older run in its place
    for state in ("done", "partial"):
        runs = [{"id": "c", "state": state}, {"id": "b", "state": "stopped"}]
        assert _held_ids(runs, "c", True, False) == {"c"} and _held_ids(runs, "b", True, False) == {"c"}


def test_b1_no_report_is_made_while_a_stop_is_not_confirmed():
    # also while a stop is under way (review r2 SHOULD-2: the report route is open in the gap while a tool may still write)
    p = _code(RP.read_text())
    acts = _fn(p, "const actions = (live, ran, state) => {", "const gb =")
    first = acts[:acts.index("if (live)")]
    assert "if (state === HELD)" in first and "data-make-report" not in first and "cves.csv" not in first
    assert "Make report waits until the stop is confirmed: the scan may still be running." in first
    # r3 NIT-3: a Stop poll that changes neither test draws nothing
    assert "let obsSig = stopSig();" in p
    # r4 SHOULD-1: a run that ends or a report probe while the page is open reads the slot again (another tab's stop)
    assert "const offs = ['reset'].map((ev) => feed.on(ev, () => { slot.again(); dirty = true; }));" in p
    assert "const onProbed = () => { slot.again(); last = ''; dirty = true; };" in p
    assert p.index("const slot = readSlot(ctx,") < p.index("const offs = ['reset']") < p.index("const onProbed = ")
    assert "const sig = stopSig();\n    if (sig !== obsSig) { obsSig = sig; slot.again(); reread(); last = ''; dirty = true; }" in p
    assert "obs?.disconnect();" in p


def test_b1_r5_reports_holds_the_newest_run_until_the_first_slot_read():
    # B1 r5 (r6 MUST-1's class, REHEARSAL 3 tool smoke 27 Nov): with the state route held, Reports said "Finished" and offered Make
    # report and CSV for the newest run before anything had said a Stop is not out. Before the first slot read it is held
    # (heldNewest: the held actions, no Make report, no CSV), its word is heldEnd's "Checking…", its head and note say no end word,
    # a click drawn before the hold prints nothing, and the first answer draws again. LAN: slotRead() is true there (unchanged).
    p = _code(RP.read_text())
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert "export const heldNewest = (ctx, newest) => newest === true && actionsOff(ctx);" in u
    assert "export const actionsOff = (ctx) => Boolean(said(ctx)) || !slotRead(ctx);" in u
    assert "export const slotRead = (ctx) => Boolean(ctx && (ctx.lan || answered));" in u
    assert IMPORT in p
    assert "const checking = () => !heldSaid(ctx) && Boolean(words(ctx));" in p     # r7: words(ctx), the checking set
    assert "export const words = (ctx) => said(ctx) ?? (slotRead(ctx) ? null : C);" in u
    held = _fn(p, "function heldNow() {", "const plural")
    assert HOLD_CALL in held and HOLD_LOOP in u   # NEXT 162 b re-anchor: heldNewest inside holdOf
    head = _fn(p, "function headline(", "const actions")
    assert head.index("if (state === HELD && checking())") < head.index("if (state === HELD && !heldFailed)")
    chk = head[head.index("if (state === HELD && checking())"):head.index("if (state === HELD && !heldFailed)")]
    assert "<span class=\"hl\">Checking…</span> the state of this scan." in chk and not re.search(r"(?i)finish|stopp?ed|ended", chk)
    assert "`Make report waits: ${esc(words(ctx).first)}. What was found so far is below;" in chk
    acts = _fn(p, "const actions = (live, ran, state) => {", "const gb =")
    first = acts[:acts.index("if (live)")]
    assert "Make report" not in first.replace("Make report waits", "") and "cves.csv" not in first
    assert "${checking() ? `Make report waits: ${esc(words(ctx).why)}.` :" in first
    mk = _fn(p, "async function makeReport() {", "const onClick")
    assert mk.index("if (heldNow()?.ids.has(ctx.runId)) { last = ''; dirty = true; return; }") < mk.index("making = true;") < mk.index("postForm(")
    # the model: not read yet holds the newest, like a Stop out; once read with no Stop, nothing is held
    runs = [{"id": "c", "state": "done"}, {"id": "b", "state": "stopped"}]
    assert _held_ids(runs, "c", False, False, read=False) == {"c"} and _held_ids(runs, "b", False, False, read=False) == {"c"}
    assert _held_ids(runs, "c", False, False, read=True) == set()
