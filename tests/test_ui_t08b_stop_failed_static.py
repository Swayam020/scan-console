"""SAFETY T08b stop_failed (pen, 27 Nov): while the frame's Stop did not confirm (ctx.stopFailed()), no page of ui-2's says the
run stopped, ended or finished, and none offers to run it again. Home, Fix first, Findings, Devices, Changes, Services, Scope,
Internet and Analyst; each re-renders when the Stop's lines change (the frame calls viz.stopChanged()). Evidence: the T13
failed-stop render (/data/agentic/p2b-renders-20261127/t13/failed-stop/*.txt). Static pins, one test per page."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
AN = Path(__file__).resolve().parent.parent / "app" / "static_analyst" / "pipeline" / "main.js"
P = UI / "pages"
BANNED = re.compile(r"\b(stopped|ended|finished|again)\b", re.I)
SEL = "'.ui-stop [data-stop-line=\"failed\"], .ui-stop [data-stop-note]'"


def page(name):
    return (P / f"{name}.js").read_text()


def strings(src):
    """the module's single-quoted string constants"""
    return re.findall(r"export const [A-Z_]+ = '([^']*)'", src)


def test_t08b_words_are_the_bars_own_and_say_no_end():
    u = page("unconfirmed")
    frame = (UI / "frame.js").read_text()
    assert "export const UNCONF = 'The scan did not confirm it stopped';" in u
    assert "const STOP_FAILED = 'The scan did not confirm it stopped';" in frame
    words = strings(u)
    assert len(words) == 4
    for w in words:   # "did not confirm it stopped" is the bar's own phrase; nothing else may say stopped / ended / finished / again
        assert not BANNED.search(w.replace("confirm it stopped", "")), w
    assert "export const unconfirmed = (ctx) => Boolean(ctx && typeof ctx.stopFailed === 'function' && ctx.stopFailed());" in u
    assert "export const whyNot = (ctx, model, state) => (unconfirmed(ctx) ? WHY_UNCONF : model.uncheckedWhy(state));" in u
    assert "export const isThisRun = (ctx, site, runId) => site === ctx.site && runId === ctx.runId;" in u
    # the frame hands every page its stopFailed and calls stopChanged when the Stop's lines change
    assert "const PAGE_CTX = { model, openDevice, openCve, stopFailed, stopping," in frame
    assert "viz?.stopChanged?.();" in frame


def test_t08b_home():
    h = page("home")
    assert "import { UNCONF, END_UNCONF, NOTE_UNCONF, unconfirmed, isThisRun, whyNot } from './unconfirmed.js';" in h
    assert "const unc = () => unconfirmed(ctx);" in h
    assert "const endOf = (site, id, st) => (unc() && isThisRun(ctx, site, id) ? END_UNCONF : endWord(st));" in h
    # kicker, headline and lede: the bar's words, before any stopped / ended line
    k = h.index("function kicker()")
    assert h.index("if (unc()) return `<p class=\"hm-kicker\">${where} Started", k) < h.index("Scanned ${esc(fmtTime(run.started))}", k)
    hd = h.index("function headline()")
    assert h.index("if (unc()) return `<h1 class=\"hm-h\">", hd) < h.index("const sn = stopNote();", hd)
    ld = h.index("function lede()")
    assert h.index("if (unc()) return `<p class=\"hm-lede\">", ld) < h.index("const sn = stopNote();", ld)
    assert "ctx.model.uncheckedWhy" not in h and "whyNot(ctx, ctx.model, feed.state)" in h
    # This scan: the status word, the steps and the note under them
    assert "<b class=\"hm-end\">${esc(unc() ? END_UNCONF : endWord(run.state))}</b>" in h
    assert "<span>${w === 'stopped' && unc() ? 'not confirmed' : STEP_WORD[w]}" in h
    assert "${byName.size && unc() ? '<p class=\"quiet small\">The Stop did not confirm:" in h
    # the network card and the Scans list: this run only (another network's latest finished scan stays as it is)
    assert "${unc() && isThisRun(ctx, s.site, latest.id) ? 'Latest scan' : 'Latest finished scan'}" in h
    assert "endOf(s.site, latest.id, run.state)" in h and "endOf(s.site, lastRun.id, sr.state)" in h
    assert "const mine = Boolean(lastRun && unc() && isThisRun(ctx, s.site, lastRun.id));" in h
    assert "<dt>${mine ? 'Last scan' : 'Last finished'}</dt>" in h
    assert "from its latest ${unc() ? '' : 'finished '}scan.</p>" in h
    assert "each from its latest ${unc() ? '' : 'finished '}scan</p>" in h
    assert "stopChanged() { last = ''; render(); }" in h


def test_t08b_fix_first():
    f = page("fix")
    assert "import { END_UNCONF, unconfirmed, whyNot } from './unconfirmed.js';" in f
    assert "const k = { model, ui, where: where(), unc };" in f
    assert "model.uncheckedWhy" not in f and f.count("whyNot(ctx, model, s)") == 2
    assert "${model.ON_LAN || unc ? '' : ' Run the scan again to get a plan.'}" in f    # no run-again under a failed stop
    assert "const end = k.unc ? END_UNCONF : endWord(d.s.run && d.s.run.state);" in f
    assert "stopChanged() { last = ''; render(); }" in f


def _wraps_model(src):
    assert "import { " in src and "whyNot" in src and "from './unconfirmed.js';" in src
    assert "const model = { ...ctx.model, uncheckedWhy: (st) => whyNot(ctx, ctx.model, st) };" in src
    m = src.index("export function mount(")
    assert "const { model, ui } = ctx;" not in src[m:m + 300]
    assert "stopChanged() { drawAll(); }" in src


def test_t08b_findings():
    v = page("vulns")
    _wraps_model(v)
    assert "const k = { feed, model, ui, f, unc: () => unconfirmed(ctx) };" in v
    assert "const end = unc?.() ? END_UNCONF : { stopped: 'Stopped'," in v
    assert "const how = unc?.() ? ', whose stop was not confirmed' : { stopped: ', which was stopped part way'," in v
    assert "view.coverage({ feed, model, ui, unc })" in v and "summary(sd, { feed, model, ui, f, unc })" in v


def test_t08b_devices():
    d = page("devices")
    _wraps_model(d)
    assert "const ST = stRows(model, feed);" in d      # the not-checked hint reads the wrapped model


def test_t08b_changes():
    c = page("changes")
    assert "import { unconfirmed } from './unconfirmed.js';" in c
    assert c.index("${unconfirmed(ctx) ? 'The scan did not confirm it stopped, so it was not compared") < c.index("'This scan stopped before it could be compared")
    assert "${unconfirmed(ctx) ? `<p class=\"quiet\">${nowDay} · <b class=\"ch-end\">did not confirm it stopped</b></p>` : END[s.run.state]" in c
    assert "stopChanged() { last = ''; render(); }" in c


def test_t08b_services():
    s = page("services")
    assert "import { END_UNCONF, unconfirmed } from './unconfirmed.js';" in s
    assert "const unc = unconfirmed(ctx), first = unc ? 'the scan did not confirm it stopped' : 'the scan stopped first';" in s
    assert s.count("the scan stopped first") == 1      # only in `first`: every line says it through `first`
    assert s.count("${first}") == 4      # the name cell, the stop line, notYet, Out of support
    assert "<b class=\"sv-end\">${esc(unc ? END_UNCONF : model.capFirst(rs))}</b>" in s
    assert "stopChanged() { render(); }" in s


def test_t08b_scope_says_no_end_word():
    assert not BANNED.search(page("scope"))


def test_t08b_internet():
    i = page("internet")
    assert "import { END_UNCONF, unconfirmed, whyNot } from './unconfirmed.js';" in i
    assert "const word = unconfirmed(ctx) ? END_UNCONF : END[s.run.state] || 'Ended'," in i
    assert "M.uncheckedWhy" not in i and "because ${esc(whyNot(ctx, M, s))}." in i
    assert "stopChanged() { sc.render(); }," in i


def test_t08b_analyst():
    a = AN.read_text()
    assert "import { UNCONF, END_UNCONF, unconfirmed } from '/static/ui/pages/unconfirmed.js';" in a
    # the frame mounts this view without ctx.stopFailed: the frame's own DOM test, word for word
    assert f"const unc = () => unconfirmed(ctx) || [...document.querySelectorAll({SEL})].some((l) => !l.hidden);" in a
    assert SEL in (UI / "frame.js").read_text()
    assert "const runWord = (st) => (unc() && st !== 'running' && st !== 'idle' ? END_UNCONF : RUN_WORD[st] || st);" in a
    assert "const stWord = (st) => (unc() && st === 'stopped' ? 'Not confirmed' : WORD[st] || st);" in a
    # every run or stage word goes through them
    assert len(re.findall(r"RUN_WORD\[", a)) == 1 and len(re.findall(r"(?<!RUN_)WORD\[", a)) == 1
    assert a.count("unc() ? END_UNCONF : 'Run ended'") == 2
    assert "${unc() ? 'last seen at' : 'ended at'} ${clockD(s.finished_t)}" in a
    assert "stopped: unc() ? 'What the engine wrote' : 'Why it stopped' }" in a
    assert "(unc() ? `${UNCONF}.` : 'The run has ended.')" in a
    assert "unc() ? `${UNCONF}: its tools may still be running." in a
    assert "${V.run.finished && !unc() ? ` · ${fmtClockTime(V.run.finished)}` : ''}" in a
    assert "stopChanged() { dirty.flow = dirty.head = dirty.detail = dirty.log = dirty.full = dirty.note = true; kick(true); }," in a
