"""app/static_analyst/scan/: the "Scan this network" page (P3 Task 4), read as text.

Spec 2026-11-25-p3-scan-this-network-design.md §5.3, §6 and pinned 9 + 14: no typed field reaches the
engine, the confirm buttons come after the last bound value, every engine value goes through esc(),
the Stop link is only for this console's own run, and every call goes through one send() (one click =
one POST). The request allow-list for this folder is in tests/test_static_ui.py.
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
SCAN = REPO / "app" / "static_analyst" / "scan"
PAGE = SCAN / "page.js"
STYLE = SCAN / "style.css"
TOKENS = REPO / "app" / "static" / "ui" / "tokens.css"


def _page():
    return PAGE.read_text()


# -- a small JS walker: strings, template literals (with ${} nesting), comments, ( [ { depth ----------------------
# page.js holds no regex literal (test_the_page_has_no_regex_literal), so a `/` is division or a comment.

def _end_of_string(t, i):
    q, i = t[i], i + 1
    while t[i] != q:
        i += 2 if t[i] == "\\" else 1
    return i + 1


def _end_of_template(t, i, subs):
    i += 1
    while t[i] != "`":
        if t[i] == "\\":
            i += 2
            continue
        if t.startswith("${", i):
            j = _end_of_code(t, i + 2, "}", subs)
            subs.append(t[i + 2:j])
            i = j + 1
            continue
        i += 1
    return i + 1


def _end_of_code(t, i, closer, subs):
    """The index of `closer` at depth 0 from i (len(t) when closer is None); substitutions go to subs."""
    depth = 0
    while i < len(t):
        c = t[i]
        if t.startswith("//", i):
            i = t.find("\n", i)
            i = len(t) if i < 0 else i
            continue
        if t.startswith("/*", i):
            i = t.index("*/", i) + 2
            continue
        if c in "'\"":
            i = _end_of_string(t, i)
            continue
        if c == "`":
            i = _end_of_template(t, i, subs)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                assert c == closer, (c, closer, t[max(0, i - 60):i + 20])
                return i
            depth -= 1
        elif c == ";" and closer == ";" and depth == 0:
            return i
        i += 1
    assert closer in (None, ";"), closer
    return i


def _subs(text):
    """Every ${...} expression in the text, at every nesting depth."""
    out = []
    _end_of_code(text, 0, None, out)
    return out


def _top(e):
    """(index, char) for each character of e at depth 0, outside strings and templates."""
    i, depth = 0, 0
    while i < len(e):
        c = e[i]
        if c in "'\"":
            i = _end_of_string(e, i)
            continue
        if c == "`":
            i = _end_of_template(e, i, [])
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0:
            yield i, c
        i += 1


def _ternary(e):
    """(condition, then, else) when e is a ternary at its top level, else None."""
    chars = list(_top(e))
    q = None
    for k, (i, c) in enumerate(chars):
        if c == "?" and e[i + 1:i + 2] not in (".", "?") and e[i - 1:i] != "?":
            q = i
            break
    if q is None:
        return None
    nest = 0
    for i, c in chars:
        if i <= q:
            continue
        if c == "?" and e[i + 1:i + 2] not in (".", "?") and e[i - 1:i] != "?":
            nest += 1
        elif c == ":":
            if nest == 0:
                return e[:q], e[q + 1:i], e[i + 1:]
            nest -= 1
    return None


def _args(inner):
    cuts = [i for i, c in _top(inner) if c == ","]
    parts, start = [], 0
    for i in cuts:
        parts.append(inner[start:i])
        start = i + 1
    parts.append(inner[start:])
    return [p.strip() for p in parts]


# HTML builders: functions in page.js that return markup built by the same rules (each is checked below)
BUILDERS = ("callBtn", "scanningCard", "ownRunLine", "runCard", "stopFailedScreen", "stoppingScreen", "screenHTML", "stepsHTML", "pageHTML", "startingScreen", "startScreen", "staleScreen",
            "noAnswerScreen", "refusedScreen", "chooseScreen", "askScreen", "coverScreen", "coverCard", "ranScreen",
            "banners", "agreement", "lineRow", "confirmBar", "gridPanel", "countLine",
            "ownRunScreen", "liveHref", "firstRunScreen", "gridFacts", "byHand",        # B1 (27 Nov): the carbon look's builders
            "notStartedScreen",                                                  # NEXT 172 (2)
            "launchingScreen",                                                   # A1 (#32)
            "namedLine", "offerScreen", "oldStoppingScreen")                    # NEXT 468 r1 (MF3)
SAFE_CALLS = ("esc",) + BUILDERS


def _safe(e):
    """True when the expression's output is markup made only of literals, esc(...) and the builders."""
    e = e.strip()
    if not e:
        return False
    if e[0] == "`" and _end_of_template(e, 0, []) == len(e):
        return True                                   # its own ${} are checked one by one
    if e[0] in "'\"" and _end_of_string(e, 0) == len(e):
        return True
    if e[0] == "(" and _end_of_code(e, 1, ")", []) == len(e) - 1:
        return _safe(e[1:-1])
    t = _ternary(e)
    if t:
        return _safe(t[1]) and _safe(t[2])
    m = re.match(r"([A-Za-z_$][\w$]*)\(", e)
    if m and _end_of_code(e, m.end(), ")", []) == len(e) - 1:
        if m.group(1) == "each":                      # each(list, (x) => <markup>)
            args = _args(e[m.end():-1])
            arrow = re.match(r"\(?[\w\s,]*\)?\s*=>\s*", args[1]) if len(args) == 2 else None
            return bool(arrow) and _safe(args[1][arrow.end():])
        return m.group(1) in SAFE_CALLS
    return False


def _function_body(text, name):
    m = re.search(r"(?:export\s+)?(?:async\s+)?function\s+" + name + r"\s*\(", text)
    assert m, name
    open_ = text.index("{", _end_of_code(text, m.end(), ")", []))
    return text[open_ + 1:_end_of_code(text, open_ + 1, "}", [])]


def _returns(body):
    out = []
    for m in re.finditer(r"\breturn\b", body):
        out.append(body[m.end():_end_of_code(body, m.end(), ";", [])].strip())
    return out


def test_the_walker_sees_what_the_rules_need():
    assert _subs("a = `x ${esc(b)} ${c ? `${d}` : ''}`;") == ["esc(b)", "d", "c ? `${d}` : ''"]
    assert _safe("esc(line)") and _safe("a ? `<b>` : ''") and _safe("x ? esc(y) : z ? 'q' : callBtn('a', {})")
    assert _safe("each(sc.lines, (line) => lineRow(line))") and _safe("each(xs, (q, i) => `<i>`)")
    for bad in ("line", "a.b", "x ? line : ''", "each(xs, (x) => x)", "esc(a) + b", "foo(a)", "a || esc(b)", "String(v)"):
        assert not _safe(bad), bad
    assert _ternary("a?.b ? c : d") == ("a?.b ", " c ", " d") and _ternary("a ?? b") is None


def test_the_page_has_no_regex_literal():
    """The walker above treats `/` as division; a regex literal could hide a quote from it."""
    code = re.sub(r"//[^\n]*", "", _page())
    assert not re.search(r"[=(,:!&|?]\s*/[^/*\s]", code), re.search(r"[=(,:!&|?]\s*/[^/*\s]", code)


# -- pinned 9 + 14 -------------------------------------------------------------------------------------------------
def test_no_cidr_input_on_the_scan_page():
    page = _page()
    for tag in ("<input", "<textarea", "<select", "contenteditable"):
        assert tag not in page.lower(), tag
    # no `remove` form field anywhere: not as an object key, a quoted name or a query part (reading choice.remove to
    # show "leaves out" is not a field)
    assert not re.search(r"""[{,]\s*remove\s*:|['"`]remove['"`]|[?&]remove=|\bremove=""", page)
    assert "FormData" not in page and ".value" not in page


def test_confirm_buttons_after_the_last_bound_value():
    page = _page()
    loop = page.index("each(sc.lines, (line) => lineRow(line))")
    for label in ("I am authorised: scan this network", "I am authorised: scan with this site", "Make a new site for this network"):
        assert page.count(label) == 1 and page.index(label) > loop, label
    ask, cover = _function_body(page, "askScreen"), _function_body(page, "coverScreen")
    assert ask.index("agreement(sc)") < ask.index("confirmBar(sc)") and ask.index("gridPanel(a)") < ask.index("agreement(sc)")
    # B1: the confirm sits at the foot of "What you are agreeing to", right after the rows, inside the same panel
    assert "${agreement(sc)}${confirmBar(sc)}</div></section></div>`" in ask
    assert cover.index("agreement(sc)") < cover.index("coverCard(") < cover.index("Make a new site for this network")
    assert "I am authorised: scan this network" in _function_body(page, "confirmBar")
    css = STYLE.read_text()
    assert not re.search(r"position\s*:\s*(sticky|fixed)", css), "no sticky confirm bar (spec §6 change 2)"


def test_screen_lines_are_escaped():
    """Every ${...} in page.js is esc(...), a literal, a builder, a ternary of those, or each() over a builder or a
    template; every builder returns the same; every innerHTML gets the same (the P1 XSS pin, made total)."""
    page = _page()
    subs = _subs(page)
    assert len(subs) > 40
    bad = [s for s in subs if not _safe(s)]
    assert not bad, bad
    for name in BUILDERS:
        rets = _returns(_function_body(page, name))
        assert rets and all(_safe(r) for r in rets), (name, rets)
    rhs = [page[m.end():_end_of_code(page, m.end(), ";", [])].strip() for m in re.finditer(r"\.innerHTML\s*=", page)]
    # a sink may take a local built once, right before, by a safe expression (draw builds first, then assigns)
    built = {m.group(1): page[m.end():_end_of_code(page, m.end(), ";", [])] for m in re.finditer(r"\bconst (\w+) = ", page)}
    ok = lambda r: _safe(r) or (re.fullmatch(r"\w+", r) is not None and len(re.findall(r"\bconst " + r + r" = ", page)) == 1
                                and _safe(built.get(r, "")))
    # ... or a `let` local of draw, assigned once there by a safe builder (draw catches a builder that throws)
    draw = _function_body(page, "draw")
    lets = {m.group(1): draw[m.end():_end_of_code(draw, m.end(), ";", [])]
            for m in re.finditer(r"(?<![\w.])(html|stepsHtml) = ", draw)}
    ok_let = lambda r: r in lets and _safe(lets[r]) and len(re.findall(r"(?<![\w.])" + r + r"\s*=(?!=)", page)) == 1
    assert len(rhs) == 4 and all(ok(r) or ok_let(r) for r in rhs), rhs
    for sink in ("outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in page, sink
    assert "import { esc } from '/static/ui/model.js';" in page        # the frame's own esc (PAGE_CTX ui.esc)
    assert "each(sc.lines, (line) => lineRow(line))" in page and "each(a.refusals, (line) =>" in page


def test_scan_card_only_for_outside_runs():
    """P2 §7.3 (I-7, replaces P3's "Stop it on the classic console" pin): the Scanning card is a run started elsewhere's,
    with no Stop and no link; this console's own run is one line and its run page's link (the run page has the Stop)."""
    page = _page()
    card = _function_body(page, "scanningCard")
    assert "/runs/" not in card and "<a" not in card and "Stop it on the classic console" not in page
    assert "callBtn" not in card and "data-call" not in card and "<button" not in card
    assert '<p><span class="sc-tag">Started outside this console</span></p>' in card       # B1: the tag look, same words
    assert "To stop it: use the console that started it, or check the run's folder under <code>runs/</code> and restart this console" in card
    assert "kill -INT" not in card          # round 3 nit 3: never a kill for a run whose pid this console cannot verify
    assert "This scan's folder is not there yet" in card
    for words in ("Scanning ${esc(", "<p>${esc(progressWords(run))}</p>", "started ${esc(hhmm(run.started))}, running ${esc(mins(run))} min",
                  "refreshes every 10 s", "Results appear when the scan finishes"):
        assert words in card, words
    own = _function_body(page, "ownRunLine")
    assert "Your scan is running" in own
    assert '<a class="btn small" href="/ui?site=${esc(encodeURIComponent(st.site ?? \'\'))}&amp;run=${esc(encodeURIComponent(st.run_id ?? \'\'))}#/dashboard">Watch it live</a>' in own
    assert "/runs/" not in own                                        # P2b: the live dashboard, never the classic run page
    # B1: the dashboard's card (runCard(st), frame.js) is the line and the link as before; the Scan page itself asks for its
    # running screen (runCard(st, true)): this console's own run is ownRunScreen, any other run the same Scanning card
    assert "st && st.here === true && st.site ? (page ? ownRunScreen(st) : ownRunLine(st)) : scanningCard(st)" in _function_body(page, "runCard")
    assert "ph === 'running' ? runCard(st, true)" in _function_body(page, "screenHTML")
    assert "if (st.run.state === 'running') return runCard(st, true);" in _function_body(page, "ranScreen")
    assert "export function runCard(st, page = false)" in page and "export function scanningCard(st)" in page
    screen = _function_body(page, "ownRunScreen")
    assert "/runs/" not in screen and "callBtn" not in screen and "data-call" not in screen and "<button" not in screen
    assert screen.count('href="${liveHref(st)}"') == 3 and "Watch it live" in screen and "Open the live map" in screen
    assert ("return `/ui?site=${esc(encodeURIComponent(st.site ?? ''))}&amp;run=${esc(encodeURIComponent(st.run_id ?? ''))}#/dashboard`;"
            in _function_body(page, "liveHref"))


def test_the_outside_card_says_the_step_and_its_estimate():
    """P2 §7.4: "step 3 of 9, <plain name>, this step about 40 % (estimate)", each part only when sent; over its
    estimate the step is taking longer, with no figure; the whole line through esc()."""
    words = _function_body(_page(), "progressWords")
    assert "if (run.step != null && run.steps != null) parts.push('step ' + run.step + ' of ' + run.steps);" in words
    assert "if (run.step_name != null) parts.push(String(run.step_name));" in words
    assert "if (run.step_over === true) parts.push('this step is taking longer than estimated');" in words
    # one spelling (Live's "4%"), never "about 0 %" (demo walk B10)
    assert "else if (run.step_pct != null) parts.push(Number(run.step_pct) === 0 ? 'this step has just started' : 'this step about ' + run.step_pct + '% (estimate)');" in words
    assert "' %" not in words
    assert "return parts.join(', ');" in words and "`" not in words


def test_jump_to_the_run_page_once_after_the_start():
    """P5, P2-AFTER-START-26N: this console's own run, its site and run id known (phase running), opens its run page once
    per run id (a sessionStorage mark), so coming back to #/scan shows the line and the link, not a second jump."""
    page = _page()
    jump = _function_body(page, "jumpOnce")
    assert "if (!(st && st.phase === 'running' && st.here === true && st.site && st.run_id)) return false;" in jump
    assert jump.index("sessionStorage.getItem(mark)") < jump.index("sessionStorage.setItem(mark, '1')") < jump.index("location.assign(")
    assert "const mark = 'scan-run-opened:' + st.run_id;" in jump
    assert "location.assign('/ui?site=' + encodeURIComponent(st.site) + '&run=' + encodeURIComponent(st.run_id) + '#/dashboard');" in jump
    assert "/runs/" not in jump                                       # P2b: never the classic run page
    assert "catch { return false; }" in jump                       # no storage: no jump (never a jump loop)
    assert page.count("location.assign(") == 1 and page.count("jumpOnce(") == 2   # its definition and one call
    refresh = _function_body(page, "refresh")
    assert refresh.index("publish(st);") < refresh.index("if (jumpOnce(st)) return;") < refresh.index("draw(st);")
    for name in BUILDERS + ("draw", "publish", "readButton", "send", "onClick", "onTopClick"):
        assert "jumpOnce" not in _function_body(page, name), name


def test_starting_words_by_kind():
    """P4, NEXT 119: "Checking this machine's network" only for this console's quickstart call; "A scan is starting" for its
    classic start; P3's outside text kept for here = false."""
    starting = _function_body(_page(), "startingScreen")
    assert "const here = Boolean(st && st.here === true);" in starting
    assert ("here && st.kind === 'quickstart' ? \"Checking this machine's network\" : here ? 'A scan is starting' "
            ": 'A scan is starting outside this console'") in starting


def test_call_buttons_go_through_one_send():
    page = re.sub(r"(^|\s)//[^\n]*", r"\1", _page())            # code only: the comments name send() too
    code = page.split("\n", 1)[1]
    assert "postForm" not in code                                   # item 9: the answer itself, so a refusal can say why
    assert code.count("postAnswer(") == 1 and page.count("postAnswer('/ui/scan', body, 120000)") == 1
    send = _function_body(page, "send")
    assert "postAnswer('/ui/scan', body, 120000)" in send
    assert send.index("if (pending) return null;") < send.index("pending = true;") < send.index("disableCalls();") < send.index("postAnswer(")
    assert "finally { pending = false; }" in send
    assert not re.search(r"\b(setTimeout|setInterval|for|while|do)\b", send), "no timer or loop around the POST"
    # P3-ANSWER-BIND-25N, B-1: only the clicks that answer the held answer carry its id; never `start`
    assert "if (ANSWER_BOUND.includes(fields.action)) body.set('answer', String(shownId ?? ''));" in send
    assert "const ANSWER_BOUND = ['confirm', 'choose', 'use_site', 'new_site', 'cancel'];" in page   # cancel: #34
    dis = _function_body(page, "disableCalls")
    assert "document.querySelectorAll('[data-call]').forEach((b) => { b.disabled = true; });" in dis and "topBtn.disabled = true" in dis
    # send is only ever called from the click handlers (and #34's cancel(), itself called only by onClick on a Cancel button, and
    # NEXT 468 r1's stopEarlier, called only by onClick on the refusal's confirmed Stop), never passed on, never from render or a timer
    calls = [m.start() for m in re.finditer(r"(?<![\w.])send\s*\(", page) if not page[max(0, m.start() - 15):m.start()].endswith("function ")]
    assert len(calls) == 3
    for name in ("onClick", "cancel", "stopEarlier"):
        body = _function_body(page, name)
        assert len(re.findall(r"(?<![\w.])send\(", body)) == 1, name
    assert len(re.findall(r"(?<![\w.])stopEarlier\(", page)) == 2 and "stopEarlier(offer)" in _function_body(page, "onClick")   # defined, one caller
    assert "send({ action: 'cancel' })" in _function_body(page, "cancel") and "location.hash = '#/dashboard';" in _function_body(page, "cancel")
    assert len(re.findall(r"(?<![\w.])cancel\(\)", page.replace("async function cancel()", ""))) == 1 and "if (x) { if (!x.disabled) cancel(); return; }" in _function_body(page, "onClick")
    # review M-a (a8ac94c2): only a 2xx cancel leaves for Live; anything else stays and shows the true state (S2)
    cb = _function_body(page, "cancel")
    assert ("if (r && typeof r === 'object' && r.status >= 200 && r.status < 300) { location.hash = '#/dashboard'; return; }\n  afterCall(r, 'cancel');" in cb)
    assert cb.count("location.hash = '#/dashboard'") == 1
    # review S-a: Cancel is off with every call button while a call is out, so a stale cancel never follows a taken Confirm
    assert "document.querySelectorAll('[data-sc-cancel]').forEach((b) => { b.disabled = true; });" in dis
    assert not re.search(r"(?<![\w.])send\b(?!\s*\()", page.replace("async function send(", "")), "send passed as a value"
    assert "host.addEventListener('click', onClick)" in page and "btn.addEventListener('click', onTopClick)" in page
    for name in BUILDERS + ("draw", "refresh", "publish", "readButton", "mount", "onTopClick"):   # SCAN-REPEAT-30N: the top button sends nothing
        assert not re.search(r"(?<![\w.])send\(", _function_body(page, name)), name
    # every call button is made by callBtn (data-call), so disableCalls reaches each one
    assert page.count("data-call=") == 1 and "data-call=\"${esc(i)}\"" in _function_body(page, "callBtn")
    assert "if (pending) disableCalls();" in _function_body(page, "draw")     # a poll that renders mid-POST keeps them off
    # nothing is resent: no state read starts a call, and a stale or failed click only shows the screen
    after = _function_body(page, "afterCall")       # anything but a 2xx or a slow answer is a refused click ('busy' too)
    assert "const ok = r === 'slow' || Boolean(r && typeof r === 'object' && r.status >= 200 && r.status < 300);" in after
    assert "clickRefused = !ok;" in after and "refusedLine = ok ? '' : refusalLine(r);" in after and "r === false" not in after


def test_cover_buttons_follow_the_contract():
    page = _page()
    use = next(l for l in page.splitlines() if "I am authorised: scan with this site" in l)
    assert "${item.use ? callBtn('I am authorised: scan with this site', { action: 'use_site', site: item.site, ack: item.use.token }" in use
    assert "screen.token" not in use and "sc.token" not in use
    assert "`<p class=\"sc-why\">${esc(item.why)}</p>`" in use
    new = next(l for l in page.splitlines() if "Make a new site for this network" in l)
    assert "a.cover_new != null ? callBtn('Make a new site for this network', { action: 'new_site' })" in new
    cover = _function_body(page, "coverScreen")
    assert "I am authorised: scan this network" not in cover and "confirmBar" not in cover   # no page confirm on a cover ask
    assert "each(a.cover, (item) => coverCard(item || {}))" in cover and "Cancel" in cover
    card = _function_body(page, "coverCard")
    for words in ("KIND[item.created_kind]", "dayTime(item.created)", "last scan ${esc(item.last_scan ? dayTime(item.last_scan) : 'never')}",
                  "${countLine(sc.deny_lines, 'never-touched')}${countLine(sc.fragile_lines, 'fragile')}", "esc(item.display_name)", "esc(item.site)"):
        assert words in card, words
    assert ".lines" not in card and "screen" not in card                 # nothing on the card is parsed from screen.lines
    confirm = next(l for l in page.splitlines() if "I am authorised: scan this network" in l)
    assert ("typeof sc.token === 'string' && sc.token && list(sc.lines).length > 0 ? callBtn('I am authorised: scan this network', "
            "{ action: 'confirm', ack: sc.token }") in confirm


# -- the rest of the page contract (brief Task 4) ---------------------------------------------------------------------
def test_the_page_exports_and_polls_as_the_brief_says():
    page = _page()
    for sig in ("export function wireButton(btn, ctx)", "export function mount(host, ctx)", "export function scanningCard(st)"):
        assert sig in page, sig
    refresh = _function_body(page, "refresh")
    assert "st?.phase === 'starting' ? 1000 : lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000 : st?.phase === 'running' ? 10000 : 0" in refresh   # item 6: endFollow only picks 2 s sooner
    # off the page the button and the dashboard card keep reading while starting too, so leaving #/scan or a reload
    # during starting still finds the run (spec §5.3)
    rb = _function_body(page, "readButton")
    assert "const ms = !ok ? 5000 : lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000 : lastPhase === 'starting' || lastPhase === 'running' ? 10000 : 0;" in rb
    assert "if (my !== btnSeq || page) return;" in rb and "if (ms) btnTimer = setTimeout(readButton, ms);" in rb
    # r3; ui-1 item 1: "Checking…" until the first read, the start word a constant; A1 / B7: off while starting or a proposal is open (SCAN-REPEAT-30N: not over a proposal; the top button opens the start screen)
    assert ("topLabel.nodeValue = failed ? 'Stop not confirmed' : stopping || !ready || unread ? holdWord() : running ? 'Scan running'\n"
            "    : starting ? (launched || lastSt?.here !== true || lastSt?.kind !== 'quickstart' ? 'Starting…' : 'Checking…') : TOP_WORD;") in page
    assert "topBtn.disabled = !ready || pending || unread || running || starting || failed || stopping;" in page   # B1 r2: never enabled over a stop
    assert "const STEPS = ['Check network', 'Confirm', 'Scanning'];" in page
    for words in ("Nothing was scanned", "The scan command stopped before answering", "This screen is out of date: ask again",
                  "Check again", "Open the report", "/ui?site=${esc(encodeURIComponent(a.site ?? ''))}",
                  "The full scan time depends on how many devices are found", "check code",
                  "What will be scanned", "What you are agreeing to",
                  "<a href=\"#/scan/advanced\">Advanced: choose range, profile and stages</a>"):     # T03: the new console's own form
        assert words in page, words
    grid = _function_body(page, "gridOf")
    assert "a?.screen?.binds" in grid and "a.proposal?.networks" in grid and "b.fragile" in grid and "lines" not in grid


def test_the_style_uses_tokens_only():
    css = STYLE.read_text()
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(", css), "colours come from tokens.css only"
    used = set(re.findall(r"var\((--[\w-]+)\)", css))
    defined = set(re.findall(r"(--[\w-]+)\s*:", TOKENS.read_text()))
    assert used and used <= defined, used - defined
    assert ".sc-page" in css and ".sc-card" in css


def test_the_page_imports_only_the_shared_ui_modules():
    page = _page()
    imports = re.findall(r"^import .* from '([^']+)';$", page, re.M)
    # T03 N8: its own Advanced form is a dynamic import, only for #/scan/advanced (test_ui_advanced.py), never a static one
    assert sorted(imports) == ["/static/ui/model.js", "/static/ui/net.js"]
    for ref in imports:
        path = ref.replace("/static/ui/analyst/", "/static_analyst/", 1)
        assert (REPO / "app" / path.lstrip("/")).is_file(), ref


def test_the_out_of_date_screen_says_to_reload_if_it_comes_back():
    """A console restart makes every old-token click a 403: Check again alone would loop (pen opus minor 3)."""
    stale = _function_body(_page(), "staleScreen")
    assert "const STALE_LINE = 'This screen is out of date: ask again';" in _page()
    assert "<h2>${esc(upFirst(line) || STALE_LINE)}</h2>" in stale and "If this comes back, reload the page." in stale
    assert stale.index("If this comes back, reload the page.") < stale.index("callBtn('Check again'")


UNSHOWN = "This screen could not be shown: reload the page."


def test_draw_builds_the_screen_before_it_assigns():
    """calls, shownId and the two innerHTML sinks change together, after the markup is built (pen opus nit 4); a
    builder that throws leaves one plain line and no call button, never the old buttons left disabled with no timer
    (T4 re-read nit 1): no resend, no timer, calls and shownId untouched."""
    page = _page()
    draw = _function_body(page, "draw")
    order = ["const next = [];", "building = next;", "let html, stepsHtml;", "try {", "html = screenHTML(st, refused, line);",
             "stepsHtml = stepsHTML(st, refused);", "} catch (err) {", f"body.innerHTML = '<p class=\"steel\">{UNSHOWN}</p>';",
             "return;", "calls = next;", "shownId = st?.phase === 'answered' ? st.answer_id ?? null : null;", "body.innerHTML = html;",
             "steps.innerHTML = stepsHtml;"]
    at = [draw.index(x) for x in order]
    assert at == sorted(at), order
    assert "building.push(" in _function_body(page, "callBtn") and "calls.push(" not in page
    # shownId: declared once, assigned once, in draw (pen opus nit 5)
    assignments = [m.start() for m in re.finditer(r"(?<![\w.])(?<!let )shownId\s*=(?!=)", page)]
    assert len(assignments) == 1
    assert page.count("let shownId = null;") == 1 and draw.count("shownId =") == 1
    assert len(re.findall(r"(?<![\w.])(?<!let )calls\s*=(?!=)", page)) == 1 and draw.count("calls = next;") == 1
    caught = draw[draw.index("} catch (err) {"):draw.index("return;")]
    assert page.count(UNSHOWN) == 1 and "data-call" not in caught and "callBtn" not in caught
    assert not re.search(r"\b(setTimeout|setInterval|send|refresh|readButton|disableCalls|calls|shownId)\b", caught), caught
    for name in ("html", "stepsHtml"):                  # each built once, by a safe builder, only in draw
        assert len(re.findall(r"(?<![\w.])" + name + r"\s*=(?!=)", page)) == 1, name


def test_the_cover_counts_read_as_plain_words():
    """"1 never-touched line", "2 fragile lines", and no count at all when the engine sent none (pen opus nit 6)."""
    body = _function_body(_page(), "countLine")
    # a count is shown only for a non-negative integer: '' (" ·  … lines"), null, a string or a float show none
    # (T4 re-read nit 2)
    assert "return Number.isInteger(n) && n >= 0 ? ` · ${esc(n)} ${esc(word)} ${n === 1 ? 'line' : 'lines'}` : '';" in body
    assert "Number(n)" not in body and "isFinite" not in body
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", _page())
    assert "never-touched lines" not in code and "fragile lines" not in code


# -- the T6 final review's page nits (X NIT-2, NIT-3, NIT-4, NIT-5; L nits 1, 2) ----------------------------------------
def test_the_confirm_needs_a_token_and_lines_to_show():
    """X NIT-3: "I am authorised" is drawn only for a non-empty string token AND at least one screen line: a click never
    acknowledges a screen the operator did not see."""
    bar = _function_body(_page(), "confirmBar")
    btn = [s for s in _subs(bar) if "I am authorised: scan this network" in s]
    assert len(btn) == 1, btn
    cond, then, other = _ternary(btn[0])
    assert "callBtn('I am authorised: scan this network'" in then and other.strip() == "''"
    for part in ("typeof sc.token === 'string'", "&& sc.token", "&& list(sc.lines).length > 0"):
        assert part in cond, (part, cond)
    assert "||" not in cond


def test_a_square_carries_every_mark_it_has():
    """X NIT-2 + L nit 1: a square can be this machine AND the gateway AND fragile at once. `k` is the main mark (this
    machine before the gateway, then fragile); fragile is its own attribute on every fragile square, the gateway a
    badge when it shares this machine's square; the title names every mark; the legend is unchanged."""
    page = _page()
    grid = _function_body(page, "gridOf")
    for words in ("const isMe = has(me), isGw = has(gw), isF = frag.some(",
                  "const k = isMe ? 'me' : isGw ? 'gw' : isF ? 'fragile' : '';",
                  "f: isF, g: isMe && isGw,",
                  "marks: [isMe && 'this machine', isGw && 'gateway', isF && 'fragile, not probed'].filter(Boolean)"):
        assert words in grid, words
    panel = _function_body(page, "gridPanel")
    for words in ("<i data-k=\"${esc(q.k)}\"${q.f ? ' data-f=\"1\"' : ''}${q.g ? ' data-g=\"1\"' : ''}",
                  "${q.marks.length ? `: ${esc(q.marks.join(', '))}` : ''}"):
        assert words in panel, words
    assert "q.k === 'me' ? ': this machine'" not in panel                       # the title is no longer one mark
    assert ('<ul class="sc-legend"><li data-k="me">this machine</li><li data-k="gw">gateway</li>'
            "${g.squares.some((q) => q.f) ? '<li data-k=\"fragile\">fragile, not probed</li>' : ''}</ul>") in panel   # NEXT 250
    css = STYLE.read_text()
    assert re.search(r'\.sc-sqs i\[data-f="1"\]:not\(\[data-k="fragile"\]\)\s*\{[^}]*repeating-linear-gradient', css)
    assert re.search(r'\.sc-sqs i\[data-g="1"\]::before\s*\{[^}]*content:\s*""[^}]*var\(--ok\)', css)
    # a block's count stays readable on this machine's square (L nit 1: the dot hid "256")
    assert re.search(r'\.sc-sqs\.blk i\[data-k="me"\]::after\s*\{[^}]*inset:\s*auto', css)
    assert re.search(r'\.sc-sqs i b\s*\{[^}]*z-index:\s*1', css)


def test_a_line_is_a_heading_only_when_it_is_not_indented():
    """X NIT-4: a heading (sc-top) is a line that is not indented; an indented line with no ":" (the cover ask's "  nothing
    is written to it") is a full-width sc-sub row with no key. Lines stay verbatim and escaped."""
    row = _function_body(_page(), "lineRow")
    for words in ("ind = s.trimStart() !== s", "kv = ind && cut >= 0",
                  "<div class=\"sc-row ${ind ? (kv ? 'sc-sub' : 'sc-sub sc-nokey') : 'sc-top'}\">",
                  "${kv ? `<span class=\"sc-k\">${esc(k)}</span>` : ''}<span class=\"sc-v\">${esc(v)}</span>"):
        assert words in row, words
    assert "s.startsWith(' ') && cut >= 0" not in row
    css = STYLE.read_text()
    assert re.search(r"\.sc-row\.sc-nokey\s*\{[^}]*grid-template-columns:\s*minmax\(0, 1fr\)", css)


def test_the_step_arrow_stays_with_the_step_before_it():
    """L nit 2: at 390 px the arrow wrapped to the start of the next line on its own; it now ends the step before it.
    B1: the connector is the frame's line (01-scan-proposal), still drawn by the step before it."""
    css = STYLE.read_text()
    assert "li + li::before" not in css
    assert re.search(r'\.sc-steps li:not\(:last-child\)::after\s*\{[^}]*content:\s*""[^}]*width:\s*54px', css)


def test_a_scan_starting_outside_this_console_is_not_called_this_machines_check():
    """X NIT-5: the `starting` phase of another console's scan (a marker, no run folder yet) is not "Checking this
    machine's network"; this console's own starting call still is."""
    page = _page()
    starting = _function_body(page, "startingScreen")
    assert "st && st.here === true" in starting
    assert "Checking this machine&#39;s network" in starting or "Checking this machine's network" in starting
    assert "A scan is starting outside this console" in starting
    assert "ph === 'starting' ? (launched && st?.here === true ? launchingScreen(true) : startingScreen(st))" in _function_body(page, "screenHTML")


def test_a_failed_stop_shows_its_sentence_and_no_start():
    """P2 final I-2: an idle or answered state with stop_failed (a failed stop's tool alive, or not checkable) shows the
    server's sentence through esc() and where to find the run, and no call button: every start would be refused."""
    page = _page()
    screen = _function_body(page, "screenHTML")
    # B1 r2 (review SHOULD-2): the failed-stop check is the first statement after `const ph`, in every phase, the server's field or
    # the Stop's own lines; a stop under way (or in the gap after the engine exits) is the next one, before any start
    head = "const ph = st?.phase, a = st?.answer, s = a && a.status;\n  if (st?.stop_failed === true || domFailed()) return stopFailedScreen(st || {});\n"
    assert screen.startswith("\n  " + head)
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", screen)
    stmts = [x.strip() for x in code.split("\n") if x.strip()]
    assert stmts[1] == "if (st?.stop_failed === true || domFailed()) return stopFailedScreen(st || {});"
    # A1: the run-ended hold after an authorised start says so (launchingScreen(false), no button either), every other hold as before
    assert stmts[2] == "if (ph !== 'running' && ph !== 'starting' && stopHeld()) return launchHold(st) ? launchingScreen(false) : stoppingScreen(holdWord());"
    assert stmts[3].startswith("return ph === 'running' ? runCard(st, true)")
    failed = _function_body(page, "stopFailedScreen")
    assert "${esc(upFirst(st.stop_note) || 'The scan did not confirm it stopped: stop it by hand')}" in failed   # item 31 c
    assert "No new scan starts until it is gone. ${byHand(st)}</p>" in failed and "Runs in the menu" not in page   # item 6
    hand = _function_body(page, "byHand")
    assert "Stop it by hand: only if <code>ps -o args= -p</code> on the pid in <code>runs/${esc(site)}/${esc(id)}/engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid; else stop the process groups in that run's <code>tool-pgids</code>." in hand
    assert "/runs/" not in hand and "Its run page" not in hand          # the run page went (NEXT 458a): the words alone
    assert "if (!site || !id) return 'Stop it by hand, in that run\\'s folder under <code>runs/</code>: only if <code>ps -o args= -p</code> on the pid in <code>engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid" in hand
    assert "callBtn" not in hand and "data-call" not in hand and "<button" not in hand
    assert "callBtn" not in failed and "data-call" not in failed and "<button" not in failed


# ---------- item 9 (pen 28 Nov): a refused click says the server's own line, except the real stale case ----------
def test_item9_a_refused_click_carries_its_line_into_the_one_out_of_date_screen():
    """No new state and the same buttons: the line rides with clickRefused, is taken once in draw(), and only staleScreen shows it,
    through esc(). The real stale case keeps the stale sentence, which is the manager's STALE_SCREEN word for word."""
    from app.manager import STALE_SCREEN
    page = _page()
    assert f"const STALE_LINE = '{STALE_SCREEN}';" in page
    draw = _function_body(page, "draw")
    assert ("const refused = clickRefused && st?.phase !== 'running' && st?.phase !== 'starting';\n"
            "    const line = refused ? refusedLine : '';\n    clickRefused = false;\n    refusedLine = '';") in draw
    assert "html = screenHTML(st, refused, line);" in draw and "stepsHTML(st, refused)" in draw   # the steps strip: unchanged
    sh = _function_body(page, "screenHTML")
    assert "refused ? staleScreen(line) :" in sh
    # a failed stop, a stop still out, a running or starting slot all still win over the refusal, in the same order
    assert sh.index("stopFailedScreen(") < sh.index("stoppingScreen(") < sh.index("runCard(") < sh.index("staleScreen(line)")
    stale = _function_body(page, "staleScreen")
    assert stale.count("callBtn(") == 1 and "callBtn('Check again', { action: 'start' })" in stale   # the same one button
    # declared, set, read, reset; defined, called by afterCall, and by the earlier scan's Stop answer (NEXT 468 r1, stopWords)
    assert page.count("refusedLine") == 4 and page.count("refusalLine(") == 3


REFUSAL_HARNESS = r"""
const [, , src, casesJson] = process.argv;
const STALE_LINE = 'This screen is out of date: ask again';
const LINE_MAX = 200;
const refusalLine = new Function('STALE_LINE', 'LINE_MAX', `return function refusalLine(r) {${src}};`)(STALE_LINE, LINE_MAX);
console.log(JSON.stringify(JSON.parse(casesJson).map((r) => refusalLine(r))));
"""


@needs_node
def test_item9_refusal_line_runs_in_node_for_every_answer_the_route_gives(tmp_path):
    from app.manager import STALE_SCREEN, CHOOSE_A_LISTED_SITE, STOP_FINISHING, TOOL_LEFT_RUNNING
    from app.web_scan_ui import NO_MANAGER, START_FAILED
    from app.security import TOKEN_ERROR
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    src = _function_body(_page(), "refusalLine")
    long = "x" * 500
    cases = [
        ({"status": 409, "json": {"error": "stale", "detail": STALE_SCREEN}}, ""),              # the real stale case
        ({"status": 403, "json": {"detail": TOKEN_ERROR}}, ""),                                 # an old token: out of date
        ({"status": 409, "json": {"error": "stale", "detail": CHOOSE_A_LISTED_SITE}}, CHOOSE_A_LISTED_SITE),
        ({"status": 409, "json": {"error": "running", "site": "s", "run_id": "r", "detail": STOP_FINISHING}}, STOP_FINISHING),
        ({"status": 409, "json": {"error": "running", "site": "s", "run_id": "r", "detail": TOOL_LEFT_RUNNING}}, TOOL_LEFT_RUNNING),
        ({"status": 500, "json": {"error": "failed", "detail": START_FAILED}}, START_FAILED),
        ({"status": 503, "json": {"detail": NO_MANAGER}}, NO_MANAGER),
        ({"status": 409, "json": {"error": "running", "site": "s", "run_id": "r"}}, ""),        # no detail: as before
        ({"status": 400, "json": None}, ""),                                                     # a plain-text refusal
        ({"status": 422, "json": {"detail": [{"msg": "x"}]}}, ""),                              # a detail that is no string
        ({"status": 409, "json": {"detail": "  two\n\tlines  "}}, "two lines"),                 # one line, folded
        ({"status": 409, "json": {"detail": long}}, "x" * 199 + "…"),                           # capped
        ({"status": 409, "json": {"detail": "<b>x</b>"}}, "<b>x</b>"),                          # raw here: esc() is in staleScreen
        (False, ""), ("slow", ""), (None, ""),
    ]
    (tmp_path / "h.mjs").write_text(REFUSAL_HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), src, json.dumps([c for c, _ in cases])], env=env,
                       capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == [want for _, want in cases]
