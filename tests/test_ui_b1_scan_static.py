"""B1 (27 Nov, builder 3): the Scan page and the Advanced form in the carbon look of design 3 (frames
design-round5-pages/01-scan.png, -proposal, -running, -states). UI-EFFORT-1: the look changes, never what a control
sends, its URL, its gating or its words; the words the frames add are listed here, one by one, so a review sees each.
The suite runs no JavaScript: these read the files as text (the walker and the escaping rule are in
tests/test_scan_page_static.py, which checks every new builder too)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCAN = REPO / "app" / "static_analyst" / "scan"
PAGE = SCAN / "page.js"
ADV = SCAN / "advanced.js"
STYLE = SCAN / "style.css"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _fn(text, name):
    m = re.search(r"(?:export\s+)?function\s+" + name + r"\s*\(", text)
    assert m, name
    rest = text[m.start():]
    return rest[:rest.index("\n}\n") + 2]


def test_first_run_only_when_no_site_has_a_run():
    """01-scan's "First run · nothing scanned yet" is shown only when no site on this console has a run folder (the
    frame's /api/sites list, ctx.sites); otherwise the plain start panel. Both start the same way: one call button."""
    page = _code(PAGE.read_text())
    assert "const firstRun = () => !ranHere && !list(C?.sites).some((s) => list(s && s.runs).length > 0);" in page
    start = _fn(page, "startScreen")
    assert "return firstRun() ? firstRunScreen() : `<section class=\"panel sc-msg sc-start sc-hz\">" in start   # sc-hz: UI polish item 2
    button = "callBtn('Scan this network', { action: 'start' }, 'primary')"
    assert start.count(button) == 1 and _fn(page, "firstRunScreen").count(button) == 1
    # + NEXT 172 (2): the scan that did not start offers the same start (notStartedScreen; pinned in its own test)
    assert _fn(page, "notStartedScreen").count(button) == 1
    # + A6 (#33): a run that ended before it finished offers the same start; a finished one offers "Scan again" (ranScreen)
    assert _fn(page, "ranScreen").count(button) == 1 and "callBtn('Scan again', { action: 'start' })" in _fn(page, "ranScreen")
    assert page.count(button) == 4
    # the four starts above + Scan again + Check again on three answer screens; the top bar sends none (SCAN-REPEAT-30N: it opens the start screen)
    assert page.count("action: 'start'") == 8


def test_first_run_figures_are_dashes_and_the_score_is_not_measured():
    first = _fn(PAGE.read_text(), "firstRunScreen")
    tiles = first[first.index('<div class="sc-tiles">'):first.index('<div class="sc-levels">')]
    assert '<b class="mono">—</b>' in tiles and not re.search(r">\s*0\s*<", first)
    assert "Score: not measured yet" in first and "no grade is guessed" in first
    assert "const FILLS = ['Devices found', 'Vulnerability matches', 'Known exploited', 'Open ports'];" in PAGE.read_text()


# every word the frames add to the Scan page (B1), each in page.js once; a review reads this list against the frames
NEW_WORDS = (
    "First run · nothing scanned yet",
    "See every device on this network and what to fix first.",
    "Four steps. The scanner does the finding; you confirm what it may scan, then read what it found.",
    "Connect the scanner", "This machine is on the network. The scanner finds the range itself: you never type one.",
    "One click checks this machine's network, then shows what will be scanned. Nothing is scanned until you confirm.",
    "Review what to fix first", "After the first scan, the problems to fix come here, worst first, in plain words.",
    "Send the report", "Each finished scan makes a report you can open here and download as a PDF.",
    "What the first scan fills in", "Every figure waits for a finished scan; none is a zero.",
    "after the first scan", "Known vulnerabilities (CVE) by level", "After the first scan.",
    "A score needs a finished scan. Until one is measured this slot stays empty: no grade is guessed.",
    "Agentless: the scanner looks at devices from the network. It cannot see inside them yet; a logged-in scan is not set up (Settings).",
    "addresses, found by this machine", ". No range was typed.",
    "to find the devices (estimate). The full scan time depends on how many devices are found.",
    "Each square is a block of 256 addresses.", "Each square is one address.",
    "Nothing outside this network is touched; a never-touched address is skipped by every scan.",
    "Reads this machine's own address, network and gateway. Nothing is scanned yet.",
    "The last lines of its log:", "The engine's refusal, line by line, as it wrote it:",
    "Each button scans one and leaves out the ",
    "top bar, every page, while this scan runs", "One click sends one stop, never resent.",
    "No second scan starts while this one runs: the Scan button is replaced by the live line and Stop until it ends.",
    "The live map: devices light up as they are found", "Open the live map",
    "The top bar's Stop is not this scan's: ", " to bring its Stop scan button into the top bar.",
)


def test_the_new_words_are_the_frames_and_each_is_written_once():
    page = _code(PAGE.read_text())
    for words in NEW_WORDS:
        assert words in page, words
    for words in ("See every device on this network and what to fix first.", "What the first scan fills in", "Open the live map"):
        assert page.count(words) == 1, words


def test_the_running_screen_has_no_stop_of_its_own():
    """01-scan-running: Stop is the top bar's (uistop.js); the page only says what it does, in its words. No control, no
    call, no POST here; the step bar is drawn only from the server's own percent, and never past its estimate."""
    page = PAGE.read_text()
    screen = _fn(page, "ownRunScreen")
    for bad in ("<button", "data-stop", "data-call", "callBtn", "send(", "postForm", "postAnswer", "/runs/"):
        assert bad not in screen, bad
    assert "<q>Stop this scan? The steps not finished will read 'not checked'.</q> <b>Yes, stop it</b> or <b>Keep scanning</b>." in screen
    assert "${pctOf(run) != null ? `<div class=\"sc-bar\" aria-hidden=\"true\"><i style=\"width:${esc(pctOf(run))}%\"></i></div>` : ''}" in screen
    assert ("return run && run.step_pct != null && run.step_over !== true && Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : null;"
            in page)
    assert "${esc(progressWords(run))}" in screen and "started ${esc(hhmm(run.started))}, running ${esc(mins(run))} min" in screen
    assert "This scan's folder is not there yet" in screen


def test_the_grid_facts_read_only_the_engines_own_values():
    """Beside the grid: the matched network's address_count and iface from proposal.networks, the estimate only when the
    proposal holds that one network (its estimate covers every proposed network), never a screen line parsed."""
    facts = _fn(PAGE.read_text(), "gridFacts")
    assert "nets.find((n) => n && n.cidr === b?.cidr)" in facts and "nets.length === 1" in facts
    assert "Number.isInteger(nw.address_count)" in facts and "esc(nw.address_count)" in facts and "esc(nw.iface)" in facts
    assert "esc(est)" in facts and "lines" not in facts
    assert "${gridFacts(a, g)}" in _fn(PAGE.read_text(), "gridPanel")


def test_the_head_holds_the_rail_and_advanced_and_steps_aside_for_the_first_run():
    page = PAGE.read_text()
    head = _fn(page, "pageHTML")
    assert head.index("<h1>Scan this network</h1>") < head.index('<div class="sc-steps-host"></div>') < head.index(
        '<a href="#/scan/advanced">Advanced: choose range, profile and stages</a>') < head.index('<div class="sc-body"')
    assert '<a class="sc-advlink" href="#/scan/advanced">Advanced: choose range, profile and stages</a>' in _fn(page, "firstRunScreen")
    # UI polish item 2 (A Horizon): the start screen carries the same link under its button; the head's is hidden while it shows
    assert '<a class="sc-advlink" href="#/scan/advanced">Advanced: choose range, profile and stages</a></div></div></section>`' in _fn(page, "startScreen")
    assert page.count('href="#/scan/advanced"') == 3
    css = STYLE.read_text()
    assert re.search(r"\.sc-page:has\(\.sc-first\) \.sc-head\s*\{\s*display:\s*none;\s*\}", css)


def test_the_advanced_skin_adds_classes_only():
    """The Advanced form keeps the server's words, fields and checks: advanced.js gains three class names and one wrapper,
    nothing that reads, sends or decides; the skin is CSS in scan/style.css."""
    adv = ADV.read_text()
    assert ("note.className = 'adv-note'; box.className = 'adv-form'; page.className = 'page adv-page';" in adv
            and "page.append(note, box);" in adv and "host.replaceChildren(page);" in adv)
    assert "host.replaceChildren(note, box)" not in adv
    css = STYLE.read_text()
    for sel in (".adv-page", ".adv-form .panel", ".adv-form button.primary", ".adv-form .notice-bad", ".adv-form .check input"):
        assert sel in css, sel
    # the skin hides nothing the server shows: no display:none, visibility or zero size on a form part
    skin = css[css.index("/* the Advanced form"):]
    assert not re.search(r"\.adv-form[^{]*\{[^}]*(display:\s*none|visibility:\s*hidden)", skin)


def test_the_stop_note_never_points_at_a_stop_the_bar_does_not_hold():
    """The frame mounts the bar's Stop for the site and run it opened on (PAGE_CTX site, runId). When that is not this
    scan (a fresh load lands on another site), the note says so and links to this scan's page; still no control here."""
    page = PAGE.read_text()
    assert "const barHolds = (st) => !!C && C.site === st.site && C.runId === st.run_id;" in page
    screen = _fn(page, "ownRunScreen")
    assert ("${barHolds(st) ? '' : `<p class=\"sc-barelse\">The top bar's Stop is not this scan's: "
            "<a href=\"${liveHref(st)}\">open this scan</a> to bring its Stop scan button into the top bar.</p>`}") in screen
    assert screen.count('href="${liveHref(st)}"') == 3


def test_the_first_run_screen_never_comes_back_after_a_run_in_the_same_load():
    """Review SHOULD-2 (86572ec4): PAGE_CTX.sites is fixed at load, so a scan that ran or is running in this load turns the
    first-run screen off for the rest of it; draw() marks it from the server's state before any screen is built."""
    page = PAGE.read_text()
    assert page.count("let ranHere = false;") == 1 and page.count("ranHere = true") == 1
    m = page.index("export function mount(host, ctx)")
    draw = page[page.index("  function draw(st) {", m):]
    first = draw.split("\n")[1].strip()
    assert first == "if (st && (st.phase === 'running' || st.run_id || st.answer?.status === 'ran')) ranHere = true;"
    assert draw.index("ranHere = true") < draw.index("screenHTML(st, refused, line)")


def test_one_network_reads_in_the_singular():
    choose = _fn(PAGE.read_text(), "chooseScreen")
    assert "${list(a.choices).length === 1 ? 'network' : 'networks'}" in choose
    assert "${list(a.choices).length > 1 ? ` Each button scans one and leaves out the " in choose


def test_the_advanced_page_loads_its_skin_itself():
    adv = _fn(PAGE.read_text(), "advancedPage")
    assert adv.split("\n")[1].strip().startswith("style();")


def _page_js():
    return (REPO / "app" / "static_analyst" / "scan" / "page.js").read_text()


def _body(page, head, end):
    return page[page.index(head):page.index(end, page.index(head))]


def test_the_top_button_follows_the_stop_and_never_enables_over_a_failed_one():
    # rehearsal 27 Nov Q4 + B1 r2 (review MUST-1, SHOULD-2): the button follows the state route AND the Stop's own lines (the frame's
    # test); exactly one place sets lastFailed and one computes the button's disabled, so no later line can undo them
    page = _page_js()
    pub = _body(page, "function publish(st) {", "\n}\n")
    paint = _body(page, "function paint() {", "\n}\n")
    assert pub.count("lastFailed =") == 1 and "lastFailed = st?.stop_failed === true || domFailed();" in pub
    assert "lastStopping = !lastFailed && (st?.stopping === true || domStopping());" in pub
    assert pub.index("lastFailed =") < pub.index("lastStopping =") < pub.index("ready = true;") < pub.index("paint();")
    # A1 / ui-1 item 2 (B7): also off while a call or scan is starting and (SCAN-REPEAT-30N: no longer over a held proposal: it sends nothing, it opens the start screen; SCAN-TOP-A-30N)
    assert paint.count("topBtn.disabled =") == 1 and "topBtn.disabled = !ready || pending || unread || running || starting || failed || stopping;" in paint
    assert "failed = lastFailed || domFailed(), stopping = !failed && stopHeld();" in paint
    # elsewhere in the file the button is only ever disabled (a call on its way, or before the first read), never enabled
    rest = page.replace(paint, "")
    assert rest.count("topBtn.disabled =") == 1 and "if (topBtn) topBtn.disabled = true;" in rest
    assert rest.count("lastFailed =") == 2 and "let lastPhase = null, lastStopping = false, lastFailed = false, lastSt = null;" in rest   # + publish
    assert "btn.disabled = true;" in _body(page, "export function wireButton(btn, ctx) {", "\n}\n")    # SHOULD-1
    assert "'Stop not confirmed'" in paint and "stopping || !ready || unread ? holdWord()" in paint   # ui-1 item 1: "Checking…" before the first read
    assert "const holdWord = () => (lastStopping || domStopping() || seenWhy === 'stop' ? 'Stopping…' : 'Checking…');" in page   # r3
    mgr = (REPO / "app" / "manager.py").read_text()
    assert '"stopping"' in mgr and '"stop_failed"' in mgr


FAILED_SEL = """'.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]'"""
STOPPING_SEL = """'.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]'"""


def test_the_scan_follows_the_stops_own_lines_the_frames_test():
    page = _page_js()
    assert f"const domFailed = () => (typeof C?.stopFailed === 'function' ? C.stopFailed() : shows({FAILED_SEL}));" in page
    assert f"const domStopping = () => (typeof C?.stopping === 'function' ? C.stopping() : shows({STOPPING_SEL}));" in page
    frame = (REPO / "app" / "static" / "ui" / "frame.js").read_text()
    assert FAILED_SEL.strip("'") in frame and '.ui-stop [data-stop-line="stopping"], .ui-stop [data-stop-line="finishing"]' in frame
    obs = _body(page, "function observeStop() {", "\n}\n")
    assert "stopObs.observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });" in obs
    # r3 NIT-3: a Stop poll that changes none of the three tests reads nothing; one that does paints and reads 300 ms later
    assert "const sig = domFailed() + '|' + domStopping() + '|' + shows(STOP_SEEN);" in obs
    assert obs.index("if (sig === obsSig) return;") < obs.index("obsSig = sig;") < obs.index("if (shows(STOP_SEEN)) { hold('stop'); stopLine = true; }") < obs.index("paint(); clearTimeout(obsTimer); obsTimer = setTimeout(() => (page ? page.refresh() : readButton()), 300);")
    # a stop seen only by the Stop's lines (a fast stop: no read ever says stopping) holds too; its button and "not yet" lines do not
    seen = page[page.index("const STOP_SEEN = "):page.index(";", page.index("const STOP_SEEN = "))]
    assert re.findall(r'data-stop-line="([a-z-]+)"', seen) == ["stopping", "finishing", "stopped", "done", "stale", "failed"]
    assert ".ui-stop [data-stop-note]" in seen and '"button"' not in seen and '"not-yet"' not in seen
    stop_js = (REPO / "app" / "static_analyst" / "scan" / "uistop.js").read_text()
    for k in ("stopping", "finishing", "stopped", "done", "stale", "failed"):
        assert f'data-stop-line="{k}"' in stop_js, k
    assert "observeStop();" in _body(page, "function paint() {", "\n}\n") and "  observeStop();\n  refresh();" in page
    stop = _body(page, "function stoppingScreen(word) {", "\n}\n")
    assert "callBtn" not in stop and "data-call" not in stop and "<button" not in stop and "${" not in stop
    assert stop.count("data-testid=") == 2 and 'data-testid="stopping"' in stop and 'data-testid="checking"' in stop


def test_a_stop_is_held_past_the_gap_the_engine_leaves():
    # review r1 MUST-1: after the engine exits the state route reads idle with no stop fields for up to TOOLS_GONE_WAIT; the hold
    # outlasts it with a read to spare (reads every 2 s), and a read with no phase is no read (NIT-1)
    page = _page_js()
    wait = float(re.search(r"^TOOLS_GONE_WAIT = ([0-9.]+)", (REPO / "app" / "manager.py").read_text(), re.M).group(1))
    settle = int(re.search(r"^const SETTLE_MS = (\d+);", page, re.M).group(1))
    assert settle >= wait * 1000 + 2000
    pub = _body(page, "function publish(st) {", "\n}\n")
    assert "if (lastFailed || lastStopping) hold('stop');" in pub
    # r3 MUST-1: a run that ends between two reads (a stop from another tab or console) holds the same SETTLE_MS
    assert "const was = lastPhase;\n  lastPhase = st?.phase || null;" in pub and "const LIVE_PH = ['running', 'starting'];" in page
    assert "else if (LIVE_PH.includes(was) && !LIVE_PH.includes(lastPhase) && !lastAsk) hold('check');" in pub
    assert "else if (stopSeen) { cleanSince = cleanSince || Date.now(); if (Date.now() - cleanSince >= SETTLE_MS) { stopSeen = false; seenWhy = ''; } }" in pub
    assert pub.index("hold('stop');") < pub.index("hold('check');") < pub.index("else if (stopSeen)")
    assert "function hold(why) { seenWhy = why === 'stop' || (stopSeen && seenWhy === 'stop') ? 'stop' : 'check'; stopSeen = true; cleanSince = 0; }" in page
    # r3 SHOULD-1: a fresh load at idle or answered holds SETTLE_MS too (a reload can land in the gap), unless no scan ever ran
    assert "const quietLoad = () => justLoaded() && (lastPhase === 'idle' || (lastPhase === 'answered' && !lastAsk)) && !firstRun();" in page
    assert "  lastAsk = ['ask', 'choose'].includes(st?.answer?.status);\n" in pub and pub.index("lastAsk =") < pub.index("ready = true;")
    assert "const stopHeld = () => lastStopping || stopSeen || domStopping() || quietLoad();" in page
    assert "const goodRead = (st) => st !== null && typeof st === 'object' && typeof st.phase === 'string';" in page


class _Button:
    """A line-for-line transliteration of page.js publish() + hold() + stopHeld() + paint() + readButton()'s next-read choice
    (the lines are pinned above and in test_scan_page_static), driven through the sequences the reviews' probes used."""
    SETTLE_MS = 4000
    LIVE = ("running", "starting")

    def __init__(self, loaded_at=-10**9, first_run=False):
        self.ready = self.stop_seen = False
        self.seen_why, self.clean_since = "", 0
        self.phase, self.failed, self.stopping = None, False, False
        self.dom_failed = self.dom_stopping = False
        self.loaded_at, self.first_run, self.now, self.ask = loaded_at, first_run, 0, False
        self.here, self.kind, self.launched, self.stop_confirmed, self.stop_line = False, None, False, False, False

    def hold(self, why):
        self.seen_why = "stop" if why == "stop" or (self.stop_seen and self.seen_why == "stop") else "check"
        self.stop_seen, self.clean_since = True, 0

    def publish(self, st, now):
        self.now = now
        was = self.phase
        self.phase = st.get("phase")
        self.ask = (st.get("answer") or {}).get("status") in ("ask", "choose")
        self.here, self.kind = st.get("here") is True, st.get("kind")
        if self.phase in self.LIVE and st.get("stopping") is not True:
            self.stop_line = False                                                   # A3 second guard
        self.failed = st.get("stop_failed") is True or self.dom_failed
        self.stopping = not self.failed and (st.get("stopping") is True or self.dom_stopping)
        if self.failed or self.stopping:
            self.hold("stop")
        elif was in self.LIVE and self.phase not in self.LIVE and not self.ask:
            self.hold("check")
        elif self.stop_seen and self.stop_line and self.stop_confirmed is True and st.get("stopping") is not True and st.get("stop_failed") is not True:
            self.stop_seen, self.seen_why, self.clean_since = False, "", 0          # A3: a 202 `stopped` and the feed ended
        elif self.stop_seen:
            self.clean_since = self.clean_since or now
            if now - self.clean_since >= self.SETTLE_MS:
                self.stop_seen, self.seen_why = False, ""
        if self.launched and (self.phase == "running" or self.failed or self.seen_why == "stop"
                              or (self.phase not in self.LIVE and not self.held())):
            self.launched = False
        self.ready = True

    def stop_line_shown(self):               # observeStop(): a Stop line after a click shows
        self.hold("stop")
        self.stop_line = True

    def just_loaded(self):
        return self.now - self.loaded_at < self.SETTLE_MS

    def held(self):
        quiet = self.just_loaded() and (self.phase == "idle" or (self.phase == "answered" and not self.ask)) and not self.first_run
        return self.stopping or self.stop_seen or self.dom_stopping or quiet

    def button(self):
        failed = self.failed or self.dom_failed
        stopping = not failed and self.held()
        starting = self.phase == "starting"
        disabled = not self.ready or self.phase == "running" or starting or self.ask or failed or stopping
        hold_word = "Stopping…" if self.stopping or self.dom_stopping or self.seen_why == "stop" else "Checking…"
        start_word = "Starting…" if self.launched or not self.here or self.kind != "quickstart" else "Checking…"
        word = ("Stop not confirmed" if failed else hold_word if stopping or not self.ready else "Scan running" if self.phase == "running"
                else start_word if starting else "Waiting for your OK" if self.ask else "Scan this network")
        return disabled, word

    def next_ms(self, ok=True):
        return 5000 if not ok else 2000 if self.failed or self.held() or self.just_loaded() else 10000 if self.phase in self.LIVE else 0


IDLE = {"phase": "idle", "stopping": False, "stop_failed": False}


def test_idle_then_idle_with_stop_failed_never_enables_the_button():
    # the real failed stop (review r1 probe p1_window): running+stopping, then idle with no stop fields (the gap), then idle +
    # stop_failed; the button is never enabled and never stops reading, with gaps of 2.05 and 2.5 s and any read phase
    assert "SETTLE_MS = 4000;" in _page_js()
    for gap in (2050, 2500):
        for offset in range(0, 2000, 100):
            b = _Button()
            assert b.button() == (True, "Checking…")                                # held before the first read (SHOULD-1, ui-1 item 1)
            b.publish({"phase": "running", "stopping": True, "stop_failed": False}, now=1)
            exit_at = 1 + offset                                                       # the engine exits between two reads
            t = 2001
            while t < exit_at + gap + 6000:
                st = IDLE if t >= exit_at and t < exit_at + gap else {**IDLE, "stop_failed": True} if t >= exit_at + gap else {"phase": "running", "stopping": True}
                b.publish(st, now=t)
                disabled, word = b.button()
                assert disabled, (gap, offset, t, word)
                assert b.next_ms() == 2000, (gap, offset, t)
                t += b.next_ms()
            assert b.button() == (True, "Stop not confirmed")


def test_a_failed_stop_seen_only_by_the_stops_lines_holds_the_button():
    b = _Button()
    b.dom_failed = True
    b.publish(IDLE, now=1)
    assert b.button() == (True, "Stop not confirmed") and b.next_ms() == 2000


def test_a_confirmed_stop_frees_the_button_after_the_hold():
    b = _Button()
    b.publish({"phase": "running", "stopping": True}, now=1)
    t, seen = 2001, []
    while t < 20000:
        b.publish(IDLE, now=t)
        seen.append(b.button())
        if not b.next_ms():
            break
        t += b.next_ms()
    assert seen[-1] == (False, "Scan this network") and all(d for d, _ in seen[:-1]) and t - 2001 >= _Button.SETTLE_MS


def test_an_idle_slot_that_says_stopping_holds_the_button_while_it_says_so():
    # ui-2 T08b r3 (pen 20:5x): while the stop finishes, the server's idle state says stopping for up to ~15 s; the button and the
    # page hold "Stopping…" for all of it and SETTLE_MS of clean reads after, never "Scan this network" in between
    b = _Button()
    b.publish({"phase": "running", "stopping": True}, now=1)
    t, seen = 2001, []
    while t < 40000:
        st = {**IDLE, "stopping": True} if t < 17001 else IDLE
        b.publish(st, now=t)
        seen.append((t, *b.button()))
        if not b.next_ms():
            break
        t += b.next_ms()
    assert all(d and w == "Stopping…" for tt, d, w in seen if tt < 17001)
    free = next(tt for tt, d, _ in seen if not d)
    assert free >= 17001 + _Button.SETTLE_MS and seen[-1][1:] == (False, "Scan this network")
    b2 = _Button(first_run=True)                                   # a fresh load that first reads idle + stopping holds too
    b2.publish({**IDLE, "stopping": True}, now=1)
    assert b2.button() == (True, "Stopping…")


def test_a_load_inside_the_gap_keeps_reading_for_the_hold():
    page = _page_js()
    assert "const justLoaded = () => Date.now() - wiredAt < SETTLE_MS;" in page
    assert "  wiredAt = Date.now();\n  btn.disabled = true;" in page
    assert page.count("lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000") == 2   # item 6 (29 Nov): endFollow only picks 2 s sooner          # the button's reads and the page's


def test_a_fast_stop_seen_only_by_the_stops_lines_holds_through_the_gap():
    # the render that found it (G01): the stop was over before any read said stopping; the Stop's own line held the button
    for gap in (2050, 2500):
        b = _Button()
        b.publish({"phase": "running", "stopping": False}, now=1)
        b.stop_line_shown()                                                            # "Stopping…", then "Scan stopped"
        t = 2001
        while t < 2001 + gap + 6000:
            b.publish(IDLE if t < 2001 + gap else {**IDLE, "stop_failed": True}, now=t)
            assert b.button()[0] and b.next_ms() == 2000, (gap, t)
            t += 2000
        assert b.button() == (True, "Stop not confirmed")


def test_a_stop_from_another_tab_never_leaves_the_button_enabled():
    # review r2 MUST-1 (sim.py): the stop is clicked in another tab or console; this tab reads every 10 s while running and its Stop
    # shows nothing; the stopping window W can fall between two reads, then the gap, then stop_failed. For every W, gap and phase
    # the button stays disabled from the first read after the engine exits, keeps reading every 2 s, and ends "Stop not confirmed"
    for gap in (2050, 2500):
        for w in (300, 1000, 1900):
            for offset in range(0, 10000, 250):
                b = _Button()
                b.publish({"phase": "running"}, now=1)
                stop_at = 1 + offset
                exit_at = stop_at + w
                t = 10001                                                      # the next read after the one at 1 ms
                while t < exit_at + gap + 16000:
                    st = ({"phase": "running"} if t < stop_at else {"phase": "running", "stopping": True} if t < exit_at
                          else IDLE if t < exit_at + gap else {**IDLE, "stop_failed": True})
                    b.publish(st, now=t)
                    if t >= exit_at:
                        assert b.button()[0] and b.next_ms() == 2000, (gap, w, offset, t, b.button())
                    t += b.next_ms()
                assert b.button() == (True, "Stop not confirmed"), (gap, w, offset)


def test_a_check_that_ends_in_a_proposal_is_not_held():
    b = _Button()
    b.publish({"phase": "starting"}, now=1)
    b.publish({"phase": "answered", "answer": {"status": "ask"}}, now=1001)
    # not held (no stop hold, no reads); off while the proposal is open, its own button authorises (ui-1 item 2, B7)
    assert not b.held() and b.button() == (True, "Waiting for your OK") and b.next_ms() == 0


def test_a_run_that_ends_well_frees_the_button_after_the_hold():
    b = _Button()
    b.publish({"phase": "running"}, now=1)
    b.publish(IDLE, now=10001)                                             # the scan finished between two reads
    assert b.button() == (True, "Checking…") and b.next_ms() == 2000
    t = 12001
    while b.next_ms():
        b.publish(IDLE, now=t)
        t += b.next_ms() or 0
    assert b.button() == (False, "Scan this network") and t - 12001 >= _Button.SETTLE_MS - 2000


def test_a_reload_inside_the_gap_never_enables_the_button():
    # review r2 SHOULD-1: a reload anywhere in the gap; the first read (0.1 s) says idle with no stop fields
    for gap in (2050, 2500):
        for r in range(0, gap, 50):
            b = _Button(loaded_at=0)
            assert b.button()[0]
            t = 100
            while t < gap - r + 6000:
                b.publish(IDLE if t < gap - r else {**IDLE, "stop_failed": True}, now=t)
                assert b.button()[0], (gap, r, t, b.button())
                t += b.next_ms()
            assert b.button() == (True, "Stop not confirmed")
    first = _Button(loaded_at=0, first_run=True)                            # no scan ever ran: nothing to hold
    first.publish(IDLE, now=100)
    assert first.button() == (False, "Scan this network")
    ask = _Button(loaded_at=0)                                                # a proposal being read is shown, not held
    ask.publish({"phase": "answered", "answer": {"status": "ask"}}, now=100)
    assert not ask.held() and ask.button() == (True, "Waiting for your OK")
    ran = _Button(loaded_at=0)                                                # a run's answer held in the gap is held
    ran.publish({"phase": "answered", "answer": {"status": "ran"}}, now=100)
    assert ran.button() == (True, "Checking…")


def test_a_late_read_is_dropped_and_the_steps_mark_none_over_a_hold():
    # review r2 NIT-1 (btnSeq) and NIT-2 (stepOf's hold), each pinned in place
    page = _page_js()
    rb = _body(page, "async function readButton() {", "\n}\n")
    assert "const my = ++btnSeq, gen = callGen;" in rb
    assert "if (my !== btnSeq) return; if (goodRead(st)) { readFrom(gen); publish(st); ok = true; }" in rb
    assert "if (my !== btnSeq || page) return;" in rb
    assert rb.index("const my = ++btnSeq, gen = callGen;") < rb.index("await getJSON('/api/scan/state')") < rb.index("if (my !== btnSeq) return;")
    step = _body(page, "function stepOf(st, refused) {", "\n}\n")
    stmts = [x.strip() for x in step.split("\n") if x.strip()]
    assert stmts[1] == "const ph = st?.phase, a = st?.answer, s = a && a.status;"
    # the failed stop first, then A1's run-ended hold after an authorised start (its own step 3), then every other hold: none
    assert stmts[2] == "if (st?.stop_failed === true || domFailed()) return { cur: 0, stop: false };"
    assert stmts[3].startswith("if (launchHold(st)) return { cur: 3, stop: false };")
    assert stmts[4].startswith("if (ph !== 'running' && stopHeld()) return { cur: 0, stop: false };")


def test_a_ran_answer_with_no_saved_run_says_the_scan_did_not_start():
    # NEXT 172 (2) (ui-2's status-None read): the engine dies between its run folder and its first save. The slot holds the
    # 'ran' answer (an answered slot runs no engine) and the state route's run is null (no folder, or no readable run.json).
    # Never "Open the report" and never every step done over it: "The scan did not start", and a new scan (the slot is free)
    page = _code(PAGE.read_text())
    ran = _fn(page, "ranScreen")
    assert ran.index("if (!st.run) return notStartedScreen();") < ran.index("Open the report")
    assert "if (st.run.state === 'running') return runCard(st, true);" in ran          # a running run: its card, as before
    ns = _fn(page, "notStartedScreen")
    # item 6 b (review SHOULD): st.run is null for an unreadable run.json too, so the words claim neither "did not start" nor
    # "no report": both are true of no folder and of a run.json that cannot be read
    assert "<h2>This scan could not be read</h2><p>The scan engine stopped before this scan's state could be read.</p>" in ns
    assert "did not start" not in ns and "report" not in ns.lower()
    assert "Open the report" not in ns and "/ui?site=" not in ns and "href" not in ns   # no report link of any kind
    assert ns.count("callBtn(") == 1 and "callBtn('Scan this network', { action: 'start' }, 'primary')" in ns
    assert page.count("notStartedScreen()") == 2 and page.count("return notStartedScreen();") == 1   # its definition + ranScreen, its only caller
    step = _fn(page, "stepOf")
    # A6 (#33): every step done only for a finished run; a stopped, interrupted or failed one, or no run, stops at Scanning
    assert ("if (s === 'ran') return st.run && st.run.state === 'running' ? { cur: 3, stop: false } : st.run && RAN_TO_END.includes(st.run.state) ? { cur: 4, stop: false }\n"
            "    : { cur: 3, stop: true, word: st.run ? ENDED_WORD[st.run.state] || 'ended' : 'stopped' };") in step
    # the facts this reads: the state route's run is null without a folder or a readable run.json, and an answered phase
    # comes only when no engine runs
    ui = (REPO / "app" / "web_scan_ui.py").read_text()
    assert "None with no resolved site, no run folder, or a run.json\n    status cannot read." in ui
    mg = (REPO / "app" / "manager.py").read_text()
    i = mg.index("    def quickstart_phase(self) -> dict:")
    q = mg[i:mg.index("\n    def ", i + 10)]
    assert q.index("if run is not None:") < q.index('return {"phase": "answered"')


# ---------- item 6 b (review NITs on 6e9d9402): byHand run in node, its own source text, on fake states ----------
# page.js imports net.js, so the module is not loaded whole: byHand, its three name rules and model.js's esc line are cut out
# of the shipped files and run as they are. The path shows only for a site and a run id the server itself makes (its run page link
# went with the page, NEXT 458a);
# anything else (a non-string, ".", "..", a slash, an over-long or ill-formed id) gets the words alone.
import json
import subprocess

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

MODEL = REPO / "app" / "static" / "ui" / "model.js"
GOOD_SITE, GOOD_ID = "lab", "20261117_100214"
HAND_CASES = {
    "good": {"site": GOOD_SITE, "run_id": GOOD_ID},
    "good, suffixed id": {"site": "net-45262ab8b0", "run_id": GOOD_ID + "-2"},
    "site a number": {"site": 123, "run_id": GOOD_ID},                # M7: "123" would pass the name rule if not a string
    "id a number": {"site": GOOD_SITE, "run_id": 20261117},
    "site an array": {"site": ["lab"], "run_id": GOOD_ID},
    "id an array": {"site": GOOD_SITE, "run_id": [GOOD_ID]},       # String([id]) is the id: only typeof stops it
    "site dot": {"site": ".", "run_id": GOOD_ID},
    "site dotdot": {"site": "..", "run_id": GOOD_ID},
    "id dotdot": {"site": GOOD_SITE, "run_id": ".."},
    "site with a slash": {"site": "lab/../x", "run_id": GOOD_ID},
    "site upper case": {"site": "Lab", "run_id": GOOD_ID},
    "site too long": {"site": "a" * 42, "run_id": GOOD_ID},
    "id over the max": {"site": GOOD_SITE, "run_id": GOOD_ID + "-" + "1" * 120},
    "id ill-formed": {"site": GOOD_SITE, "run_id": "20261117-100214"},
    "no site": {"run_id": GOOD_ID},
    "empty": {},
}
WORDS = "Stop it by hand, in that run's folder under <code>runs/</code>: only if <code>ps -o args= -p</code> on the pid in <code>engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid; else stop the process groups in <code>tool-pgids</code>."
HAND_HARNESS = r"""
const [src, cases] = [process.argv[2], JSON.parse(process.argv[3])];
const byHand = new Function(src + '\nreturn byHand;')();
const out = {};
for (const [k, st] of Object.entries(cases)) out[k] = byHand(st);
console.log(JSON.stringify(out));
"""


def _hand_src():
    page = PAGE.read_text()
    rules = re.search(r"^const SITE_NAME = .*;$", page, re.M)
    esc = re.search(r"^export const esc = .*;$", MODEL.read_text(), re.M)
    assert rules and esc
    return esc.group(0)[len("export "):] + "\n" + rules.group(0) + "\n" + _fn(page, "byHand")


@needs_node
def test_item6b_by_hand_names_only_a_site_and_run_id_the_server_makes(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so byHand was not run:\n{NODE_BROKEN}")
    harness = tmp_path / "hand.mjs"
    harness.write_text(HAND_HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(harness), _hand_src(), json.dumps(HAND_CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    # the run page link went with the page (NEXT 458a): the path to the pid file alone
    assert out["good"] == "Stop it by hand: only if <code>ps -o args= -p</code> on the pid in <code>runs/lab/20261117_100214/engine.pid</code> shows <code>scanengine</code>, <code>kill -INT</code> that pid; else stop the process groups in that run's <code>tool-pgids</code>."
    assert "<code>runs/net-45262ab8b0/20261117_100214-2/engine.pid</code>" in out["good, suffixed id"]
    for case in HAND_CASES:
        if not case.startswith("good"):
            assert out[case] == WORDS, (case, out[case])        # the words alone: no path, no link


def test_item6b_the_name_rules_are_the_servers_own():
    from scanengine.run import RUN_ID_MAX, RUN_ID_RE
    from scanengine.site import NAME_RE
    rules = re.search(r"^const SITE_NAME = new RegExp\('(.*)'\), RUN_NAME = new RegExp\('(.*)'\), RUN_MAX = (\d+);$", PAGE.read_text(), re.M)
    assert rules, "byHand's three rules, on one line"
    unjs = lambda x: x.replace("\\\\", "\\")                          # a JS string's "\\d" is the pattern's \d
    assert unjs(rules.group(1)) == NAME_RE.pattern and unjs(rules.group(2)) == RUN_ID_RE.pattern and int(rules.group(3)) == RUN_ID_MAX
    hand = _fn(PAGE.read_text(), "byHand")
    assert "const site = typeof st.site === 'string' && SITE_NAME.test(st.site) ? st.site : null;" in hand
    assert "const id = typeof st.run_id === 'string' && st.run_id.length <= RUN_MAX && RUN_NAME.test(st.run_id) ? st.run_id : null;" in hand


def test_open_the_report_opens_reports():
    # REHEARSAL 3 (28 Nov): the finished screen's "Open the report" linked /ui?site=… with no route, so it opened Home. It opens
    # the site's Reports page; the guard order stays: no run -> the not-started screen, a running run -> its card, then the link
    body = _fn(PAGE.read_text(), "ranScreen")
    link = ('<a class="btn primary" href="/ui?site=${esc(encodeURIComponent(a.site ?? \'\'))}#/reports">Open the report</a>')
    assert body.count(link) == 1 and body.count("Open the report</a>") == 1
    guard, ran, card = (body.index("if (!st.run) return notStartedScreen();"), body.index("if (st.run.state === 'running') return runCard(st, true);"),
                        body.index(link))
    # A6 (#33): the link only on a run that went to the end (done, partial: review M1), never over a stopped or interrupted one
    assert body.index("return RAN_TO_END.includes(st.run.state)") < card < body.index('data-testid="ran-ended"')
    assert "Open the report" not in body[body.index('data-testid="ran-ended"'):]
    assert guard < ran < card


def test_a3_this_tabs_confirmed_stop_frees_the_button_at_the_next_read():
    # A3 (ui-1's frame.js stopConfirmed: a 202 `stopped` and the feed ended): this tab's own stop ends the hold at the next clean read
    b = _Button()
    b.publish({"phase": "running", "here": True}, now=1)
    b.stop_line_shown()                                                        # Yes, stop it: "Stopping…"
    b.publish({"phase": "running", "stopping": True}, now=2001)
    b.publish({**IDLE, "stopping": True}, now=4001)                            # the gap: the stop still answers
    assert b.button() == (True, "Stopping…")
    b.stop_confirmed = True                                                    # the 202 `stopped` line, the feed reads it ended
    b.publish(IDLE, now=6001)
    assert b.button() == (False, "Scan this network") and b.next_ms() == 0


def test_a3_a_confirmation_left_from_an_earlier_run_never_ends_a_later_runs_hold():
    # ui-2 / ui-1 (28 Nov): the frame does not follow a later run and the Stop's "stopped" line stays, so stopConfirmed stays true.
    # Run 2 is then stopped from another tab inside one read gap (no read says stopping): the page's own guard (stopLine, spent by
    # the read that saw run 2 live) keeps the full hold, and the gap's stop_failed is still read
    for w in (300, 1000, 1900):
        b = _Button()
        b.publish({"phase": "running", "here": True}, now=1)
        b.stop_line_shown()
        b.publish({**IDLE, "stopping": True}, now=2001)                        # run 1's stop, its gap
        b.stop_confirmed = True
        b.publish(IDLE, now=4001)                                              # confirmed: freed at the next clean read
        assert b.button() == (False, "Scan this network")
        b.publish({"phase": "running"}, now=30001)                             # run 2, started elsewhere, read live
        exit_at, t = 39901, 40001          # its stop (39901 - w to 39901) falls between two reads; the gap then spans two reads
        assert 30001 < exit_at - w
        seen = []
        while t < exit_at + 2500 + 6000:
            seen.append(t)
            b.publish(IDLE if t < exit_at + 2500 else {**IDLE, "stop_failed": True}, now=t)
            assert b.button()[0] and b.next_ms() == 2000, (w, t, b.button())
            t += b.next_ms()
        assert sum(1 for x in seen if x < exit_at + 2500) == 2                # two clean idle reads inside the gap
        assert b.button() == (True, "Stop not confirmed")


# -- NEXT 272: the ports bound beside the discover estimate (no guessed live share) ---------------------------------

PORTS_WORDS = ("Ports step", "to list the open ports if all ", " addresses answer: about ",
               " s for each device found (at least ", " if only one answers; estimate).")


def test_the_grid_facts_show_the_ports_bound_from_the_engines_own_values():
    facts = _fn(PAGE.read_text(), "gridFacts")
    for words in PORTS_WORDS:
        assert words in facts, words
    assert "at most about ${esc(" in facts and "typeof p.ports_estimate_floor === 'string'" in facts
    for key in ("ports_estimate_max_s", "ports_estimate_max", "ports_s_per_device", "ports_estimate_targets"):
        assert key in facts, key
    assert "Number.isInteger(p.ports_estimate_targets) && p.ports_estimate_targets > 0" in facts
    assert "Number.isFinite(p.ports_s_per_device)" in facts and "typeof p.ports_estimate_max === 'string'" in facts
    assert facts.count("nets.length === 1") >= 2              # one network only, as the discover line


def test_the_ports_words_name_no_share_of_live_devices():
    facts = _fn(PAGE.read_text(), "gridFacts")
    start = facts.index(PORTS_WORDS[0])
    ports_part = facts[start - 200:start + 300]
    assert "%" not in ports_part.replace("${", "")



GRID_HARNESS = r"""
const [src, cases] = [process.argv[2], JSON.parse(process.argv[3])];
const gridFacts = new Function(src + '\nreturn gridFacts;')();
console.log(JSON.stringify(cases.map((a) => gridFacts(a, { blocks: false }))));
"""


def _grid_src():
    page = PAGE.read_text()
    esc = re.search(r"^export const esc = .*;$", MODEL.read_text(), re.MULTILINE)
    lst = re.search(r"^const list = .*;$", page, re.MULTILINE)
    assert esc and lst
    return esc.group(0)[len("export "):] + "\n" + lst.group(0) + "\n" + _fn(page, "gridFacts")


@needs_node
def test_nit6_an_old_proposal_shows_only_the_discover_line(tmp_path):
    """Review b3fd9efe NIT-6: a proposal from before NEXT 272 (no ports keys) shows the discover line and no ports block; one
    with the keys shows both, the block labelled "Ports step"."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    net = {"cidr": "192.0.2.0/24", "address_count": 253, "iface": "eth0"}
    old = {"networks": [net], "discover_estimate_s": 39, "discover_estimate": "39 s"}
    new = {**old, "ports_estimate_max_s": 300, "ports_estimate_max": "5 min", "ports_s_per_device": 1,
           "ports_estimate_targets": 252, "ports_estimate_floor": "52 s"}
    cases = [{"proposal": p, "screen": {"binds": {"cidr": "192.0.2.0/24"}}} for p in (old, new)]
    harness = tmp_path / "grid.mjs"
    harness.write_text(GRID_HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(harness), _grid_src(), json.dumps(cases)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT,
                       check=False)
    assert r.returncode == 0, r.stderr
    old_html, new_html = json.loads(r.stdout.strip().splitlines()[-1])
    assert "about 39 s" in old_html and "Ports step" not in old_html and "at most" not in old_html
    assert "about 39 s" in new_html and "Ports step" in new_html and "at most about 5 min" in new_html
    assert "(at least 52 s if only one answers; estimate)" in new_html
