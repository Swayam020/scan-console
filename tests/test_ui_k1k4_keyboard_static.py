"""K1-K4 (27-28 Nov, ui-3; item 4's code read, the pen's ruling): the keyboard on the Stop confirm and the authorise screen.
UI-EFFORT-1 (Stop, the scope-proposal screen): a stop or a start always takes a deliberate move. Nothing here changes what a
control sends, its words or its gating; only where focus goes and what Escape does.
- K1: the Stop confirm opens with focus on "Keep scanning", never on "Yes, stop it".
- K2: Escape in the Stop confirm is Keep scanning.
- K3: closing the confirm gives focus back to "Stop scan".
- K4: the authorise screen puts focus on its heading (tabindex -1), never on "I am authorised: scan this network"; Escape there
  is its Cancel. "I am authorised" is never focused by code and has no key handler: only its own Enter or click fires it.
The suite runs no JavaScript: these read the files as text (the browser part is in the B1 evidence folder)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _fn(text, name):
    m = re.search(r"(?:export\s+)?function\s+" + name + r"\s*\(", text)
    assert m, name
    rest = text[m.start():]
    return rest[:rest.index("\n}\n") + 2]


# ---------- the Stop confirm (uistop.js) ----------

def test_k1_the_stop_confirm_opens_on_keep_scanning_never_on_yes():
    code = _code(UISTOP.read_text())
    opener = next(l for l in code.splitlines() if "open.addEventListener('click'" in l)
    assert "keep.focus();" in opener
    assert "yes.focus" not in code                                  # Yes is never focused by code: a stop is a deliberate move
    # the only three focus moves, K1, K3 and NEXT 179 N1 (to the page, #main, when "Stop scan" is gone). Every "focus" in the code
    # is counted (review SHOULD, K1-K4 b): a call of any form (.focus(), ?.focus(), ['focus']()) or an autofocus adds one
    # NEXT 305b (pen on review c5438d27 N4): a fourth, the self-closing confirm's move to the page, only when focus was inside it
    assert code.count("focus") == 4 and code.count("keep.focus();") == 1 and code.count("open.focus();") == 1
    assert code.count("document.getElementById('main')?.focus({ preventScroll: true })") == 2   # N1 + 305b: the page, never a button
    assert code.count("      if (inside) document.getElementById('main')?.focus({ preventScroll: true });") == 1
    assert "autofocus" not in UISTOP.read_text()


def test_k1_the_t07d_opener_and_keep_lines_stay_byte_for_byte():
    code = _code(UISTOP.read_text())
    assert ("open.addEventListener('click', () => { confirming = true; show(null); confirm.hidden = false; yes.disabled = false; "
            "keep.disabled = false; keep.focus(); });") in code
    assert "keep.addEventListener('click', () => { confirming = false; confirm.hidden = true; fromOwn(last); });" in code


def test_k2_escape_in_the_confirm_is_keep_scanning():
    code = _code(UISTOP.read_text())
    keys = [l for l in code.splitlines() if "addEventListener('keydown'" in l]
    assert keys == ["  confirm.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !confirm.hidden) { e.preventDefault(); "
                    "e.stopPropagation(); keep.click(); } });"]
    # Escape goes through Keep scanning's own click, so its K3 focus and its poll follow, and it never reaches the frame's Escape
    assert "Enter" not in code and "' '" not in code               # no key ever sends the stop: only Yes's own click


def test_k3_closing_the_confirm_gives_focus_back_to_stop_scan():
    code = _code(UISTOP.read_text())
    first = code.index("keep.addEventListener('click', () => { confirming = false;")
    back = code.index("keep.addEventListener('click', () => { if (!open.hidden) open.focus(); else if (box.contains(document.activeElement) || document.activeElement === document.body) document.getElementById('main')?.focus({ preventScroll: true }); });")   # NEXT 179 N1: the run ended with the confirm open: to the page
    assert first < back                     # after fromOwn(last): "Stop scan" shows again first, then takes the focus
    assert code.count("keep.addEventListener('click'") == 2


# ---------- the authorise screen (page.js) ----------

def test_k4_the_authorise_screens_carry_a_focusable_heading():
    code = _code(PAGE.read_text())
    assert '<h2 data-sc-head tabindex="-1">What will be scanned</h2>' in _fn(code, "gridPanel")
    assert '<h2 data-sc-head tabindex="-1">What you are agreeing to</h2>' in _fn(code, "askScreen")
    assert '<h2 data-sc-head tabindex="-1">What you are agreeing to</h2>' in _fn(code, "coverScreen")
    assert code.count("data-sc-head") == 5                          # the three headings + the one querySelector + N3's quiet test
    assert ("const quiet = !html.includes('class=\"sc-banner\"') && html.includes('data-sc-head') && (shownId !== headFor || wasIn);"
            in code)                                                # NEXT 179 N3; a scope banner keeps the region polite (771c6c08 MUST-1)


def test_k4_focus_goes_to_the_heading_and_never_to_a_call_button():
    code = _code(PAGE.read_text())
    # the only focus move in the Scan page; every "focus" is counted, whatever the call's form (review SHOULD, K1-K4 b)
    assert code.count(".focus(") == 1 and code.count("head.focus({ focusVisible: kbd });") == 1   # NEXT 250: the ring follows keyboard focus
    assert code.count("focus") == 3 and code.count("focusVisible") == 1 and code.count(":focus-visible") == 1
    draw = code[code.index("  function draw(st) {"):code.index("\n  }\n", code.index("  function draw(st) {"))]
    i = draw.index("body.innerHTML = html;")
    assert draw.index("const wasIn = body.contains(document.activeElement);") < i
    assert draw.index("const head = body.querySelector('[data-sc-head]');") > i
    assert "if (head && (shownId !== headFor || wasIn)) { headFor = shownId; head.focus({ focusVisible: kbd }); }" in draw
    btn = _fn(code, "callBtn")
    assert "autofocus" not in PAGE.read_text() and "tabindex" not in btn   # a call button is reached only by a deliberate Tab


def test_k4_escape_is_cancel_and_no_key_fires_a_call():
    code = _code(PAGE.read_text())
    # #34: Cancel is a button that drops the proposal on the server (cancel(), one POST), then leaves for Live; review S1: the
    # pick-a-network screen has one too (ask, cover, choose)
    assert code.count('<button type="button" class="btn ghost" data-sc-cancel>Cancel</button>') == 3
    assert '<button type="button" class="btn ghost" data-sc-cancel>Cancel</button>' in _fn(code, "chooseScreen")
    assert '>Cancel</a>' not in code                                # every Cancel of an authorise screen has the marker
    assert code.count("addEventListener('keydown'") == 1
    on = next(l for l in code.splitlines() if l.startswith("  const onKey = "))
    assert "e.key !== 'Escape'" in on and "e.defaultPrevented" in on
    assert "#drawer:not([hidden])" in on                            # an open drawer takes Escape first (the frame closes it)
    assert "#nv-menu:not([hidden])" in on                           # NEXT 179 N2: so does an open header menu (one Escape, one layer)
    assert "querySelector('[data-sc-cancel]')" in on and "c.click()" in on and "data-call" not in on
    assert "Enter" not in code and "keyCode" not in code            # no key handler for Enter anywhere: "I am authorised" fires
    #                                                                 only on its own Enter or click (native button)
    assert "host.removeEventListener('keydown', onKey);" in code


def test_next179_n3_the_polite_region_is_quiet_while_the_heading_takes_the_keyboard():
    code = _code(PAGE.read_text())
    draw = code[code.index("  function draw(st) {"):code.index("\n  }\n", code.index("  function draw(st) {"))]
    clear = draw.index("clearTimeout(liveTimer); liveTimer = 0;")
    off, inner, back = draw.index("body.setAttribute('aria-live', quiet ? 'off' : 'polite');"), draw.index("body.innerHTML = html;"), \
        draw.index("if (quiet) liveTimer = setTimeout(() => { liveTimer = 0; if (!gone) body.setAttribute('aria-live', 'polite'); }, 300);")
    assert clear < off < inner < draw.index("head.focus(") < back   # every draw sets the region before its screen lands (SHOULD-1)
    assert draw.count("aria-live") == 3                               # no other switch: the region is never left off past one window
    fail = draw[draw.index("} catch (err) {"):draw.index("return;", draw.index("} catch (err) {"))]
    assert fail.index("body.setAttribute('aria-live', 'polite');") < fail.index("body.innerHTML")   # 650f24e7 NIT-1: the error line is read
    assert "clearTimeout(liveTimer);" in code[code.index("return { destroy() {", code.index("  function draw(st) {")):]
