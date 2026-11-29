"""UI polish item 2, A Horizon (Swayam's pick 28 Nov; frames ui-polish/item2/A-horizon-{1,2}.png). SAFETY (UI-EFFORT-1, the Scan
button and the scope-proposal screen): the start screen and "Checking this machine's network" centre over the Live page's night
landscape, empty; their words, the steps, the Confirm screen and the authorisation rows are unchanged. The backdrop is decoration:
it is loaded on its own (a broken one never takes the page or its button down), it reads no scan state and draws no device, number,
address or word, and it is shown on those two screens only, never on a Stop, a confirm, an authorise or an error screen."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCAN = REPO / "app" / "static_analyst" / "scan"
PAGE = SCAN / "page.js"
HORIZON = SCAN / "horizon.js"
STYLE = SCAN / "style.css"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _fn(text, name):
    m = re.search(r"(?:export\s+)?function\s+" + name + r"\s*\(", text)
    assert m, name
    rest = text[m.start():]
    return rest[:rest.index("\n}\n") + 2]


def test_only_the_start_first_run_and_this_consoles_own_check_get_the_landscape():
    page = _code(PAGE.read_text())
    assert page.count("sc-hz") == 5                       # the 3 screens + the 2 reads of which one is shown
    start = _fn(page, "startScreen")
    assert '<section class="panel sc-msg sc-start sc-hz">' in start
    assert ("<p>One click checks this machine's network, then shows what will be scanned. Nothing is scanned until you confirm.</p>"
            "<div class=\"row sc-actions\">${callBtn('Scan this network', { action: 'start' }, 'primary')}") in start
    starting = _fn(page, "startingScreen")
    assert "sc-starting${here && st.kind === 'quickstart' ? ' sc-hz' : ''}" in starting   # "A scan is starting (outside ...)": plain
    for plain in ("stoppingScreen", "stopFailedScreen", "notStartedScreen", "askScreen", "coverScreen", "chooseScreen", "staleScreen",
                  "scanningCard", "runCard"):
        assert "sc-hz" not in _fn(page, plain), plain


def test_the_first_run_screen_gets_the_landscape_with_its_words_and_one_button():
    """Swayam "Ok" 28 Nov 09:2x (frame item2/frame-b-first-run.png): the same words, the 4 steps, the side panel; the one call
    button and the Advanced link move out of step 2 to the middle, under the lede; the button is the page's own callBtn, gated
    by the page as before (scanmirror.js is the empty views' [data-scan-now] button on the other tabs, not this one)."""
    first = _fn(_code(PAGE.read_text()), "firstRunScreen")
    assert '<div class="sc-first sc-hz"><div class="sc-first-main">' in first
    lede = '<p class="sc-lede">Four steps. The scanner does the finding; you confirm what it may scan, then read what it found.</p>'
    go = ("<div class=\"row sc-actions\">${callBtn('Scan this network', { action: 'start' }, 'primary')}"
          '<a class="sc-advlink" href="#/scan/advanced">Advanced: choose range, profile and stages</a></div>')
    assert first.index(lede) < first.index(go) < first.index('<ol class="sc-flow">')
    assert first.count("callBtn(") == 1 and "data-scan-now" not in first
    assert "<p>${esc(f[1])}</p></div></li>`)}</ol>" in first                  # no step holds a button now


def test_the_backdrop_follows_the_screen_and_goes_with_the_page():
    page = _code(PAGE.read_text())
    m = _fn(page, "mount")
    assert "import('./horizon.js')" in m and ".catch((err) => { console.warn('scan backdrop not ready', err); return null; })" in m
    assert not re.search(r"^import[^\n]*horizon", page, re.M)               # never a static import: a broken file cannot stop the page
    assert "    body.innerHTML = html;\n    steps.innerHTML = stepsHtml;\n    backdrop(body.querySelector('.sc-hz'));" in m
    assert "body.innerHTML = '<p class=\"steel\">This screen could not be shown: reload the page.</p>';\n      backdrop(null);" in m
    assert "if (!el) { horizon?.destroy(); horizon = null; return; }" in m
    assert "if (gone || horizon || !make || !now) return;" in m               # a late load after the screen moved on draws nothing
    assert "return { destroy() { gone = true; horizon?.destroy(); horizon = null;" in m


def test_the_backdrop_is_decoration_only():
    hz = _code(HORIZON.read_text())
    assert not re.search(r"^\s*import\b", hz, re.M) and "import(" not in hz   # it loads nothing
    for word in ("fetch", "XMLHttpRequest", "getJSON", "/api/", "fillText", "strokeText", "innerHTML", "textContent", "localStorage"):
        assert word not in hz, word                                            # reads no state, writes no word
    assert "cv.setAttribute('aria-hidden', 'true');" in hz
    # motion: never with "reduce motion" or a hidden tab; at most 24 frames a second; destroy() takes everything away
    assert "const moving = () => !gone && !rm?.matches && !document.hidden && (fast || performance.now() < restAt);" in hz
    assert "REST_MS = 60000" in hz                                            # the idle start screen comes to rest after a minute
    assert "if (sky && sky.width === cv.width && sky.height === cv.height) return;" in hz   # the sky is rebuilt only on a new size
    assert "FRAME_MS = 1000 / 24;" in hz and "if (now - last >= FRAME_MS)" in hz
    assert "dpr = Math.min(1, window.devicePixelRatio || 1);" in hz and "Math.min(2," not in hz   # one canvas pixel per CSS pixel at most
    d = hz[hz.index("destroy() {"):]
    for part in ("cancelAnimationFrame(raf)", "ro?.disconnect()", "document.removeEventListener('visibilitychange', onVis)",
                 "rm?.removeEventListener?.('change', wake)", "cv.remove()"):
        assert part in d, part


def test_the_head_link_is_hidden_only_on_the_two_landscape_screens():
    # the start screen carries its own copy under its button; "Checking this machine's network" has none (frame A-horizon-2)
    css = STYLE.read_text()
    assert ".sc-page.hz-on .sc-adv { display: none; }" in css
    hz = re.search(r"\.sc-page\.hz-on \.sc-horizon \{([^}]*)\}", css).group(1)
    assert "position: absolute; inset: 0;" in hz and "pointer-events: none" in hz and "z-index: -2" in hz
    veil = re.search(r"\.sc-page\.hz-on::before \{([^}]*)\}", css).group(1)
    assert "pointer-events: none" in veil and "z-index: -1" in veil
    hides = [sel.strip() for sel, body in re.findall(r"([^{}]+)\{([^}]*)\}", css) if ".sc-adv" in sel and re.search(r"display:\s*none", body)]
    assert hides == [".sc-page.hz-on .sc-adv"], hides                        # the plain screens keep the head's Advanced link
