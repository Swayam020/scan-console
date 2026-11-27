"""T11c (27 Nov): Scope & fragile devices (pages/scope.js; b3 card 37, carbon), read as text. The page is read only: it shows what
the site may scan, what it never touches (deny wins) and the devices it finds but never probes, all from the feed's scope and device
flags; it has no add, remove or edit control, says "not judged yet" before the ports stage ends (never 0), and draws nothing on LAN."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAGES = REPO / "app" / "static" / "ui" / "pages"
SCOPE = PAGES / "scope.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_the_page_css_holds_tokens_only():
    css = (PAGES / "scope.css").read_text()
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css)
    assert not re.search(r"rgba?\(\s*\d", css)
    assert all(line.startswith((".pg-scope", "@media", " ", "/*", "}")) or not line.strip() for line in css.splitlines())


def test_scope_opens_a_device_from_the_list_only():
    sc = _code(SCOPE.read_text())
    assert sc.count("ctx.openDevice(tr.dataset.dev)") == 2                                      # click and Enter/Space on a fragile row


def test_scope_is_read_only():
    sc = _code(SCOPE.read_text())
    assert "<input" not in sc and "<select" not in sc and "<textarea" not in sc and "contenteditable" not in sc
    assert sc.count("<button") == 1 and 'id="sc-all"' in sc                                    # the only control: Show all N
    assert "fetch(" not in sc and "method:" not in sc and "ctx.token" not in sc                  # it never writes or asks for anything
    assert "Adding a device to this list will come in Settings (planned)" in sc                  # pen Q13: a pointer, not a button
    assert "The lists live in the site's scope files." in sc


def test_scope_draws_nothing_on_the_lan_view():
    sc = _code(SCOPE.read_text())
    assert "if (ctx.lan) { host.innerHTML = ''; return { destroy() {} }; }" in sc


def test_scope_reads_the_feed_scope_and_device_flags_only():
    sc = _code(SCOPE.read_text())
    assert "sc = feed.meta.scope || {}" in sc and "feed.devices().filter((v) => v.service !== 'external')" in sc
    assert "const frag = devs.filter((v) => v.fragile);" in sc
    assert "Needs a feed change" not in sc and "Marked by" not in sc                            # left out until the feed carries them


def test_scope_says_not_judged_yet_before_the_ports_stage_ends_never_0():
    sc = _code(SCOPE.read_text())
    assert "const judged = !live || (ports && ['done', 'partial', 'skipped'].includes(ports.state));" in sc
    assert "${stat(judged ? fmt(frag.length) : '—'," in sc and "const nc = 'not judged yet';" in sc
    assert "Until then every device gets discovery and port listing only." in sc
    assert "the site's list only, until the ports stage ends" in sc


def test_scope_draws_deny_wins():
    sc = _code(SCOPE.read_text())
    assert "ip === me ? 'me' : inAny(ip, deny) ? 'deny' :" in sc                                # a denied address is never drawn as found
    assert "this scanner${inAny(ip, deny) ? ', never touched' : ''}" in sc                          # the scanner is said to be denied too
    assert "<b>Deny wins:</b>" in sc and "inside the allowed range and" in sc and "never touched." in sc


def test_scope_keeps_the_report_words():
    sc = _code(SCOPE.read_text())
    assert "a fragile device gets no version, web or TLS probe." in sc
    assert '"Found, but not probed on purpose: this kind of device can fail when it is scanned."' in sc
    assert ("The scanner judges a host after port listing, from its open ports, its ping reply and, on the local network, its "
            "network card's maker. So discovery and port listing reached every live host first.") in sc
    assert "This doesn't protect a device that can't take a port scan: put it on the site's fragile list first." in sc
    report = (REPO / "scanengine" / "report.py").read_text()
    gaps = "".join(re.findall(r'"([^"]*)"', report[report.index("KNOWN_GAPS = ("):report.index("# the two signatures")]))
    assert gaps in sc                                                                              # report.py KNOWN_GAPS, word for word
    assert "['Versions', false], ['SMB', false], ['Web', false], ['TLS', false], ['SSH', false]" in sc   # report.py NOT_PROBED
