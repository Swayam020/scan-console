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
    assert sc.count("<button") == 1 and 'id="scp-all"' in sc                                    # the only control: Show all N
    assert "fetch(" not in sc and "method:" not in sc and "ctx.token" not in sc                  # it never writes or asks for anything
    assert "Adding a device to this list will come in Settings (planned)" in sc                  # pen Q13: a pointer, not a button
    assert "The lists live in the site's scope files." in sc


def test_scope_draws_nothing_on_the_lan_view():
    sc = _code(SCOPE.read_text())
    assert "if (ctx.lan) { host.innerHTML = ''; return { destroy() {} }; }" in sc


def test_scope_reads_the_feed_scope_and_device_flags_only():
    sc = _code(SCOPE.read_text())
    assert "sc = known ? (feed.meta.scope || {}) : {}" in sc and "feed.devices().filter((v) => v.service !== 'external')" in sc
    assert "const frag = devs.filter((v) => v.fragile);" in sc
    assert "Needs a feed change" not in sc and "Marked by" not in sc                            # left out until the feed carries them


def test_scope_says_not_judged_yet_before_the_ports_stage_ends_never_0():
    sc = _code(SCOPE.read_text())
    assert "const judged = !live || (ports && ['done', 'partial', 'skipped'].includes(ports.state));" in sc
    assert "${stat(known && judged ? fmt(frag.length) : '—'," in sc and "const nc = 'not judged yet';" in sc
    assert "Until then every device gets discovery and port listing only." in sc
    assert "the site's list only, until the ports stage ends" in sc


def test_scope_draws_deny_wins():
    sc = _code(SCOPE.read_text())
    assert "ip === me ? 'me' : inAny(ip, deny) ? 'deny' :" in sc                                # a denied address is never drawn as found
    assert "this scanner${inAny(ip, deny) ? ', never touched' : ''}" in sc                          # the scanner is said to be denied too
    assert "<b>Deny wins:</b>" in sc and "the allowed range and is never touched." in sc
    assert "allow.some((a) => d.lo >= a.lo && d.hi <= a.hi) ? 'is inside' : 'overlaps'" in sc        # review T11c SHOULD 4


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


def test_scope_says_hyperv_is_recognised_by_port_and_not_protected():
    sc = _code(SCOPE.read_text())
    assert "Hyper-V hosts (they look like Windows)" not in sc
    report = (REPO / "scanengine" / "report.py").read_text()
    words = "".join(re.findall(r'"([^"]*)"', report[report.index("HYPERV_LIMIT = ("):report.index("KNOWN_GAPS = (")]))
    assert words in sc                                                                              # report.py HYPERV_LIMIT, word for word
    assert "probed like Windows unless its address is on the site's fragile list." in sc
    assert "as a Windows computer when 135 is open too, else labelled a likely Windows Hyper-V host." in sc   # review r2 MF2


def test_an_unreadable_scope_is_not_available_never_an_empty_one():
    sc = _code(SCOPE.read_text())    # review T11c MUST 1: feedview sends scope null when the site cannot be read (test_feedview.py)
    assert "const known = feed.meta.scope_known === true;" in sc and "const sc = known ? (feed.meta.scope || {}) : {};" in sc
    assert "Scope not available: this console could not read the site\\'s scope." in sc
    assert "${!known ? `<div class=\"scp-none\">${NA}</div>`" in sc                                   # no grid
    assert "${stat(known ? fmt(deny.length) : '—'," in sc and "${stat(known && judged ? fmt(frag.length) : '—'," in sc   # no counts
    assert "${known ? `<h3>The scope this run used</h3>" in sc                                            # no chips
    assert "const table = !known ? `<div class=\"scp-none\">${NA}</div>`" in sc                          # no fragile list
    feedview = (REPO / "app" / "feedview.py").read_text()
    assert "scope_out = None                            # unknown, which is not an empty scope" in feedview


def test_no_device_answered_only_once_discovery_is_done():
    sc = _code(SCOPE.read_text())    # review T11c MUST 2 + SHOULD 3
    assert "const swept = disc ? disc.state === 'done' : !live && ['done', 'partial', 'imported'].includes(s.run?.state);" in sc
    assert "const noneWord = swept ? 'No device answered' : 'Not seen yet';" in sc
    assert "<span><i class=\"c-none\"></i>${noneWord}</span>" in sc and "No device answered</span>" not in sc
    assert "const devWord = judged ? 'Device found, probed' : 'Device found';" in sc


def test_a_scope_entry_that_is_not_ipv4_is_never_drawn():
    sc = _code(SCOPE.read_text())    # review T11c SHOULD 5
    assert "].filter((c) => !ipv4(c));" in sc and "not an IPv4 address or range." in sc


def test_scope_class_names_never_meet_the_scan_pages_global_css():
    # the analyst scan page's CSS (app/static_analyst/scan) is loaded on loopback and its .sc-* rules are not scoped: a page that
    # used the same names was laid out by them (the address grid broke at #/scope). Scope's own classes carry the scp- prefix.
    sc = SCOPE.read_text()
    mine = set(re.findall(r'class="([^"$]*)"', sc))
    names = {n for group in mine for n in group.split() if n.startswith(("sc", "c-"))}
    scan_css = " ".join(p.read_text() for p in (REPO / "app" / "static_analyst" / "scan").glob("*.css"))
    clash = sorted(n for n in names if re.search(r"\." + re.escape(n) + r"(?![\w-])", scan_css))
    assert not clash, clash
    assert not re.search(r'class="[^"]*\bsc-', sc)


def test_a_denied_scanner_square_keeps_its_ring_and_shows_the_deny_slash():
    sc = _code(SCOPE.read_text())    # pen post-demo NIT (now): the scanner square wins, and a denied one also carries the red slash
    assert "class=\"c-${k}${k === 'me' && inAny(ip, deny) ? ' c-me-deny' : ''}\"" in sc
    assert ": this scanner${inAny(ip, deny) ? ', never touched' : ''}" in sc
    css = (PAGES / "scope.css").read_text()
    assert ".pg-scope .c-me.c-me-deny { background: linear-gradient(135deg, transparent 44%, var(--critical) 44% 56%, transparent 56%); }" in css
    assert ".pg-scope .c-me { box-shadow: inset 0 0 0 2px var(--d3-lime); }" in css
