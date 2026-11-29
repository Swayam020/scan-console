"""NEXT 221 (29 Nov home-spark-held review; pen 30 Nov: check whether N3-SOFAR-30N already holds it, pin it or fix it): in the
short checking window (the Stop slot not read yet: the band says "Checking…") Home's lede and headline figures hold as the rows
do. Already true on ee8952e6: the lede gives no match / known-exploited / possible figure and says they are not shown
(test_b10_lede_hold_node), and headline() says the fix count "so far" with no known-exploited sentence (k carries !H(),
review 067f10ef SHOULD-1; the so-far form, NEXT 232 N3). This pins the headline in that window, which no test rendered: real
pages/home.js in node on the lede-hold harness, with a plan of three fixes, two known-exploited (synthetic)."""
import json
import subprocess
from html import unescape

import pytest

import test_b10_lede_hold_node as lh
import test_ui_b10_home_kev_node as kev
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

_LOG = "console.log(JSON.stringify({ krow:"
assert lh.HARNESS.count(_LOG) == 1
HARNESS = lh.HARNESS.replace(_LOG, "const hh = host.innerHTML.match(/<h1 class=\"hm-h\">([\\s\\S]*?)<\\/h1>/);\n"
                             "console.log(JSON.stringify({ head: hh ? text(hh[1]) : null, krow:")
PLAN = "export const buildPlan = () => [{ kev: true, devs: new Map() }, { kev: true, devs: new Map() }, { kev: false, devs: new Map() }];\n"


def _run(tmp_path, monkeypatch, **kw):
    """kev._run with a plan of three fixes in place of its empty plan.js stub."""
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((kev.UI / f).read_text())
    unc = (kev.UI / "pages/unconfirmed.js").read_text()
    assert unc.count(kev.SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(kev.SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text(PLAN)
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({**lh.RUN, **kw})],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_in_the_checking_window_the_headline_holds_its_figures(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, slotPending=True)
    assert unescape(out["head"]) == "Three fixes so far.", out              # so far, and no known-exploited sentence while held
    assert unescape(out["lede"]) == "9 devices found so far. Known vulnerabilities: not shown while the console is still checking this scan's state.", out


@needs_node
def test_once_read_the_headline_gives_the_figures(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch)
    assert unescape(out["head"]) == "Three fixes from this scan. Two are for flaws attackers already use.", out
    assert out["lede"].startswith("9 devices found. 15 confirmed or likely vulnerability matches; 2 known-exploited"), out


@needs_node
@pytest.mark.parametrize("kw", [dict(stopping=True), dict(slotFailed=True)], ids=["stopping", "stop-failed"])
def test_under_a_stop_the_headline_is_the_stops_words(tmp_path, monkeypatch, kw):
    out = _run(tmp_path, monkeypatch, **kw)
    assert "attackers already use" not in out["head"] and "from this scan" not in out["head"], out
