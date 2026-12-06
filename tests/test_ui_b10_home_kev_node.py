"""Build 10 item 1 (pen 29 Nov, ui-4's build-9 render check item 2): Home's "Known-exploited 0" counted the confirmed-or-likely
matches only, while the possible matches (listed apart, not counted) held 1 known-exploited CVE, so the 0 could read as
network-wide. When possible rows are known-exploited, Home's numbers row, the network card and the lede each say so next to the
count, in the KEV warning colour, with "check first" (the report's and the Vulns page's words); with none, Home is as before.
The real pages/home.js runs in node with the home-words harness (test_uip_home_words_node), totals extended with the possible tier."""
import json
import re
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI
from test_uip_home_words_node import HARNESS as BASE

_T = "possible: 0, unique: c.m ?? 0, byLevel: {} };"
assert BASE.count(_T) == 1
_OUT = "page.destroy();\n"
assert BASE.count(_OUT) == 1
_MR = "matchingRan: () => true"
assert BASE.count(_MR) == 1
HARNESS = BASE.replace(_MR, "matchingRan: () => !c.noMatch").replace(_T, "possible: c.poss ?? 0, possibleKev: c.pk ?? 0, possibleWhy: c.why ?? '', possibleKevNamed: c.pkn ?? 0, unique: c.m ?? 0, byLevel: {} };").replace(_OUT, r"""
const kr = host.innerHTML.match(/<b>Known-exploited<\/b><small>([\s\S]*?)<\/small>/);
const kc = host.innerHTML.match(/<div class="hm-nums">[\s\S]*?(<b class="[^"]*">[^<]*<\/b><small>known-exploited \(CISA KEV\)[\s\S]*?<\/small>)/);
console.log(JSON.stringify({ krow: kr ? text(kr[1]) : null, krowHtml: kr ? kr[0] : null, kcard: kc ? text(kc[1]) : null, kcardHtml: kc ? kc[1] : null, lede: lede ? text(lede[1]) : null }));
page.destroy();
""")


def _run(tmp_path, **kw):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text("export const buildPlan = () => [];\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(kw)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


WHY = "1 known exploited, version banner only; 127 version banner only"
RUN_221825 = dict(ends=["done"], m=15, nc=0, kev=0, poss=128, pk=1, pkn=1, why=WHY)


@needs_node
def test_a_zero_never_hides_a_known_exploited_possible_match(tmp_path):
    out = _run(tmp_path, **RUN_221825)
    assert out["krow"] == "on the CISA KEV list, of these matches · 1 more among the possible matches: check it first", out
    assert out["kcard"] == "0 known-exploited (CISA KEV) 1 more among the possible matches: check it first", out
    # review f00a0df8 SHOULD-1: the split already names the one known-exploited possible row, so the lede says it once (the report's rule)
    assert out["lede"].count("known exploited") + out["lede"].count("known-exploited") == 1 and f"not counted: {WHY}." in out["lede"], out
    # MUST-1: the KEV warning colour is on its own span in the row and the card (.hm-row small is faint); the 0 itself is not painted
    assert '<span class="hm-kev">1 more among' in out["krowHtml"] and '<span class="hm-kev">1 more among' in out["kcardHtml"], out
    assert re.match(r'<b class="">0</b>', out["kcardHtml"]), out


@needs_node
def test_several_known_exploited_possible_matches_say_them(tmp_path):
    out = _run(tmp_path, ends=["done"], m=15, kev=2, poss=40, pk=3)
    assert out["krow"] == "on the CISA KEV list, of these matches · 3 more among the possible matches: check them first", out
    assert out["kcard"] == "2 known-exploited (CISA KEV) 3 more among the possible matches: check them first", out
    assert " 40 more are possible, listed apart and not counted. Of the 40 possible, 3 are known-exploited: check those first." in out["lede"], out


@needs_node
@pytest.mark.parametrize("kw", [dict(m=15, kev=0, poss=128, pk=0), dict(m=15, kev=2, poss=0, pk=0)], ids=["possible-no-kev", "no-possible"])
def test_without_known_exploited_possible_rows_home_is_as_before(tmp_path, kw):
    out = _run(tmp_path, ends=["done"], **kw)
    assert out["krow"] == "on the CISA KEV list" and "hm-kev" not in out["krowHtml"], out
    assert out["kcard"] == f"{kw['kev']} known-exploited (CISA KEV)", out
    assert "known-exploited: check" not in out["lede"], out


@needs_node
def test_the_lede_says_it_when_the_split_does_not_name_every_known_exploited_row(tmp_path):
    """SHOULD-1: one known-exploited row filed under another reason (e.g. distro-patched): the lede adds the sentence."""
    out = _run(tmp_path, ends=["done"], m=15, poss=5, pk=2, pkn=1, why="1 known exploited, version banner only; 4 distro-patched")
    assert "Of the 5 possible, 2 are known-exploited: check those first." in out["lede"], out


@needs_node
@pytest.mark.parametrize("kw", [dict(slotPending=True), dict(stopping=True), dict(noMatch=True)], ids=["checking-hold", "stopping", "not-matched"])
def test_no_known_exploited_note_where_the_figures_are_dashes(tmp_path, kw):
    """SHOULD-3: under a hold, or when matching did not run, the row and the card show dashes and no "more" line."""
    out = _run(tmp_path, **{**RUN_221825, **kw})
    assert "more among the possible matches" not in (out["krow"] or "") and "more among the possible matches" not in (out["kcard"] or ""), out
