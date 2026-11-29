"""B9 honesty items 1-8 (pen 29 Nov 23:5x, from ui-4's sweep of run 20261129_221825): the report never prints a 0 or a
final word the inside scan cannot know.

1-3: every finding count and CVE tier count says what it covers when fragile devices were left alone (port-listed only).
4: a port not seen open this run is "no longer seen open", never "closed" (it may be filtered or the host busy).
5: discovery reached every live host *that answered*.
6: the pre-run host check line says what the check reported, not that the host was "found to lack" it.
7: a done stage that reached no host never reads as checked: the report's stage table and the console's coverage line.
8: the Internet card never says "found no device" on approved public addresses: with none in scope it says so.
The fixture is the report tests' standard run: 3 devices, 1 fragile (the camera)."""
import json
import re
from html import unescape
from pathlib import Path

import pytest

from scanengine.report import build_context, render_html
from scanengine.run import StageState
import test_report_context as trc
import test_report_tiers_html as tth
from scanengine.report_vulns import vulns_context
from test_report_context import NOW, STAGES, plant
from test_report_render import section, site  # noqa: F401  (pytest fixture)
import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import _node

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
SCOPE_NOTE = ("2 of 3 devices probed; 1 fragile device was left alone: port-listed only, never probed for versions, SMB, "
              "web, TLS or SSH")


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


@pytest.fixture
def page(tmp_path, site):  # noqa: F811
    return render_html(build_context(plant(tmp_path), site, NOW))


def test_1_the_finding_tiles_say_how_many_devices_were_probed(page):
    s1 = _text(section(page, "Executive summary"))
    assert "High and critical findings (2 of 3 devices probed)" in s1
    assert "Findings, all severities (2 of 3 devices probed)" in s1
    assert f"{SCOPE_NOTE}. Findings on a fragile device come only from what discovery and port listing saw." in s1


def test_2_the_summary_points_say_what_the_counts_cover(page):
    s1 = _text(section(page, "Executive summary"))
    assert f"These counts cover {SCOPE_NOTE}" in s1


def test_3_the_cve_tiers_say_they_cover_the_probed_devices_only(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    s2b = _text(tth.vulns_section(render_html(ctx)))
    assert ("These counts cover the 2 devices probed for versions; 1 fragile device was left alone, not probed, so no CVE was "
            "checked on it.") in s2b


def test_1_3_no_scope_note_when_nothing_was_left_alone(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["probed"]) == (1, 2)
    none_fragile = [{**d, "fragile": False} for d in trc.DEVICES]
    ctx = trc.build_ctx(tmp_path / "all", site, over={"inventory.json": none_fragile})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["scope_note"]) == (0, None)
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    out = _text(render_html(ctx))
    assert "devices probed" not in out and "left alone" not in out


def test_4_a_port_not_seen_open_is_never_closed(page):
    s5 = _text(section(page, "Changes since the previous run"))
    assert "closed" not in s5
    assert "8000 newly seen open; 80 no longer seen open" in s5


def test_5_discovery_reached_every_host_that_answered():
    t = (ROOT / "scanengine/templates/report.html").read_text()
    assert "reached every live host first" not in t
    assert "So discovery and port listing reached every live host that answered before any was judged." in t


def test_6_the_pre_run_check_says_what_it_reported(tmp_path, site):  # noqa: F811
    gaps = ["nvd is 11 days old", "unconfirmed: virtualisation, os"]
    out = _text(render_html(build_context(plant(tmp_path, gaps=gaps), site, NOW)))
    assert "found to lack" not in out
    assert "Before the run, a check of this host reported: nvd is 11 days old; unconfirmed: virtualisation, os." in out


def test_7_a_done_stage_that_reached_no_host_says_so(tmp_path, site):  # noqa: F811
    stages = {**STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0}),
              "tls": StageState(state="done", counts={"targets": 2, "checked": 2})}
    s7 = section(render_html(build_context(plant(tmp_path, stages=stages), site, NOW)), "Methodology and scope")
    assert re.search(r"<td>smb</td><td>done: no host to check</td>", s7)
    assert re.search(r"<td>tls</td><td>done</td>", s7)


def test_7_the_console_coverage_line_never_lists_a_stage_that_reached_no_host_as_checked():
    fr = (UI / "frame.js").read_text()
    assert "const NONE_REACHED = { smb: 'hosts', tls: 'targets', ssh: 'targets', web: 'urls', services: 'probed' };" in fr
    assert ("const noHost = (a) => { const k = NONE_REACHED[a], st = a === 'services' ? 'versions' : a; const c = k && "
            "s.stages.find((x) => x.name === st)?.counts; return Boolean(c) && c[k] === 0; };") in fr
    assert ".filter(([a, c]) => c?.word === 'checked' && !noHost(a))" in fr
    assert "<span><b>No host to check:</b> ${esc(none.join(', '))}.</span>" in fr


INET = UI / "pages" / "inetcard.js"


def _public(allow):
    js = INET.read_text()
    start = js.index("export function publicInScope(")
    end = js.index("\n}\n", start) + 3
    return _node(js[start:end].replace("export ", "") + f"\nconsole.log(JSON.stringify(publicInScope({json.dumps(allow)})));")


@sts.needs_node
def test_8_public_in_scope_reads_the_approved_ranges():
    assert _public(["172.31.0.0/16", "10.0.0.0/8", "192.168.0.5", "100.64.0.0/10", "169.254.0.0/16"]) is False
    assert _public(["10.9.0.0/16", "203.0.113.0/24"]) is True
    assert _public(["172.0.0.0/8"]) is True          # wider than 172.16/12: holds public addresses
    assert _public(["fd00::/8", "fe80::/10"]) is False
    assert _public(["2001:db8::/32"]) is True
    assert _public(["not a range"]) is None and _public([]) is None


def test_8_the_card_never_says_found_no_device():
    js = INET.read_text()
    assert "This scan found no device on approved public addresses." not in js
    assert "'<h2 class=\"in-ttl\">No public addresses in this scope</h2><p>The approved range holds only private (inside) addresses, so no device here can answer on a public one.</p>'" in js
    assert "'<h2 class=\"in-ttl\">Public addresses: not shown yet</h2><p class=\"in-mute\">This console does not yet mark which devices answer on the public addresses you approved, so it cannot say whether any does.</p>'" in js
    assert "import { scopeAllow } from './where.js';" in js and "const allow = scopeAllow(feed), pub = allow ? publicInScope(allow) : null;" in js
    w = (UI / "pages" / "where.js").read_text()
    assert "return feed.meta?.scope_known === true && Array.isArray(feed.meta.scope?.allow) ? feed.meta.scope.allow : null;" in w
