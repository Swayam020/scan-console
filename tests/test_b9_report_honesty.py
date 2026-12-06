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

from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
import test_report_context as trc
import test_report_tiers_html as tth
from scanengine.report_vulns import vulns_context
from test_report_context import NOW, STAGES, plant
from scanengine.site import load_site
from test_report_render import site  # noqa: F401  (pytest fixture)
import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import _node
from test_report_context import checked_vulns  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
# review 462af543 M2: only the fragile count is known ("probed" claimed too much on a quick run or a failed versions step)
SCOPE_NOTE = "1 of 3 devices is fragile: left alone, port-listed only, never probed for versions, SMB, web, TLS or SSH"


def _v2(ctx) -> str:
    """NEXT 168 R1 (v1 retired): the client report is v2's main report and its annex, rendered from the same context."""
    return render_main(ctx) + render_annex(ctx)


def _part(page: str, sid: str) -> str:
    """One v2 page by its section id (glance, cves, changes, method, annex-b …), up to the next section."""
    m = re.search(rf'<section[^>]*id="{sid}".*?(?=<section|</body>)', page, re.S)
    assert m, sid
    return m.group(0)


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


@pytest.fixture
def page(tmp_path, site):  # noqa: F811
    return _v2(build_context(plant(tmp_path), site, NOW))


def test_1_the_finding_tiles_say_how_many_devices_were_probed(page):
    # v1's two finding tiles ("High and critical findings (1 of 3 devices fragile, not probed)") have no v2 home: p2 has the
    # "Left alone on purpose" figure instead (R0 review: by design). NEXT 581 (SF6/SF7): the figure's count names
    # its unit (wholly fragile devices) and the "<n> of <m> devices are fragile" share sentence is not repeated on p2.
    s1 = _text(_part(page, "glance"))
    # review 462af543 M1: with a SIEM, the agent rules fire on fragile devices too (the fixture's CAM01 "No Wazuh agent")
    assert "1 wholly fragile device (every address left alone)" in s1
    assert "Findings at a fragile address come only from what discovery, port listing and the SIEM's agent list saw." in s1


def test_2_the_summary_points_say_what_the_counts_cover(page):
    # v2's p2 prints the first 3 summary points (PLAN §R1 item 6) and this point is the 4th; the context still carries it.
    # NEXT 581 (SF7): p2's lead is the one figure's unit statement, not the repeated share sentence.
    s1 = _text(_part(page, "glance"))
    assert "wholly fragile device" in s1 and "Findings at a fragile address" in s1


def test_3_the_cve_tiers_say_they_cover_the_probed_devices_only(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    s2b = _text(_part(render_main(ctx), "cves"))
    assert "The 1 fragile device was left alone (port-listed only), so these counts may leave out its CVEs." in s2b


def test_1_3_no_scope_note_when_nothing_was_left_alone(tmp_path, site):  # noqa: F811
    ctx = trc.build_ctx(tmp_path, site)
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["probed"]) == (1, 2)
    none_fragile = [{**d, "fragile": False} for d in trc.DEVICES]
    ctx = trc.build_ctx(tmp_path / "all", site, over={"inventory.json": none_fragile})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["scope_note"]) == (0, None)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(tth.ROWS, tth.DEVICES, stage=None, ruled_out=[tth.RULED])
    # v2's p6 intro explains the fragile mark in general ("A fragile device was left alone on purpose, and says why beside
    # its row"): fixed words, not a claim about this run, so they are taken off before the check
    out = _text(_v2(ctx)).replace("A fragile device was left alone on purpose, and says why beside its row", "")
    assert "fragile, not probed" not in out and "left alone" not in out and "leave out" not in out


def test_4_a_port_not_seen_open_is_never_closed(page):
    s5 = _text(_part(page, "changes"))
    assert "closed" not in s5
    assert "8000 newly seen open; 80 no longer seen open" in s5


def test_1_m1_no_siem_no_siem_words(tmp_path):
    root = tmp_path / "nosiem"
    trc.make_site(root, name="none-site", siem=trc.NO_SIEM)
    out = _text(_v2(trc.build_ctx(tmp_path / "r", load_site("none-site", root=root))))
    assert "Findings at a fragile address come only from what discovery and port listing saw." in out


def test_1_m2_all_fragile_and_quick_profile(tmp_path, site):  # noqa: F811
    allf = [{**d, "fragile": True} for d in trc.DEVICES]
    out = _text(_v2(trc.build_ctx(tmp_path / "all", site, over={"inventory.json": allf})))
    assert "3 wholly fragile devices (every address left alone)" in out and "probed;" not in out
    quick = {k: v for k, v in trc.STAGES.items() if k in ("discover", "ports", "analyse")}
    out = _text(_v2(trc.build_ctx(tmp_path / "q", site, stages=quick)))
    assert "devices probed)" not in out and "devices probed;" not in out and "probed for versions;" not in out


def test_4_the_changes_page_never_says_closed():
    js = re.sub(r"(^|\s)//[^\n]*", r"\1", (UI / "pages" / "changes.js").read_text())
    assert not re.search(r"(?<![.\w])closed\b|\bClosed\b", js)            # c.closed is the diff's own data key
    assert "<b>No longer seen open</b>" in js and "no longer seen open" in js
    assert "newly opened" not in js and "ports opened" not in js                 # review 141aa470 M3 NIT


def test_5_discovery_reached_every_host_that_answered():
    t = (ROOT / "scanengine/templates/report-main.html").read_text()
    assert "reached every live host first" not in t
    assert "So discovery and port listing reached every live host that answered, before any host was judged fragile." in t


def test_6_the_pre_run_check_says_what_it_reported(tmp_path, site):  # noqa: F811
    gaps = ["nvd is 11 days old", "unconfirmed: virtualisation, os"]
    out = _text(_v2(build_context(plant(tmp_path, gaps=gaps), site, NOW)))
    assert "found to lack" not in out
    # r7d (SHOULD-1): main counts the gaps; the annex's Appendix J names them
    assert ("Before the run, the check of the scanning computer found 2 gaps; Appendix J of the technical annex lists them, "
            "and scan doctor --site lab prints the fix for each.") in out
    assert "Pre-run check of the scanning computer: nvd is 11 days old; unconfirmed: virtualisation, os." in out   # the annex (J)


def test_7_a_done_stage_that_reached_no_host_says_so(tmp_path, site):  # noqa: F811
    stages = {**STAGES, "smb": StageState(state="done", counts={"hosts": 0, "fingerprinted": 0}),
              "tls": StageState(state="done", counts={"targets": 2, "checked": 0}),      # review M S2: every target skipped
              "ssh": StageState(state="done", counts={"targets": 1, "checked": 1})}
    page = _v2(build_context(plant(tmp_path, stages=stages), site, NOW))
    s7 = _part(page, "method")
    assert re.search(r"<td>smb</td><td>done: no host to check</td>", s7)
    assert re.search(r"<td>tls</td><td>done: no host to check</td>", s7)
    assert re.search(r"<td>ssh</td><td>done</td>", s7)
    # review S1: the appendices never say "Nothing was found" for a step that reached no host
    body = _text(page)
    assert "no host with 445/tcp open answered the SMB fingerprint" not in body
    assert "no TLS service offered a legacy protocol" not in body
    assert "No host to check: no host reached the SMB step; 1 fragile device was left alone." in body
    assert "No host to check: no host reached the TLS step; 1 fragile device was left alone." in body
    # review 141aa470 C1: the web appendix too
    stages2 = {**stages, "web": StageState(state="done", counts={"urls": 0})}
    noweb = trc.run_files({"inventory.json": [{**d, "web": []} for d in trc.DEVICES]})
    body2 = _text(_v2(build_context(plant(tmp_path / "w", stages=stages2, artefacts=noweb), site, NOW)))
    assert "no web template matched any device" not in body2
    assert "No host to check: no host reached the web step; 1 fragile device was left alone." in body2


def test_7_the_console_coverage_line_never_lists_a_stage_that_reached_no_host_as_checked():
    fr = (UI / "frame.js").read_text()
    assert ".filter(([a, c]) => c?.word === 'checked' && !noHost(a))" in fr
    assert "<span><b>No host to check:</b> ${esc(none.join(', '))}.</span>" in fr


def _nohost(stages, areas):
    fr = (UI / "frame.js").read_text()
    table = next(l for l in fr.splitlines() if l.startswith("const NONE_REACHED = "))
    fn = next(l.strip() for l in fr.splitlines() if l.strip().startswith("const noHost = (a) =>"))
    return _node(f"{table}\nconst s = {{ stages: {json.dumps(stages)} }};\n{fn}\nconsole.log(JSON.stringify({json.dumps(areas)}.map(noHost)));")


@sts.needs_node
def test_7_s5_no_host_runs_on_the_stage_counts():
    stages = [{"name": "smb", "counts": {"hosts": 0}}, {"name": "tls", "counts": {"targets": 2, "checked": 0}},
              {"name": "ssh", "counts": {}}, {"name": "web", "counts": {"urls": 4}},
              {"name": "versions", "counts": {"probed": 0}}]
    assert _nohost(stages, ["smb", "tls", "ssh", "web", "services", "vulns", "devices"]) == [True, True, False, False, True, True, False]
    assert _nohost([], ["smb", "services"]) == [False, False]            # LAN / no stage counts: unchanged (S3 follow-up)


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
    for bad in ("10..0.1", "0x0a.0.0.1", "1e1.0.0.1", "10.0.0.1/0x8"):    # review N1: strict octets
        assert _public([bad]) is None, bad


def test_8_the_card_never_says_found_no_device():
    js = INET.read_text()
    assert "This scan found no device on approved public addresses." not in js
    assert "a gold line is drawn as each one is found" not in js         # review N3: the live card promised what nothing feeds
    assert "'<h2 class=\"in-ttl\">No public addresses in this scope</h2><p>The approved range holds only private (inside) addresses, so no device here can answer on a public one.</p>'" in js
    assert "'<h2 class=\"in-ttl\">Public addresses: not shown yet</h2><p class=\"in-mute\">This console does not yet mark which devices answer on the public addresses you approved, so it cannot say whether any does.</p>'" in js
    assert "import { scopeAllow } from './where.js';" in js and "const allow = scopeAllow(feed), pub = allow ? publicInScope(allow) : null;" in js
    w = (UI / "pages" / "where.js").read_text()
    assert "return feed.meta?.scope_known === true && Array.isArray(feed.meta.scope?.allow) ? feed.meta.scope.allow : null;" in w


def test_e_the_tls_and_ssh_nothing_lines_say_fragile_devices_were_left_alone(tmp_path, site):  # noqa: F811
    """pen 30 Nov (ui-4 re-check leftover 1): Appendix E's "Nothing was found" lines are true only for the services checked, so
    they carry the fragile aside like the other "nothing" lines; with none left alone they read as before."""
    stages = {**STAGES, "tls": StageState(state="done", counts={"targets": 2, "checked": 2}),
              "ssh": StageState(state="done", counts={"targets": 1, "checked": 1})}
    body = _text(_v2(build_context(plant(tmp_path, stages=stages), site, NOW)))
    assert ("Nothing was found: no TLS service offered a legacy protocol or showed a known weakness; "
            "1 fragile device was left alone.") in body
    assert "Nothing was found: no SSH service offered an algorithm ssh-audit fails; 1 fragile device was left alone." in body
    none_fragile = trc.run_files({"inventory.json": [{**d, "fragile": False} for d in trc.DEVICES]})
    body = _text(_v2(build_context(plant(tmp_path / "n", stages=stages, artefacts=none_fragile), site, NOW)))
    assert "Nothing was found: no TLS service offered a legacy protocol or showed a known weakness." in body
    assert "Nothing was found: no SSH service offered an algorithm ssh-audit fails." in body
