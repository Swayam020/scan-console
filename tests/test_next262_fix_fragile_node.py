"""NEXT 262 (pen 30 Nov, after the demo; on NEXT 259):
(b) the Fix-first note said a fragile device has "no vulnerability fixes listed" and is in the plan "only through what its open
ports show", while plan.js lists that device's confirmed and likely CVE rows (known-exploited included), matched to a version
read another way (frame.js FRAGILE_CVE_WHY). The note now says what the plan lists, and that nothing was probed; the
sources stay out of the LAN view (as fragileCves keeps them out);
(a) the Fix page drew 'unknown' (no score / CVSS 0.0) as the hollow ring that reads "not confirmed"; it is sevMark's solid
square there too (NEXT 259 did the legends). Synthetic data only."""
import json

import test_ui_settings_static as sts
from test_noscore_followups_node import _js
from test_uip_a3_one_stop_source_node import UI

FIX = UI / "pages" / "fix.js"
WHY = " (on another address merged into it, in an imported scan, or before it was marked fragile)"


def _note(cases):
    return _js(f"""
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const F = await import({json.dumps(FIX.as_uri())});
console.log(JSON.stringify({json.dumps(cases)}.map((c) => F.fragileNote(c))));""")


@sts.needs_node
def test_the_fragile_note_says_what_the_plan_lists():
    out = _note([
        {"fragile": 1, "vuln": 0, "port": 0, "kev": False, "lan": False},
        {"fragile": 1, "vuln": 1, "port": 0, "kev": True, "lan": False},
        {"fragile": 1, "vuln": 0, "port": 1, "kev": False, "lan": False},
        {"fragile": 3, "vuln": 1, "port": 1, "kev": False, "lan": False},
        {"fragile": 2, "vuln": 2, "port": 0, "kev": False, "lan": True},
    ])
    assert out[0] == "1 fragile device was not probed, on purpose, so no fixes are listed for it."
    assert out[1] == ("1 fragile device was not probed, on purpose. It is in the plan through its known vulnerabilities, "
                      f"known-exploited ones included, matched to a software version read another way{WHY}.")
    assert out[2] == "1 fragile device was not probed, on purpose. It is in the plan only through what its open ports show."
    assert out[3] == ("3 fragile devices were not probed, on purpose. 1 is in the plan through its known vulnerabilities, matched to a "
                      f"software version read another way{WHY}. 1 is in the plan only through what its open ports show. "
                      "No fixes are listed for the other 1.")
    assert out[4] == ("2 fragile devices were not probed, on purpose. Both are in the plan through their known vulnerabilities, "
                      "matched to a software version read another way.")             # LAN: no sources
    assert not any("no vulnerability fixes are listed" in n for n in out)


def test_plan_data_counts_how_each_fragile_device_reached_the_plan():
    src = FIX.read_text()
    assert ("const fragileVuln = fragileIds.filter((id) => items.some((it) => it.kind === 'vuln' && it.devs.has(id))).length;" in src)
    assert "const fragilePort = fragileInPlan - fragileVuln;" in src
    assert "const fragileSet = new Set(fragileIds), fragileKev = s.headline.some((r) => r.kev && fragileSet.has(r.device));" in src
    assert ("notes.push(fragileNote({ fragile, vuln: fragileVuln, port: fragilePort, kev: fragileKev, lan: model.ON_LAN }));" in src)


def test_the_fix_page_draws_no_score_as_sevmarks_square():
    css = (UI / "pages" / "fix.css").read_text()
    assert ".pg-fix .sev.unknown::before" not in css                       # the hollow ring is gone: app.css's solid square
