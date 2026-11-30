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
    assert out[2] == "1 fragile device was not probed, on purpose. It is in the plan only through findings that needed no probe of it."
    assert out[3] == ("3 fragile devices were not probed, on purpose. 1 is in the plan through its known vulnerabilities, matched to a "
                      f"software version read another way{WHY}. 1 is in the plan only through findings that needed no probe of it. "
                      "No fixes are listed for the other 1.")
    assert out[4] == ("2 fragile devices were not probed, on purpose. Both are in the plan through their known vulnerabilities, "
                      "matched to a software version read another way.")             # LAN: no sources
    assert not any("no vulnerability fixes are listed" in n for n in out)
    banner = _note([{"fragile": 1, "banner": 1, "kev": False, "lan": False},
                    {"fragile": 3, "vuln": 1, "banner": 1, "port": 1, "kev": True, "lan": True}])
    assert banner[0] == ("1 fragile device was not probed, on purpose. It is in the plan through possible known-exploited matches, "
                         f"read from a version banner{WHY}.")                       # review 1a45bdfa SHOULD-1: not "its known vulnerabilities"
    assert banner[1] == ("3 fragile devices were not probed, on purpose. 1 is in the plan through its known vulnerabilities, known-exploited "
                         "ones included, matched to a software version read another way. 1 is in the plan through possible "
                         "known-exploited matches, read from a version banner. 1 is in the plan only through findings that needed no probe of it.")
    assert not any("open ports show" in n or "replies" in n for n in out + banner)   # review 1a45bdfa MUST-1: true with a SIEM too


def _plan(findings, headline, devices):
    return _js(f"""
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps((UI / "model.js").as_uri())});
const F = await import({json.dumps(FIX.as_uri())});
const devs = {json.dumps(devices)};
const feed = {{ state: {{ findings: {json.dumps(findings)}, headline: {json.dumps(headline)}, devices: new Map(), phase: {{}}, run: {{}}, coverage: [], notes: [] }},
  device: (id) => devs.find((d) => d.id === id) || null, devices: () => devs }};
const d = F.planData(feed, M, 'all');
console.log(JSON.stringify([d.fragile, d.fragileVuln, d.fragileBanner, d.fragilePort, d.fragileKev]));""")


def _dev(ip, fragile=False):
    return {"id": ip, "ip": ip, "fragile": fragile, "vulns": [], "findings": [], "possible": [], "ports": [{"port": 80, "service": "http"}]}


@sts.needs_node
def test_plan_data_counts_how_each_fragile_device_reached_the_plan():
    """review 44faa0ad MUST-1: a banner-only known-exploited match reaches the plan as the vuln-kev-banner rule, not a headline row."""
    banner = {"rule": "vuln-kev-banner", "severity": "medium", "title": "Known-exploited CVE (CISA KEV) possible, version banner only: check first",
              "action": "Confirm the installed version.", "devices": [{"id": "192.0.2.200"}]}
    camera = {"rule": "camera-on-lan", "severity": "medium", "title": "Camera on the LAN", "action": "Move it.", "devices": [{"id": "192.0.2.201"}]}
    row = {"device": "192.0.2.202", "port": 80, "cve": "CVE-2099-0692", "cvss": 8.8, "kev": True, "confidence": "distro", "status": "vulnerable"}
    devs = [_dev("192.0.2.200", True), _dev("192.0.2.201", True), _dev("192.0.2.202", True), _dev("192.0.2.203", True), _dev("192.0.2.10")]
    assert _plan([banner], [], devs) == [4, 0, 1, 0, False]
    assert _plan([camera], [], devs) == [4, 0, 0, 1, False]
    assert _plan([banner, camera], [row], devs) == [4, 1, 1, 1, True]
    # plan.js drops the banner rule when every device it names already has a CVE item: the device counts once, as vuln
    covered = dict(banner, devices=[{"id": "192.0.2.202"}])
    assert _plan([covered], [row], devs) == [4, 1, 0, 0, True]
    # review 390a1b0e MUST-1: a fragile camera in the banner rule and camera-on-lan counts as banner, and its sentence is not "only"
    cam200 = dict(camera, devices=[{"id": "192.0.2.200"}])
    assert _plan([banner, cam200], [], devs) == [4, 0, 1, 0, False]
    src = FIX.read_text()
    assert ("notes.push(fragileNote({ fragile, vuln: fragileVuln, banner: fragileBanner, port: fragilePort, kev: fragileKev, lan: model.ON_LAN }));" in src)


def test_the_fix_page_draws_no_score_as_sevmarks_square():
    css = (UI / "pages" / "fix.css").read_text()
    assert ".pg-fix .sev.unknown::before" not in css                       # the hollow ring is gone: app.css's solid square
