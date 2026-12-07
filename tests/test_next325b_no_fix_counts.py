"""NEXT 325b (pen 1 Dec, from review 5ef64058 NIT-2/NIT-6 and 5dfa1cde NIT-r1-1): a plan group whose every row is a confirmed
CVE with no fix released yet is no fix to make. It stays in the plan (an open problem, with NEXT 325's "no fix is released
yet" line), but:
  - it is not counted as a fix for a flaw attackers already use (report p1 headline + p2 heading, the console's Home
    headline and Fix first): one count, report_plan.kev_fixes == model.js kevFixes, over the plan items' `nofix` flag;
  - the Patching page leaves it out of its fixes, its counts and its picks, and says how many it left out;
  - rules.yml vuln-kev-confirmed's action names "the vulnerability details" (the report's Known vulnerabilities and the
    console's Vulnerabilities page and device drawer), not the report-only "CVE section".
Documentation addresses only."""
import json
from pathlib import Path

import yaml

from test_uip_a3_one_stop_source_node import UI, _node

from scanengine import report_plan
from scanengine.vulnkb.model import NOFIX

ROOT = Path(__file__).resolve().parent.parent
DEVS = [{"id": "192.0.2.20", "ports": [{"port": 22, "product": "OpenSSH", "version": "8.9p1", "service": "ssh"}]},
        {"id": "192.0.2.21", "ports": [{"port": 443, "product": "nginx", "version": "1.18.0", "service": "https"}]},
        {"id": "192.0.2.22", "ports": [{"port": 80, "product": "Apache httpd", "version": "2.4.52", "service": "http"}]}]


def _row(cve, status="vulnerable", device="192.0.2.20", port=22, kev=True):
    return {"device": device, "port": port, "cve": cve, "cvss": 9.8, "kev": kev, "confidence": "distro", "status": status}


ROWS = [_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002", NOFIX),                               # OpenSSH: kev, no fix
        _row("CVE-2026-0003", device="192.0.2.21", port=443),                                    # nginx: kev, fixable
        _row("CVE-2026-0004", NOFIX, device="192.0.2.22", port=80), _row("CVE-2026-0005", device="192.0.2.22", port=80)]


def test_a_no_fix_group_is_flagged_and_not_a_kev_fix():
    plan = report_plan.build_plan(DEVS, [], ROWS)
    by = {it.key: it for it in plan.items}
    assert by["v:OpenSSH 8.9p1"].nofix is True and by["v:OpenSSH 8.9p1"].kev is True
    assert by["v:nginx 1.18.0"].nofix is False and by["v:Apache httpd 2.4.52"].nofix is False     # mixed: a fix exists
    assert len(plan.items) == 3                                                    # still in the plan: an open problem
    assert report_plan.kev_fixes(plan.items) == 2 and report_plan.kev_held(plan.items) == 1


def test_the_console_counts_the_same():
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           f"const devs = {json.dumps({d['id']: {**d, 'names': {}} for d in DEVS})};\n"
           f"const feed = {{ state: {{ findings: [], headline: {json.dumps(ROWS)} }}, device: (id) => devs[id] }};\n"
           "const items = buildPlan(feed, m);\n"
           "console.log(JSON.stringify({ nofix: Object.fromEntries(items.map((it) => [it.key, !!it.nofix])), kev: items.kevFixes, held: items.kevHeld }));")
    out = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert out == {"nofix": {"v:OpenSSH 8.9p1": True, "v:nginx 1.18.0": False, "v:Apache httpd 2.4.52": False}, "kev": 2, "held": 1}


def test_every_kev_fix_count_reads_the_one_count():
    assert "const kevN = items.kevFixes" in (UI / "pages" / "fix.js").read_text() and "kevHeld = items.kevHeld" in (UI / "pages" / "fix.js").read_text()
    assert "items.kevFixes" in (UI / "pages" / "home.js").read_text() and "items.kevHeld" in (UI / "pages" / "home.js").read_text()
    main = (ROOT / "scanengine" / "report_main.py").read_text()
    assert "k = report_plan.kev_fixes(plan.items) if ran else 0" in main and "h = report_plan.kev_held(plan.items) if ran else 0" in main
    # r1 SHOULD-1 + NEXT 366: p2's "Start at the top" counts the fixes (k); the p1 figure is one KEV CVE per device
    # (k + h is no longer the p1 figure: the same CVE on two devices counts 2, one CVE behind two fixes counts 1)
    assert '"kev": kev_pairs if ran else None, "kev_fixes": k if ran else None,' in main
    assert "KEV_FIGURE_MEANS" in main and "once per device" in main
    tpl = (ROOT / "scanengine" / "templates" / "report-main.html").read_text()
    assert "Start at the top{% if plan.kev_fixes and not plan.kev_unlisted %}" in tpl and "glance_by.kev" in tpl


PATCHING = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const m = await import(MODEL);
const { mount } = await import(PAGE);
const devs = DEVS;
const feed = { state: { headline: ROWS }, device: (id) => devs[id], devices: () => Object.values(devs), on: () => () => {} };
const id = (s) => String(s ?? '');
const ctx = { model: m, ui: { esc: id, svgIcon: () => '', head: (a) => a, fmt: id, sevMark: (l) => l, kevTag: () => '', soonBanner: () => '' } };
const host = { innerHTML: '', addEventListener() {}, removeEventListener() {}, querySelector: () => null };
mount(host, feed, ctx);
console.log(JSON.stringify(host.innerHTML));
"""


def patching_html(rows):
    src = (PATCHING.replace("MODEL", json.dumps((UI / "model.js").as_uri()))
           .replace("PAGE", json.dumps((UI / "pages" / "patching.js").as_uri())).replace("ROWS", json.dumps(rows))
           .replace("DEVS", json.dumps({d["id"]: d for d in DEVS})))
    return _node("(async () => {\n" + src + "\n})();")


def test_patching_leaves_a_no_fix_group_out():
    html = patching_html(ROWS)
    table = html[html.index("<tbody>"):html.index("</tbody>")]
    assert "OpenSSH" not in table and "nginx 1.18.0" in table and "Apache httpd 2.4.52" in table
    assert "Fixes from this scan (2)" in html and "of 2 selected" in html            # picks: the two with a fix
    assert "<b>2</b> CVEs it clears" in html                                        # 0003 and 0005
    assert "fixes for known-exploited CVEs" in html and "<b>2</b> fixes for known-exploited CVEs" in html
    assert "Not listed: 1 product with no fix released yet; Fix first says what to do until one is out." in html
    only = patching_html(ROWS[:2])                                                   # nothing to patch at all
    assert "Fixes from this scan (0)" in only and "Not listed: 1 product with no fix released yet" in only
    # r1 SHOULD-3: matches were found, so the empty table never says they will appear once matched
    assert "Nothing to patch: no fix is released yet for any match found." in only and "Nothing to patch yet" not in only
    assert "Nothing to patch yet: fixes appear when known vulnerabilities are matched." in patching_html([])
    assert "Not listed" not in patching_html(ROWS[2:3])


def test_the_fallback_patching_view_leaves_it_out_too():
    fr = (UI / "frame.js").read_text()
    assert ".filter((g) => g.rows.some((r) => !model.isNoFix(r)))" in fr


def test_kev_confirmed_action_names_the_vulnerability_details():
    rules = yaml.safe_load((ROOT / "config" / "rules.yml").read_text())
    action = next(r for r in rules["rules"] if r["id"] == "vuln-kev-confirmed")["action"]
    assert "the vulnerability details say no fix is released yet" in action and "CVE section" not in action


# r1 (review f4548d7e): MUST-1 the vuln-kev-confirmed finding the engine raises, NIT-1 a mixed group, SHOULD-2 the sentence
KEV_FINDING = {"rule": "vuln-kev-confirmed", "severity": "critical", "title": "Known-exploited CVE", "action": "Patch.",
               "devices": [{"id": "192.0.2.20", "name": "a"}]}


def _both(rows, findings):
    py = report_plan.build_plan(DEVS, findings, rows)
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           f"const devs = {json.dumps({d['id']: {**d, 'names': {}} for d in DEVS})};\n"
           f"const feed = {{ state: {{ findings: {json.dumps(findings)}, headline: {json.dumps(rows)} }}, device: (id) => devs[id] }};\n"
           "const items = buildPlan(feed, m);\n"
           "console.log(JSON.stringify({ items: items.map((it) => [it.key, !!it.nofix, !!it.kevfix]), k: items.kevFixes, h: items.kevHeld }));")
    js = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert js["items"] == [[it.key, it.nofix, it.kevfix] for it in py.items]
    assert (js["k"], js["h"]) == (report_plan.kev_fixes(py.items), report_plan.kev_held(py.items))
    return {it.key: (it.nofix, it.kevfix) for it in py.items}, js["k"], js["h"]


def test_the_kev_confirmed_finding_with_no_fix_is_no_kev_fix():
    by, k, h = _both([_row("CVE-2026-0001", NOFIX)], [KEV_FINDING])
    assert by == {"f:vuln-kev-confirmed": (True, False), "v:OpenSSH 8.9p1": (True, False)} and (k, h) == (0, 2)
    # one of its kev rows has a fix: the finding is a kev fix again
    by, k, h = _both([_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002")], [KEV_FINDING])
    assert by["f:vuln-kev-confirmed"] == (False, True) and (k, h) == (2, 0)
    # a likely (product-build) kev row is not what the rule reads: the confirmed rows alone decide
    by, _k, _h = _both([_row("CVE-2026-0001", NOFIX), {**_row("CVE-2026-0002"), "confidence": "product-build"}], [KEV_FINDING])
    assert by["f:vuln-kev-confirmed"] == (True, False)


def test_a_mixed_group_counts_only_when_a_kev_row_has_a_fix():
    rows = [_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002", kev=False)]          # kev on the no-fix row only
    by, k, h = _both(rows, [])
    assert by["v:OpenSSH 8.9p1"] == (False, False) and (k, h) == (0, 1)
    by, k, h = _both([_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002")], [])      # a kev row with a fix
    assert by["v:OpenSSH 8.9p1"] == (False, True) and (k, h) == (1, 0)


# (n, k, h) -> the sentence after the kev sentence, both sides
HELD = [((3, 0, 0), ""),
        ((3, 2, 1), " One more, already used by attackers, has no fix released yet."),
        ((5, 1, 2), " Two more, already used by attackers, have no fix released yet."),
        ((1, 0, 1), " It is for a flaw attackers already use; no fix is released yet."),
        ((2, 0, 2), " Both are for flaws attackers already use; no fix is released yet."),
        ((3, 0, 3), " All are for flaws attackers already use; no fix is released yet."),
        ((3, 0, 1), " One is for a flaw attackers already use; no fix is released yet."),
        ((4, 0, 2), " Two are for flaws attackers already use; no fix is released yet.")]


def test_the_held_sentence_is_one_twin():
    from scanengine.report_main import held_words
    assert [held_words(*c) for c, _w in HELD] == [w for _c, w in HELD]
    src = (f"const {{ heldWords }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           "const W = ['No', 'One', 'Two', 'Three', 'Four', 'Five'], nw = (n) => W[n] || String(n);\n"
           f"console.log(JSON.stringify({json.dumps([c for c, _w in HELD])}.map(([n, k, h]) => heldWords(n, k, h, nw))));")
    assert _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();") == [w for _c, w in HELD]


def test_every_headline_says_the_held_sentence():
    home, fix = (UI / "pages" / "home.js").read_text(), (UI / "pages" / "fix.js").read_text()
    assert "planMod.heldWords" in home and "possible" in home  # NEXT 641a adds possible clause
    assert "heldWords(n, d.kevN, d.kevHeld" in fix and "kevPos" in fix  # NEXT 641a adds possible KEV count
    from scanengine.report_main import _headline
    hd = _headline("done", True, [], 2, 0, 2)
    assert hd["hl"] == "Two fixes from this scan." and hd["rest"] == " Both are for flaws attackers already use; no fix is released yet."


# r2 (review 8128a049): SHOULD-r1-1 the p1 figure's words, NIT-r1-1 Patching's kev fix count
def test_the_p1_figure_says_one_cve_per_device_not_fixes():
    """NEXT 366 (supersedes r2's "open problems" wording): the figure's own words name its unit."""
    main = (ROOT / "scanengine" / "report_main.py").read_text()
    assert "Fixes for flaws on CISA's list" not in main
    assert ("Each CVE on CISA's list of known exploited vulnerabilities, counted once per device: the same CVE on two devices "
            "\"\n    \"counts 2, two different CVEs on one device count 2; a CVE is counted once however many checks found it. Confirmed "
            "\"\n    \"ones are at the top of the plan; possible ones, matched from a version banner alone, are included in this count and "
            "\"\n    \"also listed in Appendix H, because a vendor may have patched them without changing the version.") in main


def test_patching_counts_a_kev_fix_only_when_a_kev_row_has_a_fix():
    mixed = [_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002", kev=False)]          # kev on the no-fix row only
    html = patching_html(mixed)
    assert "OpenSSH 8.9p1" in html and "fixes for known-exploited CVEs" not in html and "fix for known-exploited" not in html
    assert "<b>1</b> fix for known-exploited CVEs" in patching_html([_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002")])


# NEXT 641a r4/r5: possible-KEV (a likely tier, or a version banner alone) counts as "may be" only when a fix clears it,
# and never as "attackers already use" or as held. Each item sits in at most one bucket.

def _distro(cve, device="192.0.2.20", port=22, cvss=9.8, kev=True):
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "confidence": "distro", "status": "vulnerable"}


def _likely(cve, device="192.0.2.20", port=22, cvss=9.8, kev=True, status="vulnerable"):
    """The one not-confirmed tier a plan row holds today: a VMSA product-build match (report_vulns.tier)."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "confidence": "product-build",
            "status": status, "source": "vmsa"}


def _banner(cve, device="192.0.2.20", port=22, cvss=9.8, status="possible, version banner only"):
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": True, "confidence": "banner", "status": status}


def _banner_finding(device="192.0.2.20"):
    return {"rule": "vuln-kev-banner", "severity": "high", "title": "banner", "action": "x",
            "devices": [{"id": device, "name": device}]}


def _buckets(findings, rows):
    from scanengine.report_main import _headline
    plan = report_plan.build_plan(DEVS, findings, rows)
    k, h, kp = report_plan.kev_fixes(plan.items), report_plan.kev_held(plan.items), report_plan.kev_possible(plan.items)
    return _headline("done", True, [], len(plan.items), k, h, kp)["rest"], (k, h, kp)


def test_confirmed_kev_wins_over_a_likely_kev_row_one_bucket():
    """Review finding 2: [confirmed KEV medium, likely KEV critical] on one product -> one is-for fix, no possible clause."""
    rest, (k, h, kp) = _buckets([], [_distro("CVE-2026-0001", cvss=5.5), _likely("CVE-2026-0002", cvss=9.6)])
    assert (k, h, kp) == (1, 0, 0) and "attackers already use" in rest and "may be" not in rest, rest


def test_a_confirmed_non_kev_row_never_holds_a_likely_kev_row():
    """Review finding 2: [confirmed non-KEV high, likely KEV high] -> possible, not held."""
    rest, (k, h, kp) = _buckets([], [_distro("CVE-2026-0001", cvss=8.0, kev=False), _likely("CVE-2026-0002", cvss=8.0)])
    assert (k, h, kp) == (0, 0, 1) and "no fix is released yet" not in rest, rest
    assert "One may be for a flaw attackers already use (version banner only, not confirmed)." in rest, rest


def test_a_banner_kev_with_no_fix_is_in_no_bucket():
    """A banner-only KEV item whose KEV rows all have no fix released: no possible clause, not held."""
    rest, (k, h, kp) = _buckets([_banner_finding()], [_banner("CVE-2026-0001", status=NOFIX)])
    assert (k, h, kp) == (0, 0, 0) and "may be" not in rest and "no fix is released yet" not in rest, rest


def test_only_confirmed_kev_counts_in_headline():
    """A possible-KEV finding (vuln-kev-banner, version banner only) should NOT say "attackers already use" in the headline."""
    rest, (k, h, kp) = _buckets([_banner_finding()], [_banner("CVE-2099-0001")])
    assert (k, h, kp) == (0, 0, 1), "possible KEV is neither a kev fix nor held"
    assert "attackers already use." not in rest, f"should not claim 'attackers already use' for possible KEV, got {rest}"
    assert "may be for a flaw" in rest, f"should have possible clause, got {rest}"


def test_confirmed_and_possible_kev_gives_correct_headline():
    """One confirmed KEV fix + one banner-only KEV item -> "One is for a flaw..." + "One may be..."."""
    rest, (k, h, kp) = _buckets([_banner_finding("192.0.2.21")],
                                [_distro("CVE-2026-0001"), _banner("CVE-2026-0002", device="192.0.2.21", port=443)])
    assert (k, h, kp) == (1, 0, 1), f"expected one is-for and one possible, got {k, h, kp}"
    assert "One is for a flaw attackers already use" in rest, rest
    assert "One may be for a flaw" in rest, rest


JS_PLAN = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const m = await import(MODEL);
const { buildPlan } = await import(PLAN);
const { planData, view } = await import(FIX);
const devs = DEVICES;
const all = ROWS, hl = all.filter((r) => ['confirmed', 'likely'].includes(m.tierOf(r)));
const byId = Object.fromEntries(Object.entries(devs).map(([id, d]) => [id, { ...d, names: {}, possible: all.filter((r) => r.device === id && m.tierOf(r) === 'possible'), vulns: hl.filter((r) => r.device === id) }]));
const feed = { state: { findings: FINDINGS, vulns: all, headline: hl, coverage: { vulns: { word: 'checked' } }, phase: {}, run: { state: 'done' } },
  meta: { knowledge_base: { kev: '2026-12-01' } }, device: (id) => byId[id], devices: () => Object.values(byId) };
const items = buildPlan(feed, m), d = planData(feed, m, 'all');
const head = view.head(d, { model: m, ui: { esc: (x) => String(x ?? '') }, where: 'w', he: '' });
console.log(JSON.stringify({ kevPossible: items.kevPossible, kevPos: d.kevPos, head }));
"""


def _js_buckets(findings, rows):
    """The console's own counts and possible clause: plan.js -> fix.js planData/view.head, in node."""
    devs = {d["id"]: {**d, "names": {}} for d in DEVS}
    src = (JS_PLAN.replace("MODEL", json.dumps((UI / "model.js").as_uri())).replace("PLAN", json.dumps((UI / "pages" / "plan.js").as_uri()))
           .replace("FIX", json.dumps((UI / "pages" / "fix.js").as_uri())).replace("DEVICES", json.dumps(devs))
           .replace("ROWS", json.dumps(rows)).replace("FINDINGS", json.dumps(findings)))
    return _node("(async () => {\n" + src + "\n})();")


def test_the_console_counts_and_says_the_possible_clause():
    """JS twins of the review's inputs plus the One/Two wording, over the same real plan.js/feed as the console."""
    one = _js_buckets([_banner_finding()], [_banner("CVE-2099-0001")])
    assert (one["kevPossible"], one["kevPos"]) == (1, 1) and "One may be for a flaw attackers already use (version banner only, not confirmed)." in one["head"], one
    both = _js_buckets([_banner_finding()], [_banner("CVE-2099-0001"), _likely("CVE-2026-0003", device="192.0.2.21", port=443)])
    assert (both["kevPossible"], both["kevPos"]) == (2, 2) and "Two may be for flaws attackers already use (version banner only, not confirmed)." in both["head"], both
    isfor = _js_buckets([], [_distro("CVE-2026-0001", cvss=5.5), _likely("CVE-2026-0002", cvss=9.6)])
    assert (isfor["kevPossible"], isfor["kevPos"]) == (0, 0) and "may be" not in isfor["head"], isfor
    nofix = _js_buckets([_banner_finding()], [_banner("CVE-2099-0001", status=NOFIX)])
    assert (nofix["kevPossible"], nofix["kevPos"]) == (0, 0) and "may be" not in nofix["head"] and "no fix is released yet" not in nofix["head"], nofix


def test_console_js_possible_kev_not_in_kevfix():
    """plan.js tracks possibleKev per item: a likely-tier KEV fix is possible, never a kev fix or held."""
    rows = [_likely("CVE-2099-0001")]
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           f"const devs = {json.dumps({d['id']: {**d, 'names': {}} for d in DEVS})};\n"
           f"const feed = {{ state: {{ findings: [], headline: {json.dumps(rows)} }}, device: (id) => devs[id] }};\n"
           "const items = buildPlan(feed, m);\n"
           "console.log(JSON.stringify({ kevFixes: items.kevFixes, kevHeld: items.kevHeld, kevPossible: items.kevPossible, items: items.map((it) => [it.key, it.kev, it.confirmedKev, it.possibleKev, it.kind]) }));")
    out = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert (out["kevFixes"], out["kevHeld"], out["kevPossible"]) == (0, 0, 1), out
    assert out["items"] == [["v:OpenSSH 8.9p1", True, False, True, "vuln"]], out
