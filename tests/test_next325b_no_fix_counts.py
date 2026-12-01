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
    assert report_plan.kev_fixes(plan.items) == 2


def test_the_console_counts_the_same():
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const {{ buildPlan }} = await import({json.dumps((UI / 'pages' / 'plan.js').as_uri())});\n"
           f"const devs = {json.dumps({d['id']: {**d, 'names': {}} for d in DEVS})};\n"
           f"const feed = {{ state: {{ findings: [], headline: {json.dumps(ROWS)} }}, device: (id) => devs[id] }};\n"
           "const items = buildPlan(feed, m);\n"
           "console.log(JSON.stringify({ nofix: Object.fromEntries(items.map((it) => [it.key, !!it.nofix])), kev: m.kevFixes(items) }));")
    out = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert out == {"nofix": {"v:OpenSSH 8.9p1": True, "v:nginx 1.18.0": False, "v:Apache httpd 2.4.52": False}, "kev": 2}


def test_every_kev_fix_count_reads_the_one_count():
    assert "const kevN = model.kevFixes(items);" in (UI / "pages" / "fix.js").read_text()
    # home.js inlines it (its page tests pass a partial model): the same expression as model.js kevFixes
    home, md = (UI / "pages" / "home.js").read_text(), (UI / "model.js").read_text()
    assert "k = ran && !H() ? items.filter((x) => x.kev && !x.nofix).length : 0;" in home
    assert "export const kevFixes = (items) => items.filter((x) => x.kev && !x.nofix).length;" in md
    assert "k = report_plan.kev_fixes(plan.items) if ran else 0" in (ROOT / "scanengine" / "report_main.py").read_text()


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
    assert "Not listed" not in patching_html(ROWS[2:3])


def test_the_fallback_patching_view_leaves_it_out_too():
    fr = (UI / "frame.js").read_text()
    assert ".filter((g) => g.rows.some((r) => !model.isNoFix(r)))" in fr


def test_kev_confirmed_action_names_the_vulnerability_details():
    rules = yaml.safe_load((ROOT / "config" / "rules.yml").read_text())
    action = next(r for r in rules["rules"] if r["id"] == "vuln-kev-confirmed")["action"]
    assert "the vulnerability details say no fix is released yet" in action and "CVE section" not in action
